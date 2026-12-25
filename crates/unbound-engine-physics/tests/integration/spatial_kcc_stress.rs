//! `unbound-engine-physics` 确定性空间查询、KCC 极端边界、大群压测与 PIE 全量回滚集成测试。

use glam::{Quat, Vec3};
use std::panic::{AssertUnwindSafe, catch_unwind};
use unbound_engine_core::{DirtySet, EngineApp, Entity, PieParticipant, Transform, World};
use unbound_engine_physics::{
    Collider, ColliderShape, CollisionGroups, ExternalForce, KccConfig, KccInput, KccState,
    PhysicsConfig, PhysicsPlugin, PhysicsWorld, QueryFilterConfig, RigidBody,
    det_quat_from_axis_angle,
};

const LAYER_TERRAIN: u32 = 1 << 0;
const LAYER_PROP: u32 = 1 << 1;
const LAYER_SENSOR: u32 = 1 << 2;

fn spawn_kcc(world: &mut World, position: Vec3, config: KccConfig) -> Entity {
    world.spawn((
        Transform::from_position(position),
        RigidBody::kinematic_position().with_lock_rotations(true),
        Collider::capsule_y(0.55, 0.35),
        config,
        KccInput::default(),
        KccState::default(),
    ))
}

#[test]
fn spatial_queries_overlap_sweep_layer_mask_and_deterministic_ordering() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    // 同一距离（前表面均位于 z = -3.0）但不同 Entity ID 的两个 PROP 方块，验证同距按 entity_id 决胜。
    let prop_tie_a = world.spawn((
        Transform::from_xyz(-0.35, 1.0, -3.5),
        RigidBody::fixed(),
        Collider::cuboid(0.3, 0.5, 0.5)
            .with_collision_groups(CollisionGroups::new(LAYER_PROP, u32::MAX)),
    ));
    let prop_tie_b = world.spawn((
        Transform::from_xyz(0.35, 1.0, -3.5),
        RigidBody::fixed(),
        Collider::cuboid(0.3, 0.5, 0.5)
            .with_collision_groups(CollisionGroups::new(LAYER_PROP, u32::MAX)),
    ));
    // 更远的地形墙体（前表面位于 z = -6.0）。
    let terrain_wall = world.spawn((
        Transform::from_xyz(0.0, 1.0, -6.5),
        RigidBody::fixed(),
        Collider::cuboid(4.0, 2.0, 0.5)
            .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
    ));
    // 位于中间的触发器层（前表面位于 z = -1.75）。
    let sensor_box = world.spawn((
        Transform::from_xyz(0.0, 1.0, -2.0),
        Collider::cuboid(1.5, 1.0, 0.25)
            .with_sensor(true)
            .with_collision_groups(CollisionGroups::new(LAYER_SENSOR, u32::MAX)),
    ));
    // 水平地面（顶面 y = 0.0）与 65° 陡坡，用于地面/墙面法线探测。
    let floor = world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0)
            .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
    ));
    let steep_slope = world.spawn((
        Transform {
            translation: Vec3::new(10.0, 1.0, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::Z, 65.0_f32.to_radians()),
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(2.5, 0.1, 2.0)
            .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
    ));

    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(1.0 / 60.0);

    // 1. 球体 / 胶囊体 / AABB Overlap：验证严格按 (distance.to_bits(), entity_id) 升序与层级掩码过滤。
    let sphere_hits = physics.overlap_sphere(
        Vec3::new(0.0, 1.0, -2.5),
        1.5,
        &QueryFilterConfig::default().with_layer_mask(LAYER_PROP),
    );
    assert_eq!(sphere_hits.len(), 2);
    for pair in sphere_hits.windows(2) {
        let k0 = (pair[0].distance.to_bits(), pair[0].entity.to_bits().get());
        let k1 = (pair[1].distance.to_bits(), pair[1].entity.to_bits().get());
        assert!(
            k0 < k1,
            "overlap_sphere must be strictly sorted by (distance.to_bits(), entity_id)"
        );
    }
    let min_tie = prop_tie_a.min(prop_tie_b);
    let max_tie = prop_tie_a.max(prop_tie_b);
    assert_eq!(sphere_hits[0].entity, min_tie);
    assert_eq!(sphere_hits[1].entity, max_tie);

    let capsule_hits = physics.overlap_capsule(
        Vec3::new(0.0, 1.0, -2.5),
        Quat::IDENTITY,
        0.5,
        1.5,
        &QueryFilterConfig::default().with_layer_mask(LAYER_PROP | LAYER_SENSOR),
    );
    assert_eq!(capsule_hits.len(), 3);
    assert_eq!(capsule_hits[0].entity, sensor_box);
    assert_eq!(capsule_hits[1].entity, min_tie);
    assert_eq!(capsule_hits[2].entity, max_tie);

    let aabb_hits = physics.overlap_aabb(
        Vec3::new(-1.0, 0.2, -4.0),
        Vec3::new(1.0, 2.0, -1.5),
        &QueryFilterConfig::default().with_layer_mask(LAYER_PROP | LAYER_SENSOR),
    );
    assert_eq!(aabb_hits.len(), 3);
    for pair in aabb_hits.windows(2) {
        let k0 = (pair[0].distance.to_bits(), pair[0].entity.to_bits().get());
        let k1 = (pair[1].distance.to_bits(), pair[1].entity.to_bits().get());
        assert!(
            k0 < k1,
            "overlap_aabb must be strictly sorted by (distance.to_bits(), entity_id)"
        );
    }

    // 2. 球体 / 胶囊体 / AABB Sweep：验证全命中排序、同距确定性决胜与层级掩码隔离。
    let sweep_all = physics.sweep_sphere_all(
        Vec3::new(0.0, 1.0, 0.0),
        0.5,
        Vec3::NEG_Z,
        10.0,
        &QueryFilterConfig::default().exclude_sensors(),
    );
    assert_eq!(sweep_all.len(), 3);
    assert_eq!(sweep_all[0].entity, min_tie);
    assert_eq!(sweep_all[1].entity, max_tie);
    assert_eq!(sweep_all[2].entity, terrain_wall);
    for pair in sweep_all.windows(2) {
        let k0 = (pair[0].distance.to_bits(), pair[0].entity.to_bits().get());
        let k1 = (pair[1].distance.to_bits(), pair[1].entity.to_bits().get());
        assert!(
            k0 < k1,
            "sweep_sphere_all must be strictly sorted by (distance.to_bits(), entity_id)"
        );
    }

    let first_prop = physics
        .sweep_sphere(
            Vec3::new(0.0, 1.0, 0.0),
            0.5,
            Vec3::NEG_Z,
            10.0,
            &QueryFilterConfig::default().with_layer_mask(LAYER_PROP),
        )
        .expect("sweep_sphere must deterministically pick tie winner");
    assert_eq!(first_prop.entity, min_tie);

    let terrain_only = physics
        .sweep_capsule(
            Vec3::new(0.0, 1.0, 0.0),
            Quat::IDENTITY,
            0.3,
            0.25,
            Vec3::NEG_Z,
            10.0,
            &QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN),
        )
        .expect("sweep_capsule with LAYER_TERRAIN must bypass props and hit terrain wall");
    assert_eq!(terrain_only.entity, terrain_wall);
    assert!(terrain_only.normal.z > 0.99);

    let aabb_sweep = physics.sweep_aabb_all(
        Vec3::new(-0.5, 0.6, -0.25),
        Vec3::new(0.5, 1.4, 0.25),
        Vec3::NEG_Z,
        10.0,
        &QueryFilterConfig::default().exclude_sensors(),
    );
    assert_eq!(aabb_sweep.len(), 3);
    assert_eq!(aabb_sweep[0].entity, min_tie);
    assert_eq!(aabb_sweep[1].entity, max_tie);
    assert_eq!(aabb_sweep[2].entity, terrain_wall);

    // 3. 地面/墙面法线探测。
    let ground_hit = physics
        .probe_ground(
            Vec3::new(0.0, 1.5, 0.0),
            0.25,
            3.0,
            Vec3::Y,
            45.0_f32.to_radians(),
            &QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN),
        )
        .expect("probe_ground must detect flat floor");
    assert_eq!(ground_hit.entity, floor);
    assert!(ground_hit.normal.y > 0.99);
    assert!(ground_hit.slope_angle_radians < 0.05);

    // 65° 陡坡不应被 45° 地面探测接受。
    let steep_probe = physics.probe_ground(
        Vec3::new(10.0, 3.0, 0.0),
        0.15,
        2.5,
        Vec3::Y,
        45.0_f32.to_radians(),
        &QueryFilterConfig::default()
            .with_layer_mask(LAYER_TERRAIN)
            .exclude_entity(floor),
    );
    assert!(
        steep_probe.is_none(),
        "65-degree slope must be rejected by 45-degree ground probe, got {steep_probe:?} (slope={steep_slope:?})"
    );

    let wall_hit = physics
        .probe_wall(
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::NEG_Z,
            0.25,
            10.0,
            Vec3::Y,
            60.0_f32.to_radians(),
            &QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN),
        )
        .expect("probe_wall must detect vertical terrain wall");
    assert_eq!(wall_hit.entity, terrain_wall);
    assert!(wall_hit.normal.z > 0.99);
    assert!((wall_hit.slope_angle_radians - std::f32::consts::FRAC_PI_2).abs() < 0.05);

    // 向下探测平地不应被墙面探测误判。
    assert!(
        physics
            .probe_wall(
                Vec3::new(0.0, 1.5, 0.0),
                Vec3::NEG_Y,
                0.25,
                3.0,
                Vec3::Y,
                60.0_f32.to_radians(),
                &QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN),
            )
            .is_none()
    );

    // 4. 非有限输入与倒置 AABB 零 panic 守卫。
    assert!(
        physics
            .overlap_sphere(Vec3::NAN, 1.0, &QueryFilterConfig::default())
            .is_empty()
    );
    assert!(
        physics
            .overlap_sphere(Vec3::ZERO, f32::INFINITY, &QueryFilterConfig::default())
            .is_empty()
    );
    assert!(
        physics
            .overlap_aabb(
                Vec3::splat(2.0),
                Vec3::splat(1.0),
                &QueryFilterConfig::default(),
            )
            .is_empty()
    );
    assert!(
        physics
            .overlap_aabb(Vec3::NEG_INFINITY, Vec3::ONE, &QueryFilterConfig::default())
            .is_empty()
    );
    assert!(
        physics
            .sweep_sphere(
                Vec3::ZERO,
                0.5,
                Vec3::NAN,
                5.0,
                &QueryFilterConfig::default()
            )
            .is_none()
    );
    assert!(
        physics
            .sweep_aabb(
                Vec3::ZERO,
                Vec3::ONE,
                Vec3::NEG_Z,
                f32::NAN,
                &QueryFilterConfig::default()
            )
            .is_none()
    );
    assert!(
        physics
            .probe_ground(
                Vec3::NAN,
                0.2,
                2.0,
                Vec3::Y,
                0.7,
                &QueryFilterConfig::default()
            )
            .is_none()
    );
    assert!(
        physics
            .probe_wall(
                Vec3::ZERO,
                Vec3::INFINITY,
                0.2,
                2.0,
                Vec3::Y,
                1.0,
                &QueryFilterConfig::default(),
            )
            .is_none()
    );
}

#[test]
fn kcc_low_ceiling_bonk_zeroes_vertical_velocity_without_sticking() {
    let dt = 1.0 / 60.0;
    let config = KccConfig::default();

    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    // 地面顶面 y = 0.0。
    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(10.0, 0.5, 10.0),
    ));
    // 低矮天花板：底面位于 y = 2.15（角色胶囊总高 1.80，站立中心 y = 0.92，头顶距天花板仅 0.33m）。
    world.spawn((
        Transform::from_xyz(0.0, 2.65, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(10.0, 0.5, 10.0),
    ));

    let player = spawn_kcc(&mut world, Vec3::new(0.0, 0.92, 0.0), config.clone());
    let mut state = KccState::default();

    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(dt);

    // 模拟带高初速起跳撞向低矮天花板。
    state.vertical_velocity = 10.0;
    let gravity = -24.0_f32;
    let mut bonk_tick: Option<usize> = None;
    let mut apex_y = 0.0_f32;

    for tick in 0..30 {
        let desired = Vec3::new(0.03, state.vertical_velocity * dt, 0.0);
        let res = physics
            .move_character(player, &config, &mut state, desired, false, dt)
            .expect("kcc ceiling bonk move must succeed");
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);

        let pos = world
            .get::<Transform>(player)
            .expect("player transform must exist")
            .translation;
        assert!(
            pos.is_finite(),
            "position must remain finite on tick {tick}"
        );
        assert!(
            pos.y + 0.90 <= 2.17,
            "character must not penetrate ceiling underside at y=2.15, got top={}",
            pos.y + 0.90
        );

        if res.hit_ceiling && bonk_tick.is_none() {
            bonk_tick = Some(tick);
            apex_y = pos.y;
            assert!(
                state.hit_ceiling && state.vertical_velocity <= 0.0,
                "ceiling bonk must zero positive vertical_velocity immediately, got {}",
                state.vertical_velocity
            );
        }

        // 重力积分推进下一 Tick。
        state.vertical_velocity += gravity * dt;
    }

    let hit_at = bonk_tick.expect("jumping under low ceiling must trigger ceiling bonk");
    let end_y = world
        .get::<Transform>(player)
        .expect("player transform must exist")
        .translation
        .y;
    assert!(
        hit_at < 10,
        "ceiling bonk should happen quickly under 0.33m clearance, got tick {hit_at}"
    );
    assert!(
        end_y < apex_y - 0.15,
        "after ceiling bonk character must fall cleanly without sticking: apex_y={apex_y}, end_y={end_y}"
    );
}

#[test]
fn kcc_steep_slope_and_stair_junction_prevents_vertical_jitter() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    // 基础平地 y = 0.0。
    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 10.0),
    ));

    // 在 x = 2.0 处布置 0.25m 台阶，紧邻 68° 极陡坡。
    app.world_mut().spawn((
        Transform::from_xyz(2.2, 0.125, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.25, 0.125, 3.0),
    ));
    let steep_angle = 68.0_f32.to_radians();
    app.world_mut().spawn((
        Transform {
            translation: Vec3::new(3.2, 2.0, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::Z, steep_angle),
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(2.6, 0.15, 3.0),
    ));

    let walker = spawn_kcc(
        app.world_mut(),
        Vec3::new(1.5, 0.92, 0.0),
        KccConfig::default(),
    );
    app.initialize();

    let mut upward_jitter_ticks = 0usize;
    let mut prev_y = 0.92_f32;
    let mut entered_steep = false;

    for tick in 0..90 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(walker) {
            input.desired_translation = Vec3::new(0.06, -0.05, 0.0);
        }
        app.step_fixed_ticks(1);

        let pos = app
            .world()
            .get::<Transform>(walker)
            .expect("walker must exist")
            .translation;
        let state = app
            .world()
            .get::<KccState>(walker)
            .expect("walker state must exist");
        assert!(
            pos.is_finite() && state.last_effective_translation.is_finite(),
            "junction produced non-finite value on tick {tick}"
        );
        if state.is_sliding_down_slope && !state.grounded {
            entered_steep = true;
        }
        if entered_steep && pos.y - prev_y > 0.03 {
            upward_jitter_ticks += 1;
        }
        prev_y = pos.y;
    }

    assert_eq!(
        upward_jitter_ticks, 0,
        "steep-slope + stair junction must not oscillate upward while sliding"
    );
    assert!(
        prev_y < 1.5,
        "character must not climb 68-degree steep slope at stair junction, got y={prev_y}"
    );
}

#[test]
fn non_finite_inputs_across_world_and_kcc_never_panic_or_poison_state() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig {
        gravity: Vec3::new(f32::NAN, f32::NEG_INFINITY, f32::INFINITY),
        fixed_dt: f32::NAN,
        max_ccd_substeps: 0,
        num_solver_iterations: 0,
    });
    assert!(physics.gravity().is_finite());

    physics.set_gravity(Vec3::new(0.0, -9.81, 0.0));

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));
    let dyn_ent = world.spawn((
        Transform {
            translation: Vec3::new(f32::NAN, 2.0, f32::INFINITY),
            rotation: Quat::from_xyzw(f32::NAN, 0.0, 0.0, f32::INFINITY),
            scale: Vec3::ONE,
        },
        RigidBody::dynamic()
            .with_linear_velocity(Vec3::NAN)
            .with_angular_velocity(Vec3::INFINITY)
            .with_linear_damping(f32::NAN)
            .with_gravity_scale(f32::INFINITY)
            .with_additional_mass(f32::NAN),
        Collider::ball(0.4)
            .with_density(f32::NAN)
            .with_friction(f32::INFINITY)
            .with_restitution(f32::NEG_INFINITY),
        ExternalForce {
            force: Vec3::NAN,
            torque: Vec3::INFINITY,
            impulse: Vec3::NEG_INFINITY,
            angular_impulse: Vec3::NAN,
        },
    ));
    // 非有限 TriMesh 碰撞体应被安全跳过而非 panic。
    let _bad_mesh = world.spawn((
        Transform::IDENTITY,
        RigidBody::fixed(),
        Collider::new(ColliderShape::TriMesh {
            vertices: vec![Vec3::NAN, Vec3::X, Vec3::Y],
            indices: vec![[0, 1, 2]],
        }),
    ));

    let bad_kcc_cfg = KccConfig {
        up: Vec3::NAN,
        max_slope_climb_angle: f32::NAN,
        min_slope_slide_angle: f32::INFINITY,
        normal_nudge_factor: f32::NAN,
        character_mass: f32::NAN,
        ..KccConfig::default()
    };
    let kcc_ent = spawn_kcc(&mut world, Vec3::new(0.0, 1.0, 0.0), bad_kcc_cfg.clone());
    let mut kcc_state = KccState {
        vertical_velocity: f32::INFINITY,
        last_support_pose: Some((Vec3::NAN, Quat::IDENTITY)),
        ..KccState::default()
    };

    physics.sync_from_ecs(&mut world, &mut dirty);
    physics
        .set_linear_velocity(dyn_ent, Vec3::NAN)
        .expect("set_linear_velocity must sanitize NaN");
    physics
        .apply_impulse(dyn_ent, Vec3::INFINITY)
        .expect("apply_impulse must sanitize Inf");
    physics
        .apply_force(dyn_ent, Vec3::NEG_INFINITY)
        .expect("apply_force must sanitize -Inf");

    for bad_input in [Vec3::NAN, Vec3::INFINITY, Vec3::NEG_INFINITY] {
        let res = physics
            .move_character(
                kcc_ent,
                &bad_kcc_cfg,
                &mut kcc_state,
                bad_input,
                true,
                f32::NAN,
            )
            .expect("KCC move must sanitize non-finite desired_translation and dt");
        assert!(res.effective_translation.is_finite());
        assert!(kcc_state.vertical_velocity.is_finite());
        let _ = physics.step(f32::NAN);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }

    let dyn_pose = physics
        .body_transform(dyn_ent)
        .expect("dynamic entity must remain valid");
    let kcc_pose = physics
        .body_transform(kcc_ent)
        .expect("KCC entity must remain valid");
    assert!(dyn_pose.translation.is_finite() && dyn_pose.rotation.is_finite());
    assert!(kcc_pose.translation.is_finite() && kcc_pose.rotation.is_finite());
}

#[test]
fn stress_500_plus_bodies_and_multi_kcc_dual_run_bit_exact_hash() {
    type StressRunOutput = (
        usize,
        [u8; 32],
        Vec<u8>,
        Vec<([u32; 3], [u32; 4])>,
        Vec<(u32, u64)>,
        Vec<(u32, u64)>,
    );

    let run_stress = || -> StressRunOutput {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());

        // 1. 静态竞技场地面 + 4 面围墙 + 24 个静态障碍柱（共 29 个静态刚体）。
        app.world_mut().spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(80.0, 0.5, 80.0)
                .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
        ));
        for &(x, z, hx, hz) in &[
            (0.0, -75.0, 80.0, 0.5),
            (0.0, 75.0, 80.0, 0.5),
            (-75.0, 0.0, 0.5, 80.0),
            (75.0, 0.0, 0.5, 80.0),
        ] {
            app.world_mut().spawn((
                Transform::from_xyz(x, 2.0, z),
                RigidBody::fixed(),
                Collider::cuboid(hx, 2.5, hz)
                    .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
            ));
        }
        for idx in 0..24_u32 {
            let col = (idx % 6) as f32;
            let row = (idx / 6) as f32;
            app.world_mut().spawn((
                Transform::from_xyz(-30.0 + col * 12.0, 0.75, -24.0 + row * 16.0),
                RigidBody::fixed(),
                Collider::cuboid(0.8, 0.75, 0.8)
                    .with_collision_groups(CollisionGroups::new(LAYER_TERRAIN, u32::MAX)),
            ));
        }

        // 2. 480 个动态刚体（20x24 确定性网格分布，混合盒体/球体/胶囊体与初速度）。
        let mut sample_dynamic = Vec::new();
        for idx in 0..480_u32 {
            let gx = (idx % 20) as f32;
            let gz = (idx / 20) as f32;
            let x = -47.5 + gx * 5.0;
            let z = -57.5 + gz * 5.0;
            let y = 1.2 + ((idx % 5) as f32) * 0.45;
            let vx = if idx % 2 == 0 { 0.8 } else { -0.8 };
            let vz = if idx % 3 == 0 { 0.5 } else { -0.4 };
            let collider = match idx % 3 {
                0 => Collider::cuboid(0.35, 0.35, 0.35),
                1 => Collider::ball(0.35),
                _ => Collider::capsule_y(0.25, 0.25),
            }
            .with_collision_groups(CollisionGroups::new(LAYER_PROP, u32::MAX));

            let ent = app.world_mut().spawn((
                Transform::from_xyz(x, y, z),
                RigidBody::dynamic().with_linear_velocity(Vec3::new(vx, 0.0, vz)),
                collider,
            ));
            if idx % 32 == 0 {
                sample_dynamic.push(ent);
            }
        }

        // 3. 16 个并发步进的 KCC 角色（总刚体数 = 29 + 480 + 16 = 525 >= 500）。
        let mut kcc_entities = Vec::with_capacity(16);
        for i in 0..16_u32 {
            let x = -28.0 + (i as f32) * 3.8;
            let z = -6.0 + ((i % 4) as f32) * 4.0;
            let kcc = spawn_kcc(app.world_mut(), Vec3::new(x, 0.92, z), KccConfig::default());
            kcc_entities.push(kcc);
        }

        app.initialize();

        // 推进 30 个确定性固定步长，期间并发驱动 16 个 KCC 角色移动与跳跃。
        for tick in 0..30_u32 {
            for (i, &kcc) in kcc_entities.iter().enumerate() {
                if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(kcc) {
                    let sign_x = if (i + tick as usize) % 2 == 0 {
                        1.0
                    } else {
                        -0.5
                    };
                    let sign_z = if i % 2 == 0 { 1.0 } else { -1.0 };
                    input.desired_translation = Vec3::new(0.06 * sign_x, -0.04, 0.05 * sign_z);
                    input.jump_pressed = tick == 10 && i % 4 == 0;
                }
            }
            app.step_fixed_ticks(1);
        }

        let physics = app
            .resources()
            .get::<PhysicsWorld>()
            .expect("PhysicsWorld resource must exist");
        let total_bodies = physics.body_count();
        let hash = physics.state_hash().expect("state_hash must succeed");
        let snapshot = physics
            .to_snapshot_bytes()
            .expect("snapshot serialization must succeed");

        let overlap_keys: Vec<(u32, u64)> = physics
            .overlap_sphere(
                Vec3::new(0.0, 1.0, 0.0),
                18.0,
                &QueryFilterConfig::default().with_layer_mask(LAYER_PROP),
            )
            .into_iter()
            .map(|h| (h.distance.to_bits(), h.entity.to_bits().get()))
            .collect();
        let sweep_keys: Vec<(u32, u64)> = physics
            .sweep_sphere_all(
                Vec3::new(-40.0, 1.0, 0.0),
                2.0,
                Vec3::X,
                80.0,
                &QueryFilterConfig::default().with_layer_mask(LAYER_TERRAIN | LAYER_PROP),
            )
            .into_iter()
            .map(|h| (h.distance.to_bits(), h.entity.to_bits().get()))
            .collect();

        let mut tracked_poses = Vec::new();
        for entity in sample_dynamic.into_iter().chain(kcc_entities) {
            let t = app
                .world()
                .get::<Transform>(entity)
                .expect("tracked entity must exist");
            assert!(t.translation.is_finite() && t.rotation.is_finite());
            tracked_poses.push((
                [
                    t.translation.x.to_bits(),
                    t.translation.y.to_bits(),
                    t.translation.z.to_bits(),
                ],
                [
                    t.rotation.x.to_bits(),
                    t.rotation.y.to_bits(),
                    t.rotation.z.to_bits(),
                    t.rotation.w.to_bits(),
                ],
            ));
        }

        (
            total_bodies,
            hash,
            snapshot,
            tracked_poses,
            overlap_keys,
            sweep_keys,
        )
    };

    let (bodies_a, hash_a, snap_a, poses_a, overlap_a, sweep_a) = run_stress();
    let (bodies_b, hash_b, snap_b, poses_b, overlap_b, sweep_b) = run_stress();

    assert!(
        bodies_a >= 520,
        "stress test must simulate >= 500 rigid bodies + KCCs, got {bodies_a}"
    );
    assert_eq!(bodies_a, bodies_b);
    assert_eq!(
        hash_a, hash_b,
        "525-body dual-run blake3 hash must be bit-exact"
    );
    assert_eq!(
        snap_a, snap_b,
        "525-body dual-run snapshots must be byte-identical"
    );
    assert_eq!(
        poses_a, poses_b,
        "525-body dual-run entity poses must be bit-identical"
    );
    assert!(!overlap_a.is_empty() && overlap_a == overlap_b);
    assert!(!sweep_a.is_empty() && sweep_a == sweep_b);

    for pair in overlap_a.windows(2) {
        assert!(
            pair[0] < pair[1],
            "stress overlap_sphere results must be strictly sorted"
        );
    }
    for pair in sweep_a.windows(2) {
        assert!(
            pair[0] < pair[1],
            "stress sweep_sphere_all results must be strictly sorted"
        );
    }
}

#[test]
fn pie_participant_normal_and_panic_exit_full_rollback_zero_residue() {
    let dt = 1.0 / 60.0;
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));
    let ball = world.spawn((
        Transform::from_xyz(1.0, 4.0, 0.0),
        RigidBody::dynamic().with_linear_velocity(Vec3::new(-0.5, 0.0, 0.25)),
        Collider::ball(0.45),
    ));
    let kcc = spawn_kcc(&mut world, Vec3::new(0.0, 0.92, 0.0), KccConfig::default());

    physics.sync_from_ecs(&mut world, &mut dirty);
    for _ in 0..5 {
        let _ = physics.step(dt);
    }

    let baseline_hash = <PhysicsWorld as PieParticipant>::state_hash(&physics);
    let baseline_bodies = physics.body_count();
    let baseline_colliders = physics.collider_count();
    let baseline_steps = physics.step_count();
    let baseline_ball = physics.body_transform(ball).expect("ball must exist");
    let baseline_kcc = physics.body_transform(kcc).expect("kcc must exist");

    // 独立克隆作为后续确定性演进参考基线。
    let mut reference = physics
        .clone_for_pie()
        .expect("reference clone must succeed");
    for _ in 0..20 {
        let _ = reference.step(dt);
    }
    let expected_post_hash = reference.state_hash().expect("reference hash");

    // 路径 1：正常进入 PIE -> 剧烈修改状态 -> 退出重置并全量还原。
    {
        let participant: &mut dyn PieParticipant = &mut physics;
        assert_eq!(participant.participant_name(), "physics");
        participant.capture_pie_snapshot();
    }

    let mut pie_world = World::new();
    let mut pie_dirty = DirtySet::new();
    for i in 0..10 {
        pie_world.spawn((
            Transform::from_xyz(i as f32, 3.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.3),
        ));
    }
    physics.sync_from_ecs(&mut pie_world, &mut pie_dirty);
    for _ in 0..25 {
        let _ = physics.step(dt);
    }
    assert_ne!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash,
        "PIE mutations must diverge from editor baseline"
    );

    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.reset_pie_state();
    }
    assert_eq!(
        physics.body_count(),
        0,
        "reset_pie_state must clear all transient bodies"
    );
    assert_eq!(
        physics.collider_count(),
        0,
        "reset_pie_state must clear all transient colliders"
    );
    assert_eq!(
        physics.step_count(),
        0,
        "reset_pie_state must reset step_count"
    );

    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.restore_pie_snapshot();
    }
    assert_eq!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash,
        "normal PIE exit must restore bit-exact editor state hash"
    );
    assert_eq!(physics.body_count(), baseline_bodies);
    assert_eq!(physics.collider_count(), baseline_colliders);
    assert_eq!(physics.step_count(), baseline_steps);
    assert_eq!(physics.body_transform(ball), Some(baseline_ball));
    assert_eq!(physics.body_transform(kcc), Some(baseline_kcc));

    // 路径 2：PIE 运行中发生 panic 异常退出 -> catch_unwind 兜底执行全量回滚零残留。
    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.capture_pie_snapshot();
    }

    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = physics.apply_impulse(ball, Vec3::new(25.0, 15.0, -10.0));
        for _ in 0..15 {
            let _ = physics.step(dt);
        }
        panic!("simulated gameplay panic during PIE");
    }));
    assert!(panic_result.is_err(), "simulated PIE panic must be caught");

    {
        let participant: &mut dyn PieParticipant = &mut physics;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    assert_eq!(
        <PhysicsWorld as PieParticipant>::state_hash(&physics),
        baseline_hash,
        "panic PIE exit rollback must leave zero residue"
    );
    assert_eq!(physics.body_count(), baseline_bodies);
    assert_eq!(physics.collider_count(), baseline_colliders);
    assert_eq!(physics.step_count(), baseline_steps);

    // 验证异常回滚后继续步进 20 步与干净基线逐比特一致。
    for _ in 0..20 {
        let _ = physics.step(dt);
    }
    assert_eq!(
        physics.state_hash().expect("post-panic-rollback hash"),
        expected_post_hash,
        "post-panic-rollback simulation must remain bit-exact with clean baseline"
    );
}
