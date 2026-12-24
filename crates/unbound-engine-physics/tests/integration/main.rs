//! `unbound-engine-physics` 纯 CPU 无头集成测试套件。
//!
//! 覆盖 300 步逐字节确定性、快照恢复与 PIE 隔离、碰撞/触发器事件、
//! 射线/形状投射查询，以及 KCC 平地、斜坡、台阶、墙角防卡死、推箱与高速防穿。

use glam::{Quat, Vec3};
use unbound_engine_core::{DirtySet, EngineApp, Entity, SpatialHashGrid3D, Transform, World};
use unbound_engine_physics::{
    AutostepConfig, CharacterLength, Collider, ColliderShape, CollisionEvent, CollisionEventKind,
    ExternalForce, KccConfig, KccInput, KccState, PhysicsConfig, PhysicsPlugin, PhysicsWorld,
    QueryFilterConfig, RigidBody, SensorEvent, det_quat_from_axis_angle,
};

/// 构造确定性 300 步场景并运行指定步数，返回实体位姿位模式与完整快照字节。
type DeterministicSceneOutput = (Vec<([u32; 3], [u32; 4])>, Vec<u8>, [u8; 32]);

fn run_deterministic_scene(steps: u32) -> DeterministicSceneOutput {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    // 固定地面。
    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(25.0, 0.5, 25.0).with_friction(0.6),
    ));

    // 三个不同形状、位置、初速度与外力的动态刚体。
    let rot_a = det_quat_from_axis_angle(Vec3::new(0.3, 1.0, 0.2), 0.45);
    let e1 = app.world_mut().spawn((
        Transform {
            translation: Vec3::new(-1.2, 3.0, 0.0),
            rotation: rot_a,
            scale: Vec3::ONE,
        },
        RigidBody::dynamic().with_linear_velocity(Vec3::new(1.5, 0.0, 0.25)),
        Collider::cuboid(0.5, 0.5, 0.5).with_restitution(0.2),
        ExternalForce::from_force(Vec3::new(2.0, 0.0, -0.5)),
    ));

    let e2 = app.world_mut().spawn((
        Transform::from_xyz(0.8, 4.2, 0.1),
        RigidBody::dynamic(),
        Collider::ball(0.45).with_restitution(0.35),
        ExternalForce::from_impulse(Vec3::new(-3.0, 1.0, 0.8)),
    ));

    let e3 = app.world_mut().spawn((
        Transform::from_xyz(0.0, 5.5, -0.4),
        RigidBody::dynamic().with_linear_damping(0.05),
        Collider::capsule_y(0.4, 0.25).with_friction(0.7),
    ));

    app.initialize();
    app.step_fixed_ticks(steps);

    let tracked = [e1, e2, e3];
    let poses = tracked
        .iter()
        .map(|&entity| {
            let t = app
                .world()
                .get::<Transform>(entity)
                .expect("tracked dynamic entity must exist");
            (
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
            )
        })
        .collect();

    let physics = app
        .resources()
        .get::<PhysicsWorld>()
        .expect("physics resource must exist");
    let snapshot = physics
        .to_snapshot_bytes()
        .expect("snapshot serialization must succeed");
    let hash = physics
        .state_hash()
        .expect("state hash computation must succeed");

    (poses, snapshot, hash)
}

#[test]
fn determinism_300_steps_byte_identical_transforms_and_snapshots() {
    let (poses_a, snap_a, hash_a) = run_deterministic_scene(300);
    let (poses_b, snap_b, hash_b) = run_deterministic_scene(300);

    assert_eq!(
        poses_a, poses_b,
        "all rigid body positions and rotations must be bit-identical across 300 steps"
    );
    assert_eq!(
        snap_a, snap_b,
        "serialized physics world snapshots must be byte-identical across 300 steps"
    );
    assert_eq!(hash_a, hash_b, "blake3 physics hashes must match");
    assert!(!snap_a.is_empty());

    // 验证快照中段恢复后继续步进 150 步与连续 300 步逐字节一致。
    let mut world_full = World::new();
    let mut dirty_full = DirtySet::new();
    let mut phys_full = PhysicsWorld::default();
    world_full.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));
    world_full.spawn((
        Transform::from_xyz(0.0, 4.0, 0.0),
        RigidBody::dynamic().with_linear_velocity(Vec3::new(1.0, 0.0, -0.5)),
        Collider::ball(0.5).with_restitution(0.3),
    ));

    phys_full.sync_from_ecs(&mut world_full, &mut dirty_full);
    let dt = 1.0 / 60.0;
    for _ in 0..150 {
        let _ = phys_full.step(dt);
    }
    let mid_snapshot = phys_full
        .to_snapshot_bytes()
        .expect("mid snapshot must serialize");
    let mut phys_restored =
        PhysicsWorld::from_snapshot_bytes(&mid_snapshot).expect("mid snapshot must deserialize");

    for _ in 0..150 {
        let _ = phys_full.step(dt);
        let _ = phys_restored.step(dt);
    }

    assert_eq!(
        phys_full
            .to_snapshot_bytes()
            .expect("full snapshot must serialize"),
        phys_restored
            .to_snapshot_bytes()
            .expect("restored snapshot must serialize"),
        "resuming from mid-run snapshot must produce byte-identical state"
    );
}

#[test]
fn collision_and_sensor_events_emitted_via_event_bus() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    let floor = app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(10.0, 0.5, 10.0),
    ));
    let sensor = app.world_mut().spawn((
        Transform::from_xyz(0.0, 1.8, 0.0),
        Collider::cuboid(2.0, 0.5, 2.0).with_sensor(true),
    ));
    let ball = app.world_mut().spawn((
        Transform::from_xyz(0.0, 3.0, 0.0),
        RigidBody::dynamic(),
        Collider::ball(0.4),
    ));

    app.initialize();

    let mut saw_sensor_enter = false;
    let mut saw_sensor_exit = false;
    let mut saw_floor_collision = false;

    for _ in 0..120 {
        app.step_fixed_ticks(1);
        for ev in app.events().read::<SensorEvent>() {
            if ev.sensor_entity == sensor && ev.other_entity == ball {
                match ev.kind {
                    CollisionEventKind::Started => saw_sensor_enter = true,
                    CollisionEventKind::Stopped => saw_sensor_exit = true,
                }
            }
        }
        for ev in app.events().read::<CollisionEvent>() {
            let involves_pair = (ev.entity_a == floor && ev.entity_b == ball)
                || (ev.entity_a == ball && ev.entity_b == floor);
            if involves_pair && ev.kind == CollisionEventKind::Started {
                saw_floor_collision = true;
            }
        }
    }

    assert!(saw_sensor_enter, "ball must trigger sensor enter event");
    assert!(saw_sensor_exit, "ball must trigger sensor exit event");
    assert!(
        saw_floor_collision,
        "ball landing on floor must emit collision started event"
    );
}

#[test]
fn raycast_shapecast_and_intersection_queries() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    let near_box = world.spawn((
        Transform::from_xyz(0.0, 0.0, -3.0),
        RigidBody::fixed(),
        Collider::cuboid(1.0, 1.0, 0.5),
    ));
    let sensor_box = world.spawn((
        Transform::from_xyz(0.0, 0.0, -1.5),
        Collider::cuboid(1.0, 1.0, 0.25).with_sensor(true),
    ));
    let far_box = world.spawn((
        Transform::from_xyz(0.0, 0.0, -6.0),
        RigidBody::fixed(),
        Collider::cuboid(1.0, 1.0, 0.5),
    ));

    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(1.0 / 60.0);

    // 排除 Sensor 后应首个命中 near_box。
    let hit = physics
        .raycast(
            Vec3::ZERO,
            Vec3::NEG_Z,
            20.0,
            true,
            &QueryFilterConfig::default().exclude_sensors(),
        )
        .expect("raycast should hit near box");
    assert_eq!(hit.entity, near_box);
    assert!((hit.distance - 2.5).abs() < 0.05);
    assert!(hit.normal.z > 0.9);

    // 排除 near_box 与 Sensor 后应命中 far_box。
    let far_hit = physics
        .raycast(
            Vec3::ZERO,
            Vec3::NEG_Z,
            20.0,
            true,
            &QueryFilterConfig::default()
                .exclude_sensors()
                .exclude_entity(near_box),
        )
        .expect("raycast should hit far box when near box is excluded");
    assert_eq!(far_hit.entity, far_box);

    // 全穿透射线按距离递增返回三个实体。
    let all_hits = physics.raycast_all(
        Vec3::ZERO,
        Vec3::NEG_Z,
        20.0,
        true,
        &QueryFilterConfig::default(),
    );
    assert_eq!(all_hits.len(), 3);
    assert_eq!(all_hits[0].entity, sensor_box);
    assert_eq!(all_hits[1].entity, near_box);
    assert_eq!(all_hits[2].entity, far_box);

    // 球体形状投射应命中 near_box。
    let shape_hit = physics
        .shapecast(
            &ColliderShape::Ball { radius: 0.25 },
            Vec3::ZERO,
            Quat::IDENTITY,
            Vec3::NEG_Z,
            10.0,
            &QueryFilterConfig::default().exclude_sensors(),
        )
        .expect("shapecast should hit near box");
    assert_eq!(shape_hit.entity, near_box);
    assert!((shape_hit.distance - 2.25).abs() < 0.05);

    // 点包含与形状重叠查询。
    let containing = physics.intersect_point(
        Vec3::new(0.0, 0.0, -3.0),
        &QueryFilterConfig::default().exclude_sensors(),
    );
    assert_eq!(containing, vec![near_box]);

    let overlapping = physics.intersect_shape(
        &ColliderShape::Ball { radius: 0.6 },
        Vec3::new(0.0, 0.0, -2.2),
        Quat::IDENTITY,
        &QueryFilterConfig::default().exclude_sensors(),
    );
    assert_eq!(overlapping, vec![near_box]);
}

/// 辅助构造带 KCC 胶囊角色的物理测试场景。
fn spawn_kcc_character(world: &mut World, position: Vec3, config: KccConfig) -> Entity {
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
fn kcc_flat_ground_movement_stays_grounded() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

    // 胶囊总半高 = 0.55 + 0.35 = 0.90，放在 y = 0.92 紧贴地面。
    let player = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(0.0, 0.92, 0.0),
        KccConfig::default(),
    );
    app.initialize();

    for _ in 0..60 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
            input.desired_translation = Vec3::new(0.08, -0.05, 0.0);
        }
        app.step_fixed_ticks(1);
    }

    let transform = app
        .world()
        .get::<Transform>(player)
        .expect("player transform must exist");
    let state = app
        .world()
        .get::<KccState>(player)
        .expect("player kcc state must exist");

    assert!(
        transform.translation.x > 4.0,
        "character should advance smoothly on flat ground, got x={}",
        transform.translation.x
    );
    assert!(
        (transform.translation.y - 0.92).abs() < 0.08,
        "character should stay on floor surface, got y={}",
        transform.translation.y
    );
    assert!(
        state.grounded,
        "character should remain grounded on flat floor"
    );
}

#[test]
fn kcc_slope_climb_and_steep_slope_slide() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    // 平地。
    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

    // 30 度可攀爬斜坡（位于 Z = 0 通道）。
    let gentle_angle = 30.0_f32.to_radians();
    app.world_mut().spawn((
        Transform {
            translation: Vec3::new(4.0, 1.0, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::Z, gentle_angle),
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(4.5, 0.1, 2.0),
    ));

    // 60 度陡坡（位于 Z = 10 通道，超过 45 度最大攀爬角与 48 度滑落角）。
    let steep_angle = 60.0_f32.to_radians();
    app.world_mut().spawn((
        Transform {
            translation: Vec3::new(2.5, 1.8, 10.0),
            rotation: det_quat_from_axis_angle(Vec3::Z, steep_angle),
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(3.0, 0.1, 2.0),
    ));

    let climber = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(0.0, 0.92, 0.0),
        KccConfig::default(),
    );
    let blocked = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(0.0, 0.92, 10.0),
        KccConfig::default(),
    );

    app.initialize();

    for _ in 0..90 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(climber) {
            input.desired_translation = Vec3::new(0.06, 0.0, 0.0);
        }
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(blocked) {
            input.desired_translation = Vec3::new(0.06, 0.0, 0.0);
        }
        app.step_fixed_ticks(1);
    }

    let climber_pos = app
        .world()
        .get::<Transform>(climber)
        .expect("climber must exist")
        .translation;
    let blocked_pos = app
        .world()
        .get::<Transform>(blocked)
        .expect("blocked character must exist")
        .translation;

    assert!(
        climber_pos.y > 1.8,
        "character should climb 30-degree slope, got y={}",
        climber_pos.y
    );
    assert!(
        blocked_pos.y < 1.25,
        "character must not climb 60-degree steep slope, got y={}",
        blocked_pos.y
    );
}

#[test]
fn kcc_autostep_climbs_stairs_and_blocks_tall_wall() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    // 基础地面。
    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

    // Z = 0 通道：4 级连续台阶，每级高 0.25m、宽 0.50m（总升程 1.00m）。
    for i in 0..4 {
        let step_top = (i as f32 + 1.0) * 0.25;
        let step_center_x = 1.5 + (i as f32) * 0.50 + 0.25;
        app.world_mut().spawn((
            Transform::from_xyz(step_center_x, step_top * 0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(0.25, step_top * 0.5, 2.0),
        ));
    }
    // 台阶顶部平台。
    app.world_mut().spawn((
        Transform::from_xyz(5.5, 0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(2.0, 0.5, 2.0),
    ));

    // Z = 10 通道：0.60m 高墙（高于 autostep 0.35m 阈值）。
    app.world_mut().spawn((
        Transform::from_xyz(1.5, 0.3, 10.0),
        RigidBody::fixed(),
        Collider::cuboid(0.25, 0.3, 2.0),
    ));

    let kcc_cfg = KccConfig {
        autostep: Some(AutostepConfig {
            max_height: CharacterLength::Absolute(0.35),
            min_width: CharacterLength::Absolute(0.25),
            include_dynamic_bodies: false,
        }),
        ..KccConfig::default()
    };

    let stair_walker =
        spawn_kcc_character(app.world_mut(), Vec3::new(0.5, 0.92, 0.0), kcc_cfg.clone());
    let wall_walker = spawn_kcc_character(app.world_mut(), Vec3::new(0.5, 0.92, 10.0), kcc_cfg);

    app.initialize();

    for _ in 0..90 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(stair_walker) {
            input.desired_translation = Vec3::new(0.05, 0.0, 0.0);
        }
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(wall_walker) {
            input.desired_translation = Vec3::new(0.05, 0.0, 0.0);
        }
        app.step_fixed_ticks(1);
    }

    let stair_pos = app
        .world()
        .get::<Transform>(stair_walker)
        .expect("stair walker must exist")
        .translation;
    let wall_pos = app
        .world()
        .get::<Transform>(wall_walker)
        .expect("wall walker must exist")
        .translation;

    assert!(
        stair_pos.y > 1.80,
        "character should automatically climb 4x0.25m stairs to y~1.92, got y={}",
        stair_pos.y
    );
    assert!(
        wall_pos.x < 1.0 && wall_pos.y < 1.05,
        "0.60m tall wall must block character, got pos={:?}",
        wall_pos
    );
}

#[test]
fn kcc_corner_sliding_prevents_getting_stuck() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));

    // X = 2.0 处的竖墙（沿 Z 延伸）。
    app.world_mut().spawn((
        Transform::from_xyz(2.0, 1.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.2, 1.5, 10.0),
    ));

    let player = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(1.0, 0.92, 0.0),
        KccConfig::default(),
    );
    app.initialize();

    // 以 45 度斜向撞墙并持续推进，验证沿墙面平滑滑动且不穿墙。
    for _ in 0..80 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
            input.desired_translation = Vec3::new(0.06, -0.04, 0.06);
        }
        app.step_fixed_ticks(1);
    }

    let pos = app
        .world()
        .get::<Transform>(player)
        .expect("player must exist")
        .translation;
    assert!(
        pos.x < 1.75,
        "character must not penetrate wall at x=2.0, got x={}",
        pos.x
    );
    assert!(
        pos.z > 3.5,
        "character should slide smoothly along wall in +Z, got z={}",
        pos.z
    );
}

#[test]
fn kcc_pushes_dynamic_body_with_callback() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));

    let crate_entity = world.spawn((
        Transform::from_xyz(1.2, 0.5, 0.0),
        RigidBody::dynamic().with_additional_mass(20.0),
        Collider::cuboid(0.45, 0.45, 0.45).with_friction(0.2),
    ));

    let player = spawn_kcc_character(&mut world, Vec3::new(0.0, 0.92, 0.0), KccConfig::default());
    let config = KccConfig::default();
    let mut state = KccState::default();

    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(1.0 / 60.0);

    let mut push_callbacks = 0usize;
    for _ in 0..60 {
        let _ = physics
            .move_character_with_callback(
                player,
                &config,
                &mut state,
                Vec3::new(0.08, -0.04, 0.0),
                false,
                1.0 / 60.0,
                |col| {
                    if col.hit_entity == crate_entity && col.is_dynamic {
                        push_callbacks += 1;
                    }
                },
            )
            .expect("kcc move should succeed");
        let _ = physics.step(1.0 / 60.0);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }

    let crate_pos = world
        .get::<Transform>(crate_entity)
        .expect("crate must exist")
        .translation;
    assert!(
        push_callbacks > 0,
        "pushing dynamic crate must invoke on_push_dynamic callback"
    );
    assert!(
        crate_pos.x > 1.7,
        "dynamic crate must be pushed forward by >0.5m, got x={}",
        crate_pos.x
    );
}

#[test]
fn kcc_high_speed_substeps_prevent_thin_wall_tunneling() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

    // 0.15m 厚薄墙，中心位于 x = 2.0。
    app.world_mut().spawn((
        Transform::from_xyz(2.0, 1.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.075, 1.5, 5.0),
    ));

    let player = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(1.0, 0.92, 0.0),
        KccConfig::default(),
    );
    app.initialize();

    // 18 m/s 冲刺（每 Tick 0.30m > 0.5 * 0.35m，自动拆分确定性子步）。
    for _ in 0..20 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
            input.desired_translation = Vec3::new(0.30, -0.04, 0.0);
        }
        app.step_fixed_ticks(1);
    }

    let pos = app
        .world()
        .get::<Transform>(player)
        .expect("player must exist")
        .translation;
    assert!(
        pos.x < 1.9,
        "18 m/s sprint must not tunnel through 0.15m thin wall at x=2.0, got x={}",
        pos.x
    );
}

#[test]
fn pie_snapshot_clone_is_fully_isolated() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut editor_physics = PhysicsWorld::new(PhysicsConfig::default());

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(10.0, 0.5, 10.0),
    ));
    let body = world.spawn((
        Transform::from_xyz(0.0, 5.0, 0.0),
        RigidBody::dynamic(),
        Collider::ball(0.5),
    ));

    editor_physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = editor_physics.step(1.0 / 60.0);

    let editor_hash_before = editor_physics
        .state_hash()
        .expect("editor hash must compute");
    let mut pie_physics = editor_physics
        .clone_for_pie()
        .expect("pie clone must succeed");

    for _ in 0..60 {
        let _ = pie_physics.step(1.0 / 60.0);
    }

    let editor_hash_after = editor_physics
        .state_hash()
        .expect("editor hash must remain valid");
    assert_eq!(
        editor_hash_before, editor_hash_after,
        "stepping PIE physics clone must not mutate editor physics world"
    );

    let editor_y = editor_physics
        .body_transform(body)
        .expect("editor body must exist")
        .translation
        .y;
    let pie_y = pie_physics
        .body_transform(body)
        .expect("pie body must exist")
        .translation
        .y;
    assert!(
        pie_y < editor_y - 1.0,
        "PIE clone should simulate independently, editor_y={editor_y}, pie_y={pie_y}"
    );
}

#[test]
fn spatial_boundary_coexists_without_gameplay_coupling() {
    // 验证 core::spatial 与 physics 职责清晰隔离，无任何游戏玩法耦合。
    let mut grid = SpatialHashGrid3D::new(2.0);
    grid.insert(1, Vec3::new(0.0, 0.0, 0.0));
    grid.insert(2, Vec3::new(1.0, 0.0, 0.0));
    let mut nearby = Vec::new();
    grid.query_sphere(Vec3::ZERO, 1.5, &mut nearby);
    assert_eq!(nearby.len(), 2);

    let physics = PhysicsWorld::default();
    assert_eq!(physics.body_count(), 0);
    assert_eq!(physics.collider_count(), 0);
}
