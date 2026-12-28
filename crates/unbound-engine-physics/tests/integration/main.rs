mod buoyancy_drag;
mod buoyant_pontoon_stability_solver_tests;
mod ccd_batch_query;
mod contact_impulse_router;
mod conveyor_belt_surface_solver_tests;
mod destructible_structural_integrity_graph_tests;
mod e3_gameplay_kit;
mod explosion_blast_occlusion_solver_tests;
mod fracture_debris_budget;
mod fracture_impulse_threshold_breaker;
mod grapple_tether_constraint_solver_tests;
mod hardening_determinism;
mod hinge_door_latch_torque_solver;
mod kcc_locomotion;
mod perf_zero_alloc;
mod projectile_ballistics_stepper;
mod rope_pulley_tension_solver;
mod soft_body_chain;
mod spatial_kcc_stress;
mod spring_damper_suspension_equilibrium_tests;
mod surface_friction_slip_solver_tests;
mod vehicle_raycast_suspension;
mod w5_ccd_batch_queries;
mod w5_triggers_layers_and_sleep;
mod wf1_joints_extended;
mod wf1_spatial_query_solver;
mod wf1_trigger_volume;
mod wind_vortex_field_tests;

use glam::{Quat, Vec3};
use std::fs;
use std::path::Path;
use unbound_engine_core::{
    DirtyDomain, DirtySet, EngineApp, Entity, SpatialHashGrid3D, Transform, World,
};
use unbound_engine_physics::{
    AutostepConfig, CharacterLength, Collider, ColliderShape, CollisionEvent, CollisionEventKind,
    DeterminismGuardError, ExternalForce, KccConfig, KccInput, KccState, PhysicsConfig,
    PhysicsError, PhysicsPlugin, PhysicsWorld, QueryFilterConfig, RigidBody, SensorEvent,
    SphereCastQuery, det_cos, det_quat_from_axis_angle, det_sin, is_enhanced_determinism_enabled,
    verify_feature_combination,
};

type DeterministicSceneOutput = (Vec<([u32; 3], [u32; 4])>, Vec<u8>, [u8; 32]);

fn run_deterministic_scene(steps: u32) -> DeterministicSceneOutput {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(25.0, 0.5, 25.0).with_friction(0.6),
    ));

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

    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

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

    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

    for i in 0..4 {
        let step_top = (i as f32 + 1.0) * 0.25;
        let step_center_x = 1.5 + (i as f32) * 0.50 + 0.25;
        app.world_mut().spawn((
            Transform::from_xyz(step_center_x, step_top * 0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(0.25, step_top * 0.5, 2.0),
        ));
    }
    app.world_mut().spawn((
        Transform::from_xyz(5.5, 0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(2.0, 0.5, 2.0),
    ));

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
    let mut max_overlap = 0.0_f32;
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

        let player_x = world
            .get::<Transform>(player)
            .expect("player must exist")
            .translation
            .x;
        let crate_x = world
            .get::<Transform>(crate_entity)
            .expect("crate must exist")
            .translation
            .x;
        let overlap = (player_x + 0.35) - (crate_x - 0.45);
        if overlap > max_overlap {
            max_overlap = overlap;
        }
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
    assert!(
        max_overlap <= 0.03,
        "AC-KCC-04 overlap must remain <= offset(0.02) + 0.01m, got max_overlap={max_overlap}"
    );
}

#[test]
fn kcc_high_speed_substeps_prevent_thin_wall_tunneling() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

    world.spawn((
        Transform::from_xyz(2.0, 1.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.075, 1.5, 5.0),
    ));

    let player = spawn_kcc_character(&mut world, Vec3::new(1.0, 0.92, 0.0), KccConfig::default());
    let config = KccConfig::default();
    let mut state = KccState::default();

    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(1.0 / 60.0);

    let mut max_substeps_used = 0_u8;
    for _ in 0..20 {
        let res = physics
            .move_character(
                player,
                &config,
                &mut state,
                Vec3::new(0.30, -0.04, 0.0),
                false,
                1.0 / 60.0,
            )
            .expect("high-speed kcc move should succeed");
        max_substeps_used = max_substeps_used.max(res.substeps_executed);
        let _ = physics.step(1.0 / 60.0);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }

    let pos = world
        .get::<Transform>(player)
        .expect("player must exist")
        .translation;
    assert!(
        max_substeps_used >= 2 && max_substeps_used <= config.max_horizontal_substeps,
        "18 m/s sprint must engage deterministic substeps in 2..=4, got {max_substeps_used}"
    );
    assert!(
        pos.x < 1.9,
        "18 m/s sprint must not tunnel through 0.15m thin wall at x=2.0, got x={}",
        pos.x
    );
}

#[test]
fn ac_kcc_01_determinism_features_and_static_source_guard() {
    assert_eq!(
        is_enhanced_determinism_enabled(),
        cfg!(feature = "enhanced-determinism"),
        "AC-KCC-01: enhanced-determinism flag must match active feature"
    );
    assert_eq!(
        verify_feature_combination(&["enhanced-determinism", "serde-serialize"]),
        Ok(())
    );
    assert_eq!(
        verify_feature_combination(&["enhanced-determinism", "simd8"]),
        Err(DeterminismGuardError::ConflictingSimd8AndDeterminism)
    );

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root_cargo = manifest_dir.join("..").join("..").join("Cargo.toml");
    let cargo_text = fs::read_to_string(&root_cargo).expect("workspace Cargo.toml must exist");
    let rapier_line = cargo_text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .find(|l| l.starts_with("rapier3d"))
        .expect("workspace Cargo.toml must declare rapier3d");
    assert!(
        rapier_line.contains("\"enhanced-determinism\"")
            && rapier_line.contains("\"serde-serialize\"")
            && !rapier_line.contains("\"simd8\""),
        "AC-KCC-01: unexpected rapier3d feature line: {rapier_line}"
    );

    let src_dir = manifest_dir.join("src");
    let forbidden = ["Instant::now", "SystemTime", "HashMap", "HashSet"];
    for entry in fs::read_dir(&src_dir).expect("src directory must be readable") {
        let path = entry.expect("dir entry must be valid").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(&path).expect("source file must be readable");
        for (line_idx, raw_line) in content.lines().enumerate() {
            let code = raw_line.split("//").next().unwrap_or("");
            for token in forbidden {
                assert!(
                    !code.contains(token),
                    "AC-KCC-01 violation in {}:{} contains forbidden `{token}`",
                    path.display(),
                    line_idx + 1
                );
            }
        }
    }
}

#[test]
fn ac_kcc_02_stairs_wall_and_slope_hysteresis_and_downhill_snap() {
    {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());
        app.world_mut().spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(30.0, 0.5, 10.0),
        ));
        for i in 0..6 {
            let step_top = (i as f32 + 1.0) * 0.25;
            let center_x = 1.5 + (i as f32) * 0.40 + 0.20;
            app.world_mut().spawn((
                Transform::from_xyz(center_x, step_top * 0.5, 0.0),
                RigidBody::fixed(),
                Collider::cuboid(0.20, step_top * 0.5, 2.0),
            ));
        }
        app.world_mut().spawn((
            Transform::from_xyz(5.9, 0.75, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(2.0, 0.75, 2.0),
        ));

        let walker = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(0.5, 0.92, 0.0),
            KccConfig::default(),
        );
        app.initialize();

        app.step_fixed_ticks(1);
        for _ in 0..2 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(walker) {
                input.desired_translation = Vec3::new(0.0, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        let y_start = app
            .world()
            .get::<Transform>(walker)
            .expect("walker must exist")
            .translation
            .y;
        let mut max_y = y_start;

        for tick in 0..120 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(walker) {
                input.desired_translation = Vec3::new(0.05, 0.0, 0.0);
            }
            app.step_fixed_ticks(1);
            let y = app
                .world()
                .get::<Transform>(walker)
                .expect("walker must exist")
                .translation
                .y;
            let grounded = app
                .world()
                .get::<KccState>(walker)
                .expect("walker state must exist")
                .grounded;
            assert!(grounded, "AC-KCC-02: lost ground on stair tick {tick}");
            assert!(
                y >= max_y - 0.02,
                "AC-KCC-02: Y regressed from {max_y} to {y} on tick {tick}"
            );
            if y > max_y {
                max_y = y;
            }
        }
        let y_end = app
            .world()
            .get::<Transform>(walker)
            .expect("walker must exist")
            .translation
            .y;
        let climb = y_end - y_start;
        assert!(
            (climb - 1.50).abs() <= 0.03,
            "AC-KCC-02: 6x0.25m stairs climb expected 1.50m +- 0.03m, got {climb}"
        );
    }

    {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());
        app.world_mut().spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(20.0, 0.5, 10.0),
        ));
        app.world_mut().spawn((
            Transform::from_xyz(1.25, 0.25, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(0.25, 0.25, 2.0),
        ));
        let blocker = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(0.60, 0.92, 0.0),
            KccConfig::default(),
        );
        app.initialize();

        for _ in 0..10 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(blocker) {
                input.desired_translation = Vec3::new(0.05, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        let pos0 = app
            .world()
            .get::<Transform>(blocker)
            .expect("blocker must exist")
            .translation;
        for _ in 0..60 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(blocker) {
                input.desired_translation = Vec3::new(0.05, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        let pos1 = app
            .world()
            .get::<Transform>(blocker)
            .expect("blocker must exist")
            .translation;
        assert!(
            (pos1.x - pos0.x).abs() < 0.01 && (pos1.y - pos0.y).abs() < 0.01,
            "AC-KCC-02: 0.50m wall must block movement (<0.01m), delta={:?}",
            pos1 - pos0
        );
    }

    {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());
        let a35 = 35.0_f32.to_radians();
        app.world_mut().spawn((
            Transform {
                translation: Vec3::new(0.0, 2.0, 0.0),
                rotation: det_quat_from_axis_angle(Vec3::Z, a35),
                scale: Vec3::ONE,
            },
            RigidBody::fixed(),
            Collider::cuboid(6.0, 0.2, 2.0),
        ));
        let stander = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(0.0, 3.6, 0.0),
            KccConfig::default(),
        );
        app.initialize();
        for _ in 0..15 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(stander) {
                input.desired_translation = Vec3::new(0.0, -0.08, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        let p0 = app
            .world()
            .get::<Transform>(stander)
            .expect("stander must exist")
            .translation;
        for _ in 0..60 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(stander) {
                input.desired_translation = Vec3::new(0.0, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        let p1 = app
            .world()
            .get::<Transform>(stander)
            .expect("stander must exist")
            .translation;
        let st = app
            .world()
            .get::<KccState>(stander)
            .expect("stander state must exist");
        assert!(
            (p1.x - p0.x).abs() < 0.05 && !st.is_sliding_down_slope,
            "AC-KCC-02: 35-degree slope must not slide, delta_x={}, sliding={}",
            p1.x - p0.x,
            st.is_sliding_down_slope
        );
    }

    {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());
        let a55 = 55.0_f32.to_radians();
        let slope_center = Vec3::new(0.0, 4.0, 0.0);
        let slope_normal = Vec3::new(-det_sin(a55), det_cos(a55), 0.0);
        app.world_mut().spawn((
            Transform {
                translation: slope_center,
                rotation: det_quat_from_axis_angle(Vec3::Z, a55),
                scale: Vec3::ONE,
            },
            RigidBody::fixed(),
            Collider::cuboid(8.0, 0.2, 2.0),
        ));
        let slider = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(0.0, 5.8, 0.0),
            KccConfig::default(),
        );
        app.initialize();
        let mut saw_sliding = false;
        for _ in 0..80 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(slider) {
                input.desired_translation = Vec3::new(0.0, -0.06, 0.0);
            }
            app.step_fixed_ticks(1);
            if app
                .world()
                .get::<KccState>(slider)
                .is_ok_and(|s| s.is_sliding_down_slope)
            {
                saw_sliding = true;
            }
            let pos = app
                .world()
                .get::<Transform>(slider)
                .expect("slider must exist")
                .translation;
            let signed_dist = (pos - slope_center).dot(slope_normal);
            assert!(
                signed_dist > 0.2,
                "AC-KCC-02: 55-degree slope must not tunnel, signed_dist={signed_dist}"
            );
        }
        let end_pos = app
            .world()
            .get::<Transform>(slider)
            .expect("slider must exist")
            .translation;
        assert!(
            saw_sliding && end_pos.x < -0.5,
            "AC-KCC-02: character must slide down 55-degree slope, saw_sliding={saw_sliding}, end_x={}",
            end_pos.x
        );
    }

    {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());
        let a30 = -30.0_f32.to_radians();
        app.world_mut().spawn((
            Transform {
                translation: Vec3::new(6.0, 4.0, 0.0),
                rotation: det_quat_from_axis_angle(Vec3::Z, a30),
                scale: Vec3::ONE,
            },
            RigidBody::fixed(),
            Collider::cuboid(12.0, 0.2, 2.0),
        ));
        let runner = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(0.0, 8.8, 0.0),
            KccConfig::default(),
        );
        app.initialize();
        for _ in 0..15 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(runner) {
                input.desired_translation = Vec3::new(0.0, -0.10, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        let total_ticks = 60_u32;
        let mut grounded_ticks = 0_u32;
        for _ in 0..total_ticks {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(runner) {
                input.desired_translation = Vec3::new(0.10, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
            if app
                .world()
                .get::<KccState>(runner)
                .is_ok_and(|s| s.grounded)
            {
                grounded_ticks += 1;
            }
        }
        let ratio = (grounded_ticks as f32) / (total_ticks as f32);
        assert!(
            ratio >= 0.98,
            "AC-KCC-02: 30-degree downhill at 6 m/s grounded ratio must be >= 0.98, got {ratio}"
        );
    }
}

#[test]
fn ac_kcc_03_coyote_time_and_jump_buffer_in_physics_world() {
    let dt = 1.0 / 60.0;
    let config = KccConfig::default();

    let run_coyote_case = |press_on_off_ledge_tick: usize| -> (bool, bool, bool) {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::default();
        world.spawn((
            Transform::from_xyz(-2.5, 2.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(2.5, 0.5, 2.0),
        ));
        let player = spawn_kcc_character(&mut world, Vec3::new(-0.2, 3.92, 0.0), config.clone());
        let mut state = KccState::default();
        physics.sync_from_ecs(&mut world, &mut dirty);
        let _ = physics.step(dt);

        for _ in 0..3 {
            let _ = physics
                .move_character(
                    player,
                    &config,
                    &mut state,
                    Vec3::new(0.0, -0.05, 0.0),
                    false,
                    dt,
                )
                .expect("settle move must succeed");
            let _ = physics.step(dt);
        }
        assert!(state.grounded, "character must start grounded on ledge");

        let mut left_ledge = false;
        for _ in 0..20 {
            let _ = physics
                .move_character(
                    player,
                    &config,
                    &mut state,
                    Vec3::new(0.18, -0.05, 0.0),
                    false,
                    dt,
                )
                .expect("walk off ledge must succeed");
            let _ = physics.step(dt);
            if !state.grounded {
                left_ledge = true;
                break;
            }
        }
        assert!(left_ledge, "character must walk off ledge");

        let mut jumped_on_target = false;
        let mut grounded_tick_1 = true;
        let mut grounded_tick_2 = true;
        for off_tick in 1..=press_on_off_ledge_tick {
            let press = off_tick == press_on_off_ledge_tick;
            let res = physics
                .move_character(
                    player,
                    &config,
                    &mut state,
                    Vec3::new(0.0, if press { 0.08 } else { -0.02 }, 0.0),
                    press,
                    dt,
                )
                .expect("airborne move must succeed");
            let _ = physics.step(dt);
            if press {
                jumped_on_target = res.jumped;
                grounded_tick_1 = res.grounded;
                let next = physics
                    .move_character(
                        player,
                        &config,
                        &mut state,
                        Vec3::new(0.0, 0.04, 0.0),
                        false,
                        dt,
                    )
                    .expect("post-jump move must succeed");
                let _ = physics.step(dt);
                grounded_tick_2 = next.grounded;
            }
        }
        (jumped_on_target, grounded_tick_1, grounded_tick_2)
    };

    let (jumped_6, g6_1, g6_2) = run_coyote_case(6);
    assert!(
        jumped_6 && !g6_1 && !g6_2,
        "AC-KCC-03: coyote jump on 6th off-ledge tick must succeed with 2 ungrounded ticks, got ({jumped_6}, {g6_1}, {g6_2})"
    );
    let (jumped_7, _, _) = run_coyote_case(7);
    assert!(
        !jumped_7,
        "AC-KCC-03: coyote jump on 7th off-ledge tick must be rejected"
    );

    let measure_landing_tick = || -> usize {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::default();
        world.spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(10.0, 0.5, 10.0),
        ));
        let player = spawn_kcc_character(&mut world, Vec3::new(0.0, 2.50, 0.0), config.clone());
        let mut state = KccState::default();
        physics.sync_from_ecs(&mut world, &mut dirty);
        let _ = physics.step(dt);
        for tick in 1..=40 {
            let res = physics
                .move_character(
                    player,
                    &config,
                    &mut state,
                    Vec3::new(0.0, -0.10, 0.0),
                    false,
                    dt,
                )
                .expect("probe fall must succeed");
            let _ = physics.step(dt);
            if res.grounded {
                return tick;
            }
        }
        panic!("character must land within 40 ticks");
    };

    let landing_tick = measure_landing_tick();
    assert!(
        landing_tick >= 10,
        "probe landing tick must leave room for 9-tick buffer test, got {landing_tick}"
    );

    let run_buffer_case = |press_ticks_before_landing: usize| -> (bool, bool) {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::default();
        world.spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(10.0, 0.5, 10.0),
        ));
        let player = spawn_kcc_character(&mut world, Vec3::new(0.0, 2.50, 0.0), config.clone());
        let mut state = KccState::default();
        physics.sync_from_ecs(&mut world, &mut dirty);
        let _ = physics.step(dt);

        let press_tick = landing_tick + 1 - press_ticks_before_landing;
        let mut landed_jumped = false;
        let mut landed_grounded = false;
        for tick in 1..=landing_tick {
            let press = tick == press_tick;
            let res = physics
                .move_character(
                    player,
                    &config,
                    &mut state,
                    Vec3::new(0.0, -0.10, 0.0),
                    press,
                    dt,
                )
                .expect("buffer fall move must succeed");
            let _ = physics.step(dt);
            if tick == landing_tick {
                landed_jumped = res.jumped;
                landed_grounded = res.grounded;
            }
        }
        (landed_jumped, landed_grounded)
    };

    let (buf8_jumped, buf8_grounded) = run_buffer_case(8);
    assert!(
        buf8_jumped && !buf8_grounded,
        "AC-KCC-03: jump pressed 8 ticks before landing must jump immediately on touchdown"
    );
    let (buf9_jumped, buf9_grounded) = run_buffer_case(9);
    assert!(
        !buf9_jumped && buf9_grounded,
        "AC-KCC-03: jump pressed 9 ticks before landing must expire and remain grounded"
    );
}

#[test]
fn ac_kcc_04_dynamic_platform_oscillation_and_rotation() {
    {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());

        let platform = app.world_mut().spawn((
            Transform::from_xyz(0.0, 0.0, 0.0),
            RigidBody::kinematic_position(),
            Collider::cuboid(2.0, 0.2, 2.0),
        ));
        let player = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(0.0, 1.12, 0.0),
            KccConfig::default(),
        );
        app.initialize();

        app.step_fixed_ticks(1);
        for _ in 0..2 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
                input.desired_translation = Vec3::new(0.0, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
            input.desired_translation = Vec3::ZERO;
        }
        let plat_0 = app
            .world()
            .get::<Transform>(platform)
            .expect("platform must exist")
            .translation;
        let char_0 = app
            .world()
            .get::<Transform>(player)
            .expect("player must exist")
            .translation;
        let initial_rel = char_0 - plat_0;

        let period_ticks = 60.0_f32;
        let total_ticks = 180_u32;
        let mut max_drift = 0.0_f32;

        for tick in 1..=total_ticks {
            let phase = std::f32::consts::TAU * (tick as f32) / period_ticks;
            let target_x = 2.0 * det_sin(phase);
            if let Ok(mut pt) = app.world_mut().get_mut::<Transform>(platform) {
                pt.translation.x = target_x;
            }
            app.dirty_mut().mark(DirtyDomain::Transform, platform);
            app.step_fixed_ticks(1);

            let pt = app
                .world()
                .get::<Transform>(platform)
                .expect("platform must exist")
                .translation;
            let ct = app
                .world()
                .get::<Transform>(player)
                .expect("player must exist")
                .translation;
            let st = app
                .world()
                .get::<KccState>(player)
                .expect("player state must exist");
            let drift = ((ct - pt) - initial_rel).length();
            if drift > max_drift {
                max_drift = drift;
            }
            assert!(
                st.grounded,
                "AC-KCC-04: character fell off oscillating platform on tick {tick}"
            );
        }
        assert!(
            max_drift <= 0.03,
            "AC-KCC-04: 3-cycle oscillating platform drift must be <= 0.03m, got {max_drift}"
        );
    }

    {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());

        let turntable = app.world_mut().spawn((
            Transform::from_xyz(0.0, 0.0, 0.0),
            RigidBody::kinematic_position(),
            Collider::cuboid(3.0, 0.2, 3.0),
        ));
        let player = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(1.0, 1.12, 0.0),
            KccConfig::default(),
        );
        app.initialize();

        app.step_fixed_ticks(1);
        for _ in 0..2 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
                input.desired_translation = Vec3::new(0.0, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
        }
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
            input.desired_translation = Vec3::ZERO;
        }
        let initial_local = app
            .world()
            .get::<Transform>(player)
            .expect("player must exist")
            .translation
            - app
                .world()
                .get::<Transform>(turntable)
                .expect("turntable must exist")
                .translation;

        let step_yaw = 0.03_f32;
        let ticks = 60_u32;
        let mut accumulated_yaw = 0.0_f32;
        let mut max_local_drift = 0.0_f32;

        for tick in 1..=ticks {
            let angle = step_yaw * (tick as f32);
            if let Ok(mut pt) = app.world_mut().get_mut::<Transform>(turntable) {
                pt.rotation = det_quat_from_axis_angle(Vec3::Y, angle);
            }
            app.dirty_mut().mark(DirtyDomain::Transform, turntable);
            app.step_fixed_ticks(1);

            let pt = *app
                .world()
                .get::<Transform>(turntable)
                .expect("turntable must exist");
            let ct = *app
                .world()
                .get::<Transform>(player)
                .expect("player must exist");
            let st = app
                .world()
                .get::<KccState>(player)
                .expect("player state must exist");
            accumulated_yaw += st.last_platform_yaw_delta;

            let local_pos = pt.rotation.inverse() * (ct.translation - pt.translation);
            let drift = (local_pos - initial_local).length();
            if drift > max_local_drift {
                max_local_drift = drift;
            }
            assert!(st.grounded, "character must stay grounded on turntable");
        }

        let expected_yaw = step_yaw * (ticks as f32);
        assert!(
            max_local_drift <= 0.03,
            "rotating platform local drift must be <= 0.03m, got {max_local_drift}"
        );
        assert!(
            (accumulated_yaw - expected_yaw).abs() <= 0.01,
            "rotating platform yaw delta must match single-authority total {expected_yaw}, got {accumulated_yaw}"
        );
    }
}

#[test]
fn sphere_cast_camera_obstacle_precision_and_filtering() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    let wall = world.spawn((
        Transform::from_xyz(0.0, 1.0, -5.0),
        RigidBody::fixed(),
        Collider::cuboid(4.0, 3.0, 0.5),
    ));
    let _sensor = world.spawn((
        Transform::from_xyz(0.0, 1.0, -2.0),
        Collider::cuboid(2.0, 2.0, 0.25).with_sensor(true),
    ));
    let dynamic_box = world.spawn((
        Transform::from_xyz(0.0, 1.0, -3.0),
        RigidBody::dynamic().with_gravity_scale(0.0),
        Collider::cuboid(0.8, 0.8, 0.5),
    ));
    let character = spawn_kcc_character(&mut world, Vec3::new(0.0, 1.0, 0.0), KccConfig::default());

    physics.sync_from_ecs(&mut world, &mut dirty);
    let _ = physics.step(1.0 / 60.0);

    let cam_query = SphereCastQuery::for_camera(
        Vec3::new(0.0, 1.0, 0.0),
        Vec3::NEG_Z,
        10.0,
        0.25,
        Some(character),
    );
    let wall_hit = physics
        .sphere_cast_query(&cam_query)
        .expect("camera sphere cast should hit static wall");
    assert_eq!(wall_hit.entity, wall);
    assert!(
        (wall_hit.distance - 4.25).abs() <= 0.01,
        "expected sphere cast distance 4.25m, got {}",
        wall_hit.distance
    );
    assert!(wall_hit.normal.z > 0.99);
    assert!((wall_hit.point.z - (-4.5)).abs() <= 0.02);

    let bridge_dist = physics
        .camera_sphere_cast_distance(
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::NEG_Z,
            10.0,
            0.25,
            &QueryFilterConfig::camera_obstacles(Some(character)),
        )
        .expect("camera bridge must return hit distance");
    assert!((bridge_dist - 4.25).abs() <= 0.01);

    let dyn_hit = physics
        .sphere_cast(
            Vec3::new(0.0, 1.0, 0.0),
            Vec3::NEG_Z,
            10.0,
            0.25,
            &QueryFilterConfig::default()
                .exclude_sensors()
                .exclude_entity(character),
        )
        .expect("sphere cast including dynamics should hit dynamic box");
    assert_eq!(dyn_hit.entity, dynamic_box);
    assert!((dyn_hit.distance - 2.25).abs() <= 0.01);

    let pen_hit = physics
        .sphere_cast(
            Vec3::new(0.0, 1.0, -4.4),
            Vec3::NEG_Z,
            5.0,
            0.25,
            &QueryFilterConfig::camera_obstacles(Some(character)),
        )
        .expect("penetrating sphere cast must report immediate contact");
    assert_eq!(pen_hit.entity, wall);
    assert_eq!(pen_hit.distance, 0.0);

    assert!(
        physics
            .sphere_cast(
                Vec3::ZERO,
                Vec3::ZERO,
                10.0,
                0.25,
                &QueryFilterConfig::default()
            )
            .is_none()
    );
    assert!(
        physics
            .sphere_cast(
                Vec3::ZERO,
                Vec3::NEG_Z,
                10.0,
                0.0,
                &QueryFilterConfig::default()
            )
            .is_none()
    );
    assert!(
        physics
            .sphere_cast(
                Vec3::ZERO,
                Vec3::NEG_Z,
                -1.0,
                0.25,
                &QueryFilterConfig::default()
            )
            .is_none()
    );
}

#[test]
fn snapshot_roundtrip_restores_world_and_kcc_state_bit_exact() {
    let dt = 1.0 / 60.0;
    let config = KccConfig::default();

    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::default();

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(25.0, 0.5, 25.0),
    ));
    let ball = world.spawn((
        Transform::from_xyz(2.0, 4.0, 0.0),
        RigidBody::dynamic().with_linear_velocity(Vec3::new(-0.8, 0.0, 0.4)),
        Collider::ball(0.45).with_restitution(0.3),
    ));
    let player = spawn_kcc_character(&mut world, Vec3::new(0.0, 0.92, 0.0), config.clone());

    physics.sync_from_ecs(&mut world, &mut dirty);
    for _ in 0..20 {
        let mut state = (*world.get::<KccState>(player).expect("kcc state")).clone();
        let _ = physics
            .move_character(
                player,
                &config,
                &mut state,
                Vec3::new(0.05, -0.04, 0.0),
                false,
                dt,
            )
            .expect("pre-snapshot kcc move");
        *world.get_mut::<KccState>(player).expect("kcc state mut") = state;
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }

    let snap_world_only = physics
        .to_snapshot_bytes()
        .expect("world snapshot must serialize");
    let snap_full = physics
        .to_snapshot_with_kcc_bytes(&world)
        .expect("full snapshot with KCC must serialize");
    let kcc_before = (*world.get::<KccState>(player).expect("kcc state")).clone();
    let kcc_bytes = kcc_before
        .to_snapshot_bytes()
        .expect("kcc state must serialize");
    assert_eq!(
        KccState::from_snapshot_bytes(&kcc_bytes).expect("kcc state must deserialize"),
        kcc_before
    );
    let hash_before = physics.state_hash().expect("hash before PIE");

    let mut ref_physics =
        PhysicsWorld::from_snapshot_bytes(&snap_world_only).expect("ref physics must deserialize");
    let mut ref_kcc = kcc_before.clone();
    for _ in 0..40 {
        let _ = ref_physics
            .move_character(
                player,
                &config,
                &mut ref_kcc,
                Vec3::new(0.04, -0.04, 0.02),
                false,
                dt,
            )
            .expect("ref kcc move");
        let _ = ref_physics.step(dt);
    }
    let ref_hash_after = ref_physics.state_hash().expect("ref hash after 40 ticks");
    let ref_ball_pose = ref_physics
        .body_transform(ball)
        .expect("ref ball transform");

    for tick in 0..50 {
        let mut state = (*world.get::<KccState>(player).expect("kcc state")).clone();
        let _ = physics
            .move_character(
                player,
                &config,
                &mut state,
                Vec3::new(-0.12, -0.04, 0.08),
                tick == 5,
                dt,
            )
            .expect("PIE kcc move");
        *world.get_mut::<KccState>(player).expect("kcc state mut") = state;
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }
    assert_ne!(
        physics.state_hash().expect("PIE mutated hash"),
        hash_before,
        "PIE stepping must mutate physics state"
    );

    physics
        .restore_snapshot_with_kcc_bytes(&mut world, &mut dirty, &snap_full)
        .expect("full snapshot restore must succeed");
    assert_eq!(
        physics.state_hash().expect("restored hash"),
        hash_before,
        "restored physics hash must be bit-exact with pre-PIE snapshot"
    );
    assert_eq!(
        *world.get::<KccState>(player).expect("restored kcc state"),
        kcc_before,
        "restored KccState must be bit-exact with pre-PIE snapshot"
    );

    for _ in 0..40 {
        let mut state = (*world.get::<KccState>(player).expect("kcc state")).clone();
        let _ = physics
            .move_character(
                player,
                &config,
                &mut state,
                Vec3::new(0.04, -0.04, 0.02),
                false,
                dt,
            )
            .expect("post-restore kcc move");
        *world.get_mut::<KccState>(player).expect("kcc state mut") = state;
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }
    assert_eq!(
        physics.state_hash().expect("post-restore hash"),
        ref_hash_after,
        "post-restore simulation must match reference line bit-for-bit"
    );
    assert_eq!(
        *world.get::<KccState>(player).expect("post-restore kcc"),
        ref_kcc
    );
    assert_eq!(
        physics.body_transform(ball).expect("restored ball pose"),
        ref_ball_pose
    );

    assert!(matches!(
        PhysicsWorld::from_snapshot_bytes(&[0xDE, 0xAD, 0xBE]),
        Err(PhysicsError::SnapshotDeserialize(_))
    ));
    assert!(matches!(
        KccState::from_snapshot_bytes(&[0xFF, 0x00]),
        Err(PhysicsError::SnapshotDeserialize(_))
    ));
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

#[test]
fn kcc_steep_slope_slides_deterministically_without_climbing_or_tunneling() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    let a55 = 55.0_f32.to_radians();
    let slope_center = Vec3::new(0.0, 4.0, 0.0);
    let slope_normal = Vec3::new(-det_sin(a55), det_cos(a55), 0.0);

    app.world_mut().spawn((
        Transform {
            translation: slope_center,
            rotation: det_quat_from_axis_angle(Vec3::Z, a55),
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(8.0, 0.2, 2.0),
    ));

    let start_pos = slope_center + slope_normal * 1.1;
    let slider = spawn_kcc_character(app.world_mut(), start_pos, KccConfig::default());
    app.initialize();

    let mut saw_sliding = false;
    let mut max_y = start_pos.y;

    for tick in 0..80 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(slider) {
            input.desired_translation = Vec3::new(0.05, -0.06, 0.0);
        }
        app.step_fixed_ticks(1);

        let pos = app
            .world()
            .get::<Transform>(slider)
            .expect("slider must exist")
            .translation;
        let state = app
            .world()
            .get::<KccState>(slider)
            .expect("slider state must exist");

        assert!(
            pos.is_finite() && state.last_effective_translation.is_finite(),
            "steep slope slide produced non-finite value on tick {tick}"
        );
        if state.is_sliding_down_slope {
            saw_sliding = true;
        }
        if pos.y > max_y {
            max_y = pos.y;
        }
        let signed_dist = (pos - slope_center).dot(slope_normal);
        assert!(
            signed_dist > 0.40,
            "character penetrated 55-degree slope on tick {tick}: signed_dist={signed_dist}"
        );
    }

    let end_pos = app
        .world()
        .get::<Transform>(slider)
        .expect("slider must exist")
        .translation;
    assert!(
        saw_sliding,
        "character must enter steep-slope sliding state on 55-degree slope"
    );
    assert!(
        max_y <= start_pos.y + 0.05,
        "character must not climb 55-degree slope: start_y={}, max_y={max_y}",
        start_pos.y
    );
    assert!(
        end_pos.x < start_pos.x - 0.5 && end_pos.y < start_pos.y - 0.5,
        "character must slide deterministically downhill: start={start_pos:?}, end={end_pos:?}"
    );
}

#[test]
fn kcc_flat_to_gentle_downhill_step_down_snap_stays_grounded() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    app.world_mut().spawn((
        Transform::from_xyz(-3.0, 3.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(3.0, 0.5, 2.0),
    ));

    let angle_rad = 25.0_f32.to_radians();
    let a25 = -angle_rad;
    let slope_half_len = 6.0_f32;
    let slope_half_thick = 0.2_f32;
    let downhill_tangent = Vec3::new(det_cos(angle_rad), -det_sin(angle_rad), 0.0);
    let slope_normal = Vec3::new(det_sin(angle_rad), det_cos(angle_rad), 0.0);
    let slope_center = Vec3::new(0.0, 4.0, 0.0) + downhill_tangent * slope_half_len
        - slope_normal * slope_half_thick;

    app.world_mut().spawn((
        Transform {
            translation: slope_center,
            rotation: det_quat_from_axis_angle(Vec3::Z, a25),
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(slope_half_len, slope_half_thick, 2.0),
    ));

    let runner = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(-1.5, 4.92, 0.0),
        KccConfig::default(),
    );
    app.initialize();

    app.step_fixed_ticks(1);
    for _ in 0..3 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(runner) {
            input.desired_translation = Vec3::new(0.0, -0.05, 0.0);
        }
        app.step_fixed_ticks(1);
    }

    let start_y = app
        .world()
        .get::<Transform>(runner)
        .expect("runner must exist")
        .translation
        .y;

    for tick in 0..60 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(runner) {
            input.desired_translation = Vec3::new(0.10, 0.0, 0.0);
        }
        app.step_fixed_ticks(1);

        let pos = app
            .world()
            .get::<Transform>(runner)
            .expect("runner must exist")
            .translation;
        let state = app
            .world()
            .get::<KccState>(runner)
            .expect("runner state must exist");
        assert!(
            pos.is_finite(),
            "step_down_snap produced non-finite position on tick {tick}"
        );
        assert!(
            state.grounded,
            "character lost ground during flat-to-downhill transition on tick {tick}, pos={pos:?}"
        );
    }

    let end_pos = app
        .world()
        .get::<Transform>(runner)
        .expect("runner must exist")
        .translation;
    assert!(
        end_pos.x > 3.5 && end_pos.y < start_y - 1.5,
        "character must follow 25-degree downhill slope: start_y={start_y}, end={end_pos:?}"
    );
}

#[test]
fn kcc_narrow_45_and_90_degree_corners_anti_stuck_and_zero_nan() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    app.world_mut().spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));

    let apex = Vec3::new(4.0, 1.5, 0.0);
    let half_angle = 22.5_f32.to_radians();
    let rot1 = det_quat_from_axis_angle(Vec3::Y, half_angle);
    let rot2 = det_quat_from_axis_angle(Vec3::Y, -half_angle);
    let n1 = -(rot1 * Vec3::Z);
    let n2 = rot2 * Vec3::Z;

    app.world_mut().spawn((
        Transform {
            translation: apex - (rot1 * Vec3::X) * 4.0 + (rot1 * Vec3::Z) * 0.2,
            rotation: rot1,
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(4.5, 1.5, 0.2),
    ));
    app.world_mut().spawn((
        Transform {
            translation: apex - (rot2 * Vec3::X) * 4.0 - (rot2 * Vec3::Z) * 0.2,
            rotation: rot2,
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(4.5, 1.5, 0.2),
    ));

    app.world_mut().spawn((
        Transform::from_xyz(2.2, 1.5, 20.0),
        RigidBody::fixed(),
        Collider::cuboid(0.2, 1.5, 4.0),
    ));
    app.world_mut().spawn((
        Transform::from_xyz(0.0, 1.5, 22.2),
        RigidBody::fixed(),
        Collider::cuboid(4.0, 1.5, 0.2),
    ));

    let acute_runner = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(1.5, 0.92, 0.0),
        KccConfig::default(),
    );
    let right_runner = spawn_kcc_character(
        app.world_mut(),
        Vec3::new(1.0, 0.92, 21.0),
        KccConfig::default(),
    );
    app.initialize();

    for tick in 0..60 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(acute_runner) {
            input.desired_translation = Vec3::new(0.10, -0.04, 0.03);
        }
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(right_runner) {
            input.desired_translation = Vec3::new(0.08, -0.04, 0.08);
        }
        app.step_fixed_ticks(1);

        let p_acute = app
            .world()
            .get::<Transform>(acute_runner)
            .expect("acute runner must exist")
            .translation;
        let s_acute = app
            .world()
            .get::<KccState>(acute_runner)
            .expect("acute state must exist");
        assert!(
            p_acute.is_finite() && s_acute.last_effective_translation.is_finite(),
            "45-degree corner produced NaN/Inf on tick {tick}"
        );
        let d1 = (Vec3::new(p_acute.x, 0.0, p_acute.z) - Vec3::new(apex.x, 0.0, apex.z)).dot(n1);
        let d2 = (Vec3::new(p_acute.x, 0.0, p_acute.z) - Vec3::new(apex.x, 0.0, apex.z)).dot(n2);
        assert!(
            d1 >= 0.30 && d2 >= 0.30,
            "45-degree corner penetrated wall on tick {tick}: d1={d1}, d2={d2}, pos={p_acute:?}"
        );

        let p_right = app
            .world()
            .get::<Transform>(right_runner)
            .expect("right runner must exist")
            .translation;
        let s_right = app
            .world()
            .get::<KccState>(right_runner)
            .expect("right state must exist");
        assert!(
            p_right.is_finite() && s_right.last_effective_translation.is_finite(),
            "90-degree corner produced NaN/Inf on tick {tick}"
        );
        assert!(
            p_right.x <= 1.72 && p_right.z <= 21.72,
            "90-degree corner penetrated wall on tick {tick}: pos={p_right:?}"
        );
    }

    if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(acute_runner) {
        input.desired_translation = Vec3::NAN;
    }
    app.step_fixed_ticks(1);
    let wedged_acute = app
        .world()
        .get::<Transform>(acute_runner)
        .expect("acute runner must exist")
        .translation;
    assert!(
        wedged_acute.is_finite(),
        "NaN input must not corrupt acute runner pose"
    );

    for _ in 0..40 {
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(acute_runner) {
            input.desired_translation = Vec3::new(-0.08, -0.04, -0.02);
        }
        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(right_runner) {
            input.desired_translation = Vec3::new(-0.08, -0.04, 0.0);
        }
        app.step_fixed_ticks(1);
    }

    let escaped_acute = app
        .world()
        .get::<Transform>(acute_runner)
        .expect("acute runner must exist")
        .translation;
    let escaped_right = app
        .world()
        .get::<Transform>(right_runner)
        .expect("right runner must exist")
        .translation;
    assert!(
        escaped_acute.is_finite() && escaped_acute.x < wedged_acute.x - 1.5,
        "character stuck in 45-degree corner: wedged={wedged_acute:?}, escaped={escaped_acute:?}"
    );
    assert!(
        escaped_right.is_finite() && escaped_right.x < 0.0,
        "character must exit 90-degree corner without getting stuck: escaped={escaped_right:?}"
    );
}

#[test]
fn kcc_counter_moving_platforms_seamless_handoff_and_bit_exact_determinism() {
    type HandoffRunOutput = ([u32; 3], Vec<u8>, [u8; 32]);

    let run_handoff = || -> HandoffRunOutput {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());

        let plat_a = app.world_mut().spawn((
            Transform::from_xyz(0.0, 0.0, 0.0),
            RigidBody::kinematic_position(),
            Collider::cuboid(3.0, 0.2, 1.5),
        ));
        let plat_b = app.world_mut().spawn((
            Transform::from_xyz(0.0, 0.0, 3.0),
            RigidBody::kinematic_position(),
            Collider::cuboid(3.0, 0.2, 1.5),
        ));
        let player = spawn_kcc_character(
            app.world_mut(),
            Vec3::new(0.0, 1.12, 0.5),
            KccConfig::default(),
        );
        app.initialize();

        app.step_fixed_ticks(1);
        for _ in 0..2 {
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
                input.desired_translation = Vec3::new(0.0, -0.05, 0.0);
            }
            app.step_fixed_ticks(1);
        }

        let mut tick_idx = 0_u32;
        let advance_platforms = |app: &mut EngineApp, step: u32| {
            let offset = 0.03 * (step as f32);
            if let Ok(mut ta) = app.world_mut().get_mut::<Transform>(plat_a) {
                ta.translation.x = offset;
            }
            if let Ok(mut tb) = app.world_mut().get_mut::<Transform>(plat_b) {
                tb.translation.x = -offset;
            }
            app.dirty_mut().mark(DirtyDomain::Transform, plat_a);
            app.dirty_mut().mark(DirtyDomain::Transform, plat_b);
        };

        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
            input.desired_translation = Vec3::ZERO;
        }
        let rel_a0 = app
            .world()
            .get::<Transform>(player)
            .expect("player must exist")
            .translation
            - app
                .world()
                .get::<Transform>(plat_a)
                .expect("plat_a must exist")
                .translation;
        for _ in 0..15 {
            tick_idx += 1;
            advance_platforms(&mut app, tick_idx);
            app.step_fixed_ticks(1);
            let st = app
                .world()
                .get::<KccState>(player)
                .expect("player state must exist");
            assert!(st.grounded, "must stay grounded on Platform A");
            assert_eq!(
                st.support_entity(),
                Some(plat_a),
                "support entity must be Platform A during Phase 1"
            );
            let drift = ((app
                .world()
                .get::<Transform>(player)
                .expect("player must exist")
                .translation
                - app
                    .world()
                    .get::<Transform>(plat_a)
                    .expect("plat_a must exist")
                    .translation)
                - rel_a0)
                .length();
            assert!(
                drift <= 0.03,
                "Platform A carry drift must stay <= 0.03m, got {drift}"
            );
        }

        for _ in 0..35 {
            tick_idx += 1;
            advance_platforms(&mut app, tick_idx);
            if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
                input.desired_translation = Vec3::new(0.0, -0.04, 0.08);
            }
            app.step_fixed_ticks(1);
            let st = app
                .world()
                .get::<KccState>(player)
                .expect("player state must exist");
            assert!(
                st.grounded,
                "must stay grounded while crossing seam from Platform A to Platform B"
            );
        }

        let post_cross_pos = app
            .world()
            .get::<Transform>(player)
            .expect("player must exist")
            .translation;
        assert_eq!(
            app.world()
                .get::<KccState>(player)
                .expect("player state must exist")
                .support_entity(),
            Some(plat_b),
            "support entity must switch to Platform B after seam, pos={post_cross_pos:?}"
        );

        if let Ok(mut input) = app.world_mut().get_mut::<KccInput>(player) {
            input.desired_translation = Vec3::ZERO;
        }
        let start_b_x = app
            .world()
            .get::<Transform>(player)
            .expect("player must exist")
            .translation
            .x;
        let rel_b0 = app
            .world()
            .get::<Transform>(player)
            .expect("player must exist")
            .translation
            - app
                .world()
                .get::<Transform>(plat_b)
                .expect("plat_b must exist")
                .translation;
        for _ in 0..25 {
            tick_idx += 1;
            advance_platforms(&mut app, tick_idx);
            app.step_fixed_ticks(1);
            let st = app
                .world()
                .get::<KccState>(player)
                .expect("player state must exist");
            assert!(st.grounded, "must stay grounded on Platform B");
            assert_eq!(
                st.support_entity(),
                Some(plat_b),
                "support entity must remain Platform B during Phase 3"
            );
            let drift = ((app
                .world()
                .get::<Transform>(player)
                .expect("player must exist")
                .translation
                - app
                    .world()
                    .get::<Transform>(plat_b)
                    .expect("plat_b must exist")
                    .translation)
                - rel_b0)
                .length();
            assert!(
                drift <= 0.03,
                "Platform B counter-moving carry drift must stay <= 0.03m, got {drift}"
            );
        }

        let end_pos = app
            .world()
            .get::<Transform>(player)
            .expect("player must exist")
            .translation;
        assert!(
            end_pos.x < start_b_x - 0.65,
            "character must move -X on Platform B: start_x={start_b_x}, end_x={}",
            end_pos.x
        );

        let kcc_bytes = app
            .world()
            .get::<KccState>(player)
            .expect("player state must exist")
            .to_snapshot_bytes()
            .expect("kcc snapshot must serialize");
        let hash = app
            .resources()
            .get::<PhysicsWorld>()
            .expect("physics world must exist")
            .state_hash()
            .expect("physics state hash must compute");
        (
            [
                end_pos.x.to_bits(),
                end_pos.y.to_bits(),
                end_pos.z.to_bits(),
            ],
            kcc_bytes,
            hash,
        )
    };

    let run_a = run_handoff();
    let run_b = run_handoff();
    assert_eq!(
        run_a, run_b,
        "counter-moving platform handoff must be bit-identical across runs"
    );
}
