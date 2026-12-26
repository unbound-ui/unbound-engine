use glam::{Quat, Vec3};
use unbound_engine_core::{DirtyDomain, DirtySet, EngineApp, Entity, Transform, World};
use unbound_engine_physics::{
    CharacterMotorConfig, CharacterMotorInput, CharacterMotorState, Collider, CollisionGroups,
    CollisionLayer, KccConfig, PhysicsConfig, PhysicsPlugin, PhysicsWorld, QueryFilterConfig,
    RigidBody, TriggerEvent, TriggerPhase, TriggerVolumeTracker, det_quat_from_axis_angle,
};

#[test]
fn collision_layer_semantics_and_preset_matrix() {
    let custom = CollisionLayer::custom(20);
    assert_eq!(custom.bits(), 1u32 << 20);
    assert_eq!(CollisionLayer::custom(32), CollisionLayer::NONE);

    let env_and_enemy = CollisionLayer::ENVIRONMENT | CollisionLayer::ENEMY;
    assert!(env_and_enemy.contains(CollisionLayer::ENVIRONMENT));
    assert!(env_and_enemy.contains(CollisionLayer::ENEMY));
    assert!(!env_and_enemy.contains(CollisionLayer::PLAYER));
    assert_eq!(
        env_and_enemy.without(CollisionLayer::ENEMY),
        CollisionLayer::ENVIRONMENT
    );

    let env = CollisionGroups::environment();
    let player = CollisionGroups::player();
    let enemy = CollisionGroups::enemy();
    let player_bullet =
        CollisionGroups::projectile(CollisionLayer::ENVIRONMENT | CollisionLayer::ENEMY);
    let player_sensor = CollisionGroups::sensor(CollisionLayer::PLAYER);
    let prop = CollisionGroups::dynamic_prop();
    let interactable = CollisionGroups::interactable();

    assert!(player.interacts_with(env));
    assert!(player.interacts_with(enemy));
    assert!(player.interacts_with(prop));
    assert!(player.interacts_with(interactable));
    assert!(player.interacts_with(player_sensor));

    assert!(player_bullet.interacts_with(env));
    assert!(player_bullet.interacts_with(enemy));
    assert!(!player_bullet.interacts_with(player));

    assert!(!player_sensor.interacts_with(enemy));
    assert!(!player_sensor.interacts_with(interactable));
    assert!(!interactable.interacts_with(enemy));
}

#[test]
fn trigger_volume_emits_deterministic_enter_stay_exit_and_handles_despawn() {
    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::new(PhysicsConfig {
        gravity: Vec3::ZERO,
        ..PhysicsConfig::default()
    }));

    let trigger = app.world_mut().spawn((
        Transform::from_xyz(0.0, 0.0, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(1.0, 1.0, 1.0)
            .with_sensor(true)
            .with_collision_groups(CollisionGroups::sensor(CollisionLayer::PLAYER)),
    ));

    let player = app.world_mut().spawn((
        Transform::from_xyz(3.0, 0.0, 0.0),
        RigidBody::kinematic_position(),
        Collider::ball(0.4).with_collision_groups(CollisionGroups::player()),
    ));

    let _enemy = app.world_mut().spawn((
        Transform::from_xyz(0.0, 0.0, 0.0),
        RigidBody::kinematic_position(),
        Collider::ball(0.4).with_collision_groups(CollisionGroups::enemy()),
    ));

    app.initialize();

    app.step_fixed_ticks(1);
    let events: Vec<TriggerEvent> = app
        .events()
        .read::<TriggerEvent>()
        .into_iter()
        .copied()
        .collect();
    assert!(events.is_empty(), "expected no trigger events initially");

    app.world_mut()
        .get_mut::<Transform>(player)
        .expect("player transform")
        .translation = Vec3::new(0.0, 0.0, 0.0);
    app.dirty_mut().mark(DirtyDomain::Transform, player);
    app.step_fixed_ticks(1);
    app.step_fixed_ticks(1);
    let events: Vec<TriggerEvent> = app
        .events()
        .read::<TriggerEvent>()
        .into_iter()
        .copied()
        .collect();
    assert_eq!(
        events,
        vec![TriggerEvent {
            trigger_entity: trigger,
            other_entity: player,
            phase: TriggerPhase::Enter,
        }]
    );

    for _ in 0..2 {
        app.step_fixed_ticks(1);
        let events: Vec<TriggerEvent> = app
            .events()
            .read::<TriggerEvent>()
            .into_iter()
            .copied()
            .collect();
        assert_eq!(
            events,
            vec![TriggerEvent {
                trigger_entity: trigger,
                other_entity: player,
                phase: TriggerPhase::Stay,
            }]
        );
    }

    app.world_mut()
        .get_mut::<Transform>(player)
        .expect("player transform")
        .translation = Vec3::new(4.0, 0.0, 0.0);
    app.dirty_mut().mark(DirtyDomain::Transform, player);
    app.step_fixed_ticks(1);
    app.step_fixed_ticks(1);
    let events: Vec<TriggerEvent> = app
        .events()
        .read::<TriggerEvent>()
        .into_iter()
        .copied()
        .collect();
    assert_eq!(
        events,
        vec![TriggerEvent {
            trigger_entity: trigger,
            other_entity: player,
            phase: TriggerPhase::Exit,
        }]
    );

    app.step_fixed_ticks(1);
    assert!(app.events().read::<TriggerEvent>().is_empty());

    app.world_mut()
        .get_mut::<Transform>(player)
        .expect("player transform")
        .translation = Vec3::ZERO;
    app.dirty_mut().mark(DirtyDomain::Transform, player);
    app.step_fixed_ticks(1);
    app.step_fixed_ticks(1);
    assert_eq!(
        app.events()
            .read::<TriggerEvent>()
            .into_iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![TriggerEvent {
            trigger_entity: trigger,
            other_entity: player,
            phase: TriggerPhase::Enter,
        }]
    );

    app.world_mut().despawn(player).expect("despawn player");
    app.step_fixed_ticks(1);
    assert_eq!(
        app.events()
            .read::<TriggerEvent>()
            .into_iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![TriggerEvent {
            trigger_entity: trigger,
            other_entity: player,
            phase: TriggerPhase::Exit,
        }]
    );

    let mut tracker = TriggerVolumeTracker::new();
    assert_eq!(tracker.active_count(), 0);
    assert!(tracker.advance(&[]).is_empty());
}

#[test]
fn character_motor_coyote_jump_buffer_and_variable_jump_height() {
    let dt = 1.0 / 60.0;

    let mut world = World::new();
    let mut dirty = DirtySet::default();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(2.0, 0.5, 2.0).with_collision_groups(CollisionGroups::environment()),
    ));
    let player = world.spawn((
        Transform::from_xyz(1.7, 1.0, 0.0),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35).with_collision_groups(CollisionGroups::player()),
    ));

    let motor_cfg = CharacterMotorConfig::platformer();
    let mut motor_state = CharacterMotorState::default();

    for _ in 0..20 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        let _ = physics
            .step_character_motor(
                player,
                &motor_cfg,
                &mut motor_state,
                CharacterMotorInput::default(),
                dt,
            )
            .expect("settle on platform");
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }
    assert!(motor_state.kcc.grounded, "character should start grounded");

    let mut left_ground = false;
    for _ in 0..30 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        let res = physics
            .step_character_motor(
                player,
                &motor_cfg,
                &mut motor_state,
                CharacterMotorInput::from_move(Vec3::X),
                dt,
            )
            .expect("walk off ledge");
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
        if !res.grounded {
            left_ground = true;
            break;
        }
    }
    assert!(left_ground, "character should walk off ledge");

    for _ in 0..3 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        let _ = physics
            .step_character_motor(
                player,
                &motor_cfg,
                &mut motor_state,
                CharacterMotorInput::from_move(Vec3::X),
                dt,
            )
            .expect("airborne within coyote");
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }

    physics.sync_from_ecs(&mut world, &mut dirty);
    let coyote_res = physics
        .step_character_motor(
            player,
            &motor_cfg,
            &mut motor_state,
            CharacterMotorInput {
                move_direction: Vec3::X,
                jump_pressed: true,
                jump_held: true,
            },
            dt,
        )
        .expect("coyote jump");
    assert!(coyote_res.jumped, "jump within coyote window must succeed");
    assert!(
        motor_state.vertical_velocity() > 5.0,
        "coyote jump must impart upward velocity"
    );

    let run_jump_peak = |hold_ticks: usize| -> f32 {
        let mut w = World::new();
        let mut d = DirtySet::default();
        let mut p = PhysicsWorld::new(PhysicsConfig::default());
        w.spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(10.0, 0.5, 10.0),
        ));
        let e = w.spawn((
            Transform::from_xyz(0.0, 0.9, 0.0),
            RigidBody::kinematic_position(),
            Collider::capsule_y(0.5, 0.35),
        ));
        let cfg = CharacterMotorConfig::platformer();
        let mut st = CharacterMotorState::default();
        for _ in 0..15 {
            p.sync_from_ecs(&mut w, &mut d);
            let _ = p
                .step_character_motor(e, &cfg, &mut st, CharacterMotorInput::default(), dt)
                .expect("ground settle");
            let _ = p.step(dt);
            p.sync_to_ecs(&mut w, &mut d);
        }
        let mut peak_y = w.get::<Transform>(e).expect("tf").translation.y;
        for tick in 0..45 {
            p.sync_from_ecs(&mut w, &mut d);
            let input = CharacterMotorInput {
                move_direction: Vec3::ZERO,
                jump_pressed: tick == 0,
                jump_held: tick < hold_ticks,
            };
            let _ = p
                .step_character_motor(e, &cfg, &mut st, input, dt)
                .expect("jump step");
            let _ = p.step(dt);
            p.sync_to_ecs(&mut w, &mut d);
            peak_y = peak_y.max(w.get::<Transform>(e).expect("tf").translation.y);
        }
        peak_y
    };

    let full_jump_peak = run_jump_peak(30);
    let short_hop_peak = run_jump_peak(3);
    assert!(
        full_jump_peak > short_hop_peak + 0.4,
        "holding jump ({full_jump_peak:.3}) should reach meaningfully higher than short hop ({short_hop_peak:.3})"
    );
}

#[test]
fn kcc_surface_telemetry_reports_slope_normal_step_climb_wall_normal_and_platform_carry() {
    let dt = 1.0 / 60.0;

    let mut world = World::new();
    let mut dirty = DirtySet::default();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));

    let wall = world.spawn((
        Transform::from_xyz(-2.0, 2.0, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.5, 2.5, 5.0),
    ));

    let slope_angle = 28.0_f32.to_radians();
    world.spawn((
        Transform {
            translation: Vec3::new(3.2, 0.55, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::Z, slope_angle),
            scale: Vec3::ONE,
        },
        RigidBody::fixed(),
        Collider::cuboid(3.0, 0.2, 3.0),
    ));

    world.spawn((
        Transform::from_xyz(0.0, 0.125, 3.0),
        RigidBody::fixed(),
        Collider::cuboid(2.0, 0.125, 1.5),
    ));

    let player = world.spawn((
        Transform::from_xyz(0.0, 0.9, 0.0),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
    ));

    let motor_cfg = CharacterMotorConfig::action_third_person();
    let mut motor_state = CharacterMotorState::default();

    for _ in 0..10 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        let _ = physics
            .step_character_motor(
                player,
                &motor_cfg,
                &mut motor_state,
                CharacterMotorInput::default(),
                dt,
            )
            .expect("flat settle");
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }
    let flat_normal = motor_state
        .kcc
        .surface
        .ground_normal
        .expect("flat ground normal");
    assert!(flat_normal.dot(Vec3::Y) > 0.99);
    assert!(motor_state.kcc.surface.ground_slope_degrees() < 2.0);

    let mut touched_wall = false;
    for _ in 0..35 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        let res = physics
            .step_character_motor(
                player,
                &motor_cfg,
                &mut motor_state,
                CharacterMotorInput::from_move(-Vec3::X),
                dt,
            )
            .expect("walk into wall");
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
        if let Some(wall_normal) = res.surface.wall_normal
            && res.surface.wall_entity() == Some(wall)
            && wall_normal.x > 0.9
        {
            touched_wall = true;
            break;
        }
    }
    assert!(
        touched_wall,
        "wall normal telemetry should detect +X normal of wall entity"
    );

    let mut detected_slope = false;
    for _ in 0..80 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        let res = physics
            .step_character_motor(
                player,
                &motor_cfg,
                &mut motor_state,
                CharacterMotorInput::from_move(Vec3::X),
                dt,
            )
            .expect("climb slope");
        let _ = physics.step(dt);
        physics.sync_to_ecs(&mut world, &mut dirty);
        if res.grounded && res.surface.ground_slope_degrees() > 20.0 {
            detected_slope = true;
            break;
        }
    }
    assert!(
        detected_slope,
        "ground telemetry should report ~28 deg slope angle"
    );

    let mut app = EngineApp::new();
    app.add_plugin(PhysicsPlugin::default());

    let platform = app.world_mut().spawn((
        Transform::from_xyz(0.0, 0.0, 0.0),
        RigidBody::kinematic_position(),
        Collider::cuboid(2.5, 0.25, 2.5),
    ));
    let rider = app.world_mut().spawn((
        Transform::from_xyz(0.0, 1.15, 0.0),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
        CharacterMotorConfig::top_down(),
        CharacterMotorInput::default(),
        CharacterMotorState::default(),
    ));

    app.initialize();

    app.step_fixed_ticks(10);
    let rider_x_before = app
        .world()
        .get::<Transform>(rider)
        .expect("rider tf")
        .translation
        .x;

    for step_idx in 1..=20 {
        app.world_mut()
            .get_mut::<Transform>(platform)
            .expect("platform tf")
            .translation
            .x = step_idx as f32 * 0.1;
        app.dirty_mut().mark(DirtyDomain::Transform, platform);
        app.step_fixed_ticks(1);
    }
    let rider_x_after = app
        .world()
        .get::<Transform>(rider)
        .expect("rider tf")
        .translation
        .x;
    assert!(
        (rider_x_after - rider_x_before - 2.0).abs() < 0.08,
        "rider should carry with moving platform: before={rider_x_before:.3}, after={rider_x_after:.3}"
    );

    let custom_kcc = KccConfig::platformer()
        .with_coyote_ticks(5)
        .with_jump_buffer_ticks(6)
        .with_slope_angles_deg(42.0, 46.0);
    assert_eq!(custom_kcc.coyote_ticks, 5);
    assert_eq!(custom_kcc.jump_buffer_ticks, 6);
}

#[test]
fn spatial_query_helper_returns_stable_deterministic_order_for_ties_los_and_cone() {
    let build_scene = |extra_step: bool| -> (PhysicsWorld, Vec<Entity>) {
        let mut world = World::new();
        let mut dirty = DirtySet::default();
        let mut physics = PhysicsWorld::new(PhysicsConfig {
            gravity: Vec3::ZERO,
            ..PhysicsConfig::default()
        });

        let e_wall_a = world.spawn((
            Transform::from_xyz(5.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(0.5, 2.0, 2.0).with_collision_groups(CollisionGroups::environment()),
        ));
        let e_wall_b = world.spawn((
            Transform::from_xyz(5.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(0.5, 2.0, 2.0).with_collision_groups(CollisionGroups::environment()),
        ));
        let e_front_enemy = world.spawn((
            Transform::from_xyz(3.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::ball(0.4).with_collision_groups(CollisionGroups::enemy()),
        ));
        let e_side_enemy = world.spawn((
            Transform::from_xyz(0.0, 0.0, 3.0),
            RigidBody::fixed(),
            Collider::ball(0.4).with_collision_groups(CollisionGroups::enemy()),
        ));
        let e_back_enemy = world.spawn((
            Transform::from_xyz(-3.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::ball(0.4).with_collision_groups(CollisionGroups::enemy()),
        ));

        if extra_step {
            physics.sync_from_ecs(&mut world, &mut dirty);
            let _ = physics.step(1.0 / 60.0);
        }
        physics.sync_from_ecs(&mut world, &mut dirty);
        let _ = physics.step(1.0 / 60.0);

        (
            physics,
            vec![
                e_wall_a,
                e_wall_b,
                e_front_enemy,
                e_side_enemy,
                e_back_enemy,
            ],
        )
    };

    let (physics_a, ents_a) = build_scene(false);
    let (physics_b, ents_b) = build_scene(true);
    let queries_a = physics_a.queries();
    let queries_b = physics_b.queries();

    let env_filter = QueryFilterConfig::default().with_layers(CollisionLayer::ENVIRONMENT);
    let enemy_filter = QueryFilterConfig::default().with_layers(CollisionLayer::ENEMY);

    let ray_hits_a = queries_a.raycast_all(Vec3::ZERO, Vec3::X, 20.0, true, &env_filter);
    let ray_hits_b = queries_b.raycast_all(Vec3::ZERO, Vec3::X, 20.0, true, &env_filter);
    assert_eq!(ray_hits_a.len(), 2);
    assert_eq!(ray_hits_a[0].entity, ents_a[0]);
    assert_eq!(ray_hits_a[1].entity, ents_a[1]);
    assert_eq!(
        ray_hits_a.iter().map(|h| h.entity).collect::<Vec<_>>(),
        ray_hits_b.iter().map(|h| h.entity).collect::<Vec<_>>()
    );
    assert_eq!(
        queries_a
            .raycast_nearest(Vec3::ZERO, Vec3::X, 20.0, true, &env_filter)
            .expect("nearest ray")
            .entity,
        ents_a[0]
    );

    let box_hits_a = queries_a.cast_box_all(
        Vec3::ZERO,
        Vec3::splat(0.25),
        Quat::IDENTITY,
        Vec3::X,
        20.0,
        &env_filter,
    );
    let box_hits_b = queries_b.cast_box_all(
        Vec3::ZERO,
        Vec3::splat(0.25),
        Quat::IDENTITY,
        Vec3::X,
        20.0,
        &env_filter,
    );
    assert_eq!(box_hits_a.len(), 2);
    assert_eq!(box_hits_a[0].entity, ents_a[0]);
    assert_eq!(
        box_hits_a.iter().map(|h| h.entity).collect::<Vec<_>>(),
        box_hits_b.iter().map(|h| h.entity).collect::<Vec<_>>()
    );

    let los_blocked = queries_a.line_of_sight(Vec3::ZERO, Vec3::new(10.0, 0.0, 0.0), &env_filter);
    assert!(!los_blocked.clear);
    assert_eq!(los_blocked.obstruction.expect("wall hit").entity, ents_a[0]);

    let los_clear_past_enemy =
        queries_a.line_of_sight(Vec3::ZERO, Vec3::new(4.0, 0.0, 0.0), &env_filter);
    assert!(los_clear_past_enemy.clear);

    let los_blocked_by_enemy =
        queries_a.line_of_sight(Vec3::ZERO, Vec3::new(4.0, 0.0, 0.0), &enemy_filter);
    assert!(!los_blocked_by_enemy.clear);
    assert_eq!(
        los_blocked_by_enemy.obstruction.expect("enemy hit").entity,
        ents_a[2]
    );

    let cone_hits = queries_a.overlap_cone(
        Vec3::ZERO,
        Vec3::X,
        5.0,
        30.0_f32.to_radians(),
        &enemy_filter,
    );
    assert_eq!(cone_hits.len(), 1);
    assert_eq!(cone_hits[0].entity, ents_a[2]);

    let sphere_hits_a = queries_a.overlap_sphere(Vec3::ZERO, 5.0, &enemy_filter);
    let sphere_hits_b = queries_b.overlap_sphere(Vec3::ZERO, 5.0, &enemy_filter);
    assert_eq!(
        sphere_hits_a.iter().map(|h| h.entity).collect::<Vec<_>>(),
        vec![ents_a[2], ents_a[3], ents_a[4]]
    );
    assert_eq!(
        sphere_hits_b.iter().map(|h| h.entity).collect::<Vec<_>>(),
        vec![ents_b[2], ents_b[3], ents_b[4]]
    );
    assert_eq!(
        queries_a
            .nearest_in_sphere(Vec3::ZERO, 5.0, &enemy_filter)
            .expect("nearest enemy")
            .entity,
        ents_a[2]
    );

    let run_motor_determinism = || -> [u8; 32] {
        let mut app = EngineApp::new();
        app.add_plugin(PhysicsPlugin::default());
        app.world_mut().spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(20.0, 0.5, 20.0).with_collision_groups(CollisionGroups::environment()),
        ));
        app.world_mut().spawn((
            Transform::from_xyz(2.0, 0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(1.0, 1.0, 1.0)
                .with_sensor(true)
                .with_collision_groups(CollisionGroups::sensor(CollisionLayer::PLAYER)),
        ));
        let hero = app.world_mut().spawn((
            Transform::from_xyz(0.0, 1.0, 0.0),
            RigidBody::kinematic_position(),
            Collider::capsule_y(0.5, 0.35).with_collision_groups(CollisionGroups::player()),
            CharacterMotorConfig::platformer(),
            CharacterMotorInput::default(),
            CharacterMotorState::default(),
        ));
        app.initialize();
        for tick in 0..90 {
            if let Ok(mut inp) = app.world_mut().get_mut::<CharacterMotorInput>(hero) {
                inp.move_direction = Vec3::X;
                inp.jump_pressed = tick == 20;
                inp.jump_held = (20..35).contains(&tick);
            }
            app.step_fixed_ticks(1);
        }
        app.resources()
            .get::<PhysicsWorld>()
            .expect("physics world")
            .state_hash()
            .expect("state hash")
    };

    assert_eq!(run_motor_determinism(), run_motor_determinism());
}

mod e4_time_machine_ccd_materials_joints {
    use glam::{Quat, Vec3};
    use unbound_engine_core::{
        DirtySet, HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant, Transform,
        World, capture_keyframe_from_participants, restore_keyframe_to_participants,
    };
    use unbound_engine_physics::{
        BatchCapsuleSweepQuery, CapsuleCastQuery, CharacterMotorConfig, CharacterMotorInput,
        Collider, CollisionGroups, CollisionLayer, CombineRule, ContinuousSweepConfig, JointConfig,
        JointConstraintSet, JointLimits, PhysicsConfig, PhysicsError, PhysicsMaterial,
        PhysicsMaterialId, PhysicsMaterialTable, PhysicsTimeMachineRuntime, PhysicsWorld,
        QueryFilterConfig, RigidBody, TriggerPhase,
    };

    #[test]
    fn time_machine_physics_world_rewind_and_replay_is_bit_exact() {
        let dt = 1.0 / 60.0;
        let mut ecs = World::new();
        let mut dirty = DirtySet::default();
        let mut physics = PhysicsWorld::new(PhysicsConfig::default());

        ecs.spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(20.0, 0.5, 20.0).with_collision_groups(CollisionGroups::environment()),
        ));
        let trigger = ecs.spawn((
            Transform::from_xyz(0.0, 1.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(2.0, 1.0, 2.0)
                .with_sensor(true)
                .with_collision_groups(CollisionGroups::sensor(CollisionLayer::DYNAMIC_PROP)),
        ));
        let ball = ecs.spawn((
            Transform::from_xyz(0.0, 6.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.4)
                .with_restitution(0.55)
                .with_collision_groups(CollisionGroups::dynamic_prop()),
        ));
        physics.sync_from_ecs(&mut ecs, &mut dirty);

        assert_eq!(physics.hash_layer(), HashLayer::Physics);

        for _ in 0..30 {
            let _ = physics.step(dt);
        }
        let hash_30 = PieParticipant::state_hash(&physics);
        let keyframe_30 = capture_keyframe_from_participants(30, &mut [&mut physics])
            .expect("capture keyframe 30");
        assert!(keyframe_30.verify_integrity(true).is_ok());

        let mut trigger_phases_original = Vec::new();
        for _ in 0..60 {
            let events = physics.step(dt);
            for ev in events.triggers {
                if ev.trigger_entity == trigger && ev.other_entity == ball {
                    trigger_phases_original.push(ev.phase);
                }
            }
        }
        let hash_90_original = PieParticipant::state_hash(&physics);
        let tf_90_original = physics.body_transform(ball).expect("ball tf 90");
        assert_eq!(physics.step_count(), 90);
        assert!(trigger_phases_original.contains(&TriggerPhase::Enter));

        for _ in 0..30 {
            let _ = physics.apply_impulse(ball, Vec3::new(12.0, 4.0, -5.0));
            let _ = physics.step(dt);
        }
        assert_ne!(PieParticipant::state_hash(&physics), hash_90_original);

        let restore = restore_keyframe_to_participants(&keyframe_30, &mut [&mut physics]);
        assert!(restore.is_ok(), "restore failed: {restore:?}");
        assert_eq!(physics.step_count(), 30);
        assert_eq!(PieParticipant::state_hash(&physics), hash_30);

        let mut trigger_phases_replayed = Vec::new();
        for _ in 0..60 {
            let events = physics.step(dt);
            for ev in events.triggers {
                if ev.trigger_entity == trigger && ev.other_entity == ball {
                    trigger_phases_replayed.push(ev.phase);
                }
            }
        }
        assert_eq!(physics.step_count(), 90);
        assert_eq!(PieParticipant::state_hash(&physics), hash_90_original);
        assert_eq!(
            physics.body_transform(ball).expect("ball tf replay"),
            tf_90_original
        );
        assert_eq!(trigger_phases_replayed, trigger_phases_original);

        assert!(matches!(
            physics.decode_snapshot_blob(&[]),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));
        assert!(matches!(
            physics.decode_snapshot_blob(&[0xFF, 0x00, 0xAA, 0x11]),
            Err(TimeMachineError::ParticipantDecodeFailed { .. })
        ));
    }

    #[test]
    fn time_machine_runtime_full_snapshot_loop_with_kcc_materials_and_joints() {
        let dt = 1.0 / 60.0;
        let mut ecs = World::new();
        let mut dirty = DirtySet::default();
        let mut runtime = PhysicsTimeMachineRuntime::new(PhysicsConfig::default());

        let custom_mat_id = PhysicsMaterialId::new(100);
        runtime.materials_mut().register(
            custom_mat_id,
            PhysicsMaterial::new(0.25, 0.75, 1.5)
                .with_friction_combine_rule(CombineRule::Min)
                .with_restitution_combine_rule(CombineRule::Max),
        );

        ecs.spawn((
            Transform::from_xyz(0.0, -0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(25.0, 0.5, 25.0).with_collision_groups(CollisionGroups::environment()),
        ));
        let anchor = ecs.spawn((
            Transform::from_xyz(0.0, 4.0, 0.0),
            RigidBody::fixed(),
            Collider::ball(0.25).with_collision_groups(CollisionGroups::environment()),
        ));
        let bob = ecs.spawn((
            Transform::from_xyz(2.0, 4.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.35)
                .with_material(runtime.materials(), custom_mat_id)
                .expect("custom material")
                .with_collision_groups(CollisionGroups::dynamic_prop()),
        ));
        let hero = ecs.spawn((
            Transform::from_xyz(-3.0, 1.0, 0.0),
            RigidBody::kinematic_position(),
            Collider::capsule_y(0.5, 0.35).with_collision_groups(CollisionGroups::player()),
        ));

        runtime.sync_from_ecs(&mut ecs, &mut dirty);
        runtime
            .joints_mut()
            .add(
                anchor,
                bob,
                JointConfig::spring(Vec3::ZERO, Vec3::ZERO, 1.2, 60.0, 6.0),
            )
            .expect("add spring joint");

        let motor_cfg = CharacterMotorConfig::platformer();
        let step_script = |rt: &mut PhysicsTimeMachineRuntime, tick: u64| {
            let input = CharacterMotorInput {
                move_direction: if tick < 55 { Vec3::X } else { Vec3::Z },
                jump_pressed: tick == 35,
                jump_held: (35..48).contains(&tick),
            };
            let _ = rt
                .step_character_motor(hero, &motor_cfg, input, dt)
                .expect("step motor");
            let _ = rt.step(dt);
        };

        for tick in 0..25 {
            step_script(&mut runtime, tick);
        }
        let hash_25 = PieParticipant::state_hash(&runtime);
        let kf_25 = capture_keyframe_from_participants(25, &mut [&mut runtime])
            .expect("capture keyframe 25");
        assert!(kf_25.verify_integrity(true).is_ok());

        for tick in 25..85 {
            step_script(&mut runtime, tick);
        }
        let hash_85_original = PieParticipant::state_hash(&runtime);
        let motor_85_original = runtime.motor_state(hero).cloned().expect("motor 85");
        let bob_tf_85_original = runtime.world().body_transform(bob).expect("bob tf 85");
        assert_eq!(runtime.world().step_count(), 85);

        runtime.materials_mut().remove(custom_mat_id);
        runtime.joints_mut().clear();
        for _ in 85..110 {
            let _ = runtime
                .step_character_motor(
                    hero,
                    &motor_cfg,
                    CharacterMotorInput::from_move(-Vec3::X),
                    dt,
                )
                .expect("diverge motor");
            let _ = runtime.step(dt);
        }
        assert!(runtime.materials().get(custom_mat_id).is_none());
        assert!(runtime.joints().is_empty());

        restore_keyframe_to_participants(&kf_25, &mut [&mut runtime])
            .expect("restore runtime keyframe");
        assert_eq!(runtime.world().step_count(), 25);
        assert_eq!(PieParticipant::state_hash(&runtime), hash_25);
        assert!(runtime.materials().get(custom_mat_id).is_some());
        assert_eq!(runtime.joints().len(), 1);

        for tick in 25..85 {
            step_script(&mut runtime, tick);
        }
        assert_eq!(runtime.world().step_count(), 85);
        assert_eq!(PieParticipant::state_hash(&runtime), hash_85_original);
        assert_eq!(
            runtime.motor_state(hero).cloned().expect("motor replay"),
            motor_85_original
        );
        assert_eq!(
            runtime.world().body_transform(bob).expect("bob replay"),
            bob_tf_85_original
        );
    }

    #[test]
    fn swept_sphere_capsule_anti_tunneling_and_projectile_ccd() {
        let dt = 1.0 / 60.0;
        let mut ecs = World::new();
        let mut dirty = DirtySet::default();
        let mut physics = PhysicsWorld::new(PhysicsConfig {
            gravity: Vec3::ZERO,
            ..PhysicsConfig::default()
        });

        let wall = ecs.spawn((
            Transform::from_xyz(5.0, 0.0, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(0.05, 4.0, 4.0).with_collision_groups(CollisionGroups::environment()),
        ));
        let projectile = ecs.spawn((
            Transform::from_xyz(0.0, 0.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.15)
                .with_restitution(0.4)
                .with_collision_groups(CollisionGroups::projectile(CollisionLayer::ENVIRONMENT)),
        ));
        physics.sync_from_ecs(&mut ecs, &mut dirty);
        let _ = physics.step(dt);

        let env_filter = QueryFilterConfig::default().with_layers(CollisionLayer::ENVIRONMENT);

        let stop_outcome = physics.advance_swept_sphere(
            Vec3::new(0.0, 0.0, 0.0),
            0.15,
            Vec3::new(450.0, 0.0, 0.0),
            dt,
            &ContinuousSweepConfig::default(),
            &env_filter,
        );
        assert_eq!(stop_outcome.hit_count, 1);
        assert_eq!(stop_outcome.first_hit.expect("sphere hit").entity, wall);
        assert!(
            stop_outcome.final_position.x < 5.0,
            "swept sphere must stop before thin wall: {:?}",
            stop_outcome.final_position
        );
        assert_eq!(stop_outcome.final_velocity, Vec3::ZERO);

        let bounce_outcome = physics.advance_swept_sphere(
            Vec3::new(0.0, 0.0, 0.0),
            0.15,
            Vec3::new(450.0, 0.0, 0.0),
            dt,
            &ContinuousSweepConfig::default()
                .with_restitution(0.8)
                .with_max_bounces(2),
            &env_filter,
        );
        assert!(bounce_outcome.hit_count >= 1);
        assert_eq!(bounce_outcome.first_hit.expect("bounce hit").entity, wall);
        assert!(bounce_outcome.final_position.x < 5.0);
        assert!(bounce_outcome.final_velocity.x < -100.0);

        let cap_query = CapsuleCastQuery::new(Vec3::ZERO, Quat::IDENTITY, 0.4, 0.2, Vec3::X, 10.0)
            .with_filter(env_filter);
        let cap_hit = physics
            .capsule_cast_query(&cap_query)
            .expect("capsule cast hit");
        assert_eq!(cap_hit.entity, wall);
        assert_eq!(
            physics
                .queries()
                .cast_capsule_query(&cap_query)
                .expect("helper capsule cast")
                .entity,
            wall
        );

        let cap_motion = physics.advance_swept_capsule(
            Vec3::ZERO,
            Quat::IDENTITY,
            0.4,
            0.2,
            Vec3::new(420.0, 0.0, 0.0),
            dt,
            &ContinuousSweepConfig::default(),
            &env_filter,
        );
        assert_eq!(cap_motion.hit_count, 1);
        assert!(cap_motion.final_position.x < 5.0);

        let batch_a = vec![
            BatchCapsuleSweepQuery {
                query_id: 2,
                origin: Vec3::new(0.0, 1.0, 0.0),
                rotation: Quat::IDENTITY,
                half_height: 0.4,
                radius: 0.2,
                direction: Vec3::X,
                max_distance: 10.0,
                filter: env_filter,
            },
            BatchCapsuleSweepQuery {
                query_id: 1,
                origin: Vec3::new(0.0, -1.0, 0.0),
                rotation: Quat::IDENTITY,
                half_height: 0.4,
                radius: 0.2,
                direction: Vec3::X,
                max_distance: 10.0,
                filter: env_filter,
            },
        ];
        let mut batch_b = batch_a.clone();
        batch_b.reverse();
        let res_a = physics.sweep_capsule_batch(&batch_a);
        let res_b = physics.sweep_capsule_batch(&batch_b);
        assert_eq!(res_a.len(), 2);
        assert_eq!(res_a[0].query_id, 1);
        assert_eq!(res_a[1].query_id, 2);
        assert_eq!(res_a, res_b);

        let recommended = PhysicsWorld::recommended_ccd_substeps(450.0, dt, 0.1);
        assert!(recommended >= 4);
        physics
            .configure_projectile_ccd(projectile, true, recommended)
            .expect("configure projectile ccd");
        assert!(physics.max_ccd_substeps() >= recommended);

        physics
            .set_linear_velocity(projectile, Vec3::new(300.0, 0.0, 0.0))
            .expect("set projectile velocity");
        for _ in 0..5 {
            let _ = physics.step(dt);
        }
        let proj_pos = physics
            .body_transform(projectile)
            .expect("projectile transform")
            .translation;
        assert!(
            proj_pos.x < 5.05,
            "CCD-enabled dynamic projectile must not tunnel through thin wall: x={}",
            proj_pos.x
        );
    }

    #[test]
    fn deterministic_material_table_combine_rules_and_physics_response() {
        let mut table = PhysicsMaterialTable::with_defaults();
        assert_eq!(table.len(), 6);
        assert_eq!(
            table.ids(),
            vec![
                PhysicsMaterialId::DEFAULT,
                PhysicsMaterialId::ICE,
                PhysicsMaterialId::RUBBER,
                PhysicsMaterialId::METAL,
                PhysicsMaterialId::WOOD,
                PhysicsMaterialId::STONE,
            ]
        );

        assert_eq!(
            CombineRule::Average.resolve_rule(CombineRule::Min),
            CombineRule::Min
        );
        assert_eq!(
            CombineRule::Min.resolve_rule(CombineRule::Multiply),
            CombineRule::Multiply
        );
        assert_eq!(
            CombineRule::Multiply.resolve_rule(CombineRule::Max),
            CombineRule::Max
        );

        let (ice_stone_f, _) = table.resolve_pair(PhysicsMaterialId::ICE, PhysicsMaterialId::STONE);
        assert!((ice_stone_f - 0.03).abs() < 1.0e-5);

        let (rubber_stone_f, rubber_stone_r) =
            table.resolve_pair(PhysicsMaterialId::RUBBER, PhysicsMaterialId::STONE);
        assert!((rubber_stone_f - 1.1).abs() < 1.0e-5);
        assert!((rubber_stone_r - 0.85).abs() < 1.0e-5);

        let err = Collider::ball(0.5).with_material(&table, PhysicsMaterialId::new(999));
        assert!(matches!(err, Err(PhysicsError::MaterialNotFound(999))));

        let bouncy_id = PhysicsMaterialId::new(42);
        table.register(bouncy_id, PhysicsMaterial::rubber().with_restitution(0.9));

        let drop_peak_after_bounce = |mat_id: PhysicsMaterialId| -> f32 {
            let dt = 1.0 / 60.0;
            let mut ecs = World::new();
            let mut dirty = DirtySet::default();
            let mut physics = PhysicsWorld::new(PhysicsConfig::default());
            ecs.spawn((
                Transform::from_xyz(0.0, -0.5, 0.0),
                RigidBody::fixed(),
                Collider::cuboid(10.0, 0.5, 10.0)
                    .with_material(&table, PhysicsMaterialId::STONE)
                    .expect("stone floor"),
            ));
            let ball = ecs.spawn((
                Transform::from_xyz(0.0, 3.0, 0.0),
                RigidBody::dynamic(),
                Collider::ball(0.4)
                    .with_material(&table, mat_id)
                    .expect("ball material"),
            ));
            physics.sync_from_ecs(&mut ecs, &mut dirty);
            let mut hit_bottom = false;
            let mut rebound_peak = 0.0_f32;
            for _ in 0..120 {
                let _ = physics.step(dt);
                let y = physics.body_transform(ball).expect("ball tf").translation.y;
                if y < 0.55 {
                    hit_bottom = true;
                } else if hit_bottom {
                    rebound_peak = rebound_peak.max(y);
                }
            }
            rebound_peak
        };

        let rubber_peak = drop_peak_after_bounce(bouncy_id);
        let stone_peak = drop_peak_after_bounce(PhysicsMaterialId::STONE);
        assert!(
            rubber_peak > stone_peak + 0.5,
            "rubber ({rubber_peak:.3}) should bounce substantially higher than stone ({stone_peak:.3})"
        );
    }

    #[test]
    fn deterministic_joints_fixed_revolute_and_spring_with_validation() {
        let dt = 1.0 / 60.0;
        let mut ecs = World::new();
        let mut dirty = DirtySet::default();
        let mut physics = PhysicsWorld::new(PhysicsConfig::default());

        let anchor = ecs.spawn((
            Transform::from_xyz(0.0, 5.0, 0.0),
            RigidBody::fixed(),
            Collider::ball(0.2),
        ));
        let fixed_child = ecs.spawn((
            Transform::from_xyz(1.0, 5.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.25),
        ));
        let spring_bob = ecs.spawn((
            Transform::from_xyz(0.0, 2.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.25),
        ));
        let rotor_base = ecs.spawn((
            Transform::from_xyz(6.0, 5.0, 0.0),
            RigidBody::fixed(),
            Collider::ball(0.2),
        ));
        let rotor_arm = ecs.spawn((
            Transform::from_xyz(6.0, 5.0, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.8, 0.15, 0.15),
        ));
        physics.sync_from_ecs(&mut ecs, &mut dirty);

        let mut joints = JointConstraintSet::new();
        assert!(matches!(
            joints.add(anchor, anchor, JointConfig::fixed(Vec3::ZERO, Vec3::ZERO)),
            Err(PhysicsError::InvalidJoint(_))
        ));
        assert!(matches!(
            joints.add(
                anchor,
                fixed_child,
                JointConfig::revolute(Vec3::ZERO, Vec3::ZERO, Vec3::ZERO)
            ),
            Err(PhysicsError::InvalidJoint(_))
        ));
        assert!(matches!(
            joints.add(
                anchor,
                fixed_child,
                JointConfig::revolute_hinge(Vec3::Y, Vec3::ZERO, Vec3::ZERO, 1.0, -1.0)
            ),
            Err(PhysicsError::InvalidJoint(_))
        ));
        assert!(matches!(
            joints.add(
                anchor,
                spring_bob,
                JointConfig::spring(Vec3::ZERO, Vec3::ZERO, -0.5, 50.0, 5.0)
            ),
            Err(PhysicsError::InvalidJoint(_))
        ));

        let fixed_id = joints
            .add(
                anchor,
                fixed_child,
                JointConfig::fixed(Vec3::new(1.0, 0.0, 0.0), Vec3::ZERO),
            )
            .expect("add fixed joint");
        let spring_id = joints
            .add(
                anchor,
                spring_bob,
                JointConfig::spring(Vec3::ZERO, Vec3::ZERO, 1.5, 90.0, 8.0),
            )
            .expect("add spring joint");
        let motor_id = joints
            .add(
                rotor_base,
                rotor_arm,
                JointConfig::revolute_motor(Vec3::Y, Vec3::ZERO, Vec3::ZERO, 4.0, 12.0),
            )
            .expect("add revolute motor joint");
        assert_eq!(joints.len(), 3);
        assert!(joints.get(fixed_id).is_some());
        assert!(joints.get(spring_id).is_some());
        assert!(joints.get(motor_id).is_some());

        let initial_spring_y = physics
            .body_transform(spring_bob)
            .expect("spring initial")
            .translation
            .y;

        for _ in 0..60 {
            joints.solve(&mut physics, dt);
            let _ = physics.step(dt);
        }

        let fixed_pos = physics
            .body_transform(fixed_child)
            .expect("fixed child")
            .translation;
        assert!(
            fixed_pos.distance(Vec3::new(1.0, 5.0, 0.0)) < 0.35,
            "fixed joint should hold child near anchor: {fixed_pos:?}"
        );

        let spring_pos = physics
            .body_transform(spring_bob)
            .expect("spring bob")
            .translation;
        assert!(
            spring_pos.y > initial_spring_y + 0.5,
            "stretched spring should pull bob upward: initial={initial_spring_y:.3}, now={:.3}",
            spring_pos.y
        );

        let rotor_ang = physics
            .body_angular_velocity(rotor_arm)
            .expect("rotor angular velocity");
        assert!(
            rotor_ang.y > 0.5,
            "revolute motor should spin rotor around +Y: {rotor_ang:?}"
        );

        let removed_count = joints.remove_for_entity(anchor);
        assert_eq!(removed_count, 2);
        assert_eq!(joints.len(), 1);
        assert_eq!(
            JointLimits::new(-0.5, 0.5),
            JointLimits {
                min: -0.5,
                max: 0.5
            }
        );
    }

    #[test]
    fn multi_body_dual_run_determinism_stress_test() {
        let dt = 1.0 / 60.0;

        let run_simulation = |rewind_at_end: bool| -> ([u8; 32], [u8; 32], [u8; 32]) {
            let mut ecs = World::new();
            let mut dirty = DirtySet::default();
            let mut runtime = PhysicsTimeMachineRuntime::new(PhysicsConfig::default());

            ecs.spawn((
                Transform::from_xyz(0.0, -0.5, 0.0),
                RigidBody::fixed(),
                Collider::cuboid(30.0, 0.5, 30.0)
                    .with_material(runtime.materials(), PhysicsMaterialId::STONE)
                    .expect("floor mat")
                    .with_collision_groups(CollisionGroups::environment()),
            ));
            ecs.spawn((
                Transform::from_xyz(6.0, 2.0, 0.0),
                RigidBody::fixed(),
                Collider::cuboid(0.1, 3.0, 8.0)
                    .with_collision_groups(CollisionGroups::environment()),
            ));
            ecs.spawn((
                Transform::from_xyz(0.0, 1.5, 0.0),
                RigidBody::fixed(),
                Collider::cuboid(4.0, 2.0, 4.0)
                    .with_sensor(true)
                    .with_collision_groups(CollisionGroups::sensor(CollisionLayer::DYNAMIC_PROP)),
            ));

            let material_cycle = [
                PhysicsMaterialId::ICE,
                PhysicsMaterialId::RUBBER,
                PhysicsMaterialId::METAL,
                PhysicsMaterialId::WOOD,
                PhysicsMaterialId::STONE,
            ];
            let mut dynamic_bodies = Vec::with_capacity(24);
            for i in 0..24_usize {
                let row = (i / 6) as f32;
                let col = (i % 6) as f32;
                let mat_id = material_cycle[i % material_cycle.len()];
                let collider = if i % 2 == 0 {
                    Collider::ball(0.32)
                } else {
                    Collider::cuboid(0.28, 0.28, 0.28)
                }
                .with_material(runtime.materials(), mat_id)
                .expect("body mat")
                .with_collision_groups(CollisionGroups::dynamic_prop());

                let entity = ecs.spawn((
                    Transform::from_xyz(-2.5 + col * 0.9, 1.2 + row * 1.1, (col - 2.5) * 0.6),
                    RigidBody::dynamic(),
                    collider,
                ));
                dynamic_bodies.push(entity);
            }

            let projectile = ecs.spawn((
                Transform::from_xyz(-4.0, 1.5, 0.0),
                RigidBody::dynamic(),
                Collider::ball(0.15).with_collision_groups(CollisionGroups::projectile(
                    CollisionLayer::ENVIRONMENT | CollisionLayer::DYNAMIC_PROP,
                )),
            ));
            let hero = ecs.spawn((
                Transform::from_xyz(-6.0, 1.0, 0.0),
                RigidBody::kinematic_position(),
                Collider::capsule_y(0.5, 0.35).with_collision_groups(CollisionGroups::player()),
            ));

            runtime.sync_from_ecs(&mut ecs, &mut dirty);
            for pair in 0..6_usize {
                let a = dynamic_bodies[pair * 2];
                let b = dynamic_bodies[pair * 2 + 1];
                let cfg = match pair % 3 {
                    0 => JointConfig::spring(Vec3::ZERO, Vec3::ZERO, 0.9, 45.0, 4.0),
                    1 => JointConfig::fixed(Vec3::new(0.45, 0.0, 0.0), Vec3::new(-0.45, 0.0, 0.0)),
                    _ => JointConfig::revolute_motor(Vec3::Y, Vec3::ZERO, Vec3::ZERO, 2.5, 6.0),
                };
                runtime.joints_mut().add(a, b, cfg).expect("add joint");
            }
            runtime
                .world_mut()
                .configure_projectile_ccd(projectile, true, 6)
                .expect("projectile ccd");
            runtime
                .world_mut()
                .set_linear_velocity(projectile, Vec3::new(90.0, 0.5, 0.0))
                .expect("projectile vel");

            let motor_cfg = CharacterMotorConfig::action_third_person();
            let step_tick = |rt: &mut PhysicsTimeMachineRuntime, tick: u64| {
                let inp = CharacterMotorInput {
                    move_direction: Vec3::new(1.0, 0.0, if tick % 20 < 10 { 0.3 } else { -0.3 }),
                    jump_pressed: tick == 30 || tick == 90,
                    jump_held: (30..42).contains(&tick) || (90..102).contains(&tick),
                };
                let _ = rt
                    .step_character_motor(hero, &motor_cfg, inp, dt)
                    .expect("hero motor");
                let _ = rt.step(dt);
            };

            for tick in 0..50 {
                step_tick(&mut runtime, tick);
            }
            let hash_50 = PieParticipant::state_hash(&runtime);
            let kf_50 = capture_keyframe_from_participants(50, &mut [&mut runtime])
                .expect("capture keyframe 50");

            for tick in 50..100 {
                step_tick(&mut runtime, tick);
            }
            let hash_100 = PieParticipant::state_hash(&runtime);

            for tick in 100..150 {
                step_tick(&mut runtime, tick);
            }
            let mut hash_150 = PieParticipant::state_hash(&runtime);

            if rewind_at_end {
                restore_keyframe_to_participants(&kf_50, &mut [&mut runtime])
                    .expect("rewind stress sim to tick 50");
                assert_eq!(PieParticipant::state_hash(&runtime), hash_50);
                for tick in 50..150 {
                    step_tick(&mut runtime, tick);
                }
                hash_150 = PieParticipant::state_hash(&runtime);
            }

            (hash_50, hash_100, hash_150)
        };

        let (a50, a100, a150) = run_simulation(false);
        let (b50, b100, b150) = run_simulation(true);
        assert_eq!(a50, b50, "tick 50 state hash must match across dual runs");
        assert_eq!(
            a100, b100,
            "tick 100 state hash must match across dual runs"
        );
        assert_eq!(
            a150, b150,
            "tick 150 state hash must match bit-for-bit after rewind and replay"
        );
    }
}
