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
