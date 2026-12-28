use glam::{Quat, Vec3};
use unbound_engine_core::{DirtySet, Transform, World};
use unbound_engine_physics::{
    BreakableConfig, Collider, JointBreakReason, JointConfig, JointConstraintSet, JointKind,
    JointLimits, JointMotor, PhysicsConfig, PhysicsError, PhysicsTimeMachineRuntime, PhysicsWorld,
    RigidBody, det_acos, det_extract_twist_angle, det_quat_from_axis_angle,
};

#[test]
fn prismatic_validation_limits_and_linear_motors() {
    let dt = 1.0 / 60.0;
    let mut ecs = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig {
        gravity: Vec3::ZERO,
        ..PhysicsConfig::default()
    });

    let rail_a = ecs.spawn((
        Transform::from_xyz(0.0, 2.0, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.2, 0.2, 0.2),
    ));
    let slider_limited = ecs.spawn((
        Transform::from_xyz(2.5, 2.4, 0.3),
        RigidBody::dynamic().with_linear_velocity(Vec3::new(3.0, 1.5, -1.0)),
        Collider::cuboid(0.25, 0.25, 0.25),
    ));

    let rail_b = ecs.spawn((
        Transform::from_xyz(0.0, 6.0, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.2, 0.2, 0.2),
    ));
    let slider_vel_motor = ecs.spawn((
        Transform::from_xyz(0.0, 6.0, 0.0),
        RigidBody::dynamic(),
        Collider::cuboid(0.25, 0.25, 0.25),
    ));

    let rail_c = ecs.spawn((
        Transform::from_xyz(0.0, 10.0, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(0.2, 0.2, 0.2),
    ));
    let slider_pos_motor = ecs.spawn((
        Transform::from_xyz(0.0, 10.0, 0.0),
        RigidBody::dynamic(),
        Collider::cuboid(0.25, 0.25, 0.25),
    ));

    physics.sync_from_ecs(&mut ecs, &mut dirty);

    let mut joints = JointConstraintSet::new();
    assert!(matches!(
        joints.add(
            rail_a,
            slider_limited,
            JointConfig::prismatic(Vec3::ZERO, Vec3::ZERO, Vec3::ZERO)
        ),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        joints.add(
            rail_a,
            slider_limited,
            JointConfig::prismatic_limited(Vec3::X, Vec3::ZERO, Vec3::ZERO, 2.0, -1.0)
        ),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        joints.add(
            rail_a,
            slider_limited,
            JointConfig::Prismatic {
                axis: Vec3::X,
                local_anchor1: Vec3::ZERO,
                local_anchor2: Vec3::ZERO,
                local_rotation1: Quat::IDENTITY,
                local_rotation2: Quat::IDENTITY,
                limits: None,
                motor: Some(JointMotor::velocity(1.0, -5.0)),
                stiffness: 200.0,
                damping: 20.0,
            }
        ),
        Err(PhysicsError::InvalidJoint(_))
    ));

    let lim_cfg = JointConfig::prismatic_limited(Vec3::X, Vec3::ZERO, Vec3::ZERO, -1.0, 1.0);
    assert_eq!(lim_cfg.kind(), JointKind::Prismatic);
    let lim_id = joints
        .add(rail_a, slider_limited, lim_cfg)
        .expect("add limited prismatic joint");

    let vel_id = joints
        .add(
            rail_b,
            slider_vel_motor,
            JointConfig::prismatic_motor(Vec3::X, Vec3::ZERO, Vec3::ZERO, 4.0, 18.0),
        )
        .expect("add velocity motor prismatic joint");

    let pos_id = joints
        .add(
            rail_c,
            slider_pos_motor,
            JointConfig::prismatic_position_motor(
                Vec3::X,
                Vec3::ZERO,
                Vec3::ZERO,
                1.5,
                120.0,
                16.0,
            ),
        )
        .expect("add position motor prismatic joint");

    assert_eq!(
        joints.get(lim_id).expect("limited joint").kind(),
        JointKind::Prismatic
    );
    assert_eq!(
        joints.get(vel_id).expect("vel joint").kind(),
        JointKind::Prismatic
    );
    assert_eq!(
        joints.get(pos_id).expect("pos joint").kind(),
        JointKind::Prismatic
    );

    for _ in 0..120 {
        let broken = joints.solve(&mut physics, dt);
        assert!(broken.is_empty());
        let _ = physics.step(dt);
    }

    let lim_pos = physics
        .body_transform(slider_limited)
        .expect("limited slider transform")
        .translation;
    assert!(
        lim_pos.x <= 1.2 && lim_pos.x >= -1.2,
        "prismatic limits must clamp axial displacement near [-1, 1], got x={}",
        lim_pos.x
    );
    assert!(
        (lim_pos.y - 2.0).abs() < 0.1 && lim_pos.z.abs() < 0.1,
        "prismatic joint must lock perpendicular axes, got {lim_pos:?}"
    );

    let vel_pos = physics
        .body_transform(slider_vel_motor)
        .expect("vel motor transform")
        .translation;
    let vel_lin = physics
        .body_linear_velocity(slider_vel_motor)
        .expect("vel motor linear velocity");
    assert!(
        vel_pos.x > 2.0 && vel_lin.x > 1.5,
        "prismatic velocity motor must drive body along +X, pos={vel_pos:?}, vel={vel_lin:?}"
    );

    let pos_pos = physics
        .body_transform(slider_pos_motor)
        .expect("pos motor transform")
        .translation;
    assert!(
        (pos_pos.x - 1.5).abs() < 0.15,
        "prismatic position motor must converge near x=1.5, got {pos_pos:?}"
    );

    let telemetry = joints
        .last_reaction(lim_id)
        .expect("reaction telemetry recorded");
    assert!(telemetry.force_magnitude.is_finite() && telemetry.torque_magnitude.is_finite());
}

#[test]
fn spherical_validation_swing_cone_and_twist_limits() {
    let dt = 1.0 / 60.0;
    let mut ecs = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig {
        gravity: Vec3::ZERO,
        ..PhysicsConfig::default()
    });

    let socket_a = ecs.spawn((
        Transform::from_xyz(0.0, 2.0, 0.0),
        RigidBody::fixed(),
        Collider::ball(0.2),
    ));
    let swung_child = ecs.spawn((
        Transform {
            translation: Vec3::new(0.0, 2.0, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::Z, 1.35),
            scale: Vec3::ONE,
        },
        RigidBody::dynamic(),
        Collider::cuboid(0.2, 0.5, 0.2),
    ));

    let socket_b = ecs.spawn((
        Transform::from_xyz(4.0, 2.0, 0.0),
        RigidBody::fixed(),
        Collider::ball(0.2),
    ));
    let twisted_child = ecs.spawn((
        Transform {
            translation: Vec3::new(4.0, 2.0, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::Y, 1.4),
            scale: Vec3::ONE,
        },
        RigidBody::dynamic(),
        Collider::cuboid(0.3, 0.3, 0.3),
    ));

    physics.sync_from_ecs(&mut ecs, &mut dirty);

    let mut joints = JointConstraintSet::new();
    assert!(matches!(
        joints.add(
            socket_a,
            swung_child,
            JointConfig::spherical_cone(Vec3::ZERO, Vec3::ZERO, Vec3::ZERO, 0.5)
        ),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        joints.add(
            socket_a,
            swung_child,
            JointConfig::spherical_cone(Vec3::Y, Vec3::ZERO, Vec3::ZERO, -0.1)
        ),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        joints.add(
            socket_a,
            swung_child,
            JointConfig::spherical_cone(Vec3::Y, Vec3::ZERO, Vec3::ZERO, 4.0)
        ),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        joints.add(
            socket_b,
            twisted_child,
            JointConfig::spherical_cone_twist(Vec3::Y, Vec3::ZERO, Vec3::ZERO, 0.6, 0.5, -0.5)
        ),
        Err(PhysicsError::InvalidJoint(_))
    ));

    let cone_limit = 0.45_f32;
    let cone_cfg =
        JointConfig::spherical_cone(Vec3::Y, Vec3::new(0.0, 1.0, 0.0), Vec3::ZERO, cone_limit);
    assert_eq!(cone_cfg.kind(), JointKind::Spherical);
    let _cone_id = joints
        .add(socket_a, swung_child, cone_cfg)
        .expect("add spherical cone joint");

    let twist_max = 0.4_f32;
    let _twist_id = joints
        .add(
            socket_b,
            twisted_child,
            JointConfig::spherical_cone_twist(
                Vec3::Y,
                Vec3::new(0.0, 1.0, 0.0),
                Vec3::ZERO,
                0.8,
                -twist_max,
                twist_max,
            ),
        )
        .expect("add spherical cone+twist joint");

    for _ in 0..120 {
        let broken = joints.solve(&mut physics, dt);
        assert!(broken.is_empty());
        let _ = physics.step(dt);
    }

    let swung_tf = physics
        .body_transform(swung_child)
        .expect("swung child transform");
    let swung_axis = swung_tf.rotation * Vec3::Y;
    let final_swing = det_acos(swung_axis.dot(Vec3::Y).clamp(-1.0, 1.0));
    assert!(
        final_swing < 0.75,
        "spherical swing cone should pull 1.35 rad swing toward cone limit {cone_limit}, got {final_swing}"
    );
    assert!(
        swung_tf.translation.distance(Vec3::new(0.0, 3.0, 0.0)) < 0.1,
        "spherical anchor must remain joined, got {:?}",
        swung_tf.translation
    );

    let twisted_tf = physics
        .body_transform(twisted_child)
        .expect("twisted child transform");
    let final_twist = det_extract_twist_angle(twisted_tf.rotation, Vec3::Y);
    assert!(
        final_twist.abs() < 0.75,
        "spherical twist limit should pull 1.4 rad twist toward {twist_max}, got {final_twist}"
    );
}

#[test]
fn breakable_joints_emit_deterministic_events_ordered_by_joint_id() {
    let dt = 1.0 / 60.0;
    let mut ecs = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig {
        gravity: Vec3::ZERO,
        ..PhysicsConfig::default()
    });

    let anchor_a = ecs.spawn((
        Transform::from_xyz(0.0, 0.0, 0.0),
        RigidBody::fixed(),
        Collider::ball(0.2),
    ));
    let body_force_break = ecs.spawn((
        Transform::from_xyz(3.0, 0.0, 0.0),
        RigidBody::dynamic(),
        Collider::ball(0.25),
    ));

    let anchor_b = ecs.spawn((
        Transform::from_xyz(0.0, 5.0, 0.0),
        RigidBody::fixed(),
        Collider::ball(0.2),
    ));
    let body_torque_break = ecs.spawn((
        Transform {
            translation: Vec3::new(0.0, 5.0, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::Y, 1.2),
            scale: Vec3::ONE,
        },
        RigidBody::dynamic(),
        Collider::cuboid(0.3, 0.3, 0.3),
    ));

    let anchor_c = ecs.spawn((
        Transform::from_xyz(0.0, 10.0, 0.0),
        RigidBody::fixed(),
        Collider::ball(0.2),
    ));
    let body_intact = ecs.spawn((
        Transform::from_xyz(0.05, 10.0, 0.0),
        RigidBody::dynamic(),
        Collider::ball(0.25),
    ));

    physics.sync_from_ecs(&mut ecs, &mut dirty);

    let mut joints = JointConstraintSet::new();
    assert!(matches!(
        BreakableConfig::new(None, None).validate(),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        BreakableConfig::force_only(0.0).validate(),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        BreakableConfig::torque_only(-1.0).validate(),
        Err(PhysicsError::InvalidJoint(_))
    ));
    assert!(matches!(
        BreakableConfig::force_only(f32::NAN).validate(),
        Err(PhysicsError::InvalidJoint(_))
    ));

    let id_force = joints
        .add_breakable(
            anchor_a,
            body_force_break,
            JointConfig::fixed(Vec3::ZERO, Vec3::ZERO),
            BreakableConfig::force_only(5.0),
        )
        .expect("add force-breakable fixed joint");

    let id_intact = joints
        .add_breakable(
            anchor_c,
            body_intact,
            JointConfig::spherical(Vec3::ZERO, Vec3::ZERO),
            BreakableConfig::force_only(1.0e6),
        )
        .expect("add intact spherical joint");

    let id_torque = joints
        .add_breakable(
            anchor_b,
            body_torque_break,
            JointConfig::Fixed {
                local_anchor1: Vec3::ZERO,
                local_anchor2: Vec3::ZERO,
                local_rotation1: Quat::IDENTITY,
                local_rotation2: Quat::IDENTITY,
                stiffness: 250.0,
                damping: 25.0,
            },
            BreakableConfig::torque_only(0.5),
        )
        .expect("add torque-breakable fixed joint");

    assert!(id_force < id_intact && id_intact < id_torque);

    let broken = joints.solve(&mut physics, dt);
    assert_eq!(broken.len(), 2);
    assert_eq!(broken[0].joint_id, id_force);
    assert_eq!(broken[0].kind, JointKind::Fixed);
    assert_eq!(broken[0].entity_a(), Some(anchor_a));
    assert_eq!(broken[0].entity_b(), Some(body_force_break));
    assert_eq!(broken[0].reason, JointBreakReason::ForceExceeded);
    assert!(broken[0].force_magnitude > 5.0);

    assert_eq!(broken[1].joint_id, id_torque);
    assert_eq!(broken[1].kind, JointKind::Fixed);
    assert_eq!(broken[1].entity_a(), Some(anchor_b));
    assert_eq!(broken[1].entity_b(), Some(body_torque_break));
    assert_eq!(broken[1].reason, JointBreakReason::TorqueExceeded);
    assert!(broken[1].torque_magnitude > 0.5);

    assert_eq!(joints.broken_events(), broken.as_slice());
    assert!(joints.get(id_force).is_none());
    assert!(joints.get(id_torque).is_none());
    assert!(joints.get(id_intact).is_some());
    assert_eq!(joints.len(), 1);

    let drained = joints.drain_broken_events();
    assert_eq!(drained, broken);
    assert!(joints.broken_events().is_empty());

    joints
        .set_breakable(id_intact, None)
        .expect("clear breakable on intact joint");
    assert!(joints.get(id_intact).expect("intact").breakable.is_none());
    assert!(matches!(
        joints.set_breakable(id_force, None),
        Err(PhysicsError::InvalidJoint(_))
    ));
}

#[test]
fn extended_joints_snapshot_roundtrip_and_deterministic_hash() {
    let dt = 1.0 / 60.0;

    let run_scenario = |restore_midway: bool| -> ([u8; 32], [u8; 32], Vec<JointKind>, usize) {
        let mut ecs = World::new();
        let mut dirty = DirtySet::new();
        let mut runtime = PhysicsTimeMachineRuntime::new(PhysicsConfig {
            gravity: Vec3::new(0.0, -9.81, 0.0),
            ..PhysicsConfig::default()
        });

        let a0 = ecs.spawn((
            Transform::from_xyz(0.0, 5.0, 0.0),
            RigidBody::fixed(),
            Collider::ball(0.2),
        ));
        let b_prism = ecs.spawn((
            Transform::from_xyz(0.5, 5.0, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.25, 0.25, 0.25),
        ));
        let b_sph = ecs.spawn((
            Transform {
                translation: Vec3::new(0.0, 4.0, 0.0),
                rotation: det_quat_from_axis_angle(Vec3::Z, 0.7),
                scale: Vec3::ONE,
            },
            RigidBody::dynamic(),
            Collider::cuboid(0.2, 0.4, 0.2),
        ));
        let b_break = ecs.spawn((
            Transform::from_xyz(2.5, 5.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.3),
        ));

        runtime.sync_from_ecs(&mut ecs, &mut dirty);

        let _ = runtime
            .joints_mut()
            .add(
                a0,
                b_prism,
                JointConfig::Prismatic {
                    axis: Vec3::X,
                    local_anchor1: Vec3::ZERO,
                    local_anchor2: Vec3::ZERO,
                    local_rotation1: Quat::IDENTITY,
                    local_rotation2: Quat::IDENTITY,
                    limits: Some(JointLimits::new(-1.0, 2.0)),
                    motor: Some(JointMotor::position(1.2, 80.0, 12.0).with_max_force(200.0)),
                    stiffness: 240.0,
                    damping: 22.0,
                },
            )
            .expect("add prismatic");
        let _ = runtime
            .joints_mut()
            .add(
                a0,
                b_sph,
                JointConfig::spherical_cone_twist(
                    Vec3::Y,
                    Vec3::new(0.0, -1.0, 0.0),
                    Vec3::ZERO,
                    0.5,
                    -0.4,
                    0.4,
                ),
            )
            .expect("add spherical");
        let _ = runtime
            .joints_mut()
            .add_breakable(
                a0,
                b_break,
                JointConfig::spring(Vec3::ZERO, Vec3::ZERO, 0.5, 120.0, 5.0),
                BreakableConfig::force_and_torque(10.0, 100.0),
            )
            .expect("add breakable spring");

        let mut total_broken = 0usize;
        let mut broken_kinds = Vec::new();
        for tick in 0..60 {
            let _ = runtime.step(dt);
            for ev in runtime.joints().broken_events() {
                total_broken += 1;
                broken_kinds.push(ev.kind);
            }
            if restore_midway && tick == 29 {
                let snap = runtime
                    .to_snapshot_bytes()
                    .expect("runtime snapshot serialize");
                let joints_snap = runtime
                    .joints()
                    .to_snapshot_bytes()
                    .expect("joints snapshot serialize");
                let restored_joints = JointConstraintSet::from_snapshot_bytes(&joints_snap)
                    .expect("joints snapshot deserialize");
                assert_eq!(&restored_joints, runtime.joints());
                runtime
                    .restore_from_snapshot_bytes(&snap)
                    .expect("runtime snapshot restore");
            }
        }

        let runtime_hash = runtime.compute_state_hash().expect("runtime state hash");
        let joints_hash = runtime.joints().state_hash().expect("joints state hash");
        (runtime_hash, joints_hash, broken_kinds, total_broken)
    };

    let (rt_a, j_a, kinds_a, broken_a) = run_scenario(false);
    let (rt_b, j_b, kinds_b, broken_b) = run_scenario(false);
    let (rt_c, j_c, kinds_c, broken_c) = run_scenario(true);

    assert_eq!(
        rt_a, rt_b,
        "two identical runs must produce bit-exact runtime hash"
    );
    assert_eq!(
        j_a, j_b,
        "two identical runs must produce bit-exact joints hash"
    );
    assert_eq!(rt_a, rt_c, "mid-run snapshot restore must stay bit-exact");
    assert_eq!(
        j_a, j_c,
        "mid-run joints snapshot restore must stay bit-exact"
    );
    assert_eq!(broken_a, 1);
    assert_eq!(broken_a, broken_b);
    assert_eq!(broken_a, broken_c);
    assert_eq!(kinds_a, vec![JointKind::Spring]);
    assert_eq!(kinds_a, kinds_b);
    assert_eq!(kinds_a, kinds_c);
}
