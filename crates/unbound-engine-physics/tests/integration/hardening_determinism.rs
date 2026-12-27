use glam::{Quat, Vec3};
use unbound_engine_core::{DirtySet, Entity, Transform, World};
use unbound_engine_physics::{
    BatchCapsuleSweepQuery, BatchRaycastQuery, BatchShapecastQuery, BatchSphereSweepQuery,
    Collider, ColliderShape, ExternalForce, MAX_PHYSICS_SNAPSHOT_BYTES, PhysicsConfig,
    PhysicsError, PhysicsWorld, QueryFilterConfig, RigidBody, StepEvents, det_quat_from_axis_angle,
};

fn build_replay_scene() -> (World, DirtySet, PhysicsWorld, Vec<Entity>) {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    world.spawn((
        Transform::from_xyz(0.0, -0.5, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(25.0, 0.5, 25.0).with_friction(0.6),
    ));
    world.spawn((
        Transform::from_xyz(0.0, 1.0, 0.0),
        RigidBody::fixed(),
        Collider::cuboid(3.0, 1.2, 3.0).with_sensor(true),
    ));

    let e1 = world.spawn((
        Transform {
            translation: Vec3::new(-0.8, 2.5, 0.0),
            rotation: det_quat_from_axis_angle(Vec3::new(0.2, 1.0, 0.3), 0.35),
            scale: Vec3::ONE,
        },
        RigidBody::dynamic().with_linear_velocity(Vec3::new(1.2, 0.0, 0.15)),
        Collider::cuboid(0.45, 0.45, 0.45).with_restitution(0.25),
    ));
    let e2 = world.spawn((
        Transform::from_xyz(0.7, 3.2, 0.05),
        RigidBody::dynamic().with_linear_velocity(Vec3::new(-1.1, 0.0, -0.1)),
        Collider::ball(0.45).with_restitution(0.35),
    ));
    let e3 = world.spawn((
        Transform::from_xyz(0.0, 4.4, -0.2),
        RigidBody::dynamic().with_linear_damping(0.04),
        Collider::capsule_y(0.35, 0.25).with_friction(0.7),
    ));

    physics.sync_from_ecs(&mut world, &mut dirty);
    (world, dirty, physics, vec![e1, e2, e3])
}

fn capture_pose_bits(physics: &PhysicsWorld, entities: &[Entity]) -> Vec<([u32; 3], [u32; 4])> {
    entities
        .iter()
        .map(|&entity| {
            let t = physics
                .body_transform(entity)
                .expect("tracked body must exist");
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
        .collect()
}

#[test]
fn multi_round_step_and_snapshot_rollback_replay_is_bit_exact() {
    let dt = 1.0 / 60.0;
    let (_world_a, _dirty_a, mut phys_a, entities_a) = build_replay_scene();
    let (_world_b, _dirty_b, mut phys_b, entities_b) = build_replay_scene();

    let mut events_a = Vec::with_capacity(180);
    let mut snap_60 = Vec::new();
    let mut snap_120 = Vec::new();

    for tick in 0..180 {
        if tick == 60 {
            phys_a
                .to_snapshot_bytes_into(&mut snap_60)
                .expect("tick 60 snapshot");
        }
        if tick == 120 {
            phys_a
                .to_snapshot_bytes_into(&mut snap_120)
                .expect("tick 120 snapshot");
        }
        let mut step_events = StepEvents::default();
        phys_a.step_into(dt, &mut step_events);
        events_a.push(step_events);
    }

    let mut events_b = Vec::with_capacity(180);
    for _ in 0..180 {
        let mut step_events = StepEvents::default();
        phys_b.step_into(dt, &mut step_events);
        events_b.push(step_events);
    }

    assert_eq!(
        events_a, events_b,
        "independent runs must emit identical event sequences"
    );
    assert_eq!(
        phys_a.state_hash().expect("hash a"),
        phys_b.state_hash().expect("hash b"),
        "independent runs must produce identical state hashes"
    );
    assert_eq!(
        capture_pose_bits(&phys_a, &entities_a),
        capture_pose_bits(&phys_b, &entities_b),
        "independent runs must produce bit-identical body poses"
    );

    let mut replay_from_60 =
        PhysicsWorld::from_snapshot_bytes(&snap_60).expect("restore tick 60 snapshot");
    let mut reusable_events = StepEvents::with_capacity(16, 16, 16);
    for expected in &events_a[60..] {
        replay_from_60.step_into(dt, &mut reusable_events);
        assert_eq!(
            &reusable_events, expected,
            "replay from tick 60 must match original per-tick events"
        );
    }
    assert_eq!(
        replay_from_60.state_hash().expect("hash replay 60"),
        phys_a.state_hash().expect("hash a")
    );
    assert_eq!(
        capture_pose_bits(&replay_from_60, &entities_a),
        capture_pose_bits(&phys_a, &entities_a)
    );

    replay_from_60
        .restore_from_snapshot_bytes(&snap_120)
        .expect("in-place restore tick 120 snapshot");
    for expected in &events_a[120..] {
        replay_from_60.step_into(dt, &mut reusable_events);
        assert_eq!(
            &reusable_events, expected,
            "in-place rollback replay from tick 120 must match original per-tick events"
        );
    }
    assert_eq!(
        replay_from_60.state_hash().expect("hash replay 120"),
        phys_a.state_hash().expect("hash a")
    );
    let mut final_a = Vec::new();
    let mut final_r = Vec::new();
    phys_a
        .to_snapshot_bytes_into(&mut final_a)
        .expect("final snapshot a");
    replay_from_60
        .to_snapshot_bytes_into(&mut final_r)
        .expect("final snapshot replay");
    assert_eq!(final_a, final_r);
}

#[test]
fn empty_world_extreme_inputs_and_overlapping_colliders_are_safe_and_deterministic() {
    let mut empty_world = World::new();
    let mut empty_dirty = DirtySet::new();
    let mut empty_phys = PhysicsWorld::new(PhysicsConfig {
        gravity: Vec3::new(f32::NAN, f32::NEG_INFINITY, f32::INFINITY),
        fixed_dt: f32::NAN,
        max_ccd_substeps: 0,
        num_solver_iterations: 0,
    });
    empty_phys.sync_from_ecs(&mut empty_world, &mut empty_dirty);
    let mut events = StepEvents::default();
    for bad_dt in [0.0_f32, -1.0, f32::NAN, f32::INFINITY, 1.0 / 60.0] {
        empty_phys.step_into(bad_dt, &mut events);
        assert!(events.is_empty());
    }
    empty_phys.sync_to_ecs(&mut empty_world, &mut empty_dirty);

    let filter = QueryFilterConfig::default();
    assert!(
        empty_phys
            .raycast(Vec3::ZERO, Vec3::X, 10.0, true, &filter)
            .is_none()
    );
    assert!(
        empty_phys
            .nearest_in_sphere(Vec3::ZERO, 5.0, &filter)
            .is_none()
    );
    let mut empty_snap = Vec::new();
    empty_phys
        .to_snapshot_bytes_into(&mut empty_snap)
        .expect("empty world snapshot");
    let restored_empty =
        PhysicsWorld::from_snapshot_bytes(&empty_snap).expect("restore empty world");
    assert_eq!(
        empty_phys.state_hash().expect("empty hash"),
        restored_empty.state_hash().expect("restored empty hash")
    );

    let run_fault_injection_scene = || {
        let mut world = World::new();
        let mut dirty = DirtySet::new();
        let mut physics = PhysicsWorld::new(PhysicsConfig::default());

        world.spawn((
            Transform::from_xyz(0.0, -1.0, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(20.0, 0.5, 20.0),
        ));

        let nan_body = world.spawn((
            Transform {
                translation: Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
                rotation: Quat::from_xyzw(f32::NAN, 0.0, 0.0, 0.0),
                scale: Vec3::ONE,
            },
            RigidBody::dynamic()
                .with_additional_mass(f32::NAN)
                .with_linear_velocity(Vec3::new(f32::INFINITY, f32::NAN, 0.0))
                .with_angular_velocity(Vec3::splat(f32::NEG_INFINITY))
                .with_linear_damping(-5.0)
                .with_gravity_scale(f32::INFINITY),
            Collider::ball(0.5)
                .with_density(0.0)
                .with_friction(f32::NAN)
                .with_restitution(f32::INFINITY),
            ExternalForce {
                force: Vec3::splat(f32::NAN),
                torque: Vec3::splat(f32::INFINITY),
                impulse: Vec3::new(f32::NEG_INFINITY, 0.0, 0.0),
                angular_impulse: Vec3::splat(f32::NAN),
            },
        ));

        let zero_mass_body = world.spawn((
            Transform::from_xyz(0.0, 0.5, 0.0),
            RigidBody::dynamic().with_additional_mass(0.0),
            Collider::ball(0.5).with_density(0.0),
        ));

        let invalid_shape_entity = world.spawn((
            Transform::from_xyz(2.0, 1.0, 0.0),
            RigidBody::dynamic(),
            Collider::ball(-1.0),
        ));

        let overlap_a = world.spawn((
            Transform::from_xyz(0.0, 0.5, 0.0),
            RigidBody::dynamic(),
            Collider::cuboid(0.5, 0.5, 0.5),
        ));
        let overlap_b = world.spawn((
            Transform::from_xyz(0.0, 0.5, 0.0),
            RigidBody::dynamic(),
            Collider::ball(0.5),
        ));
        let overlap_c = world.spawn((
            Transform::from_xyz(0.0, 0.5, 0.0),
            RigidBody::fixed(),
            Collider::cuboid(0.5, 0.5, 0.5),
        ));

        physics.sync_from_ecs(&mut world, &mut dirty);
        let mut all_events = Vec::with_capacity(60);
        for tick in 0..60 {
            let dt = if tick % 15 == 0 { f32::NAN } else { 1.0 / 60.0 };
            let mut step_events = StepEvents::default();
            physics.step_into(dt, &mut step_events);
            all_events.push(step_events);
        }
        physics.sync_to_ecs(&mut world, &mut dirty);

        for entity in [
            nan_body,
            zero_mass_body,
            invalid_shape_entity,
            overlap_a,
            overlap_b,
            overlap_c,
        ] {
            if let Some(t) = physics.body_transform(entity) {
                assert!(
                    t.translation.is_finite(),
                    "body translation must remain finite"
                );
                assert!(t.rotation.is_finite(), "body rotation must remain finite");
            }
            if let Some(v) = physics.body_linear_velocity(entity) {
                assert!(v.is_finite(), "linear velocity must remain finite");
            }
        }

        // Extreme / degenerate query inputs must never panic
        let filter = QueryFilterConfig::default();
        assert!(
            physics
                .raycast(Vec3::NAN, Vec3::X, 10.0, true, &filter)
                .is_none()
        );
        assert!(
            physics
                .raycast(Vec3::ZERO, Vec3::ZERO, 10.0, true, &filter)
                .is_none()
        );
        assert!(
            physics
                .raycast(Vec3::ZERO, Vec3::X, f32::INFINITY, true, &filter)
                .is_none()
        );
        assert!(
            physics
                .sweep_sphere(Vec3::splat(1.0e38), 0.5, Vec3::X, 1.0e38, &filter)
                .is_none()
        );
        assert!(
            physics
                .sweep_sphere_all(Vec3::splat(1.0e38), 0.5, Vec3::X, 1.0e38, &filter)
                .is_empty()
        );
        assert!(
            physics
                .probe_ground(Vec3::splat(1.0e38), 0.3, 1.0e38, Vec3::Y, 0.8, &filter)
                .is_none()
        );
        assert!(
            physics
                .overlap_aabb(Vec3::splat(2.0), Vec3::splat(1.0), &filter)
                .is_empty()
        );
        assert!(physics.overlap_sphere(Vec3::NAN, 1.0, &filter).is_empty());

        let ray_batch = physics.raycast_batch(&[
            BatchRaycastQuery::new(2, Vec3::NAN, Vec3::X, 5.0),
            BatchRaycastQuery::new(1, Vec3::new(0.0, 4.0, 0.0), Vec3::NEG_Y, 10.0),
        ]);
        let sphere_batch = physics.sweep_sphere_batch(&[
            BatchSphereSweepQuery::new(2, Vec3::splat(1.0e38), 0.5, Vec3::X, 1.0e38),
            BatchSphereSweepQuery::new(1, Vec3::new(0.0, 4.0, 0.0), 0.3, Vec3::NEG_Y, 10.0),
        ]);
        let shape_batch = physics.shapecast_batch(&[BatchShapecastQuery::new(
            1,
            ColliderShape::Ball { radius: f32::NAN },
            Vec3::ZERO,
            Quat::IDENTITY,
            Vec3::NEG_Y,
            5.0,
        )]);
        let cap_batch = physics.sweep_capsule_batch(&[BatchCapsuleSweepQuery::new(
            1,
            Vec3::new(0.0, 4.0, 0.0),
            Quat::IDENTITY,
            0.3,
            0.2,
            Vec3::NEG_Y,
            10.0,
        )]);

        assert_eq!(ray_batch.len(), 2);
        assert!(ray_batch[0].hit.is_some());
        assert!(ray_batch[1].hit.is_none());
        assert_eq!(sphere_batch.len(), 2);
        assert!(sphere_batch[0].hit.is_some());
        assert!(sphere_batch[1].hit.is_none());
        assert_eq!(shape_batch.len(), 1);
        assert!(shape_batch[0].hit.is_none());
        assert_eq!(cap_batch.len(), 1);
        assert!(cap_batch[0].hit.is_some());

        (all_events, physics.state_hash().expect("fault scene hash"))
    };

    let (events_1, hash_1) = run_fault_injection_scene();
    let (events_2, hash_2) = run_fault_injection_scene();
    assert_eq!(events_1, events_2);
    assert_eq!(hash_1, hash_2);
}

#[test]
fn corrupted_and_oversized_snapshots_fail_gracefully() {
    assert!(matches!(
        PhysicsWorld::from_snapshot_bytes(&[]),
        Err(PhysicsError::SnapshotDeserialize(_))
    ));
    assert!(matches!(
        PhysicsWorld::from_snapshot_bytes(&[0xFF, 0x00, 0xAB, 0xCD]),
        Err(PhysicsError::SnapshotDeserialize(_))
    ));
    let oversized = vec![0_u8; MAX_PHYSICS_SNAPSHOT_BYTES + 1];
    assert!(matches!(
        PhysicsWorld::from_snapshot_bytes(&oversized),
        Err(PhysicsError::SnapshotDeserialize(_))
    ));
}
