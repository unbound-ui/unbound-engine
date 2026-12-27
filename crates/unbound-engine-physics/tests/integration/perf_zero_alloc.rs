use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use glam::{Quat, Vec3};
use unbound_engine_core::{DirtyDomain, DirtySet, Entity, EventRegistry, Transform, World};
use unbound_engine_physics::{
    ActiveContact, ActiveSensorOverlap, BatchCapsuleSweepQuery, BatchRaycastQuery,
    BatchRaycastResult, BatchShapecastQuery, BatchSphereSweepQuery, BatchSweepResult, Collider,
    ColliderShape, CollisionEvent, ExternalForce, OverlapHit, PhysicsConfig, PhysicsWorld,
    QueryFilterConfig, RaycastHit, RigidBody, SensorEvent, StepEvents, SweepHit, TriggerEvent,
    TriggerPhase,
};

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|b| b.set(b.get() + layout.size()));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|b| b.set(b.get() + layout.size()));
            }
        });
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        COUNTING_ENABLED.with(|enabled| {
            if enabled.get() {
                ALLOC_COUNT.with(|count| count.set(count.get() + 1));
                ALLOC_BYTES.with(|b| b.set(b.get() + layout.size()));
            }
        });
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn count_allocations<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    ALLOC_COUNT.with(|count| count.set(0));
    ALLOC_BYTES.with(|b| b.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    let result = f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    let allocs = ALLOC_COUNT.with(Cell::get);
    let bytes = ALLOC_BYTES.with(Cell::get);
    (result, allocs, bytes)
}

fn spawn_test_scene() -> (World, DirtySet, PhysicsWorld, Entity, Entity, Entity) {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    for i in 0..48 {
        world.spawn((Transform::from_translation(Vec3::new(i as f32, 0.0, 10.0)),));
    }

    let floor = world.spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));

    let wall = world.spawn((
        Transform::from_translation(Vec3::new(3.0, 2.0, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(0.5, 3.0, 6.0),
    ));

    let dynamic = world.spawn((
        Transform::from_translation(Vec3::new(0.0, 0.6, 0.0)),
        RigidBody::dynamic(),
        Collider::ball(0.5),
        ExternalForce::default(),
    ));

    let _sensor = world.spawn((
        Transform::from_translation(Vec3::new(0.0, 0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(2.0, 2.0, 2.0).with_sensor(true),
    ));

    let _kinematic = world.spawn((
        Transform::from_translation(Vec3::new(-4.0, 1.0, 0.0)),
        RigidBody::kinematic_position(),
        Collider::cuboid(0.5, 0.5, 0.5),
    ));

    physics.sync_from_ecs(&mut world, &mut dirty);
    let mut events = StepEvents::default();
    for _ in 0..5 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        physics.step_into(1.0 / 60.0, &mut events);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }

    (world, dirty, physics, floor, wall, dynamic)
}

#[test]
fn state_hash_streaming_matches_snapshot_bytes_without_full_buffer_alloc() {
    let (_world, _dirty, physics, _floor, _wall, _dynamic) = spawn_test_scene();

    let snapshot = physics
        .to_snapshot_bytes()
        .expect("snapshot serialization must succeed");
    let expected = *blake3::hash(&snapshot).as_bytes();

    let (actual, allocs, bytes) = count_allocations(|| {
        physics
            .state_hash()
            .expect("streaming state_hash must succeed")
    });

    assert_eq!(actual, expected);
    assert!(
        bytes < snapshot.len() / 16,
        "streaming state_hash should avoid full snapshot buffer allocation: {bytes} bytes vs snapshot {} bytes",
        snapshot.len()
    );
    assert!(
        allocs <= 2 && bytes <= 64,
        "streaming state_hash allocated unexpectedly: {allocs} allocs, {bytes} bytes"
    );
}

#[test]
fn sync_from_ecs_steady_state_is_zero_alloc() {
    let (mut world, mut dirty, mut physics, _floor, wall, dynamic) = spawn_test_scene();

    dirty.clear_all();
    physics.sync_from_ecs(&mut world, &mut dirty);

    let (_, clean_allocs, clean_bytes) = count_allocations(|| {
        physics.sync_from_ecs(&mut world, &mut dirty);
    });
    assert_eq!(
        (clean_allocs, clean_bytes),
        (0, 0),
        "steady-state clean sync_from_ecs must not allocate"
    );

    dirty.mark(DirtyDomain::Transform, dynamic);
    dirty.mark(DirtyDomain::Transform, wall);
    dirty.mark(DirtyDomain::Physics, dynamic);

    let (_, dirty_allocs, dirty_bytes) = count_allocations(|| {
        physics.sync_from_ecs(&mut world, &mut dirty);
    });
    assert_eq!(
        (dirty_allocs, dirty_bytes),
        (0, 0),
        "steady-state dirty sync_from_ecs must not allocate"
    );
    assert!(dirty.is_empty(DirtyDomain::Transform));
    assert!(dirty.is_empty(DirtyDomain::Physics));
}

#[test]
fn probes_sweeps_and_overlap_buffers_are_zero_alloc_and_exact() {
    let (_world, _dirty, physics, floor, wall, dynamic) = spawn_test_scene();
    let filter = QueryFilterConfig::default()
        .exclude_sensors()
        .exclude_entity(dynamic);

    let ground_ray_ref = physics
        .raycast_all(Vec3::new(0.0, 2.0, 0.0), Vec3::NEG_Y, 5.0, true, &filter)
        .into_iter()
        .next()
        .expect("ground raycast must hit floor");
    let (ground_ray_hit, ground_ray_allocs, _) = count_allocations(|| {
        physics.probe_ground(Vec3::new(0.0, 2.0, 0.0), 0.0, 5.0, Vec3::Y, 0.8, &filter)
    });
    let ground_ray_hit = ground_ray_hit.expect("probe_ground ray must hit floor");
    assert_eq!(ground_ray_hit.entity, floor);
    assert_eq!(ground_ray_hit.entity, ground_ray_ref.entity);
    assert!((ground_ray_hit.distance - ground_ray_ref.distance).abs() < 1.0e-5);
    assert_eq!(ground_ray_allocs, 0);

    let ground_sphere_ref = physics
        .sweep_sphere_all(Vec3::new(0.0, 2.0, 0.0), 0.3, Vec3::NEG_Y, 5.0, &filter)
        .into_iter()
        .next()
        .expect("ground sphere sweep must hit floor");
    let (ground_sphere_hit, ground_sphere_allocs, _) = count_allocations(|| {
        physics.probe_ground(Vec3::new(0.0, 2.0, 0.0), 0.3, 5.0, Vec3::Y, 0.8, &filter)
    });
    let ground_sphere_hit = ground_sphere_hit.expect("probe_ground sphere must hit floor");
    assert_eq!(ground_sphere_hit.entity, ground_sphere_ref.entity);
    assert!((ground_sphere_hit.distance - ground_sphere_ref.distance).abs() < 1.0e-5);
    assert_eq!(ground_sphere_allocs, 0);

    let wall_ray_ref = physics
        .raycast_all(Vec3::new(0.0, 1.5, 0.0), Vec3::X, 6.0, true, &filter)
        .into_iter()
        .next()
        .expect("wall raycast must hit wall");
    let (wall_ray_hit, wall_ray_allocs, _) = count_allocations(|| {
        physics.probe_wall(
            Vec3::new(0.0, 1.5, 0.0),
            Vec3::X,
            0.0,
            6.0,
            Vec3::Y,
            1.0,
            &filter,
        )
    });
    let wall_ray_hit = wall_ray_hit.expect("probe_wall ray must hit wall");
    assert_eq!(wall_ray_hit.entity, wall);
    assert_eq!(wall_ray_hit.entity, wall_ray_ref.entity);
    assert!((wall_ray_hit.distance - wall_ray_ref.distance).abs() < 1.0e-5);
    assert_eq!(wall_ray_allocs, 0);

    let wall_sphere_ref = physics
        .sweep_sphere_all(Vec3::new(0.0, 1.5, 0.0), 0.25, Vec3::X, 6.0, &filter)
        .into_iter()
        .next()
        .expect("wall sphere sweep must hit wall");
    let (wall_sphere_hit, wall_sphere_allocs, _) = count_allocations(|| {
        physics.probe_wall(
            Vec3::new(0.0, 1.5, 0.0),
            Vec3::X,
            0.25,
            6.0,
            Vec3::Y,
            1.0,
            &filter,
        )
    });
    let wall_sphere_hit = wall_sphere_hit.expect("probe_wall sphere must hit wall");
    assert_eq!(wall_sphere_hit.entity, wall_sphere_ref.entity);
    assert!((wall_sphere_hit.distance - wall_sphere_ref.distance).abs() < 1.0e-5);
    assert_eq!(wall_sphere_allocs, 0);

    let (ray_hit, ray_allocs, _) = count_allocations(|| {
        physics.raycast(Vec3::new(0.0, 1.5, 0.0), Vec3::X, 6.0, true, &filter)
    });
    assert_eq!(ray_hit.expect("raycast hit").entity, wall);
    assert_eq!(ray_allocs, 0);

    let (sphere_cast_hit, sphere_cast_allocs, _) = count_allocations(|| {
        physics.sphere_cast(Vec3::new(0.0, 1.5, 0.0), Vec3::X, 6.0, 0.25, &filter)
    });
    assert_eq!(sphere_cast_hit.expect("sphere_cast hit").entity, wall);
    assert_eq!(sphere_cast_allocs, 0);

    let (sweep_sphere_hit, sweep_sphere_allocs, _) = count_allocations(|| {
        physics.sweep_sphere(Vec3::new(0.0, 1.5, 0.0), 0.25, Vec3::X, 6.0, &filter)
    });
    assert_eq!(sweep_sphere_hit.expect("sweep_sphere hit").entity, wall);
    assert_eq!(sweep_sphere_allocs, 0);

    let (sweep_cap_hit, sweep_cap_allocs, _) = count_allocations(|| {
        physics.sweep_capsule(
            Vec3::new(0.0, 1.5, 0.0),
            Quat::IDENTITY,
            0.4,
            0.2,
            Vec3::X,
            6.0,
            &filter,
        )
    });
    assert_eq!(sweep_cap_hit.expect("sweep_capsule hit").entity, wall);
    assert_eq!(sweep_cap_allocs, 0);

    let (sweep_aabb_hit, sweep_aabb_allocs, _) = count_allocations(|| {
        physics.sweep_aabb(
            Vec3::new(-0.2, 1.3, -0.2),
            Vec3::new(0.2, 1.7, 0.2),
            Vec3::X,
            6.0,
            &filter,
        )
    });
    assert_eq!(sweep_aabb_hit.expect("sweep_aabb hit").entity, wall);
    assert_eq!(sweep_aabb_allocs, 0);

    let (sweep_shape_hit, sweep_shape_allocs, _) = count_allocations(|| {
        physics.sweep_shape(
            &ColliderShape::Ball { radius: 0.25 },
            Vec3::new(0.0, 1.5, 0.0),
            Quat::IDENTITY,
            Vec3::X,
            6.0,
            &filter,
        )
    });
    assert_eq!(sweep_shape_hit.expect("sweep_shape hit").entity, wall);
    assert_eq!(sweep_shape_allocs, 0);

    let mut contacts_buf: Vec<ActiveContact> = Vec::with_capacity(16);
    let (_, contacts_allocs, _) =
        count_allocations(|| physics.active_contacts_into(&mut contacts_buf));
    assert_eq!(contacts_allocs, 0);
    assert_eq!(contacts_buf, physics.active_contacts());

    let mut overlaps_buf: Vec<ActiveSensorOverlap> = Vec::with_capacity(16);
    let (_, overlaps_allocs, _) =
        count_allocations(|| physics.active_sensor_overlaps_into(&mut overlaps_buf));
    assert_eq!(overlaps_allocs, 0);
    assert_eq!(overlaps_buf, physics.active_sensor_overlaps());
}

#[test]
fn step_into_matches_step_bit_exact_and_preserves_buffer_capacity() {
    let (mut world_a, mut dirty_a, mut physics_a, _, _, _) = spawn_test_scene();
    let (mut world_b, mut dirty_b, mut physics_b, _, _, _) = spawn_test_scene();

    let mut reusable_events = StepEvents {
        collisions: Vec::with_capacity(32),
        sensors: Vec::with_capacity(32),
        triggers: Vec::with_capacity(32),
    };
    let initial_col_cap = reusable_events.collisions.capacity();
    let initial_sen_cap = reusable_events.sensors.capacity();
    let initial_trg_cap = reusable_events.triggers.capacity();

    let mut saw_stay = false;
    for _ in 0..90 {
        physics_a.sync_from_ecs(&mut world_a, &mut dirty_a);
        let events_a = physics_a.step(1.0 / 60.0);
        physics_a.sync_to_ecs(&mut world_a, &mut dirty_a);

        physics_b.sync_from_ecs(&mut world_b, &mut dirty_b);
        physics_b.step_into(1.0 / 60.0, &mut reusable_events);
        physics_b.sync_to_ecs(&mut world_b, &mut dirty_b);

        assert_eq!(events_a, reusable_events);
        if reusable_events
            .triggers
            .iter()
            .any(|ev| ev.phase == TriggerPhase::Stay)
        {
            saw_stay = true;
        }
    }

    assert!(saw_stay, "scene must exercise TriggerPhase::Stay");
    assert_eq!(reusable_events.collisions.capacity(), initial_col_cap);
    assert_eq!(reusable_events.sensors.capacity(), initial_sen_cap);
    assert_eq!(reusable_events.triggers.capacity(), initial_trg_cap);
    assert_eq!(
        physics_a.state_hash().expect("hash A"),
        physics_b.state_hash().expect("hash B")
    );
}

#[test]
fn slot_index_stays_consistent_across_despawn_respawn_and_snapshot_restore() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());
    let mut registry = EventRegistry::new();
    registry.register::<CollisionEvent>();
    registry.register::<SensorEvent>();
    registry.register::<TriggerEvent>();

    let first = world.spawn((
        Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(1.0, 1.0, 1.0),
    ));
    physics.sync_from_ecs(&mut world, &mut dirty);
    physics.step_and_dispatch(1.0 / 60.0, &mut registry);

    let hit1 = physics
        .raycast(
            Vec3::new(0.0, 4.0, 0.0),
            Vec3::NEG_Y,
            10.0,
            true,
            &QueryFilterConfig::default(),
        )
        .expect("first collider hit");
    assert_eq!(hit1.entity, first);

    world.despawn(first).expect("despawn first");
    physics.sync_from_ecs(&mut world, &mut dirty);

    let second = world.spawn((
        Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(1.0, 1.0, 1.0),
    ));
    physics.sync_from_ecs(&mut world, &mut dirty);
    physics.step_and_dispatch(1.0 / 60.0, &mut registry);

    let hit2 = physics
        .raycast(
            Vec3::new(0.0, 4.0, 0.0),
            Vec3::NEG_Y,
            10.0,
            true,
            &QueryFilterConfig::default(),
        )
        .expect("respawned collider hit");
    assert_eq!(hit2.entity, second);

    let snap = physics.to_snapshot_bytes().expect("snapshot");
    let mut restored = PhysicsWorld::from_snapshot_bytes(&snap).expect("restore");
    let hit3 = restored
        .raycast(
            Vec3::new(0.0, 4.0, 0.0),
            Vec3::NEG_Y,
            10.0,
            true,
            &QueryFilterConfig::default(),
        )
        .expect("restored collider hit");
    assert_eq!(hit3.entity, second);
    assert_eq!(
        restored.state_hash().expect("restored hash"),
        physics.state_hash().expect("original hash")
    );

    restored
        .restore_from_snapshot_bytes(&snap)
        .expect("in-place restore");
    let hit4 = restored
        .raycast(
            Vec3::new(0.0, 4.0, 0.0),
            Vec3::NEG_Y,
            10.0,
            true,
            &QueryFilterConfig::default(),
        )
        .expect("in-place restored collider hit");
    assert_eq!(hit4.entity, second);
}

#[test]
fn zero_alloc_spatial_and_batch_queries_into_paths() {
    let (_world, _dirty, physics, floor, wall, dynamic) = spawn_test_scene();
    let filter = QueryFilterConfig::default()
        .exclude_sensors()
        .exclude_entity(dynamic);
    let helper = physics.queries();

    let mut ray_hits: Vec<RaycastHit> = Vec::with_capacity(16);
    let ray_ref = physics.raycast_all(Vec3::new(0.0, 1.5, 0.0), Vec3::X, 6.0, true, &filter);
    let (_, ray_all_allocs, _) = count_allocations(|| {
        physics.raycast_all_into(
            Vec3::new(0.0, 1.5, 0.0),
            Vec3::X,
            6.0,
            true,
            &filter,
            &mut ray_hits,
        );
    });
    assert_eq!(ray_all_allocs, 0);
    assert_eq!(ray_hits, ray_ref);

    let (nearest_ray, nearest_ray_allocs, _) = count_allocations(|| {
        helper.raycast_nearest(Vec3::new(0.0, 1.5, 0.0), Vec3::X, 6.0, true, &filter)
    });
    assert_eq!(nearest_ray_allocs, 0);
    assert_eq!(nearest_ray, ray_ref.first().copied());

    let (los, los_allocs, _) = count_allocations(|| {
        helper.line_of_sight(Vec3::new(0.0, 1.5, 0.0), Vec3::new(5.0, 1.5, 0.0), &filter)
    });
    assert_eq!(los_allocs, 0);
    assert!(!los.clear);
    assert_eq!(los.obstruction.expect("los obstruction").entity, wall);

    let (shapecast_hit, shapecast_allocs, _) = count_allocations(|| {
        physics.shapecast(
            &ColliderShape::Cuboid {
                half_extents: Vec3::splat(0.2),
            },
            Vec3::new(0.0, 1.5, 0.0),
            Quat::IDENTITY,
            Vec3::X,
            6.0,
            &filter,
        )
    });
    assert_eq!(shapecast_allocs, 0);
    assert_eq!(shapecast_hit.expect("shapecast hit").entity, wall);

    let mut point_entities: Vec<Entity> = Vec::with_capacity(16);
    let point_ref = physics.intersect_point(Vec3::new(0.0, -0.25, 0.0), &filter);
    let (_, point_allocs, _) = count_allocations(|| {
        physics.intersect_point_into(Vec3::new(0.0, -0.25, 0.0), &filter, &mut point_entities);
    });
    assert_eq!(point_allocs, 0);
    assert_eq!(point_entities, point_ref);
    assert!(point_entities.contains(&floor));

    let mut shape_entities: Vec<Entity> = Vec::with_capacity(16);
    let shape_ref = physics.intersect_shape(
        &ColliderShape::Ball { radius: 4.0 },
        Vec3::new(0.0, 1.0, 0.0),
        Quat::IDENTITY,
        &filter,
    );
    let (_, shape_allocs, _) = count_allocations(|| {
        physics.intersect_shape_into(
            &ColliderShape::Ball { radius: 4.0 },
            Vec3::new(0.0, 1.0, 0.0),
            Quat::IDENTITY,
            &filter,
            &mut shape_entities,
        );
    });
    assert_eq!(shape_allocs, 0);
    assert_eq!(shape_entities, shape_ref);

    let mut overlap_buf: Vec<OverlapHit> = Vec::with_capacity(16);
    let overlap_sphere_ref = physics.overlap_sphere(Vec3::new(0.0, 1.0, 0.0), 4.0, &filter);
    let (_, overlap_sphere_allocs, _) = count_allocations(|| {
        physics.overlap_sphere_into(Vec3::new(0.0, 1.0, 0.0), 4.0, &filter, &mut overlap_buf);
    });
    assert_eq!(overlap_sphere_allocs, 0);
    assert_eq!(overlap_buf, overlap_sphere_ref);

    let (nearest_sphere, nearest_sphere_allocs, _) =
        count_allocations(|| helper.nearest_in_sphere(Vec3::new(0.0, 1.0, 0.0), 4.0, &filter));
    assert_eq!(nearest_sphere_allocs, 0);
    assert_eq!(nearest_sphere, overlap_sphere_ref.first().copied());

    let overlap_cap_ref =
        physics.overlap_capsule(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, 1.0, 3.0, &filter);
    let (_, overlap_cap_allocs, _) = count_allocations(|| {
        physics.overlap_capsule_into(
            Vec3::new(0.0, 1.0, 0.0),
            Quat::IDENTITY,
            1.0,
            3.0,
            &filter,
            &mut overlap_buf,
        );
    });
    assert_eq!(overlap_cap_allocs, 0);
    assert_eq!(overlap_buf, overlap_cap_ref);

    let overlap_aabb_ref = physics.overlap_aabb(
        Vec3::new(-1.0, -1.0, -1.0),
        Vec3::new(4.0, 3.0, 1.0),
        &filter,
    );
    let (_, overlap_aabb_allocs, _) = count_allocations(|| {
        physics.overlap_aabb_into(
            Vec3::new(-1.0, -1.0, -1.0),
            Vec3::new(4.0, 3.0, 1.0),
            &filter,
            &mut overlap_buf,
        );
    });
    assert_eq!(overlap_aabb_allocs, 0);
    assert_eq!(overlap_buf, overlap_aabb_ref);

    let cone_ref = helper.overlap_cone(Vec3::new(0.0, 1.5, 0.0), Vec3::X, 5.0, 0.75, &filter);
    let (_, cone_allocs, _) = count_allocations(|| {
        helper.overlap_cone_into(
            Vec3::new(0.0, 1.5, 0.0),
            Vec3::X,
            5.0,
            0.75,
            &filter,
            &mut overlap_buf,
        );
    });
    assert_eq!(cone_allocs, 0);
    assert_eq!(overlap_buf, cone_ref);

    let mut sweep_buf: Vec<SweepHit> = Vec::with_capacity(16);
    let sweep_sphere_ref =
        physics.sweep_sphere_all(Vec3::new(0.0, 1.5, 0.0), 0.25, Vec3::X, 6.0, &filter);
    let (_, sweep_sphere_allocs, _) = count_allocations(|| {
        physics.sweep_sphere_all_into(
            Vec3::new(0.0, 1.5, 0.0),
            0.25,
            Vec3::X,
            6.0,
            &filter,
            &mut sweep_buf,
        );
    });
    assert_eq!(sweep_sphere_allocs, 0);
    assert_eq!(sweep_buf, sweep_sphere_ref);

    let sweep_cap_ref = physics.sweep_capsule_all(
        Vec3::new(0.0, 1.5, 0.0),
        Quat::IDENTITY,
        0.4,
        0.2,
        Vec3::X,
        6.0,
        &filter,
    );
    let (_, sweep_cap_allocs, _) = count_allocations(|| {
        physics.sweep_capsule_all_into(
            Vec3::new(0.0, 1.5, 0.0),
            Quat::IDENTITY,
            0.4,
            0.2,
            Vec3::X,
            6.0,
            &filter,
            &mut sweep_buf,
        );
    });
    assert_eq!(sweep_cap_allocs, 0);
    assert_eq!(sweep_buf, sweep_cap_ref);

    let sweep_aabb_ref = physics.sweep_aabb_all(
        Vec3::new(-0.2, 1.3, -0.2),
        Vec3::new(0.2, 1.7, 0.2),
        Vec3::X,
        6.0,
        &filter,
    );
    let (_, sweep_aabb_allocs, _) = count_allocations(|| {
        physics.sweep_aabb_all_into(
            Vec3::new(-0.2, 1.3, -0.2),
            Vec3::new(0.2, 1.7, 0.2),
            Vec3::X,
            6.0,
            &filter,
            &mut sweep_buf,
        );
    });
    assert_eq!(sweep_aabb_allocs, 0);
    assert_eq!(sweep_buf, sweep_aabb_ref);

    let ray_batch_queries = [
        BatchRaycastQuery::new(3, Vec3::new(0.0, 1.5, 0.0), Vec3::X, 6.0).with_filter(filter),
        BatchRaycastQuery::new(1, Vec3::new(0.0, 2.0, 0.0), Vec3::NEG_Y, 5.0).with_filter(filter),
        BatchRaycastQuery::new(2, Vec3::new(0.0, 1.5, 0.0), Vec3::NEG_X, 6.0).with_filter(filter),
    ];
    let ray_batch_ref = physics.raycast_batch(&ray_batch_queries);
    let mut ray_batch_out: Vec<BatchRaycastResult> = Vec::with_capacity(8);
    let (_, ray_batch_allocs, _) = count_allocations(|| {
        physics.raycast_batch_into(&ray_batch_queries, &mut ray_batch_out);
    });
    assert_eq!(ray_batch_allocs, 0);
    assert_eq!(ray_batch_out, ray_batch_ref);

    let sphere_batch_queries = [
        BatchSphereSweepQuery::new(2, Vec3::new(0.0, 1.5, 0.0), 0.25, Vec3::X, 6.0)
            .with_filter(filter),
        BatchSphereSweepQuery::new(1, Vec3::new(0.0, 2.0, 0.0), 0.25, Vec3::NEG_Y, 5.0)
            .with_filter(filter),
    ];
    let sphere_batch_ref = physics.sweep_sphere_batch(&sphere_batch_queries);
    let mut sweep_batch_out: Vec<BatchSweepResult> = Vec::with_capacity(8);
    let (_, sphere_batch_allocs, _) = count_allocations(|| {
        physics.sweep_sphere_batch_into(&sphere_batch_queries, &mut sweep_batch_out);
    });
    assert_eq!(sphere_batch_allocs, 0);
    assert_eq!(sweep_batch_out, sphere_batch_ref);

    let shape_batch_queries = [
        BatchShapecastQuery::new(
            2,
            ColliderShape::Cuboid {
                half_extents: Vec3::splat(0.2),
            },
            Vec3::new(0.0, 1.5, 0.0),
            Quat::IDENTITY,
            Vec3::X,
            6.0,
        )
        .with_filter(filter),
        BatchShapecastQuery::new(
            1,
            ColliderShape::Ball { radius: 0.25 },
            Vec3::new(0.0, 2.0, 0.0),
            Quat::IDENTITY,
            Vec3::NEG_Y,
            5.0,
        )
        .with_filter(filter),
    ];
    let shape_batch_ref = physics.shapecast_batch(&shape_batch_queries);
    let (_, shape_batch_allocs, _) = count_allocations(|| {
        physics.shapecast_batch_into(&shape_batch_queries, &mut sweep_batch_out);
    });
    assert_eq!(shape_batch_allocs, 0);
    assert_eq!(sweep_batch_out, shape_batch_ref);

    let capsule_batch_queries = [
        BatchCapsuleSweepQuery::new(
            2,
            Vec3::new(0.0, 1.5, 0.0),
            Quat::IDENTITY,
            0.35,
            0.2,
            Vec3::X,
            6.0,
        )
        .with_filter(filter),
        BatchCapsuleSweepQuery::new(
            1,
            Vec3::new(0.0, 2.0, 0.0),
            Quat::IDENTITY,
            0.35,
            0.2,
            Vec3::NEG_Y,
            5.0,
        )
        .with_filter(filter),
    ];
    let capsule_batch_ref = physics.sweep_capsule_batch(&capsule_batch_queries);
    let (_, capsule_batch_allocs, _) = count_allocations(|| {
        physics.sweep_capsule_batch_into(&capsule_batch_queries, &mut sweep_batch_out);
    });
    assert_eq!(capsule_batch_allocs, 0);
    assert_eq!(sweep_batch_out, capsule_batch_ref);
}

#[test]
fn steady_state_multi_body_step_sync_and_snapshot_buffer_reuse() {
    let mut world = World::new();
    let mut dirty = DirtySet::new();
    let mut physics = PhysicsWorld::new(PhysicsConfig::default());

    world.spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(30.0, 0.5, 30.0),
    ));
    for i in 0..8 {
        let x = (i as f32 - 3.5) * 2.0;
        world.spawn((
            Transform::from_translation(Vec3::new(x, 0.5, 0.0)),
            RigidBody::dynamic(),
            Collider::cuboid(0.45, 0.45, 0.45),
        ));
    }
    world.spawn((
        Transform::from_translation(Vec3::new(0.0, 0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(10.0, 1.5, 2.0).with_sensor(true),
    ));

    let mut events = StepEvents::with_capacity(64, 64, 64);
    for _ in 0..180 {
        physics.sync_from_ecs(&mut world, &mut dirty);
        physics.step_into(1.0 / 60.0, &mut events);
        physics.sync_to_ecs(&mut world, &mut dirty);
    }

    let col_cap = events.collisions.capacity();
    let sen_cap = events.sensors.capacity();
    let trg_cap = events.triggers.capacity();

    dirty.clear_all();
    physics.sync_from_ecs(&mut world, &mut dirty);
    let (_, sync_from_allocs, _) = count_allocations(|| {
        physics.sync_from_ecs(&mut world, &mut dirty);
    });
    assert_eq!(sync_from_allocs, 0);

    let (_, step_allocs, _) = count_allocations(|| {
        physics.step_into(1.0 / 60.0, &mut events);
    });
    assert!(
        step_allocs <= 4,
        "steady-state settled multi-body step_into exceeded constant Rapier overhead: {step_allocs}"
    );

    let (_, sync_to_allocs, _) = count_allocations(|| {
        physics.sync_to_ecs(&mut world, &mut dirty);
    });
    assert_eq!(sync_to_allocs, 0);

    assert_eq!(events.collisions.capacity(), col_cap);
    assert_eq!(events.sensors.capacity(), sen_cap);
    assert_eq!(events.triggers.capacity(), trg_cap);

    let mut contacts_buf: Vec<ActiveContact> = Vec::with_capacity(64);
    let mut overlaps_buf: Vec<ActiveSensorOverlap> = Vec::with_capacity(64);
    let (_, narrow_allocs, _) = count_allocations(|| {
        physics.active_contacts_into(&mut contacts_buf);
        physics.active_sensor_overlaps_into(&mut overlaps_buf);
    });
    assert_eq!(narrow_allocs, 0);

    let expected_snapshot = physics.to_snapshot_bytes().expect("snapshot bytes");
    let mut snap_buf = Vec::with_capacity(expected_snapshot.len() + 256);
    let snap_cap = snap_buf.capacity();
    let (snap_res, snap_allocs, snap_bytes) =
        count_allocations(|| physics.to_snapshot_bytes_into(&mut snap_buf));
    snap_res.expect("to_snapshot_bytes_into must succeed");
    assert_eq!(snap_buf, expected_snapshot);
    assert_eq!(snap_buf.capacity(), snap_cap);
    assert!(
        snap_allocs <= 2 && snap_bytes <= 512 && snap_bytes < expected_snapshot.len() / 2,
        "to_snapshot_bytes_into allocated unexpectedly: {snap_allocs} allocs, {snap_bytes} bytes"
    );
}
