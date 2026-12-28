use glam::Vec3;
use unbound_engine_core::World;
use unbound_engine_physics::{
    CollisionFilterMask, CollisionGroups, CollisionLayer, CollisionMask, DeterministicQuerySolver,
    FilterMatchMode, QueryCollider, QueryPrimitive, RayQuery, ShapeSweepQuery, SpatialHit,
    SpatialHitSorter, SpatialQueryFilter, SweepShape, digest_spatial_hit, digest_spatial_hits,
    digest_spatial_hits_hex,
};

#[test]
fn wf1_phys_03_multilayer_filter_masks_symmetric_one_way_and_ignore_set() {
    let mut ecs = World::new();
    let ignored_ecs = ecs.spawn(());

    let mut solver = DeterministicQuerySolver::new();

    let env_id = 10_u64;
    let enemy_mutual_id = 20_u64;
    let enemy_one_way_id = 30_u64;
    let sensor_id = 40_u64;
    let ignored_id = ignored_ecs.to_bits().get();

    assert!(solver.insert_collider(QueryCollider::new(
        env_id,
        QueryPrimitive::aabb(Vec3::new(-1.0, -1.0, 2.0), Vec3::new(1.0, 1.0, 3.0)),
        CollisionFilterMask::from_collision_groups(CollisionGroups::environment()),
    )));
    assert!(solver.insert_collider(QueryCollider::new(
        enemy_mutual_id,
        QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 5.0), 0.5),
        CollisionFilterMask::new(
            CollisionMask::ENEMY,
            CollisionMask::PLAYER | CollisionMask::ENVIRONMENT,
        ),
    )));
    assert!(solver.insert_collider(QueryCollider::new(
        enemy_one_way_id,
        QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 7.0), 0.5),
        CollisionFilterMask::new(CollisionMask::ENEMY, CollisionMask::ENVIRONMENT),
    )));
    assert!(
        solver.insert_collider(
            QueryCollider::new(
                sensor_id,
                QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 9.0), 0.5),
                CollisionFilterMask::new(CollisionMask::SENSOR, CollisionMask::ALL),
            )
            .with_sensor(true),
        )
    );
    assert!(solver.insert_collider(QueryCollider::from_ecs_entity(
        ignored_ecs,
        QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 1.0), 0.4),
        CollisionFilterMask::all(),
    )));

    let ray = RayQuery::new(Vec3::ZERO, Vec3::Z, 15.0);

    let player_mask = CollisionFilterMask::new(
        CollisionMask::from(CollisionLayer::PLAYER),
        CollisionMask::ENEMY | CollisionMask::SENSOR,
    );

    let sym_filter = SpatialQueryFilter::new(player_mask)
        .with_mode(FilterMatchMode::Symmetric)
        .exclude_sensors()
        .ignore_ecs_entity(ignored_ecs);
    let sym_hits = solver.raycast_all(&ray, &sym_filter);
    assert_eq!(sym_hits.len(), 1);
    assert_eq!(sym_hits[0].entity_id, enemy_mutual_id);

    let one_way_filter = SpatialQueryFilter::new(player_mask)
        .with_mode(FilterMatchMode::OneWay)
        .with_sensors(true)
        .ignore_entity(ignored_id);
    let one_way_hits = solver.raycast_all(&ray, &one_way_filter);
    let one_way_ids: Vec<u64> = one_way_hits.iter().map(|h| h.entity_id).collect();
    assert_eq!(
        one_way_ids,
        vec![enemy_mutual_id, enemy_one_way_id, sensor_id]
    );
}

#[test]
fn wf1_phys_03_raycast_primitives_solid_and_distance_cap() {
    let mut solver = DeterministicQuerySolver::new();

    solver.insert_collider(QueryCollider::new(
        1,
        QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 3.0), 0.5),
        CollisionFilterMask::all(),
    ));
    solver.insert_collider(QueryCollider::new(
        2,
        QueryPrimitive::capsule_y(Vec3::new(0.0, 0.0, 6.0), 1.0, 0.5),
        CollisionFilterMask::all(),
    ));
    solver.insert_collider(QueryCollider::new(
        3,
        QueryPrimitive::aabb(Vec3::new(-1.0, -1.0, 9.0), Vec3::new(1.0, 1.0, 11.0)),
        CollisionFilterMask::all(),
    ));

    let filter = SpatialQueryFilter::default();
    let full = solver.raycast_all(&RayQuery::new(Vec3::ZERO, Vec3::Z, 12.0), &filter);
    assert_eq!(full.len(), 3);
    assert_eq!(full[0].entity_id, 1);
    assert!((full[0].distance - 2.5).abs() < 1.0e-4);
    assert!((full[0].normal - Vec3::NEG_Z).length() < 1.0e-4);

    assert_eq!(full[1].entity_id, 2);
    assert!((full[1].distance - 5.5).abs() < 1.0e-4);
    assert!((full[1].normal - Vec3::NEG_Z).length() < 1.0e-4);

    assert_eq!(full[2].entity_id, 3);
    assert!((full[2].distance - 9.0).abs() < 1.0e-4);
    assert!((full[2].normal - Vec3::NEG_Z).length() < 1.0e-4);

    let capped = solver.raycast_all(&RayQuery::new(Vec3::ZERO, Vec3::Z, 6.0), &filter);
    assert_eq!(capped.len(), 2);
    assert_eq!(capped[0].entity_id, 1);
    assert_eq!(capped[1].entity_id, 2);

    let solid_inside = solver
        .raycast_first(
            &RayQuery::new(Vec3::new(0.0, 0.0, 3.0), Vec3::Z, 10.0).with_solid(true),
            &filter,
        )
        .expect("solid ray inside sphere must report immediate hit");
    assert_eq!(solid_inside.entity_id, 1);
    assert_eq!(solid_inside.distance, 0.0);
    assert_eq!(solid_inside.toi, 0.0);
    assert!(solid_inside.started_overlapping);

    let non_solid_inside = solver
        .raycast_first(
            &RayQuery::new(Vec3::new(0.0, 0.0, 3.0), Vec3::Z, 10.0).with_solid(false),
            &filter,
        )
        .expect("non-solid ray inside sphere should skip sphere and hit capsule");
    assert_eq!(non_solid_inside.entity_id, 2);
    assert!(!non_solid_inside.started_overlapping);
}

#[test]
fn wf1_phys_03_shapecast_sphere_capsule_and_aabb_sweeps() {
    let mut solver = DeterministicQuerySolver::new();

    solver.insert_collider(QueryCollider::new(
        101,
        QueryPrimitive::aabb(Vec3::new(-1.0, -1.0, 5.0), Vec3::new(1.0, 1.0, 6.0)),
        CollisionFilterMask::all(),
    ));
    solver.insert_collider(QueryCollider::new(
        102,
        QueryPrimitive::sphere(Vec3::new(4.0, 0.0, 5.0), 0.75),
        CollisionFilterMask::all(),
    ));
    solver.insert_collider(QueryCollider::new(
        103,
        QueryPrimitive::capsule_y(Vec3::new(-4.0, 0.0, 5.0), 1.0, 0.5),
        CollisionFilterMask::all(),
    ));

    let filter = SpatialQueryFilter::default();

    let sphere_hit_box = solver
        .shapecast_first(
            &ShapeSweepQuery::new(SweepShape::sphere(0.5), Vec3::ZERO, Vec3::Z, 10.0),
            &filter,
        )
        .expect("sphere sweep should hit AABB");
    assert_eq!(sphere_hit_box.entity_id, 101);
    assert!((sphere_hit_box.distance - 4.5).abs() < 1.0e-3);
    assert!((sphere_hit_box.normal - Vec3::NEG_Z).length() < 1.0e-3);

    let sphere_hit_edge = solver
        .shapecast_first(
            &ShapeSweepQuery::new(
                SweepShape::sphere(0.5),
                Vec3::new(1.25, 0.0, 0.0),
                Vec3::Z,
                10.0,
            ),
            &filter,
        )
        .expect("sphere sweep grazing edge should hit AABB edge");
    assert_eq!(sphere_hit_edge.entity_id, 101);
    let expected_edge_dist = 5.0 - (0.5_f32 * 0.5 - 0.25 * 0.25).sqrt();
    assert!((sphere_hit_edge.distance - expected_edge_dist).abs() < 2.0e-3);

    let aabb_hit_box = solver
        .shapecast_first(
            &ShapeSweepQuery::new(
                SweepShape::aabb(Vec3::splat(0.5)),
                Vec3::ZERO,
                Vec3::Z,
                10.0,
            ),
            &filter,
        )
        .expect("AABB sweep should hit AABB");
    assert_eq!(aabb_hit_box.entity_id, 101);
    assert!((aabb_hit_box.distance - 4.5).abs() < 1.0e-3);

    let aabb_hit_sphere = solver
        .shapecast_first(
            &ShapeSweepQuery::new(
                SweepShape::aabb(Vec3::splat(0.5)),
                Vec3::new(4.0, 0.0, 0.0),
                Vec3::Z,
                10.0,
            ),
            &filter,
        )
        .expect("AABB sweep should hit sphere");
    assert_eq!(aabb_hit_sphere.entity_id, 102);
    assert!((aabb_hit_sphere.distance - 3.75).abs() < 2.0e-3);

    let aabb_hit_capsule = solver
        .shapecast_first(
            &ShapeSweepQuery::new(
                SweepShape::aabb(Vec3::splat(0.5)),
                Vec3::new(-4.0, 0.0, 0.0),
                Vec3::Z,
                10.0,
            ),
            &filter,
        )
        .expect("AABB sweep should hit capsule");
    assert_eq!(aabb_hit_capsule.entity_id, 103);
    assert!((aabb_hit_capsule.distance - 4.0).abs() < 2.0e-3);

    let capsule_hit_box = solver
        .shapecast_first(
            &ShapeSweepQuery::new(SweepShape::capsule_y(0.8, 0.4), Vec3::ZERO, Vec3::Z, 10.0),
            &filter,
        )
        .expect("capsule sweep should hit AABB");
    assert_eq!(capsule_hit_box.entity_id, 101);
    assert!((capsule_hit_box.distance - 4.6).abs() < 2.0e-3);

    let capsule_hit_sphere = solver
        .shapecast_first(
            &ShapeSweepQuery::new(
                SweepShape::capsule_y(0.8, 0.4),
                Vec3::new(4.0, 0.0, 0.0),
                Vec3::Z,
                10.0,
            ),
            &filter,
        )
        .expect("capsule sweep should hit sphere");
    assert_eq!(capsule_hit_sphere.entity_id, 102);
    assert!((capsule_hit_sphere.distance - 3.85).abs() < 2.0e-3);

    let capsule_hit_capsule = solver
        .shapecast_first(
            &ShapeSweepQuery::new(
                SweepShape::capsule_y(0.8, 0.4),
                Vec3::new(-4.0, 0.0, 0.0),
                Vec3::Z,
                10.0,
            ),
            &filter,
        )
        .expect("capsule sweep should hit capsule");
    assert_eq!(capsule_hit_capsule.entity_id, 103);
    assert!((capsule_hit_capsule.distance - 4.1).abs() < 2.0e-3);
}

#[test]
fn wf1_phys_03_hit_sorting_tie_break_and_dual_run_blake3_bit_exact() {
    let run_scenario = |insertion_order: &[u64]| -> (Vec<SpatialHit>, [u8; 32], String) {
        let mut solver = DeterministicQuerySolver::new();
        for &id in insertion_order {
            let primitive = match id {
                10 | 20 | 30 => QueryPrimitive::sphere(Vec3::new(0.0, 0.0, 4.0), 0.5),
                40 | 50 => {
                    QueryPrimitive::aabb(Vec3::new(-1.0, -1.0, 6.0), Vec3::new(1.0, 1.0, 7.0))
                }
                _ => QueryPrimitive::capsule_y(Vec3::new(0.0, 0.0, 9.0), 1.0, 0.5),
            };
            solver.insert_collider(QueryCollider::new(
                id,
                primitive,
                CollisionFilterMask::all(),
            ));
        }
        let report = solver.shapecast_report(
            &ShapeSweepQuery::new(SweepShape::sphere(0.25), Vec3::ZERO, Vec3::Z, 12.0),
            &SpatialQueryFilter::default(),
        );
        let hex = report.digest_hex();
        (report.hits, report.digest, hex)
    };

    let (hits_a, digest_a, hex_a) = run_scenario(&[60, 30, 50, 10, 40, 20]);
    let (hits_b, digest_b, hex_b) = run_scenario(&[20, 40, 10, 60, 30, 50]);

    assert_eq!(hits_a.len(), 6);
    let ordered_ids: Vec<u64> = hits_a.iter().map(|h| h.entity_id).collect();
    assert_eq!(ordered_ids, vec![10, 20, 30, 40, 50, 60]);

    let bits_a: Vec<_> = hits_a
        .iter()
        .map(SpatialHit::canonical_bits_tuple)
        .collect();
    let bits_b: Vec<_> = hits_b
        .iter()
        .map(SpatialHit::canonical_bits_tuple)
        .collect();
    assert_eq!(bits_a, bits_b);
    assert_eq!(digest_a, digest_b);
    assert_eq!(hex_a, hex_b);
    assert_eq!(digest_spatial_hits(&hits_a), digest_a);
    assert_eq!(digest_spatial_hits_hex(&hits_a), hex_a);
    assert_eq!(digest_spatial_hit(&hits_a[0]), hits_a[0].digest());

    let mut shuffled = hits_a.clone();
    shuffled.reverse();
    SpatialHitSorter::sort_hits(&mut shuffled);
    assert_eq!(shuffled, hits_a);
    assert_eq!(SpatialHitSorter::select_first(&shuffled), Some(hits_a[0]));
}

#[test]
fn wf1_phys_03_nan_inf_zero_direction_safe_degradation() {
    let mut solver = DeterministicQuerySolver::new();
    solver.insert_collider(QueryCollider::new(
        1,
        QueryPrimitive::aabb(Vec3::new(-1.0, -1.0, 2.0), Vec3::new(1.0, 1.0, 4.0)),
        CollisionFilterMask::all(),
    ));

    let filter = SpatialQueryFilter::default();

    let ray_cases = [
        RayQuery::new(Vec3::ZERO, Vec3::ZERO, 10.0),
        RayQuery::new(Vec3::ZERO, Vec3::splat(1.0e-9), 10.0),
        RayQuery::new(Vec3::new(f32::NAN, 0.0, 0.0), Vec3::Z, 10.0),
        RayQuery::new(Vec3::ZERO, Vec3::new(0.0, f32::INFINITY, 1.0), 10.0),
        RayQuery::new(Vec3::ZERO, Vec3::Z, f32::NAN),
        RayQuery::new(Vec3::ZERO, Vec3::Z, f32::INFINITY),
        RayQuery::new(Vec3::ZERO, Vec3::Z, -0.1),
    ];
    for ray in ray_cases {
        let report = solver.raycast_report(&ray, &filter);
        assert!(report.hits.is_empty());
        assert!(report.first().is_none());
        assert_eq!(report.digest, digest_spatial_hits(&[]));
    }

    let sweep_cases = [
        ShapeSweepQuery::new(SweepShape::sphere(0.5), Vec3::ZERO, Vec3::ZERO, 10.0),
        ShapeSweepQuery::new(SweepShape::sphere(f32::INFINITY), Vec3::ZERO, Vec3::Z, 10.0),
        ShapeSweepQuery::new(
            SweepShape::capsule(1.0, 0.5, Vec3::NAN),
            Vec3::ZERO,
            Vec3::Z,
            10.0,
        ),
        ShapeSweepQuery::new(
            SweepShape::aabb(Vec3::new(1.0, f32::NAN, 1.0)),
            Vec3::ZERO,
            Vec3::Z,
            10.0,
        ),
        ShapeSweepQuery::new(SweepShape::aabb(Vec3::ONE), Vec3::ZERO, Vec3::Z, f32::NAN),
    ];
    for sweep in sweep_cases {
        let report = solver.shapecast_report(&sweep, &filter);
        assert!(report.hits.is_empty());
        assert!(report.first().is_none());
        assert_eq!(report.digest, digest_spatial_hits(&[]));
    }
}
