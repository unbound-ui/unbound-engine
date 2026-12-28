use glam::Vec3;
use unbound_engine_core::{Entity, PieParticipant, World};
use unbound_engine_physics::{
    CcdBatchConfig, CcdBatchQueryPipeline, CcdBatchQueryRequest, CcdColliderRecord,
    CcdColliderShape, CcdHitMode, CcdQueryError, CcdQueryFilter, CcdQueryOutcome, CcdSweepHit,
    CollisionFilterMask, CollisionMask, FilterMatchMode, NonFiniteInputPolicy,
    digest_ccd_batch_results, digest_ccd_batch_results_hex, quantize_toi,
};

fn spawn_test_entities(count: usize) -> Vec<Entity> {
    let mut world = World::new();
    (0..count).map(|_| world.spawn(())).collect()
}

#[test]
fn ccd_all_four_query_kinds_against_all_three_collider_shapes() {
    let mut pipeline = CcdBatchQueryPipeline::default();
    let entities = spawn_test_entities(3);
    let e_aabb = entities[0];
    let e_sphere = entities[1];
    let e_capsule = entities[2];

    pipeline
        .upsert_collider(CcdColliderRecord::from_entity(
            e_aabb,
            CcdColliderShape::aabb_from_center_half_extents(
                Vec3::new(0.0, 0.0, -5.0),
                Vec3::new(1.0, 1.0, 0.5),
            ),
        ))
        .expect("aabb collider");
    pipeline
        .upsert_collider(CcdColliderRecord::from_entity(
            e_sphere,
            CcdColliderShape::sphere(Vec3::new(10.0, 0.0, -5.0), 0.75),
        ))
        .expect("sphere collider");
    pipeline
        .upsert_collider(CcdColliderRecord::from_entity(
            e_capsule,
            CcdColliderShape::capsule_y(Vec3::new(20.0, 0.0, -5.0), 1.0, 0.5),
        ))
        .expect("capsule collider");

    let lanes = [
        (0.0_f32, e_aabb, 4.5_f32, 4.0_f32, 4.25_f32, 4.0_f32),
        (10.0_f32, e_sphere, 4.25_f32, 3.75_f32, 4.0_f32, 3.75_f32),
        (20.0_f32, e_capsule, 4.5_f32, 4.0_f32, 4.25_f32, 4.0_f32),
    ];

    for (x, expected_entity, exp_ray, exp_sphere, exp_capsule, exp_box) in lanes {
        let origin = Vec3::new(x, 0.0, 0.0);

        let r_hits = pipeline
            .execute_single(&CcdBatchQueryRequest::raycast(1, origin, Vec3::NEG_Z, 20.0))
            .expect("raycast");
        assert_eq!(r_hits.len(), 1);
        assert_eq!(r_hits[0].entity_bits, expected_entity.to_bits().get());
        assert!((r_hits[0].toi - exp_ray).abs() < 1.0e-3);
        assert!(r_hits[0].normal.z > 0.98);

        let s_hits = pipeline
            .execute_single(&CcdBatchQueryRequest::sphere_cast(
                2,
                origin,
                Vec3::NEG_Z,
                20.0,
                0.5,
            ))
            .expect("sphere cast");
        assert_eq!(s_hits.len(), 1);
        assert_eq!(s_hits[0].entity_bits, expected_entity.to_bits().get());
        assert!((s_hits[0].toi - exp_sphere).abs() < 1.0e-3);
        assert!(s_hits[0].normal.z > 0.98);

        let c_hits = pipeline
            .execute_single(&CcdBatchQueryRequest::capsule_cast_y(
                3,
                origin,
                Vec3::NEG_Z,
                20.0,
                0.5,
                0.25,
            ))
            .expect("capsule cast");
        assert_eq!(c_hits.len(), 1);
        assert_eq!(c_hits[0].entity_bits, expected_entity.to_bits().get());
        assert!((c_hits[0].toi - exp_capsule).abs() < 1.0e-3);
        assert!(c_hits[0].normal.z > 0.98);

        let b_hits = pipeline
            .execute_single(&CcdBatchQueryRequest::box_cast(
                4,
                origin,
                Vec3::NEG_Z,
                20.0,
                Vec3::new(0.5, 0.5, 0.5),
            ))
            .expect("box cast");
        assert_eq!(b_hits.len(), 1);
        assert_eq!(b_hits[0].entity_bits, expected_entity.to_bits().get());
        assert!((b_hits[0].toi - exp_box).abs() < 1.0e-3);
        assert!(b_hits[0].normal.z > 0.98);
    }
}

#[test]
fn ccd_high_speed_projectile_does_not_tunnel_thin_wall() {
    let mut pipeline = CcdBatchQueryPipeline::default();
    pipeline
        .upsert_collider(CcdColliderRecord::new(
            777,
            CcdColliderShape::aabb_from_center_half_extents(
                Vec3::new(0.0, 0.0, -50.0),
                Vec3::new(10.0, 10.0, 0.01),
            ),
        ))
        .expect("thin wall collider");

    let req = CcdBatchQueryRequest::sphere_cast(1, Vec3::ZERO, Vec3::NEG_Z, 500.0, 0.05);
    let hits = pipeline.execute_single(&req).expect("ccd sweep");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].entity_bits, 777);
    assert!((hits[0].toi - 49.94).abs() < 1.0e-3);
    assert!(!hits[0].started_penetrating);
}

#[test]
fn ccd_layer_mask_modes_and_excluded_entities_and_sensors() {
    let mut pipeline = CcdBatchQueryPipeline::default();
    let entities = spawn_test_entities(4);

    pipeline
        .upsert_collider(
            CcdColliderRecord::from_entity(
                entities[0],
                CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -2.0), 0.4),
            )
            .with_filter_mask(CollisionFilterMask::new(
                CollisionMask::SENSOR,
                CollisionMask::ALL,
            ))
            .with_sensor(true),
        )
        .expect("sensor");
    pipeline
        .upsert_collider(
            CcdColliderRecord::from_entity(
                entities[1],
                CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -4.0), 0.4),
            )
            .with_filter_mask(CollisionFilterMask::new(
                CollisionMask::ENEMY,
                CollisionMask::ENVIRONMENT,
            )),
        )
        .expect("enemy one-way only");
    pipeline
        .upsert_collider(
            CcdColliderRecord::from_entity(
                entities[2],
                CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -6.0), 0.4),
            )
            .with_filter_mask(CollisionFilterMask::new(
                CollisionMask::ENEMY,
                CollisionMask::PROJECTILE,
            )),
        )
        .expect("enemy symmetric");
    pipeline
        .upsert_collider(
            CcdColliderRecord::from_entity(
                entities[3],
                CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -8.0), 0.4),
            )
            .with_filter_mask(CollisionFilterMask::new(
                CollisionMask::ENEMY,
                CollisionMask::PROJECTILE,
            )),
        )
        .expect("enemy excluded");

    let sym_filter = CcdQueryFilter::new(CollisionFilterMask::new(
        CollisionMask::PROJECTILE,
        CollisionMask::ENEMY,
    ))
    .with_match_mode(FilterMatchMode::Symmetric)
    .exclude_sensors()
    .exclude_ecs_entity(entities[3]);

    let sym_hits = pipeline
        .execute_single(
            &CcdBatchQueryRequest::raycast(10, Vec3::ZERO, Vec3::NEG_Z, 20.0)
                .with_filter(sym_filter)
                .with_hit_mode(CcdHitMode::All),
        )
        .expect("symmetric query");
    assert_eq!(sym_hits.len(), 1);
    assert_eq!(sym_hits[0].entity_bits, entities[2].to_bits().get());

    let one_way_filter = CcdQueryFilter::new(CollisionFilterMask::new(
        CollisionMask::PROJECTILE,
        CollisionMask::ENEMY,
    ))
    .with_match_mode(FilterMatchMode::OneWay)
    .exclude_sensors()
    .exclude_ecs_entity(entities[3]);

    let one_way_hits = pipeline
        .execute_single(
            &CcdBatchQueryRequest::raycast(11, Vec3::ZERO, Vec3::NEG_Z, 20.0)
                .with_filter(one_way_filter)
                .with_hit_mode(CcdHitMode::All),
        )
        .expect("one-way query");
    let hit_ids: Vec<u64> = one_way_hits.iter().map(|h| h.entity_bits).collect();
    assert_eq!(
        hit_ids,
        vec![entities[1].to_bits().get(), entities[2].to_bits().get()]
    );
}

#[test]
fn ccd_strict_total_order_and_out_of_order_insertion_invariance() {
    let run_with_orders = |collider_order: &[(u64, u32, f32)], query_order: &[u64]| {
        let mut pipe = CcdBatchQueryPipeline::new(CcdBatchConfig::try_new(3).expect("budget"));
        for &(entity_bits, shape_index, z) in collider_order {
            pipe.upsert_collider(
                CcdColliderRecord::new(
                    entity_bits,
                    CcdColliderShape::sphere(Vec3::new(0.0, 0.0, z), 0.5),
                )
                .with_shape_index(shape_index),
            )
            .expect("collider");
        }
        for &qid in query_order {
            pipe.enqueue(
                CcdBatchQueryRequest::raycast(qid, Vec3::ZERO, Vec3::NEG_Z, 30.0)
                    .with_hit_mode(CcdHitMode::All),
            );
        }

        let r0 = pipe.step_tick();
        let r1 = pipe.step_tick();
        let r2 = pipe.step_tick();
        assert_eq!(pipe.pending_count(), 0);
        (r0, r1, r2, pipe.cumulative_digest(), pipe.state_hash())
    };

    let colliders_a = [
        (50_u64, 2_u32, -5.0_f32),
        (10_u64, 1_u32, -5.0_f32),
        (10_u64, 0_u32, -5.0_f32),
        (30_u64, 0_u32, -3.0_f32),
        (50_u64, 0_u32, -5.0_f32),
    ];
    let colliders_b = [
        (50_u64, 0_u32, -5.0_f32),
        (30_u64, 0_u32, -3.0_f32),
        (10_u64, 0_u32, -5.0_f32),
        (50_u64, 2_u32, -5.0_f32),
        (10_u64, 1_u32, -5.0_f32),
    ];

    let queries_a = [101_u64, 102, 103, 104, 105, 106, 107];
    let queries_b = [107_u64, 103, 105, 101, 106, 102, 104];

    let (a0, a1, a2, cum_a, state_a) = run_with_orders(&colliders_a, &queries_a);
    let (b0, b1, b2, cum_b, state_b) = run_with_orders(&colliders_b, &queries_b);

    assert_eq!(a0, b0);
    assert_eq!(a1, b1);
    assert_eq!(a2, b2);
    assert_eq!(cum_a, cum_b);
    assert_eq!(state_a, state_b);

    let first_hits = a0.results[0].hits();
    let keys: Vec<(u64, u64, u32)> = first_hits.iter().map(CcdSweepHit::sort_key).collect();
    assert_eq!(
        keys,
        vec![
            (quantize_toi(2.5), 30, 0),
            (quantize_toi(4.5), 10, 0),
            (quantize_toi(4.5), 10, 1),
            (quantize_toi(4.5), 50, 0),
            (quantize_toi(4.5), 50, 2),
        ]
    );
    assert_eq!(a0.batch_digest, digest_ccd_batch_results(&a0.results));
    assert_eq!(
        a0.batch_digest_hex(),
        digest_ccd_batch_results_hex(&a0.results)
    );
}

#[test]
fn ccd_budget_deferral_preserves_tick_fifo_and_handles_invalid_queries_without_abort() {
    let config = CcdBatchConfig::try_new(2).expect("budget 2");
    let mut pipe = CcdBatchQueryPipeline::new(config);
    pipe.upsert_collider(CcdColliderRecord::new(
        9,
        CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -5.0), 1.0),
    ))
    .expect("collider");

    pipe.enqueue_batch([
        CcdBatchQueryRequest::raycast(3, Vec3::ZERO, Vec3::NEG_Z, 20.0),
        CcdBatchQueryRequest::raycast(1, Vec3::NAN, Vec3::NEG_Z, 20.0),
        CcdBatchQueryRequest::raycast(2, Vec3::ZERO, Vec3::NEG_Z, 20.0),
    ]);

    let tick0 = pipe.step_tick();
    assert_eq!(tick0.tick, 0);
    assert_eq!(tick0.executed_count, 2);
    assert_eq!(tick0.deferred_count, 1);
    assert_eq!(tick0.invalid_count, 1);
    assert_eq!(tick0.results[0].query_id, 1);
    assert_eq!(
        tick0.results[0].outcome,
        CcdQueryOutcome::Invalid(CcdQueryError::NonFiniteOrigin)
    );
    assert_eq!(tick0.results[1].query_id, 2);
    assert!(tick0.results[1].is_ok());
    assert_eq!(tick0.results[1].hits().len(), 1);

    pipe.enqueue(CcdBatchQueryRequest::raycast(
        0,
        Vec3::ZERO,
        Vec3::NEG_Z,
        20.0,
    ));

    let tick1 = pipe.step_tick();
    assert_eq!(tick1.tick, 1);
    assert_eq!(tick1.executed_count, 2);
    assert_eq!(tick1.deferred_count, 0);
    assert_eq!(tick1.results[0].query_id, 3);
    assert_eq!(tick1.results[0].enqueued_tick, 0);
    assert_eq!(tick1.results[0].executed_tick, 1);
    assert_eq!(tick1.results[1].query_id, 0);
    assert_eq!(tick1.results[1].enqueued_tick, 1);
    assert_eq!(tick1.results[1].executed_tick, 1);
}

#[test]
fn ccd_pie_reset_and_snapshot_isolation_across_sessions() {
    let mut pipe = CcdBatchQueryPipeline::new(
        CcdBatchConfig::try_new(4)
            .expect("budget")
            .with_non_finite_policy(NonFiniteInputPolicy::RejectWithError),
    );
    pipe.upsert_collider(CcdColliderRecord::new(
        10,
        CcdColliderShape::aabb_from_center_half_extents(
            Vec3::new(0.0, 0.0, -4.0),
            Vec3::new(1.0, 1.0, 0.5),
        ),
    ))
    .expect("editor collider");
    pipe.enqueue(CcdBatchQueryRequest::raycast(
        1,
        Vec3::ZERO,
        Vec3::NEG_Z,
        10.0,
    ));

    let editor_hash = pipe.state_hash();
    pipe.capture_pie_snapshot();

    pipe.upsert_collider(CcdColliderRecord::new(
        20,
        CcdColliderShape::sphere(Vec3::new(0.0, 0.0, -2.0), 0.5),
    ))
    .expect("pie transient collider");
    pipe.enqueue(CcdBatchQueryRequest::box_cast(
        2,
        Vec3::ZERO,
        Vec3::NEG_Z,
        10.0,
        Vec3::splat(0.25),
    ));
    let pie_report = pipe.step_tick();
    assert_eq!(pie_report.executed_count, 2);
    assert_ne!(pipe.state_hash(), editor_hash);

    pipe.reset();
    assert_eq!(pipe.collider_count(), 0);
    assert_eq!(pipe.pending_count(), 0);
    assert_eq!(pipe.current_tick(), 0);
    assert_eq!(pipe.total_executed_queries(), 0);
    assert_eq!(pipe.total_deferred_events(), 0);

    pipe.restore_pie_snapshot();
    assert_eq!(pipe.state_hash(), editor_hash);
    assert_eq!(pipe.collider_count(), 1);
    assert_eq!(pipe.pending_count(), 1);
    assert_eq!(pipe.current_tick(), 0);

    let post_restore = pipe.step_tick();
    assert_eq!(post_restore.executed_count, 1);
    assert_eq!(post_restore.results[0].hits().len(), 1);
    assert_eq!(post_restore.results[0].hits()[0].entity_bits, 10);
}

#[test]
fn ccd_boundary_conditions_penetrating_zero_distance_and_sanitize() {
    let mut pipe = CcdBatchQueryPipeline::new(
        CcdBatchConfig::try_new(8)
            .expect("budget")
            .with_non_finite_policy(NonFiniteInputPolicy::Sanitize),
    );
    pipe.upsert_collider(CcdColliderRecord::new(
        5,
        CcdColliderShape::sphere(Vec3::ZERO, 1.0),
    ))
    .expect("origin sphere");

    let solid_hit = pipe
        .execute_single(
            &CcdBatchQueryRequest::raycast(1, Vec3::ZERO, Vec3::NEG_Z, 5.0).with_solid(true),
        )
        .expect("solid ray");
    assert_eq!(solid_hit.len(), 1);
    assert_eq!(solid_hit[0].toi_quantized, 0);
    assert!(solid_hit[0].started_penetrating);

    let non_solid = pipe
        .execute_single(
            &CcdBatchQueryRequest::raycast(2, Vec3::ZERO, Vec3::NEG_Z, 5.0).with_solid(false),
        )
        .expect("non-solid ray");
    assert!(non_solid.is_empty());

    let zero_dist = pipe
        .execute_single(&CcdBatchQueryRequest::raycast(
            3,
            Vec3::new(0.0, 0.0, 5.0),
            Vec3::NEG_Z,
            0.0,
        ))
        .expect("zero max distance");
    assert!(zero_dist.is_empty());

    let nan_batch = [
        CcdBatchQueryRequest::raycast(10, Vec3::NAN, Vec3::NEG_Z, f32::NAN),
        CcdBatchQueryRequest::sphere_cast(11, Vec3::ZERO, Vec3::INFINITY, -5.0, f32::NEG_INFINITY),
        CcdBatchQueryRequest::capsule_cast(
            12,
            Vec3::ZERO,
            Vec3::NEG_Z,
            10.0,
            f32::NAN,
            f32::NAN,
            Vec3::ZERO,
        ),
        CcdBatchQueryRequest::box_cast(13, Vec3::ZERO, Vec3::NEG_Z, 10.0, Vec3::NAN),
    ];
    pipe.enqueue_batch(nan_batch);
    let report = pipe.step_tick();
    assert_eq!(report.executed_count, 4);
    assert_eq!(report.invalid_count, 0);
    for res in &report.results {
        for hit in res.hits() {
            assert!(hit.toi.is_finite());
            assert!(hit.point.is_finite());
            assert!(hit.normal.is_finite());
        }
    }

    assert_eq!(
        CcdBatchConfig::try_new(0),
        Err(CcdQueryError::InvalidBudget)
    );
    assert_eq!(
        pipe.set_max_queries_per_tick(0),
        Err(CcdQueryError::InvalidBudget)
    );
}
