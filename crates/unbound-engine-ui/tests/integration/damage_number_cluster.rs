use unbound_engine_core::{PieParticipant, Vec2};
use unbound_engine_ui::{
    DAMAGE_NUMBER_CLUSTER_PIE_PARTICIPANT_NAME, DamageClusterConfig, DamageClusterError,
    DamageClusterId, DamageClusterSubmitOutcome, DamageEventInput, DamageKind,
    DamageNumberClusterer, DamageTargetId,
};

#[test]
fn short_window_combo_merges_same_target_and_kind_and_preserves_critical_separately() {
    let config = DamageClusterConfig {
        merge_window_ticks: 10,
        merge_radius_px: 40.0,
        max_active_clusters: 16,
        lifetime_ticks: 50,
        ..DamageClusterConfig::default()
    };
    let mut clusterer = DamageNumberClusterer::try_new(config).expect("valid config");

    let target_a = DamageTargetId::new(101);
    let target_b = DamageTargetId::new(202);

    let first = clusterer
        .submit(DamageEventInput::new(
            target_a,
            DamageKind::Normal,
            120,
            Vec2::new(500.0, 300.0),
            10,
        ))
        .expect("first normal hit");
    let first_id = match first {
        DamageClusterSubmitOutcome::Created { id, evicted } => {
            assert_eq!(evicted, None);
            id
        }
        DamageClusterSubmitOutcome::Merged { .. } => panic!("first hit must create"),
    };

    let merged = clusterer
        .submit(DamageEventInput::new(
            target_a,
            DamageKind::Normal,
            85,
            Vec2::new(520.0, 310.0),
            18,
        ))
        .expect("second hit within window and radius merges");
    assert_eq!(
        merged,
        DamageClusterSubmitOutcome::Merged {
            id: first_id,
            total_amount: 205,
            hit_count: 2,
        }
    );

    let cluster = clusterer.get(first_id).expect("merged cluster exists");
    assert_eq!(cluster.total_amount, 205);
    assert_eq!(cluster.hit_count, 2);
    assert_eq!(cluster.remaining_ticks, 50);
    assert_eq!(cluster.last_merged_tick, 18);

    let crit = clusterer
        .submit(DamageEventInput::new(
            target_a,
            DamageKind::Critical,
            450,
            Vec2::new(520.0, 310.0),
            19,
        ))
        .expect("critical hit on same target stays separate");
    assert!(matches!(
        crit,
        DamageClusterSubmitOutcome::Created { evicted: None, .. }
    ));

    let heal = clusterer
        .submit(DamageEventInput::new(
            target_a,
            DamageKind::Heal,
            60,
            Vec2::new(520.0, 310.0),
            19,
        ))
        .expect("heal on same target stays separate");
    assert!(matches!(
        heal,
        DamageClusterSubmitOutcome::Created { evicted: None, .. }
    ));

    let shield = clusterer
        .submit(DamageEventInput::new(
            target_a,
            DamageKind::Shield,
            90,
            Vec2::new(520.0, 310.0),
            19,
        ))
        .expect("shield on same target stays separate");
    assert!(matches!(
        shield,
        DamageClusterSubmitOutcome::Created { evicted: None, .. }
    ));

    let other_target = clusterer
        .submit(DamageEventInput::new(
            target_b,
            DamageKind::Normal,
            50,
            Vec2::new(520.0, 310.0),
            19,
        ))
        .expect("different target does not merge");
    assert!(matches!(
        other_target,
        DamageClusterSubmitOutcome::Created { evicted: None, .. }
    ));

    let far_hit = clusterer
        .submit(DamageEventInput::new(
            target_a,
            DamageKind::Normal,
            30,
            Vec2::new(700.0, 310.0),
            20,
        ))
        .expect("outside merge radius creates new cluster");
    assert!(matches!(
        far_hit,
        DamageClusterSubmitOutcome::Created { evicted: None, .. }
    ));

    let late_hit = clusterer
        .submit(DamageEventInput::new(
            target_a,
            DamageKind::Normal,
            40,
            Vec2::new(520.0, 310.0),
            35,
        ))
        .expect("outside merge window creates new cluster");
    assert!(matches!(
        late_hit,
        DamageClusterSubmitOutcome::Created { evicted: None, .. }
    ));

    assert_eq!(clusterer.active_count(), 7);
}

#[test]
fn overlapping_clusters_separate_deterministically_with_zero_overlap_and_stay_in_viewport() {
    let config = DamageClusterConfig {
        merge_radius_px: 0.0,
        merge_window_ticks: 0,
        min_spacing_px: 6.0,
        max_active_clusters: 16,
        max_avoidance_iterations: 16,
        default_cluster_size: Vec2::new(80.0, 28.0),
        viewport_min: Vec2::new(10.0, 10.0),
        viewport_max: Vec2::new(1280.0, 720.0),
        ..DamageClusterConfig::default()
    };
    let mut clusterer = DamageNumberClusterer::try_new(config).expect("valid config");

    for i in 0..8u64 {
        let _ = clusterer
            .submit(DamageEventInput::new(
                DamageTargetId::new(i + 1),
                if i % 3 == 0 {
                    DamageKind::Critical
                } else {
                    DamageKind::Normal
                },
                100 + i as i64 * 15,
                Vec2::new(640.0, 360.0),
                1,
            ))
            .expect("submit overlapping cluster");
    }

    let report = clusterer.step_to(2).expect("step avoidance");
    assert_eq!(report.active_count, 8);
    assert_eq!(report.overlap_pairs_remaining, 0);
    assert_eq!(clusterer.count_overlap_pairs(), 0);

    let items: Vec<_> = clusterer.active_clusters().copied().collect();
    for i in 0..items.len() {
        let (min_b, max_b) = items[i].bounds_min_max();
        assert!(min_b.x >= config.viewport_min.x - 1e-2);
        assert!(min_b.y >= config.viewport_min.y - 1e-2);
        assert!(max_b.x <= config.viewport_max.x + 1e-2);
        assert!(max_b.y <= config.viewport_max.y + 1e-2);
        for j in (i + 1)..items.len() {
            assert!(!items[i].overlaps_with_spacing(&items[j], config.min_spacing_px));
        }
    }

    let narrow_config = DamageClusterConfig {
        merge_radius_px: 0.0,
        merge_window_ticks: 0,
        min_spacing_px: 4.0,
        max_avoidance_iterations: 16,
        default_cluster_size: Vec2::new(72.0, 28.0),
        viewport_min: Vec2::new(0.0, 0.0),
        viewport_max: Vec2::new(600.0, 40.0),
        ..DamageClusterConfig::default()
    };
    let mut narrow = DamageNumberClusterer::try_new(narrow_config).expect("valid narrow config");
    for i in 0..4u64 {
        let _ = narrow
            .submit(DamageEventInput::new(
                DamageTargetId::new(i + 1),
                DamageKind::Normal,
                50,
                Vec2::new(300.0, 20.0),
                1,
            ))
            .expect("submit narrow strip cluster");
    }
    let narrow_report = narrow.step_to(2).expect("step horizontal fallback");
    assert_eq!(narrow_report.overlap_pairs_remaining, 0);
    assert_eq!(narrow.count_overlap_pairs(), 0);
}

#[test]
fn capacity_eviction_orders_by_remaining_ticks_then_critical_then_cluster_id() {
    let config = DamageClusterConfig {
        max_active_clusters: 3,
        merge_window_ticks: 0,
        merge_radius_px: 0.0,
        lifetime_ticks: 30,
        ..DamageClusterConfig::default()
    };
    let mut clusterer = DamageNumberClusterer::try_new(config).expect("valid config");

    let c1 = match clusterer
        .submit(
            DamageEventInput::new(
                DamageTargetId::new(1),
                DamageKind::Critical,
                500,
                Vec2::new(100.0, 100.0),
                1,
            )
            .with_lifetime_ticks(20),
        )
        .expect("c1")
    {
        DamageClusterSubmitOutcome::Created { id, evicted: None } => id,
        other => panic!("unexpected outcome {other:?}"),
    };

    let c2 = match clusterer
        .submit(
            DamageEventInput::new(
                DamageTargetId::new(2),
                DamageKind::Normal,
                100,
                Vec2::new(200.0, 100.0),
                1,
            )
            .with_lifetime_ticks(20),
        )
        .expect("c2")
    {
        DamageClusterSubmitOutcome::Created { id, evicted: None } => id,
        other => panic!("unexpected outcome {other:?}"),
    };

    let c3 = match clusterer
        .submit(
            DamageEventInput::new(
                DamageTargetId::new(3),
                DamageKind::Normal,
                120,
                Vec2::new(300.0, 100.0),
                1,
            )
            .with_lifetime_ticks(20),
        )
        .expect("c3")
    {
        DamageClusterSubmitOutcome::Created { id, evicted: None } => id,
        other => panic!("unexpected outcome {other:?}"),
    };

    let c4 = match clusterer
        .submit(
            DamageEventInput::new(
                DamageTargetId::new(4),
                DamageKind::Normal,
                150,
                Vec2::new(400.0, 100.0),
                1,
            )
            .with_lifetime_ticks(10),
        )
        .expect("c4 evicts c2")
    {
        DamageClusterSubmitOutcome::Created { id, evicted } => {
            assert_eq!(evicted, Some(c2));
            id
        }
        other => panic!("unexpected outcome {other:?}"),
    };
    assert!(clusterer.get(c1).is_some());
    assert!(clusterer.get(c2).is_none());
    assert!(clusterer.get(c3).is_some());
    assert!(clusterer.get(c4).is_some());

    let c5 = match clusterer
        .submit(
            DamageEventInput::new(
                DamageTargetId::new(5),
                DamageKind::Heal,
                80,
                Vec2::new(500.0, 100.0),
                1,
            )
            .with_lifetime_ticks(30),
        )
        .expect("c5 evicts c4 with shortest remaining ticks")
    {
        DamageClusterSubmitOutcome::Created { id, evicted } => {
            assert_eq!(evicted, Some(c4));
            id
        }
        other => panic!("unexpected outcome {other:?}"),
    };
    assert!(clusterer.get(c4).is_none());
    assert!(clusterer.get(c5).is_some());

    match clusterer
        .submit(
            DamageEventInput::new(
                DamageTargetId::new(6),
                DamageKind::Shield,
                90,
                Vec2::new(600.0, 100.0),
                1,
            )
            .with_lifetime_ticks(30),
        )
        .expect("c6 evicts c3 before critical c1")
    {
        DamageClusterSubmitOutcome::Created { evicted, .. } => {
            assert_eq!(evicted, Some(c3));
        }
        other => panic!("unexpected outcome {other:?}"),
    }
    assert!(clusterer.get(c1).is_some());
    assert!(clusterer.get(c3).is_none());
}

#[test]
fn boundary_inputs_never_panic_and_return_explicit_errors_or_saturate() {
    let zero_cap_cfg = DamageClusterConfig {
        max_active_clusters: 0,
        ..DamageClusterConfig::default()
    };
    assert_eq!(
        DamageNumberClusterer::try_new(zero_cap_cfg).unwrap_err(),
        DamageClusterError::ZeroCapacity
    );
    let mut zero_cap = DamageNumberClusterer::new(zero_cap_cfg);
    assert_eq!(
        zero_cap.submit(DamageEventInput::new(
            DamageTargetId::new(1),
            DamageKind::Normal,
            10,
            Vec2::new(100.0, 100.0),
            1,
        )),
        Err(DamageClusterError::ZeroCapacity)
    );

    let zero_vp_cfg = DamageClusterConfig {
        viewport_min: Vec2::ZERO,
        viewport_max: Vec2::ZERO,
        ..DamageClusterConfig::default()
    };
    assert_eq!(
        DamageNumberClusterer::try_new(zero_vp_cfg).unwrap_err(),
        DamageClusterError::ZeroViewport
    );
    let mut zero_vp = DamageNumberClusterer::new(zero_vp_cfg);
    let id = match zero_vp
        .submit(DamageEventInput::new(
            DamageTargetId::new(1),
            DamageKind::Normal,
            50,
            Vec2::new(400.0, 300.0),
            1,
        ))
        .expect("zero viewport clamps safely")
    {
        DamageClusterSubmitOutcome::Created { id, .. } => id,
        other => panic!("unexpected outcome {other:?}"),
    };
    let report = zero_vp.step_to(2).expect("step on zero viewport");
    assert_eq!(report.active_count, 1);
    let clamped = zero_vp.get(id).expect("cluster exists");
    assert_eq!(clamped.screen_pos, Vec2::ZERO);

    let mut clusterer = DamageNumberClusterer::default();
    assert_eq!(
        clusterer.submit(DamageEventInput::new(
            DamageTargetId::new(1),
            DamageKind::Normal,
            10,
            Vec2::new(f32::NAN, 100.0),
            1,
        )),
        Err(DamageClusterError::InvalidScreenPosition)
    );
    assert_eq!(
        clusterer.submit(DamageEventInput::new(
            DamageTargetId::new(1),
            DamageKind::Normal,
            10,
            Vec2::new(100.0, f32::INFINITY),
            1,
        )),
        Err(DamageClusterError::InvalidScreenPosition)
    );
    assert_eq!(
        clusterer.submit(
            DamageEventInput::new(
                DamageTargetId::new(1),
                DamageKind::Normal,
                10,
                Vec2::new(100.0, 100.0),
                1,
            )
            .with_size(Vec2::new(-5.0, 20.0))
        ),
        Err(DamageClusterError::InvalidClusterSize)
    );
    assert_eq!(
        clusterer.submit(
            DamageEventInput::new(
                DamageTargetId::new(1),
                DamageKind::Normal,
                10,
                Vec2::new(100.0, 100.0),
                1,
            )
            .with_lifetime_ticks(0)
        ),
        Err(DamageClusterError::ZeroLifetime)
    );

    let max_id = match clusterer
        .submit(DamageEventInput::new(
            DamageTargetId::new(10),
            DamageKind::Critical,
            i64::MAX - 5,
            Vec2::new(200.0, 200.0),
            5,
        ))
        .expect("max i64 initial")
    {
        DamageClusterSubmitOutcome::Created { id, .. } => id,
        other => panic!("unexpected outcome {other:?}"),
    };
    assert_eq!(
        clusterer.submit(DamageEventInput::new(
            DamageTargetId::new(10),
            DamageKind::Critical,
            100,
            Vec2::new(205.0, 200.0),
            6,
        )),
        Ok(DamageClusterSubmitOutcome::Merged {
            id: max_id,
            total_amount: i64::MAX,
            hit_count: 2,
        })
    );

    let min_id = match clusterer
        .submit(DamageEventInput::new(
            DamageTargetId::new(11),
            DamageKind::Heal,
            i64::MIN + 5,
            Vec2::new(400.0, 200.0),
            6,
        ))
        .expect("min i64 initial")
    {
        DamageClusterSubmitOutcome::Created { id, .. } => id,
        other => panic!("unexpected outcome {other:?}"),
    };
    assert_eq!(
        clusterer.submit(DamageEventInput::new(
            DamageTargetId::new(11),
            DamageKind::Heal,
            -100,
            Vec2::new(405.0, 200.0),
            7,
        )),
        Ok(DamageClusterSubmitOutcome::Merged {
            id: min_id,
            total_amount: i64::MIN,
            hit_count: 2,
        })
    );

    assert_eq!(
        clusterer.submit(DamageEventInput::new(
            DamageTargetId::new(12),
            DamageKind::Normal,
            10,
            Vec2::new(500.0, 200.0),
            6,
        )),
        Err(DamageClusterError::TickRegression {
            current_tick: 7,
            requested_tick: 6,
        })
    );
    assert_eq!(
        clusterer.step_to(6),
        Err(DamageClusterError::TickRegression {
            current_tick: 7,
            requested_tick: 6,
        })
    );
    assert_eq!(clusterer.current_tick(), 7);
}

#[test]
fn dual_run_state_hash_is_bit_identical_and_pie_leaves_zero_residual() {
    let run_scenario = || {
        let config = DamageClusterConfig {
            merge_window_ticks: 8,
            merge_radius_px: 36.0,
            max_active_clusters: 6,
            min_spacing_px: 4.0,
            lifetime_ticks: 40,
            ..DamageClusterConfig::default()
        };
        let mut clusterer = DamageNumberClusterer::try_new(config).expect("valid config");
        let events = [
            (1, DamageKind::Normal, 80, Vec2::new(600.0, 400.0), 1),
            (1, DamageKind::Normal, 45, Vec2::new(612.0, 404.0), 3),
            (1, DamageKind::Critical, 320, Vec2::new(600.0, 400.0), 3),
            (2, DamageKind::Heal, 110, Vec2::new(600.0, 400.0), 4),
            (3, DamageKind::Shield, 95, Vec2::new(605.0, 402.0), 5),
            (4, DamageKind::Normal, 60, Vec2::new(600.0, 400.0), 6),
            (5, DamageKind::Normal, 70, Vec2::new(600.0, 400.0), 7),
            (6, DamageKind::Critical, 500, Vec2::new(600.0, 400.0), 8),
        ];

        let mut hashes = Vec::new();
        for (target, kind, amount, pos, tick) in events {
            let _ = clusterer
                .submit(DamageEventInput::new(
                    DamageTargetId::new(target),
                    kind,
                    amount,
                    pos,
                    tick,
                ))
                .expect("submit event");
            let _ = clusterer.step_to(tick).expect("step tick");
            hashes.push(clusterer.state_hash());
        }
        let _ = clusterer.step_by(5);
        hashes.push(clusterer.state_hash());
        (clusterer, hashes)
    };

    let (mut run_a, hashes_a) = run_scenario();
    let (run_b, hashes_b) = run_scenario();
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash_hex(), run_b.state_hash_hex());

    assert_eq!(
        run_a.participant_name(),
        DAMAGE_NUMBER_CLUSTER_PIE_PARTICIPANT_NAME
    );

    let baseline_hash = run_a.state_hash();
    let baseline_next_id = run_a.next_cluster_id();
    let baseline_tick = run_a.current_tick();
    let baseline_count = run_a.active_count();

    for cycle in 0..3u64 {
        run_a.capture_pie_snapshot();
        run_a.reset_pie_state();
        assert!(run_a.is_empty());
        assert_eq!(run_a.current_tick(), 0);
        assert_eq!(run_a.next_cluster_id(), 1);
        assert_ne!(run_a.state_hash(), baseline_hash);

        let _ = run_a
            .submit(DamageEventInput::new(
                DamageTargetId::new(900 + cycle),
                DamageKind::Critical,
                999,
                Vec2::new(320.0, 240.0),
                10 + cycle,
            ))
            .expect("pie gameplay hit");
        let _ = run_a.step_by(3);
        assert_eq!(run_a.active_count(), 1);
        assert_eq!(
            run_a.get(DamageClusterId::new(1)).map(|c| c.total_amount),
            Some(999)
        );

        run_a.restore_pie_snapshot();
        assert_eq!(run_a.state_hash(), baseline_hash);
        assert_eq!(run_a.next_cluster_id(), baseline_next_id);
        assert_eq!(run_a.current_tick(), baseline_tick);
        assert_eq!(run_a.active_count(), baseline_count);
    }

    run_a.restore_pie_snapshot();
    assert!(run_a.is_empty());
    assert_eq!(run_a.current_tick(), 0);
    assert_eq!(run_a.next_cluster_id(), 1);
}
