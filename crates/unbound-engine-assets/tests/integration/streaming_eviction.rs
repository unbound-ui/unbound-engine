use unbound_engine_assets::{
    BudgetPressureSeverity, ResidentAssetRecord, StreamingDeferReason, StreamingEnqueueOutcome,
    StreamingEvictionConfig, StreamingEvictionError, StreamingEvictionPlanner,
    StreamingEvictionReason, StreamingEvictionTickPlan, StreamingLoadRequest, StreamingLoadTier,
    quantize_distance_score,
};
use unbound_engine_core::PieParticipant;

#[test]
fn priority_queue_orders_by_tier_distance_and_asset_key_with_nan_inf_defense() {
    let config = StreamingEvictionConfig::new(10_000, 8_000, 9_000, 10_000);
    let mut planner = StreamingEvictionPlanner::new(config).expect("valid config");

    let requests = [
        StreamingLoadRequest::from_distance(
            "bg/far.bin",
            100,
            StreamingLoadTier::Background,
            f32::INFINITY,
        ),
        StreamingLoadRequest::from_distance(
            "bg/nan.bin",
            100,
            StreamingLoadTier::Background,
            f32::NAN,
        ),
        StreamingLoadRequest::from_distance(
            "prefetch/b.glb",
            100,
            StreamingLoadTier::Prefetch,
            10.0,
        ),
        StreamingLoadRequest::from_distance(
            "prefetch/a.glb",
            100,
            StreamingLoadTier::Prefetch,
            10.0,
        ),
        StreamingLoadRequest::from_distance(
            "visible/far.ktx2",
            100,
            StreamingLoadTier::Visible,
            25.5,
        ),
        StreamingLoadRequest::from_distance(
            "visible/near.ktx2",
            100,
            StreamingLoadTier::Visible,
            2.25,
        ),
        StreamingLoadRequest::from_distance(
            "critical/neg_inf.spv",
            100,
            StreamingLoadTier::Critical,
            f32::NEG_INFINITY,
        ),
        StreamingLoadRequest::from_distance(
            "critical/close.spv",
            100,
            StreamingLoadTier::Critical,
            5.0,
        ),
    ];

    for req in requests {
        assert_eq!(
            planner.enqueue_load(req).expect("enqueue"),
            StreamingEnqueueOutcome::Enqueued
        );
    }

    let plan = planner.step_tick(1).expect("step tick 1");
    assert_eq!(
        plan.scheduled_keys(),
        vec![
            "critical/neg_inf.spv",
            "critical/close.spv",
            "visible/near.ktx2",
            "visible/far.ktx2",
            "prefetch/a.glb",
            "prefetch/b.glb",
            "bg/far.bin",
            "bg/nan.bin",
        ]
    );
    assert_eq!(plan.scheduled_bytes, 800);
    assert!(plan.budget_pressure.is_none());
    assert_eq!(quantize_distance_score(f32::NAN), u32::MAX);
    assert_eq!(quantize_distance_score(f32::INFINITY), u32::MAX);
    assert_eq!(quantize_distance_score(f32::NEG_INFINITY), 0);
}

#[test]
fn single_tick_byte_budget_enforces_limit_and_drains_across_ticks() {
    let config = StreamingEvictionConfig::new(500, 4_000, 5_000, 6_000);
    let mut planner = StreamingEvictionPlanner::new(config).expect("valid config");

    planner
        .enqueue_load(StreamingLoadRequest::new(
            "a_critical.bin",
            300,
            StreamingLoadTier::Critical,
            10,
        ))
        .expect("enqueue a");
    planner
        .enqueue_load(StreamingLoadRequest::new(
            "b_visible.bin",
            300,
            StreamingLoadTier::Visible,
            20,
        ))
        .expect("enqueue b");
    planner
        .enqueue_load(StreamingLoadRequest::new(
            "c_prefetch.bin",
            200,
            StreamingLoadTier::Prefetch,
            30,
        ))
        .expect("enqueue c");
    planner
        .enqueue_load(StreamingLoadRequest::new(
            "d_oversize.bin",
            700,
            StreamingLoadTier::Critical,
            1,
        ))
        .expect("enqueue d");

    let tick1 = planner.step_tick(1).expect("tick 1");
    assert_eq!(
        tick1.scheduled_keys(),
        vec!["a_critical.bin", "c_prefetch.bin"]
    );
    assert_eq!(tick1.scheduled_bytes, 500);
    assert_eq!(tick1.remaining_tick_budget_bytes, 0);
    assert_eq!(tick1.deferred_loads.len(), 2);
    assert!(tick1.deferred_loads.iter().any(|item| {
        item.asset_key == "b_visible.bin"
            && item.reason == StreamingDeferReason::TickByteBudgetExceeded
    }));
    assert!(tick1.deferred_loads.iter().any(|item| {
        item.asset_key == "d_oversize.bin"
            && item.reason == StreamingDeferReason::ExceedsSingleTickLimit
    }));

    let tick2 = planner.step_tick(2).expect("tick 2");
    assert_eq!(tick2.scheduled_keys(), vec!["b_visible.bin"]);
    assert_eq!(tick2.scheduled_bytes, 300);
    assert_eq!(tick2.remaining_tick_budget_bytes, 200);
    assert_eq!(tick2.pending_queue_len, 1);
}

#[test]
fn watermark_lru_eviction_skips_pinned_and_high_ref_count_assets() {
    let config =
        StreamingEvictionConfig::new(1_000, 400, 700, 1_000).with_protected_ref_count_threshold(2);
    let mut planner = StreamingEvictionPlanner::new(config).expect("valid config");

    planner
        .register_resident(ResidentAssetRecord::new(
            "pinned_oldest.ktx2",
            250,
            StreamingLoadTier::Background,
            1,
            0,
            true,
        ))
        .expect("register pinned");
    planner
        .register_resident(ResidentAssetRecord::new(
            "high_ref_old.ktx2",
            250,
            StreamingLoadTier::Background,
            2,
            2,
            false,
        ))
        .expect("register high ref");
    planner
        .register_resident(ResidentAssetRecord::new(
            "lru_z.ktx2",
            200,
            StreamingLoadTier::Prefetch,
            3,
            1,
            false,
        ))
        .expect("register lru_z");
    planner
        .register_resident(ResidentAssetRecord::new(
            "lru_a.ktx2",
            200,
            StreamingLoadTier::Prefetch,
            3,
            0,
            false,
        ))
        .expect("register lru_a");
    planner
        .register_resident(ResidentAssetRecord::new(
            "recent_visible.ktx2",
            100,
            StreamingLoadTier::Visible,
            10,
            0,
            false,
        ))
        .expect("register recent");

    let plan = planner.step_tick(20).expect("step tick 20");
    assert_eq!(plan.resident_bytes_before, 1_000);
    assert_eq!(
        plan.evicted_keys(),
        vec!["lru_a.ktx2", "lru_z.ktx2", "recent_visible.ktx2"]
    );
    assert!(
        plan.evicted_assets
            .iter()
            .all(|ev| ev.reason == StreamingEvictionReason::HighWatermarkExceeded)
    );
    assert_eq!(plan.reclaimed_bytes, 500);
    assert_eq!(plan.resident_bytes_after, 500);
    assert!(planner.is_resident("pinned_oldest.ktx2"));
    assert!(planner.is_resident("high_ref_old.ktx2"));
    assert!(!planner.is_resident("lru_a.ktx2"));
    assert!(!planner.is_resident("lru_z.ktx2"));
    assert!(!planner.is_resident("recent_visible.ktx2"));
    assert!(plan.budget_pressure.is_none());
}

#[test]
fn budget_pressure_diagnostic_emitted_without_panic_when_all_protected() {
    let config = StreamingEvictionConfig::new(500, 300, 500, 700);
    let mut planner = StreamingEvictionPlanner::new(config).expect("valid config");

    planner
        .register_resident(ResidentAssetRecord::new(
            "core/pinned.bin",
            400,
            StreamingLoadTier::Critical,
            1,
            0,
            true,
        ))
        .expect("register pinned");
    planner
        .register_resident(ResidentAssetRecord::new(
            "core/referenced.bin",
            200,
            StreamingLoadTier::Visible,
            2,
            3,
            false,
        ))
        .expect("register referenced");

    planner
        .enqueue_load(StreamingLoadRequest::new(
            "level/boss.glb",
            200,
            StreamingLoadTier::Critical,
            1,
        ))
        .expect("enqueue boss");

    let plan = planner.step_tick(5).expect("step tick 5");
    assert!(plan.evicted_assets.is_empty());
    assert!(plan.scheduled_loads.is_empty());
    assert_eq!(plan.deferred_keys(), vec!["level/boss.glb"]);
    assert_eq!(
        plan.deferred_loads[0].reason,
        StreamingDeferReason::ResidencyBudgetPressure
    );

    let diag = plan
        .budget_pressure
        .as_ref()
        .expect("must emit BudgetPressureDiagnostic");
    assert_eq!(diag.tick, 5);
    assert_eq!(diag.severity, BudgetPressureSeverity::HardBudgetExceeded);
    assert_eq!(diag.resident_bytes, 600);
    assert_eq!(diag.pinned_bytes, 400);
    assert_eq!(diag.pinned_count, 1);
    assert_eq!(diag.ref_protected_bytes, 200);
    assert_eq!(diag.ref_protected_count, 1);
    assert_eq!(diag.evictable_remaining_bytes, 0);
    assert_eq!(diag.deficit_bytes, 100);
    assert_eq!(diag.blocked_request_keys, vec!["level/boss.glb"]);
    assert_eq!(planner.audit_log().len(), 1);
    assert_eq!(planner.audit_log()[0].budget_pressure.as_ref(), Some(diag));
}

#[test]
fn dual_run_and_scrambled_registration_produce_bit_identical_plans_and_state_hash() {
    fn run_scenario(scrambled: bool) -> (Vec<StreamingEvictionTickPlan>, [u8; 32]) {
        let config = StreamingEvictionConfig::new(400, 500, 750, 900);
        let mut planner = StreamingEvictionPlanner::new(config).expect("valid config");

        let mut residents = vec![
            ResidentAssetRecord::new("res/a.bin", 200, StreamingLoadTier::Background, 1, 0, false),
            ResidentAssetRecord::new("res/b.bin", 200, StreamingLoadTier::Prefetch, 1, 0, false),
            ResidentAssetRecord::new("res/c.bin", 250, StreamingLoadTier::Visible, 2, 0, false),
            ResidentAssetRecord::new("res/pin.bin", 200, StreamingLoadTier::Critical, 1, 1, true),
        ];
        let mut requests = vec![
            StreamingLoadRequest::from_distance("req/1.bin", 200, StreamingLoadTier::Critical, 4.0),
            StreamingLoadRequest::from_distance("req/2.bin", 200, StreamingLoadTier::Visible, 4.0),
            StreamingLoadRequest::from_distance("req/3.bin", 150, StreamingLoadTier::Visible, 1.5),
            StreamingLoadRequest::from_distance(
                "req/4.bin",
                150,
                StreamingLoadTier::Prefetch,
                f32::NAN,
            ),
        ];

        if scrambled {
            residents.reverse();
            requests.reverse();
        }

        for r in residents {
            planner.register_resident(r).expect("register resident");
        }
        for q in requests {
            planner.enqueue_load(q).expect("enqueue load");
        }

        let p1 = planner.step_tick(10).expect("tick 10");
        let p2 = planner.step_tick(11).expect("tick 11");
        let p3 = planner.step_tick(12).expect("tick 12");
        (vec![p1, p2, p3], planner.state_hash())
    }

    let (plans_a, hash_a) = run_scenario(false);
    let (plans_b, hash_b) = run_scenario(true);

    assert_eq!(plans_a, plans_b);
    assert_eq!(hash_a, hash_b);
    for (a, b) in plans_a.iter().zip(plans_b.iter()) {
        assert_eq!(a.plan_hash, b.plan_hash);
    }
}

#[test]
fn non_monotonic_tick_and_pie_zero_residue_rollback() {
    let config = StreamingEvictionConfig::new(512, 512, 1024, 1536);
    let mut planner = StreamingEvictionPlanner::new(config).expect("valid config");

    planner
        .register_resident(ResidentAssetRecord::new(
            "scene/base.bin",
            256,
            StreamingLoadTier::Critical,
            2,
            1,
            true,
        ))
        .expect("register base");
    let _ = planner.step_tick(5).expect("tick 5");
    assert_eq!(
        planner.step_tick(4),
        Err(StreamingEvictionError::NonMonotonicTick {
            current_tick: 5,
            requested_tick: 4,
        })
    );

    let baseline_hash = PieParticipant::state_hash(&planner);
    planner.capture_pie_snapshot();

    planner
        .enqueue_load(StreamingLoadRequest::new(
            "scene/transient.bin",
            256,
            StreamingLoadTier::Visible,
            100,
        ))
        .expect("enqueue transient");
    let _ = planner.step_tick(6).expect("tick 6");
    assert_ne!(PieParticipant::state_hash(&planner), baseline_hash);
    assert!(planner.is_resident("scene/transient.bin"));

    planner.reset_pie_state();
    assert_eq!(planner.resident_len(), 0);
    assert_eq!(planner.audit_log().len(), 0);

    planner.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&planner), baseline_hash);
    assert!(!planner.is_resident("scene/transient.bin"));
    assert!(planner.is_resident("scene/base.bin"));
    assert_eq!(planner.logical_tick(), 5);
    assert_eq!(planner.audit_log().len(), 1);
}
