use unbound_engine_assets::{
    ASSET_SHADER_VARIANT_WARMUP_PLANNER_STATE_HASH_DOMAIN, AssetShaderVariantWarmupPlanner,
    ShaderVariantKey, ShaderVariantSpec, VariantWarmupState, WarmupPlanError, WarmupTier,
};
use unbound_engine_core::pie::PieParticipant;

fn make_spec(
    key: u64,
    tier: WarmupTier,
    priority: u32,
    estimated_compile_us: u64,
    max_retries: u8,
) -> ShaderVariantSpec {
    ShaderVariantSpec {
        key: ShaderVariantKey(key),
        tier,
        priority,
        estimated_compile_us,
        max_retries,
    }
}

#[test]
fn end_to_end_multiframe_budget_and_concurrency_cap() {
    let mut planner = AssetShaderVariantWarmupPlanner::new(3_000, 2).expect("valid config");
    assert_eq!(
        ASSET_SHADER_VARIANT_WARMUP_PLANNER_STATE_HASH_DOMAIN,
        b"unbound.assets.asset_shader_variant_warmup_planner.v1"
    );

    assert!(planner.enqueue_variant(make_spec(100, WarmupTier::CriticalBlocking, 10, 1_500, 1)));
    assert!(planner.enqueue_variant(make_spec(101, WarmupTier::CriticalBlocking, 20, 1_200, 1)));
    assert!(planner.enqueue_variant(make_spec(102, WarmupTier::VisibleNextFrame, 50, 1_000, 1)));
    assert!(planner.enqueue_variant(make_spec(103, WarmupTier::BackgroundPrefetch, 99, 500, 1)));

    let f0 = planner.plan_next_frame(None);
    assert_eq!(f0.frame_index, 0);
    assert_eq!(
        f0.dispatched_keys,
        vec![ShaderVariantKey(101), ShaderVariantKey(100)]
    );
    assert_eq!(f0.planned_budget_us, 2_700);
    assert_eq!(f0.remaining_pending, 2);
    assert_eq!(planner.in_flight_count(), 2);

    let f1 = planner.plan_next_frame(None);
    assert_eq!(f1.frame_index, 1);
    assert!(f1.dispatched_keys.is_empty());
    assert_eq!(f1.planned_budget_us, 0);
    assert_eq!(f1.remaining_pending, 2);

    planner
        .report_compile_succeeded(ShaderVariantKey(101), 1_100)
        .expect("101 in flight");
    assert_eq!(planner.warmup_progress_permille(), 250);

    let f2 = planner.plan_next_frame(Some(800));
    assert_eq!(f2.frame_index, 2);
    assert_eq!(f2.dispatched_keys, vec![ShaderVariantKey(102)]);
    assert_eq!(f2.planned_budget_us, 1_000);
    assert_eq!(f2.remaining_pending, 1);

    planner
        .report_compile_succeeded(ShaderVariantKey(100), 1_600)
        .expect("100 in flight");
    planner
        .report_compile_succeeded(ShaderVariantKey(102), 950)
        .expect("102 in flight");
    assert_eq!(planner.warmup_progress_permille(), 750);

    let f3 = planner.plan_next_frame(None);
    assert_eq!(f3.frame_index, 3);
    assert_eq!(f3.dispatched_keys, vec![ShaderVariantKey(103)]);
    assert_eq!(f3.planned_budget_us, 500);
    assert_eq!(f3.remaining_pending, 0);

    planner
        .report_compile_succeeded(ShaderVariantKey(103), 420)
        .expect("103 in flight");
    assert_eq!(planner.warmup_progress_permille(), 1000);
    assert_eq!(planner.total_actual_compile_us(), 4_070);
}

#[test]
fn permutation_order_independence_for_plans_and_state_hash() {
    let base_specs = [
        make_spec(42, WarmupTier::VisibleNextFrame, 10, 900, 2),
        make_spec(7, WarmupTier::CriticalBlocking, 10, 900, 2),
        make_spec(99, WarmupTier::CriticalBlocking, 25, 1_500, 2),
        make_spec(3, WarmupTier::CriticalBlocking, 25, 800, 2),
        make_spec(1, WarmupTier::CriticalBlocking, 25, 800, 2),
        make_spec(55, WarmupTier::BackgroundPrefetch, 500, 200, 2),
    ];

    let permutations: [[usize; 6]; 4] = [
        [0, 1, 2, 3, 4, 5],
        [5, 4, 3, 2, 1, 0],
        [2, 5, 0, 4, 1, 3],
        [3, 1, 4, 0, 5, 2],
    ];

    let mut reference_plans = None;
    let mut reference_hash = None;

    for perm in permutations {
        let mut planner = AssetShaderVariantWarmupPlanner::new(2_500, 3).expect("valid config");
        for idx in perm {
            assert!(planner.enqueue_variant(base_specs[idx].clone()));
        }

        let mut plans = Vec::new();
        for _ in 0..4 {
            let plan = planner.plan_next_frame(None);
            for &key in &plan.dispatched_keys {
                planner
                    .report_compile_succeeded(key, 500)
                    .expect("dispatched variant must be in flight");
            }
            plans.push(plan);
        }

        let hash = planner.state_hash();
        match (&reference_plans, reference_hash) {
            (None, None) => {
                reference_plans = Some(plans);
                reference_hash = Some(hash);
            }
            (Some(expected_plans), Some(expected_hash)) => {
                assert_eq!(&plans, expected_plans);
                assert_eq!(hash, expected_hash);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn anti_starvation_with_zero_budget_and_u64_max_cost_no_overflow() {
    let mut planner = AssetShaderVariantWarmupPlanner::new(0, 2).expect("valid config");
    assert!(planner.enqueue_variant(make_spec(1, WarmupTier::CriticalBlocking, 100, u64::MAX, 0)));
    assert!(planner.enqueue_variant(make_spec(2, WarmupTier::CriticalBlocking, 50, 100, 0)));

    let f0 = planner.plan_next_frame(None);
    assert_eq!(f0.dispatched_keys, vec![ShaderVariantKey(1)]);
    assert_eq!(f0.planned_budget_us, u64::MAX);
    assert_eq!(f0.remaining_pending, 1);

    let f1 = planner.plan_next_frame(Some(0));
    assert_eq!(f1.dispatched_keys, vec![ShaderVariantKey(2)]);
    assert_eq!(f1.planned_budget_us, 100);
    assert_eq!(f1.remaining_pending, 0);

    planner
        .report_compile_succeeded(ShaderVariantKey(1), u64::MAX)
        .expect("1 in flight");
    planner
        .report_compile_succeeded(ShaderVariantKey(2), 1_000)
        .expect("2 in flight");
    assert_eq!(planner.total_actual_compile_us(), u64::MAX);
}

#[test]
fn illegal_transitions_errors_and_max_retries_boundaries() {
    assert_eq!(
        AssetShaderVariantWarmupPlanner::new(1_000, 0),
        Err(WarmupPlanError::InvalidConfig)
    );

    let mut planner = AssetShaderVariantWarmupPlanner::new(5_000, 2).expect("valid config");
    assert_eq!(
        planner.report_compile_succeeded(ShaderVariantKey(999), 10),
        Err(WarmupPlanError::VariantNotFound(ShaderVariantKey(999)))
    );
    assert_eq!(
        planner.report_compile_failed(ShaderVariantKey(999)),
        Err(WarmupPlanError::VariantNotFound(ShaderVariantKey(999)))
    );
    assert!(!planner.mark_cache_hit(ShaderVariantKey(999)));

    assert!(planner.enqueue_variant(make_spec(1, WarmupTier::CriticalBlocking, 10, 500, 0)));
    assert_eq!(
        planner.report_compile_succeeded(ShaderVariantKey(1), 500),
        Err(WarmupPlanError::VariantNotInFlight {
            key: ShaderVariantKey(1),
            state: VariantWarmupState::Pending,
        })
    );

    let _ = planner.plan_next_frame(None);
    assert_eq!(
        planner.report_compile_failed(ShaderVariantKey(1)),
        Ok(VariantWarmupState::FailedExhausted)
    );
    assert_eq!(
        planner.report_compile_failed(ShaderVariantKey(1)),
        Err(WarmupPlanError::VariantNotInFlight {
            key: ShaderVariantKey(1),
            state: VariantWarmupState::FailedExhausted,
        })
    );

    assert!(planner.enqueue_variant(make_spec(2, WarmupTier::CriticalBlocking, 10, 500, u8::MAX)));
    for attempt in 0..=u16::from(u8::MAX) {
        let plan = planner.plan_next_frame(None);
        assert_eq!(plan.dispatched_keys, vec![ShaderVariantKey(2)]);
        let state = planner
            .report_compile_failed(ShaderVariantKey(2))
            .expect("2 in flight");
        if attempt < u16::from(u8::MAX) {
            assert_eq!(state, VariantWarmupState::Pending);
        } else {
            assert_eq!(state, VariantWarmupState::FailedExhausted);
        }
    }
}

#[test]
fn cache_hit_frees_in_flight_and_warmed_enqueue_is_idempotent() {
    let mut planner = AssetShaderVariantWarmupPlanner::new(2_000, 1).expect("valid config");
    assert!(planner.enqueue_variant(make_spec(10, WarmupTier::CriticalBlocking, 50, 1_000, 1)));
    assert!(planner.enqueue_variant(make_spec(20, WarmupTier::VisibleNextFrame, 50, 1_000, 1)));

    let f0 = planner.plan_next_frame(None);
    assert_eq!(f0.dispatched_keys, vec![ShaderVariantKey(10)]);
    assert_eq!(planner.in_flight_count(), 1);

    assert!(planner.mark_cache_hit(ShaderVariantKey(10)));
    assert_eq!(planner.in_flight_count(), 0);
    assert_eq!(
        planner.variant_state(ShaderVariantKey(10)),
        Some(VariantWarmupState::Warmed)
    );
    assert!(!planner.mark_cache_hit(ShaderVariantKey(10)));
    assert!(!planner.enqueue_variant(make_spec(10, WarmupTier::CriticalBlocking, 99, 100, 2)));
    assert_eq!(
        planner.variant_state(ShaderVariantKey(10)),
        Some(VariantWarmupState::Warmed)
    );

    let f1 = planner.plan_next_frame(None);
    assert_eq!(f1.dispatched_keys, vec![ShaderVariantKey(20)]);
}

#[test]
fn pie_participant_lifecycle_and_state_hash_zero_residue() {
    let mut planner = AssetShaderVariantWarmupPlanner::new(4_000, 2).expect("valid config");
    assert_eq!(
        planner.participant_name(),
        "assets.asset_shader_variant_warmup_planner"
    );
    let clean_hash = PieParticipant::state_hash(&planner);

    planner.enqueue_variant(make_spec(1, WarmupTier::CriticalBlocking, 10, 1_000, 1));
    planner.enqueue_variant(make_spec(2, WarmupTier::VisibleNextFrame, 5, 1_500, 1));
    let snapshot_hash = PieParticipant::state_hash(&planner);
    assert_ne!(snapshot_hash, clean_hash);

    planner.capture_pie_snapshot();

    let f0 = planner.plan_next_frame(None);
    assert_eq!(f0.dispatched_keys.len(), 2);
    planner
        .report_compile_succeeded(ShaderVariantKey(1), 900)
        .expect("1 in flight");
    assert_ne!(PieParticipant::state_hash(&planner), snapshot_hash);

    planner.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&planner), clean_hash);
    assert_eq!(planner.frame_index(), 0);
    assert_eq!(planner.variant_count(), 0);
    assert_eq!(planner.in_flight_count(), 0);
    assert_eq!(planner.warmup_progress_permille(), 1000);

    planner.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&planner), snapshot_hash);
    assert_eq!(
        planner.variant_state(ShaderVariantKey(1)),
        Some(VariantWarmupState::Pending)
    );
    assert_eq!(
        planner.variant_state(ShaderVariantKey(2)),
        Some(VariantWarmupState::Pending)
    );

    planner.reset_for_pie();
    assert_eq!(planner.state_hash(), clean_hash);
}
