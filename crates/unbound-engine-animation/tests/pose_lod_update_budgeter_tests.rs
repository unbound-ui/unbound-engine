use unbound_engine_animation::{
    AnimActorId, POSE_LOD_UPDATE_BUDGETER_HASH_DOMAIN, PoseLodActorInput, PoseLodBudgetConfig,
    PoseLodTier, PoseLodUpdateBudgeter,
};
use unbound_engine_core::PieParticipant;

fn sample_config(max_evals_per_tick: usize) -> PoseLodBudgetConfig {
    PoseLodBudgetConfig {
        max_evals_per_tick,
        lod1_dist_sq_mm2: 1_000,
        lod2_dist_sq_mm2: 4_000,
        cull_dist_sq_mm2: 10_000,
        hysteresis_bps: 1_000,
        max_catchup_dt_us: 100_000,
        starvation_max_ticks: 3,
    }
}

fn actor_input(
    id: u64,
    dist_sq_mm2: u64,
    visible: bool,
    priority: u16,
    force_full_rate: bool,
) -> PoseLodActorInput {
    PoseLodActorInput {
        actor_id: AnimActorId(id),
        dist_sq_mm2,
        visible,
        priority,
        force_full_rate,
    }
}

#[test]
fn lod_cadence_and_phase_conservation_across_all_tiers() {
    let mut budgeter = PoseLodUpdateBudgeter::new(sample_config(16));
    let dt = 16_000;
    let inputs = [
        actor_input(1, 500, true, 10, false),
        actor_input(2, 2_000, true, 10, false),
        actor_input(3, 6_000, true, 10, false),
        actor_input(4, 12_000, true, 10, false),
    ];

    let mut eval_counts = [0_u32; 4];
    let mut total_eval_dt = [0_u32; 4];

    for tick in 1..=8_u64 {
        let decisions = budgeter.plan_tick(tick, dt, &inputs);
        assert_eq!(decisions.len(), 4);
        assert_eq!(decisions[0].tier, PoseLodTier::FullRate);
        assert_eq!(decisions[1].tier, PoseLodTier::HalfRate);
        assert_eq!(decisions[2].tier, PoseLodTier::QuarterRate);
        assert_eq!(decisions[3].tier, PoseLodTier::CulledDormant);

        for (idx, d) in decisions.iter().enumerate() {
            assert!(!d.deferred_by_budget);
            if d.should_evaluate {
                eval_counts[idx] += 1;
                total_eval_dt[idx] += d.eval_dt_us;
            } else {
                assert_eq!(d.eval_dt_us, 0);
            }
        }
    }

    assert_eq!(eval_counts, [8, 4, 2, 0]);
    assert_eq!(total_eval_dt[0], 8 * dt);
    assert_eq!(total_eval_dt[1], 8 * dt);
    assert_eq!(total_eval_dt[2], 8 * dt);
    assert_eq!(total_eval_dt[3], 0);
    assert_eq!(budgeter.pending_dt_us(AnimActorId(1)), 0);
    assert_eq!(budgeter.pending_dt_us(AnimActorId(2)), 0);
    assert_eq!(budgeter.pending_dt_us(AnimActorId(3)), 0);
    assert_eq!(budgeter.pending_dt_us(AnimActorId(4)), 100_000);
}

#[test]
fn hysteresis_prevents_boundary_oscillation_on_upgrade() {
    let mut budgeter = PoseLodUpdateBudgeter::new(sample_config(8));
    let id = AnimActorId(42);

    let d1 = budgeter.plan_tick(1, 16_000, &[actor_input(42, 1_000, true, 5, false)]);
    assert_eq!(d1[0].tier, PoseLodTier::HalfRate);

    let d2 = budgeter.plan_tick(2, 16_000, &[actor_input(42, 950, true, 5, false)]);
    assert_eq!(d2[0].tier, PoseLodTier::HalfRate);

    let d3 = budgeter.plan_tick(3, 16_000, &[actor_input(42, 901, true, 5, false)]);
    assert_eq!(d3[0].tier, PoseLodTier::HalfRate);

    let d4 = budgeter.plan_tick(4, 16_000, &[actor_input(42, 900, true, 5, false)]);
    assert_eq!(d4[0].tier, PoseLodTier::FullRate);
    assert!(d4[0].should_evaluate);

    let d5 = budgeter.plan_tick(5, 16_000, &[actor_input(42, 999, true, 5, false)]);
    assert_eq!(d5[0].tier, PoseLodTier::FullRate);

    let d6 = budgeter.plan_tick(6, 16_000, &[actor_input(42, 4_000, true, 5, false)]);
    assert_eq!(d6[0].tier, PoseLodTier::QuarterRate);

    let d7 = budgeter.plan_tick(7, 16_000, &[actor_input(42, 3_601, true, 5, false)]);
    assert_eq!(d7[0].tier, PoseLodTier::QuarterRate);

    let d8 = budgeter.plan_tick(8, 16_000, &[actor_input(42, 3_600, true, 5, false)]);
    assert_eq!(d8[0].tier, PoseLodTier::HalfRate);
    assert_eq!(budgeter.actor_tier(id), Some(PoseLodTier::HalfRate));
}

#[test]
fn offscreen_culling_accumulates_clamped_dt_and_catches_up_on_visibility_restore() {
    let mut budgeter = PoseLodUpdateBudgeter::new(sample_config(4));
    let id = AnimActorId(9);

    for tick in 1..=10_u64 {
        let d = budgeter.plan_tick(tick, 20_000, &[actor_input(9, 100, false, 1, false)]);
        assert_eq!(d[0].tier, PoseLodTier::CulledDormant);
        assert!(!d[0].should_evaluate);
        assert!(!d[0].deferred_by_budget);
    }
    assert_eq!(budgeter.pending_dt_us(id), 100_000);

    let restored = budgeter.plan_tick(11, 20_000, &[actor_input(9, 100, true, 1, false)]);
    assert_eq!(restored[0].tier, PoseLodTier::FullRate);
    assert!(restored[0].should_evaluate);
    assert_eq!(restored[0].eval_dt_us, 100_000);
    assert_eq!(budgeter.pending_dt_us(id), 0);
}

#[test]
fn budget_hard_cap_ordering_and_starvation_promotion() {
    let mut cfg = sample_config(2);
    cfg.starvation_max_ticks = 2;
    let mut budgeter = PoseLodUpdateBudgeter::new(cfg);

    let inputs = [
        actor_input(10, 100, true, 50, false),
        actor_input(20, 100, true, 10, true),
        actor_input(30, 100, true, 50, false),
        actor_input(40, 100, true, 5, false),
    ];

    let t1 = budgeter.plan_tick(1, 16_000, &inputs);
    let eval_ids_t1: Vec<u64> = t1
        .iter()
        .filter(|d| d.should_evaluate)
        .map(|d| d.actor_id.0)
        .collect();
    assert_eq!(eval_ids_t1, vec![10, 20]);
    assert!(
        t1.iter()
            .find(|d| d.actor_id.0 == 30)
            .unwrap()
            .deferred_by_budget
    );
    assert!(
        t1.iter()
            .find(|d| d.actor_id.0 == 40)
            .unwrap()
            .deferred_by_budget
    );

    let t2 = budgeter.plan_tick(2, 16_000, &inputs);
    let eval_ids_t2: Vec<u64> = t2
        .iter()
        .filter(|d| d.should_evaluate)
        .map(|d| d.actor_id.0)
        .collect();
    assert_eq!(eval_ids_t2, vec![20, 30]);
    assert_eq!(
        t2.iter().find(|d| d.actor_id.0 == 30).unwrap().eval_dt_us,
        32_000
    );

    let t3 = budgeter.plan_tick(3, 16_000, &inputs);
    let eval_ids_t3: Vec<u64> = t3
        .iter()
        .filter(|d| d.should_evaluate)
        .map(|d| d.actor_id.0)
        .collect();
    assert_eq!(eval_ids_t3, vec![20, 40]);
    assert_eq!(
        t3.iter().find(|d| d.actor_id.0 == 40).unwrap().eval_dt_us,
        48_000
    );
}

#[test]
fn force_full_rate_still_respects_hard_budget_cap() {
    let mut budgeter = PoseLodUpdateBudgeter::new(sample_config(1));
    let inputs = [
        actor_input(5, 50_000, false, 1, true),
        actor_input(2, 50_000, false, 1, true),
        actor_input(9, 50_000, false, 100, true),
    ];

    let decisions = budgeter.plan_tick(1, 16_000, &inputs);
    let eval_count = decisions.iter().filter(|d| d.should_evaluate).count();
    assert_eq!(eval_count, 1);
    assert!(
        decisions
            .iter()
            .find(|d| d.actor_id.0 == 9)
            .unwrap()
            .should_evaluate
    );
    assert!(
        decisions
            .iter()
            .find(|d| d.actor_id.0 == 2)
            .unwrap()
            .deferred_by_budget
    );
    assert!(
        decisions
            .iter()
            .find(|d| d.actor_id.0 == 5)
            .unwrap()
            .deferred_by_budget
    );
}

#[test]
fn boundary_zero_panic_empty_duplicate_zero_budget_zero_dt_and_inverted_thresholds() {
    let inverted_cfg = PoseLodBudgetConfig {
        max_evals_per_tick: 0,
        lod1_dist_sq_mm2: 8_000,
        lod2_dist_sq_mm2: 2_000,
        cull_dist_sq_mm2: 500,
        hysteresis_bps: 99_999,
        max_catchup_dt_us: 50_000,
        starvation_max_ticks: 0,
    };
    let mut budgeter = PoseLodUpdateBudgeter::new(inverted_cfg);
    assert!(budgeter.plan_tick(1, 16_000, &[]).is_empty());

    let dup_inputs = [
        actor_input(1, 100, true, 1, false),
        actor_input(1, 3_000, true, 99, false),
    ];
    let decisions = budgeter.plan_tick(2, 0, &dup_inputs);
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].actor_id, AnimActorId(1));
    assert_eq!(decisions[0].tier, PoseLodTier::QuarterRate);
    assert!(!decisions[0].should_evaluate);
    assert_eq!(decisions[0].eval_dt_us, 0);

    let force_decisions = budgeter.plan_tick(3, 16_000, &[actor_input(1, 0, true, 10, true)]);
    assert_eq!(force_decisions.len(), 1);
    assert!(!force_decisions[0].should_evaluate);
    assert!(force_decisions[0].deferred_by_budget);
}

#[test]
fn permutation_invariance_state_hash_domain_and_pie_zero_residue() {
    assert_eq!(
        POSE_LOD_UPDATE_BUDGETER_HASH_DOMAIN,
        b"unbound.animation.pose_lod_update_budgeter.v1"
    );

    let cfg = sample_config(2);
    let fresh_hash = PoseLodUpdateBudgeter::new(cfg).state_hash();

    let mut a = PoseLodUpdateBudgeter::new(cfg);
    let mut b = PoseLodUpdateBudgeter::new(cfg);

    let forward = [
        actor_input(1, 100, true, 20, false),
        actor_input(2, 1_500, true, 10, false),
        actor_input(3, 5_000, true, 30, false),
        actor_input(4, 12_000, false, 40, false),
    ];
    let reversed = [forward[3], forward[2], forward[1], forward[0]];

    for tick in 1..=12_u64 {
        let da = a.plan_tick(tick, 16_667, &forward);
        let db = b.plan_tick(tick, 16_667, &reversed);
        assert_eq!(da, db);
        assert_eq!(a.state_hash(), b.state_hash());
    }

    assert_ne!(a.state_hash(), fresh_hash);

    a.capture_pie_snapshot();
    let mid_hash = a.state_hash();
    let _ = a.plan_tick(13, 16_667, &forward);
    assert_ne!(a.state_hash(), mid_hash);
    a.restore_pie_snapshot();
    assert_eq!(a.state_hash(), mid_hash);

    a.reset_for_pie();
    assert_eq!(a.actor_count(), 0);
    assert_eq!(a.current_tick(), 0);
    assert_eq!(a.state_hash(), fresh_hash);

    b.reset_pie_state();
    assert_eq!(b.state_hash(), fresh_hash);
}
