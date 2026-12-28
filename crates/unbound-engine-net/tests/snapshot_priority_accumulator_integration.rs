use unbound_engine_core::PieParticipant;
use unbound_engine_net::snapshot_priority_accumulator::{
    EntityReplicationCandidate, OversizePolicy, PRIORITY_BPS_SCALE, PriorityAccumulatorConfig,
    SnapshotPriorityAccumulator,
};

fn make_candidate(
    entity_id: u64,
    base_priority: u32,
    distance_weight_bps: u16,
    estimated_bytes: u32,
    is_dirty: bool,
    must_send_immediate: bool,
) -> EntityReplicationCandidate {
    EntityReplicationCandidate {
        entity_id,
        base_priority,
        distance_weight_bps,
        estimated_bytes,
        is_dirty,
        must_send_immediate,
    }
}

#[test]
fn accumulation_dirty_boost_budget_truncation_and_reset_on_send() {
    let config = PriorityAccumulatorConfig {
        dirty_boost_bps: 20_000, // 2.0x
        max_accumulated_score: 100_000,
        starvation_ticks: 10,
        oversize_policy: OversizePolicy::Skip,
    };
    let mut acc = SnapshotPriorityAccumulator::new(config);
    assert!(acc.register_peer(1));
    assert!(!acc.register_peer(1));

    // Entity 10: clean, 100 * 1.0 = 100
    // Entity 20: dirty, 100 * 1.0 * 2.0 = 200
    // Entity 30: clean, 150 * 0.5 = 75
    let candidates = [
        make_candidate(10, 100, PRIORITY_BPS_SCALE as u16, 60, false, false),
        make_candidate(20, 100, PRIORITY_BPS_SCALE as u16, 60, true, false),
        make_candidate(30, 150, 5_000, 60, false, false),
    ];

    // Budget fits only 1 entity (60 bytes). Entity 20 (score 200) must win.
    let plan1 = acc.schedule_tick(1, 100, &candidates);
    assert_eq!(plan1.selected_entities, vec![20]);
    assert_eq!(plan1.used_bytes, 60);
    assert_eq!(plan1.remaining_bytes, 40);
    assert_eq!(plan1.starved_rescued, 0);
    assert_eq!(plan1.deferred_count, 2);

    let state20 = acc.entity_accumulator_state(1, 20).unwrap();
    assert_eq!(state20.accumulated_score, 0);
    assert_eq!(state20.ticks_since_last_send, 0);
    assert_eq!(state20.total_sent_count, 1);

    let state10 = acc.entity_accumulator_state(1, 10).unwrap();
    assert_eq!(state10.accumulated_score, 100);
    assert_eq!(state10.ticks_since_last_send, 1);
    assert_eq!(state10.total_deferred_count, 1);

    // Tick 2: Entity 20 is now clean (delta=100), Entity 10 accumulates 100+100=200 -> Entity 10 wins!
    let tick2_candidates = [
        make_candidate(10, 100, PRIORITY_BPS_SCALE as u16, 60, false, false),
        make_candidate(20, 100, PRIORITY_BPS_SCALE as u16, 60, false, false),
        make_candidate(30, 150, 5_000, 60, false, false),
    ];
    let plan2 = acc.schedule_tick(1, 100, &tick2_candidates);
    assert_eq!(plan2.selected_entities, vec![10]);
    assert_eq!(plan2.deferred_count, 2);

    let state10_after = acc.entity_accumulator_state(1, 10).unwrap();
    assert_eq!(state10_after.accumulated_score, 0);
    assert_eq!(state10_after.ticks_since_last_send, 0);
    assert_eq!(state10_after.total_sent_count, 1);
}

#[test]
fn ordering_precedence_immediate_over_starved_over_score_over_entity_id() {
    let config = PriorityAccumulatorConfig {
        dirty_boost_bps: 10_000,
        max_accumulated_score: 1_000_000,
        starvation_ticks: 2,
        oversize_policy: OversizePolicy::Skip,
    };
    let mut acc = SnapshotPriorityAccumulator::new(config);

    // Tick 1: Only entity 50 (low priority) is deferred so it reaches ticks_since_last_send = 1.
    let plan1 = acc.schedule_tick(
        7,
        0,
        &[make_candidate(
            50,
            1,
            PRIORITY_BPS_SCALE as u16,
            20,
            false,
            false,
        )],
    );
    assert!(plan1.selected_entities.is_empty());
    assert_eq!(
        acc.entity_accumulator_state(7, 50)
            .unwrap()
            .ticks_since_last_send,
        1
    );

    // Tick 2:
    // - Entity 99: must_send_immediate = true, low score (1)
    // - Entity 50: starved (ticks_since_last_send becomes 2 >= 2), low score (2)
    // - Entity 30 & 10: equal high score (500), tie broken by entity_id ascending (10 before 30)
    let candidates = [
        make_candidate(30, 500, PRIORITY_BPS_SCALE as u16, 20, false, false),
        make_candidate(10, 500, PRIORITY_BPS_SCALE as u16, 20, false, false),
        make_candidate(50, 1, PRIORITY_BPS_SCALE as u16, 20, false, false),
        make_candidate(99, 1, PRIORITY_BPS_SCALE as u16, 20, false, true),
    ];

    let plan2 = acc.schedule_tick(7, 100, &candidates);
    assert_eq!(plan2.selected_entities, vec![99, 50, 10, 30]);
    assert_eq!(plan2.used_bytes, 80);
    assert_eq!(plan2.remaining_bytes, 20);
    assert_eq!(plan2.starved_rescued, 1);
    assert_eq!(plan2.deferred_count, 0);

    let state50 = acc.entity_accumulator_state(7, 50).unwrap();
    assert_eq!(state50.ticks_since_last_send, 0);
    assert_eq!(state50.accumulated_score, 0);
    assert_eq!(state50.total_starved_rescues, 1);
}

#[test]
fn oversize_policy_skip_vs_force_when_empty() {
    let oversize = make_candidate(1, 1_000, PRIORITY_BPS_SCALE as u16, 500, true, false);
    let small = make_candidate(2, 100, PRIORITY_BPS_SCALE as u16, 100, false, false);

    // Policy: Skip -> oversize entity is skipped, small entity is packed.
    let mut skip_acc = SnapshotPriorityAccumulator::new(PriorityAccumulatorConfig {
        oversize_policy: OversizePolicy::Skip,
        ..PriorityAccumulatorConfig::default()
    });
    let skip_plan = skip_acc.schedule_tick(1, 200, &[oversize, small]);
    assert_eq!(skip_plan.selected_entities, vec![2]);
    assert_eq!(skip_plan.used_bytes, 100);
    assert_eq!(skip_plan.remaining_bytes, 100);
    assert_eq!(skip_plan.deferred_count, 1);
    assert_eq!(
        skip_acc
            .entity_accumulator_state(1, 1)
            .unwrap()
            .ticks_since_last_send,
        1
    );

    // Policy: Skip with ALL oversize -> empty selection, no panic, starvation advances.
    let skip_all_oversize = skip_acc.schedule_tick(1, 200, &[oversize]);
    assert!(skip_all_oversize.selected_entities.is_empty());
    assert_eq!(skip_all_oversize.used_bytes, 0);
    assert_eq!(skip_all_oversize.remaining_bytes, 200);
    assert_eq!(skip_all_oversize.deferred_count, 1);
    assert_eq!(
        skip_acc
            .entity_accumulator_state(1, 1)
            .unwrap()
            .ticks_since_last_send,
        2
    );

    // Policy: ForceWhenEmpty -> highest-priority oversize entity is force-packed once, blocking further entities.
    let mut force_acc = SnapshotPriorityAccumulator::new(PriorityAccumulatorConfig {
        oversize_policy: OversizePolicy::ForceWhenEmpty,
        ..PriorityAccumulatorConfig::default()
    });
    let force_plan = force_acc.schedule_tick(1, 200, &[oversize, small]);
    assert_eq!(force_plan.selected_entities, vec![1]);
    assert_eq!(force_plan.used_bytes, 500);
    assert_eq!(force_plan.remaining_bytes, 0);
    assert_eq!(force_plan.deferred_count, 1);
}

#[test]
fn zero_budget_empty_candidates_zero_bytes_and_duplicate_dedup() {
    let mut acc = SnapshotPriorityAccumulator::default();

    // Empty candidates -> safe empty plan.
    let empty_plan = acc.schedule_tick(1, 512, &[]);
    assert!(empty_plan.selected_entities.is_empty());
    assert_eq!(empty_plan.used_bytes, 0);
    assert_eq!(empty_plan.remaining_bytes, 512);
    assert_eq!(empty_plan.deferred_count, 0);

    // Zero budget -> safe empty plan, advances unsent counters.
    let c0 = make_candidate(1, 200, PRIORITY_BPS_SCALE as u16, 0, false, false);
    let c1 = make_candidate(2, 300, PRIORITY_BPS_SCALE as u16, 64, false, false);
    let zero_budget_plan = acc.schedule_tick(1, 0, &[c0, c1]);
    assert!(zero_budget_plan.selected_entities.is_empty());
    assert_eq!(zero_budget_plan.used_bytes, 0);
    assert_eq!(zero_budget_plan.remaining_bytes, 0);
    assert_eq!(zero_budget_plan.deferred_count, 2);

    // Zero-byte entity packs cleanly without infinite loop; duplicate entity_id merges deterministically.
    let dup_a = make_candidate(42, 100, 5_000, 32, false, false);
    let dup_b = make_candidate(42, 400, 10_000, 64, true, true);
    let zero_byte = make_candidate(99, 50, 10_000, 0, false, false);

    let plan = acc.schedule_tick(1, 100, &[dup_a, zero_byte, dup_b]);
    assert_eq!(plan.selected_entities, vec![42, 99]);
    assert_eq!(plan.used_bytes, 64);
    assert_eq!(plan.remaining_bytes, 36);
    assert_eq!(plan.deferred_count, 0);
}

#[test]
fn saturation_and_max_score_clamp_never_overflow() {
    let config = PriorityAccumulatorConfig {
        dirty_boost_bps: u32::MAX,
        max_accumulated_score: 50_000,
        starvation_ticks: 5,
        oversize_policy: OversizePolicy::Skip,
    };
    let mut acc = SnapshotPriorityAccumulator::new(config);
    let extreme = make_candidate(1, u32::MAX, u16::MAX, 1_000, true, false);

    // Deferred repeatedly under small budget -> score saturates and clamps cleanly to 50_000.
    for _ in 0..5 {
        let plan = acc.schedule_tick(1, 100, &[extreme]);
        assert!(plan.selected_entities.is_empty());
    }
    let state = acc.entity_accumulator_state(1, 1).unwrap();
    assert_eq!(state.accumulated_score, 50_000);
    assert_eq!(state.ticks_since_last_send, 5);
}

#[test]
fn permutation_invariance_for_plan_and_state_hash() {
    let config = PriorityAccumulatorConfig {
        dirty_boost_bps: 17_500,
        max_accumulated_score: 1_000_000,
        starvation_ticks: 3,
        oversize_policy: OversizePolicy::Skip,
    };

    let base_candidates = [
        make_candidate(5, 120, 10_000, 40, false, false),
        make_candidate(2, 120, 10_000, 40, false, false),
        make_candidate(9, 80, 15_000, 40, true, false),
        make_candidate(2, 200, 12_000, 50, true, false), // duplicate entity_id=2
        make_candidate(7, 50, 8_000, 30, false, true),
        make_candidate(11, 90, 9_000, 0, false, false),
    ];

    let shuffled_candidates = [
        base_candidates[4],
        base_candidates[3],
        base_candidates[5],
        base_candidates[0],
        base_candidates[2],
        base_candidates[1],
    ];

    let mut acc_a = SnapshotPriorityAccumulator::new(config);
    let mut acc_b = SnapshotPriorityAccumulator::new(config);

    for tick in 0..8 {
        let budget = if tick % 3 == 0 { 80 } else { 120 };
        let plan_a = acc_a.schedule_tick(100, budget, &base_candidates);
        let plan_b = acc_b.schedule_tick(100, budget, &shuffled_candidates);
        assert_eq!(plan_a, plan_b, "plan diverged at tick {tick}");
        assert_eq!(
            acc_a.state_hash(),
            acc_b.state_hash(),
            "state_hash diverged at tick {tick}"
        );
    }
}

#[test]
fn peer_and_entity_removal_and_pie_zero_residual_hash() {
    let config = PriorityAccumulatorConfig::default();
    let fresh = SnapshotPriorityAccumulator::new(config);
    let fresh_hash = fresh.state_hash();

    let mut acc = SnapshotPriorityAccumulator::new(config);
    assert_eq!(acc.state_hash(), fresh_hash);

    acc.register_peer(1);
    acc.register_peer(2);
    let c1 = make_candidate(10, 300, 10_000, 50, true, false);
    let c2 = make_candidate(20, 200, 10_000, 50, false, false);
    acc.schedule_tick(1, 60, &[c1, c2]);
    acc.schedule_tick(2, 60, &[c2]);
    assert_ne!(acc.state_hash(), fresh_hash);
    assert_eq!(acc.peer_count(), 2);
    assert_eq!(acc.peer_entity_count(1), 2);

    // Capture PIE snapshot, mutate, restore, verify exact hash match.
    acc.capture_pie_snapshot();
    let snap_hash = acc.state_hash();
    assert!(acc.remove_entity(1, 20));
    assert!(!acc.remove_entity(1, 20));
    assert!(acc.remove_peer(2));
    assert!(!acc.remove_peer(2));
    assert_ne!(acc.state_hash(), snap_hash);

    acc.restore_pie_snapshot();
    assert_eq!(acc.state_hash(), snap_hash);
    assert_eq!(acc.peer_count(), 2);

    // PIE teardown reset must leave zero residual state vs freshly constructed instance.
    acc.reset_for_pie();
    assert_eq!(acc.peer_count(), 0);
    assert_eq!(acc.state_hash(), fresh_hash);
}
