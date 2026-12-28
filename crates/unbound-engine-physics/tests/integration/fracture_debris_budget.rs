use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;
use unbound_engine_physics::{
    DebrisBudgetConfig, DebrisBudgetError, DebrisCategoryId, DebrisId, DebrisPriority, DebrisState,
    FRACTURE_DEBRIS_BUDGET_HASH_DOMAIN, FractureDebrisBudget,
};

#[test]
fn global_quota_evicts_in_exact_deterministic_order() {
    let config = DebrisBudgetConfig {
        max_total_debris: 4,
        default_category_max_debris: 10,
        category_max_debris: BTreeMap::new(),
        sleep_speed_sq_threshold: 0.05,
        sleep_consecutive_ticks: 2,
    };
    let mut budget = FractureDebrisBudget::try_new(config).expect("valid config");
    let cat = DebrisCategoryId::new(1);

    // 1: Active, HIGH, ttl=50, low speed -> will sleep after 2 ticks
    let id_sleeping_high = budget
        .spawn(cat, DebrisPriority::HIGH, 0, 50, 0.01)
        .expect("spawn 1")
        .id;
    // 2: Active, LOW, ttl=40, high speed -> stays active
    let id_active_low_long = budget
        .spawn(cat, DebrisPriority::LOW, 0, 40, 2.0)
        .expect("spawn 2")
        .id;
    // 3: Active, LOW, ttl=20, high speed -> stays active (shorter TTL than #2)
    let id_active_low_short_a = budget
        .spawn(cat, DebrisPriority::LOW, 0, 20, 2.0)
        .expect("spawn 3")
        .id;
    // 4: Active, LOW, ttl=20, high speed -> stays active (same TTL as #3, larger DebrisId)
    let id_active_low_short_b = budget
        .spawn(cat, DebrisPriority::LOW, 0, 20, 2.0)
        .expect("spawn 4")
        .id;

    // Advance 2 ticks so id_sleeping_high transitions to Sleeping.
    let step1 = budget.step_tick(1).expect("step 1");
    assert!(step1.newly_sleeping_ids.is_empty());
    let step2 = budget.step_tick(2).expect("step 2");
    assert_eq!(step2.newly_sleeping_ids, vec![id_sleeping_high]);
    assert_eq!(
        budget.get(id_sleeping_high).map(|e| e.state),
        Some(DebrisState::Sleeping)
    );

    // Spawn #5 -> must evict Sleeping entry FIRST even though it has HIGH priority and longest TTL.
    let out5 = budget
        .spawn(cat, DebrisPriority::CRITICAL, 2, 100, 3.0)
        .expect("spawn 5");
    assert_eq!(out5.evicted.len(), 1);
    assert_eq!(out5.evicted[0].id, id_sleeping_high);
    assert_eq!(out5.evicted[0].state, DebrisState::Evicted);

    // Spawn #6 -> all remaining candidates are Active.
    // Tie between #3 and #4 on (Active, LOW, remaining_ttl=18) -> smaller DebrisId (#3) evicted first.
    let out6 = budget
        .spawn(cat, DebrisPriority::CRITICAL, 2, 100, 3.0)
        .expect("spawn 6");
    assert_eq!(out6.evicted.len(), 1);
    assert_eq!(out6.evicted[0].id, id_active_low_short_a);

    // Spawn #7 -> #4 has shorter remaining TTL (18) than #2 (38) -> #4 evicted next.
    let out7 = budget
        .spawn(cat, DebrisPriority::CRITICAL, 2, 100, 3.0)
        .expect("spawn 7");
    assert_eq!(out7.evicted.len(), 1);
    assert_eq!(out7.evicted[0].id, id_active_low_short_b);

    // Spawn #8 -> #2 (LOW) evicted before any CRITICAL entry.
    let out8 = budget
        .spawn(cat, DebrisPriority::CRITICAL, 2, 100, 3.0)
        .expect("spawn 8");
    assert_eq!(out8.evicted.len(), 1);
    assert_eq!(out8.evicted[0].id, id_active_low_long);
    assert_eq!(budget.len(), 4);
}

#[test]
fn per_category_quota_evicts_only_within_target_category() {
    let mut config = DebrisBudgetConfig {
        max_total_debris: 10,
        default_category_max_debris: 2,
        category_max_debris: BTreeMap::new(),
        sleep_speed_sq_threshold: 0.04,
        sleep_consecutive_ticks: 2,
    };
    let glass = DebrisCategoryId::new(1);
    let stone = DebrisCategoryId::new(2);
    config.set_category_limit(glass, 2);
    config.set_category_limit(stone, 3);

    let mut budget = FractureDebrisBudget::try_new(config).expect("valid config");

    let g1 = budget
        .spawn(glass, DebrisPriority::NORMAL, 0, 30, 1.0)
        .expect("g1")
        .id;
    let g2 = budget
        .spawn(glass, DebrisPriority::HIGH, 0, 30, 1.0)
        .expect("g2")
        .id;
    let s1 = budget
        .spawn(stone, DebrisPriority::LOW, 0, 5, 0.0)
        .expect("s1")
        .id;

    // Make stone entry sleep so globally it would be a higher-priority eviction candidate.
    budget.step_tick(1).expect("t1");
    budget.step_tick(2).expect("t2");
    assert_eq!(budget.get(s1).map(|e| e.state), Some(DebrisState::Sleeping));

    // Spawning a 3rd glass piece hits glass quota (2) while total (3) < global cap (10).
    // Must evict from glass (g1: NORMAL < g2: HIGH), leaving stone s1 untouched.
    let g3 = budget
        .spawn(glass, DebrisPriority::HIGH, 2, 30, 1.0)
        .expect("g3");
    assert_eq!(g3.evicted.len(), 1);
    assert_eq!(g3.evicted[0].id, g1);
    assert!(budget.get(g1).is_none());
    assert!(budget.get(g2).is_some());
    assert!(budget.get(s1).is_some());
    assert_eq!(budget.category_count(glass), 2);
    assert_eq!(budget.category_count(stone), 1);
}

#[test]
fn consecutive_low_speed_sleep_wake_and_ttl_reclamation() {
    let config = DebrisBudgetConfig {
        max_total_debris: 16,
        default_category_max_debris: 16,
        category_max_debris: BTreeMap::new(),
        sleep_speed_sq_threshold: 0.10,
        sleep_consecutive_ticks: 3,
    };
    let mut budget = FractureDebrisBudget::try_new(config).expect("valid config");
    let cat = DebrisCategoryId::new(7);

    let d1 = budget
        .spawn(cat, DebrisPriority::NORMAL, 0, 6, 0.05)
        .expect("d1")
        .id;
    let d2 = budget
        .spawn(cat, DebrisPriority::NORMAL, 0, 4, 0.05)
        .expect("d2")
        .id;

    // Tick 1 & 2: both accumulate low_speed_ticks (1, 2), still Active.
    let r1 = budget.step_tick(1).expect("r1");
    assert!(r1.newly_sleeping_ids.is_empty());
    assert!(r1.reclaimed_ids.is_empty());
    assert_eq!(r1.active_count, 2);

    let r2 = budget.step_tick(2).expect("r2");
    assert!(r2.newly_sleeping_ids.is_empty());
    assert_eq!(budget.get(d1).map(|e| e.low_speed_ticks), Some(2));

    // Tick 3: both reach 3 consecutive low-speed ticks -> sleep in ascending DebrisId order.
    let r3 = budget.step_tick(3).expect("r3");
    assert_eq!(r3.newly_sleeping_ids, vec![d1, d2]);
    assert_eq!(r3.sleeping_count, 2);
    assert_eq!(r3.active_count, 0);

    // Wake d1 by injecting high linear velocity squared.
    let new_state = budget.update_linear_speed_sq(d1, 2.5).expect("wake d1");
    assert_eq!(new_state, DebrisState::Active);
    assert_eq!(budget.get(d1).map(|e| e.low_speed_ticks), Some(0));

    // Tick 4: d2 reaches TTL=4 and is reclaimed; d1 remains Active with remaining_ttl=2.
    let r4 = budget.step_tick(4).expect("r4");
    assert_eq!(r4.reclaimed_ids, vec![d2]);
    assert!(budget.get(d2).is_none());
    assert_eq!(r4.active_count, 1);
    assert_eq!(r4.sleeping_count, 0);
    assert_eq!(budget.get(d1).map(|e| e.remaining_ttl_ticks), Some(2));

    // Tick 6: d1 reaches TTL=6 and is reclaimed.
    let r6 = budget.step_tick(6).expect("r6");
    assert_eq!(r6.reclaimed_ids, vec![d1]);
    assert_eq!(r6.total_live_count, 0);
    assert!(budget.is_empty());
    assert_eq!(budget.category_count(cat), 0);
}

#[test]
fn boundary_inputs_never_panic_and_return_explicit_errors() {
    // 1. Zero global capacity
    let zero_global = DebrisBudgetConfig {
        max_total_debris: 0,
        ..DebrisBudgetConfig::default()
    };
    let mut budget_zero_global = FractureDebrisBudget::new(zero_global);
    assert_eq!(
        budget_zero_global.spawn(
            DebrisCategoryId::DEFAULT,
            DebrisPriority::NORMAL,
            0,
            10,
            1.0
        ),
        Err(DebrisBudgetError::ZeroGlobalCapacity)
    );
    assert!(budget_zero_global.step_tick(5).is_ok());

    // 2. Zero category capacity
    let mut zero_cat_cfg = DebrisBudgetConfig::default();
    let blocked_cat = DebrisCategoryId::new(99);
    zero_cat_cfg.set_category_limit(blocked_cat, 0);
    let mut budget = FractureDebrisBudget::try_new(zero_cat_cfg).expect("valid config");
    assert_eq!(
        budget.spawn(blocked_cat, DebrisPriority::NORMAL, 0, 10, 1.0),
        Err(DebrisBudgetError::ZeroCategoryCapacity {
            category: blocked_cat
        })
    );

    // 3. Zero TTL
    assert_eq!(
        budget.spawn(DebrisCategoryId::DEFAULT, DebrisPriority::NORMAL, 0, 0, 1.0),
        Err(DebrisBudgetError::ZeroTtl)
    );

    // 4. NaN, +Inf, -Inf, negative linear speed squared
    for bad_speed in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.001] {
        let err = budget
            .spawn(
                DebrisCategoryId::DEFAULT,
                DebrisPriority::NORMAL,
                0,
                10,
                bad_speed,
            )
            .expect_err("non-finite or negative speed must fail");
        assert!(matches!(err, DebrisBudgetError::InvalidLinearSpeedSq(_)));
    }

    // 5. Invalid config validation vs. safe sanitization in ::new()
    let bad_cfg = DebrisBudgetConfig {
        sleep_speed_sq_threshold: f32::NAN,
        sleep_consecutive_ticks: 0,
        ..DebrisBudgetConfig::default()
    };
    assert!(matches!(
        FractureDebrisBudget::try_new(bad_cfg.clone()),
        Err(DebrisBudgetError::InvalidSleepSpeedSqThreshold(_))
    ));
    let sanitized_budget = FractureDebrisBudget::new(bad_cfg);
    assert_eq!(sanitized_budget.config().sleep_speed_sq_threshold, 0.0);
    assert_eq!(sanitized_budget.config().sleep_consecutive_ticks, 1);

    // 6. Unknown DebrisId, duplicate release, and tick rollback
    let spawned = budget
        .spawn(
            DebrisCategoryId::DEFAULT,
            DebrisPriority::NORMAL,
            5,
            10,
            1.0,
        )
        .expect("spawn ok")
        .id;
    assert_eq!(
        budget.step_tick(4),
        Err(DebrisBudgetError::TickRollback {
            current_tick: 5,
            requested_tick: 4
        })
    );
    assert_eq!(
        budget.spawn(
            DebrisCategoryId::DEFAULT,
            DebrisPriority::NORMAL,
            4,
            10,
            1.0
        ),
        Err(DebrisBudgetError::TickRollback {
            current_tick: 5,
            requested_tick: 4
        })
    );
    assert!(matches!(
        budget.update_linear_speed_sq(spawned, f32::NAN),
        Err(DebrisBudgetError::InvalidLinearSpeedSq(_))
    ));
    assert_eq!(
        budget.update_linear_speed_sq(DebrisId::new(9999), 1.0),
        Err(DebrisBudgetError::UnknownDebrisId(DebrisId::new(9999)))
    );

    let released = budget.release(spawned).expect("first release ok");
    assert_eq!(released.state, DebrisState::Evicted);
    assert_eq!(
        budget.release(spawned),
        Err(DebrisBudgetError::UnknownDebrisId(spawned))
    );
}

#[test]
fn dual_run_state_hash_bit_exact_and_pie_zero_residue() {
    assert_eq!(
        FRACTURE_DEBRIS_BUDGET_HASH_DOMAIN,
        b"unbound.physics.fracture_debris_budget.v1"
    );

    let run_scenario = || -> (FractureDebrisBudget, [u8; 32], Vec<[u8; 32]>) {
        let mut config = DebrisBudgetConfig {
            max_total_debris: 6,
            default_category_max_debris: 3,
            category_max_debris: BTreeMap::new(),
            sleep_speed_sq_threshold: 0.09,
            sleep_consecutive_ticks: 2,
        };
        config.set_category_limit(DebrisCategoryId::new(2), 4);
        let mut budget = FractureDebrisBudget::try_new(config).expect("valid config");
        let initial_hash = budget.state_hash();
        let mut timeline_hashes = Vec::new();

        for tick in 0..12_u64 {
            let cat = DebrisCategoryId::new((tick % 3) as u32);
            let prio = DebrisPriority::new(((tick * 37) % 250) as u16);
            let speed_sq = if tick % 2 == 0 { 0.02 } else { 1.5 };
            let _ = budget.spawn(cat, prio, tick, 8 + (tick % 5), speed_sq);
            let _ = budget.step_tick(tick + 1);
            timeline_hashes.push(budget.state_hash());
        }
        (budget, initial_hash, timeline_hashes)
    };

    let (mut run_a, init_a, hashes_a) = run_scenario();
    let (run_b, init_b, hashes_b) = run_scenario();
    assert_eq!(init_a, init_b);
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash_hex(), run_b.state_hash_hex());

    // PIE capture -> mutate -> restore roundtrip must match bit-for-bit.
    assert_eq!(run_a.participant_name(), "physics.fracture_debris_budget");
    let pre_pie_hash = <FractureDebrisBudget as PieParticipant>::state_hash(&run_a);
    run_a.capture_pie_snapshot();

    let next_tick = run_a.current_tick() + 1;
    let _ = run_a.spawn(
        DebrisCategoryId::new(1),
        DebrisPriority::CRITICAL,
        next_tick,
        20,
        5.0,
    );
    let _ = run_a.step_tick(next_tick + 3);
    assert_ne!(run_a.state_hash(), pre_pie_hash);

    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), pre_pie_hash);

    // PIE reset must leave zero residue and match initial fresh state hash bit-for-bit.
    run_a.reset_pie_state();
    assert!(run_a.is_empty());
    assert_eq!(run_a.current_tick(), 0);
    assert_eq!(run_a.next_debris_id(), 1);
    assert_eq!(run_a.state_hash(), init_a);
}
