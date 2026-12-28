use unbound_engine_core::{
    AGGRO_THREAT_TABLE_HASH_DOMAIN, AggroConfig, AggroDecision, AggroOwnerId, AggroRangeBand,
    AggroTargetId, AggroThreatTable, PieParticipant, TauntOverride,
};

#[test]
fn melee_and_ranged_ot_hysteresis_and_u128_overflow_safety() {
    let mut table = AggroThreatTable::new(AggroConfig {
        max_targets_per_owner: 8,
        melee_ot_threshold_bps: 11_000,
        ranged_ot_threshold_bps: 13_000,
        decay_per_tick_bps: 0,
        min_threat_floor: 1,
        taunt_bonus_bps: 10_000,
    });
    let boss = AggroOwnerId(1);
    let tank = AggroTargetId(10);
    let melee_dps = AggroTargetId(20);
    let ranged_dps = AggroTargetId(30);

    let d0 = table.add_threat(boss, tank, 1_000, AggroRangeBand::Melee, 1);
    assert_eq!(
        d0,
        AggroDecision {
            active_target: Some(tank),
            switched: true,
            taunt_active: false,
            active_threat: 1_000,
        }
    );

    let d1 = table.add_threat(boss, melee_dps, 1_099, AggroRangeBand::Melee, 2);
    assert_eq!(d1.active_target, Some(tank));
    assert!(!d1.switched);
    assert_eq!(d1.active_threat, 1_000);

    let d2 = table.add_threat(boss, ranged_dps, 1_299, AggroRangeBand::Ranged, 3);
    assert_eq!(d2.active_target, Some(tank));
    assert!(!d2.switched);

    let d3 = table.add_threat(boss, melee_dps, 1, AggroRangeBand::Melee, 4);
    assert_eq!(d3.active_target, Some(melee_dps));
    assert!(d3.switched);
    assert_eq!(d3.active_threat, 1_100);

    let d4 = table.add_threat(boss, ranged_dps, 130, AggroRangeBand::Ranged, 5);
    assert_eq!(d4.active_target, Some(melee_dps));
    assert!(!d4.switched);

    let d5 = table.add_threat(boss, ranged_dps, 1, AggroRangeBand::Ranged, 6);
    assert_eq!(d5.active_target, Some(ranged_dps));
    assert!(d5.switched);
    assert_eq!(d5.active_threat, 1_430);

    let big_boss = AggroOwnerId(2);
    let t_a = AggroTargetId(1);
    let t_b = AggroTargetId(2);
    let _ = table.add_threat(big_boss, t_a, i64::MAX, AggroRangeBand::Melee, 10);
    let _ = table.add_threat(big_boss, t_a, i64::MAX, AggroRangeBand::Melee, 11);
    let _ = table.add_threat(big_boss, t_b, i64::MAX, AggroRangeBand::Melee, 12);
    let d_big = table.add_threat(big_boss, t_b, i64::MAX, AggroRangeBand::Melee, 13);
    assert_eq!(d_big.active_target, Some(t_a));
    assert!(!d_big.switched);
}

#[test]
fn tie_break_is_deterministic_by_target_id_independent_of_insertion_order() {
    let cfg = AggroConfig {
        melee_ot_threshold_bps: 10_000,
        ranged_ot_threshold_bps: 10_000,
        ..AggroConfig::default()
    };
    let owner = AggroOwnerId(7);
    let t_low = AggroTargetId(5);
    let t_mid = AggroTargetId(10);
    let t_high = AggroTargetId(20);

    let mut table_a = AggroThreatTable::new(cfg);
    let _ = table_a.add_threat(owner, t_high, 500, AggroRangeBand::Melee, 1);
    let _ = table_a.add_threat(owner, t_mid, 500, AggroRangeBand::Melee, 1);
    let d_a = table_a.add_threat(owner, t_low, 500, AggroRangeBand::Melee, 1);

    let mut table_b = AggroThreatTable::new(cfg);
    let _ = table_b.add_threat(owner, t_low, 500, AggroRangeBand::Melee, 1);
    let _ = table_b.add_threat(owner, t_high, 500, AggroRangeBand::Melee, 1);
    let d_b = table_b.add_threat(owner, t_mid, 500, AggroRangeBand::Melee, 1);

    assert_eq!(d_a.active_target, Some(t_low));
    assert_eq!(d_b.active_target, Some(t_low));
    assert_eq!(
        table_a.snapshot_entries(owner),
        table_b.snapshot_entries(owner)
    );
    assert_eq!(table_a.state_hash(), table_b.state_hash());
}

#[test]
fn taunt_priority_override_and_expiration_re_arbitration() {
    let mut table = AggroThreatTable::new(AggroConfig {
        max_targets_per_owner: 8,
        melee_ot_threshold_bps: 11_000,
        ranged_ot_threshold_bps: 13_000,
        decay_per_tick_bps: 0,
        min_threat_floor: 1,
        taunt_bonus_bps: 10_500,
    });
    let boss = AggroOwnerId(1);
    let dps = AggroTargetId(100);
    let off_tank = AggroTargetId(200);
    let main_tank = AggroTargetId(300);

    let _ = table.add_threat(boss, dps, 2_000, AggroRangeBand::Melee, 1);

    let d_zero = table.apply_taunt(boss, off_tank, 0, 5, 2);
    assert_eq!(d_zero.active_target, Some(dps));
    assert!(!d_zero.taunt_active);

    let d_off = table.apply_taunt(boss, off_tank, 3, 5, 2);
    assert_eq!(d_off.active_target, Some(off_tank));
    assert!(d_off.switched);
    assert!(d_off.taunt_active);
    assert_eq!(d_off.active_threat, 2_100);
    assert_eq!(
        table.taunt_override(boss),
        Some(TauntOverride {
            target_id: off_tank,
            remaining_ticks: 3,
            priority: 5,
        })
    );

    let d_lower = table.apply_taunt(boss, main_tank, 5, 4, 3);
    assert_eq!(d_lower.active_target, Some(off_tank));
    assert!(!d_lower.switched);
    assert!(d_lower.taunt_active);

    let d_same = table.apply_taunt(boss, main_tank, 2, 5, 4);
    assert_eq!(d_same.active_target, Some(main_tank));
    assert!(d_same.switched);
    assert!(d_same.taunt_active);
    assert_eq!(d_same.active_threat, 2_205);

    let d_dps_burst = table.add_threat(boss, dps, 5_000, AggroRangeBand::Melee, 5);
    assert_eq!(d_dps_burst.active_target, Some(main_tank));
    assert!(d_dps_burst.taunt_active);

    let d_tick1 = table.tick_decay(boss, 1, 6);
    assert_eq!(d_tick1.active_target, Some(main_tank));
    assert!(d_tick1.taunt_active);
    assert!(!d_tick1.switched);

    let d_tick2 = table.tick_decay(boss, 1, 7);
    assert_eq!(d_tick2.active_target, Some(dps));
    assert!(d_tick2.switched);
    assert!(!d_tick2.taunt_active);
    assert_eq!(d_tick2.active_threat, 7_000);
    assert_eq!(table.taunt_override(boss), None);
}

#[test]
fn drop_target_clears_taunt_and_falls_back_deterministically() {
    let mut table = AggroThreatTable::default();
    let owner = AggroOwnerId(3);
    let t1 = AggroTargetId(1);
    let t2 = AggroTargetId(2);
    let t3 = AggroTargetId(3);

    let _ = table.add_threat(owner, t1, 500, AggroRangeBand::Melee, 1);
    let _ = table.add_threat(owner, t2, 400, AggroRangeBand::Melee, 2);
    let _ = table.add_threat(owner, t3, 400, AggroRangeBand::Melee, 3);
    let _ = table.apply_taunt(owner, t1, 4, 10, 4);

    let d_drop_t1 = table.drop_target(owner, t1);
    assert_eq!(d_drop_t1.active_target, Some(t2));
    assert!(d_drop_t1.switched);
    assert!(!d_drop_t1.taunt_active);
    assert_eq!(d_drop_t1.active_threat, 400);

    let d_drop_t2 = table.drop_target(owner, t2);
    assert_eq!(d_drop_t2.active_target, Some(t3));
    assert!(d_drop_t2.switched);

    let d_drop_t3 = table.drop_target(owner, t3);
    assert_eq!(d_drop_t3.active_target, None);
    assert!(d_drop_t3.switched);
    assert_eq!(table.owner_count(), 0);
}

#[test]
fn capacity_eviction_protects_locked_target_and_orders_victims_deterministically() {
    let mut table = AggroThreatTable::new(AggroConfig {
        max_targets_per_owner: 3,
        melee_ot_threshold_bps: 15_000,
        ranged_ot_threshold_bps: 15_000,
        decay_per_tick_bps: 0,
        min_threat_floor: 1,
        taunt_bonus_bps: 10_000,
    });
    let owner = AggroOwnerId(9);
    let locked = AggroTargetId(1);
    let t_a = AggroTargetId(10);
    let t_b = AggroTargetId(20);
    let t_c = AggroTargetId(30);

    let _ = table.add_threat(owner, locked, 100, AggroRangeBand::Melee, 1);
    let _ = table.add_threat(owner, t_a, 120, AggroRangeBand::Melee, 2);
    let _ = table.add_threat(owner, t_b, 120, AggroRangeBand::Melee, 2);
    assert_eq!(table.current_target(owner), Some(locked));

    let _ = table.add_threat(owner, t_c, 120, AggroRangeBand::Melee, 3);
    let ids: Vec<AggroTargetId> = table
        .snapshot_entries(owner)
        .into_iter()
        .map(|entry| entry.target_id)
        .collect();
    assert_eq!(ids.len(), 3);
    assert!(ids.contains(&locked));
    assert!(ids.contains(&t_a));
    assert!(ids.contains(&t_c));
    assert!(!ids.contains(&t_b));

    let t_d = AggroTargetId(40);
    let _ = table.add_threat(owner, t_d, 120, AggroRangeBand::Melee, 4);
    let ids_after: Vec<AggroTargetId> = table
        .snapshot_entries(owner)
        .into_iter()
        .map(|entry| entry.target_id)
        .collect();
    assert_eq!(ids_after.len(), 3);
    assert!(ids_after.contains(&locked));
    assert!(!ids_after.contains(&t_a));
    assert!(ids_after.contains(&t_c));
    assert!(ids_after.contains(&t_d));
}

#[test]
fn decay_prunes_below_floor_and_handles_boundary_inputs() {
    let mut table = AggroThreatTable::new(AggroConfig {
        max_targets_per_owner: 4,
        melee_ot_threshold_bps: 11_000,
        ranged_ot_threshold_bps: 13_000,
        decay_per_tick_bps: 2_000,
        min_threat_floor: 10,
        taunt_bonus_bps: 10_000,
    });
    let owner = AggroOwnerId(5);
    let t1 = AggroTargetId(1);
    let t2 = AggroTargetId(2);

    let _ = table.add_threat(owner, t1, 100, AggroRangeBand::Melee, 1);
    let _ = table.add_threat(owner, t2, 12, AggroRangeBand::Ranged, 1);

    let d_noop = table.tick_decay(owner, 0, 2);
    assert_eq!(d_noop.active_target, Some(t1));
    assert_eq!(d_noop.active_threat, 100);

    let d_step1 = table.tick_decay(owner, 1, 3);
    assert_eq!(d_step1.active_target, Some(t1));
    assert_eq!(d_step1.active_threat, 80);
    assert_eq!(table.snapshot_entries(owner).len(), 1);

    let d_neg = table.add_threat(owner, t1, i64::MIN, AggroRangeBand::Melee, 4);
    assert_eq!(d_neg.active_target, None);
    assert!(d_neg.switched);
    assert_eq!(table.owner_count(), 0);

    let mut excess_decay = AggroThreatTable::new(AggroConfig {
        decay_per_tick_bps: 50_000,
        ..AggroConfig::default()
    });
    let _ = excess_decay.add_threat(owner, t1, 10_000, AggroRangeBand::Melee, 1);
    let d_clear = excess_decay.tick_decay(owner, 1, 2);
    assert_eq!(d_clear.active_target, None);
    assert!(d_clear.switched);
}

#[test]
fn blake3_state_hash_domain_separation_and_pie_zero_leak_replay() {
    let cfg = AggroConfig {
        max_targets_per_owner: 6,
        melee_ot_threshold_bps: 11_000,
        ranged_ot_threshold_bps: 13_000,
        decay_per_tick_bps: 500,
        min_threat_floor: 5,
        taunt_bonus_bps: 10_500,
    };

    let fresh = AggroThreatTable::new(cfg);
    let fresh_hash = fresh.state_hash();
    assert_eq!(
        AGGRO_THREAT_TABLE_HASH_DOMAIN,
        b"unbound.core.aggro_threat_table.v1"
    );
    assert_eq!(fresh.state_hash_hex().len(), 64);

    let diff_cfg = AggroThreatTable::new(AggroConfig {
        ranged_ot_threshold_bps: 14_000,
        ..cfg
    });
    assert_ne!(fresh_hash, diff_cfg.state_hash());

    let run_scenario = |table: &mut AggroThreatTable| -> [u8; 32] {
        let boss_a = AggroOwnerId(1);
        let boss_b = AggroOwnerId(2);
        let _ = table.add_threat(boss_a, AggroTargetId(10), 1_000, AggroRangeBand::Melee, 1);
        let _ = table.add_threat(boss_a, AggroTargetId(20), 1_200, AggroRangeBand::Melee, 2);
        let _ = table.apply_taunt(boss_a, AggroTargetId(30), 3, 2, 3);
        let _ = table.add_threat(boss_b, AggroTargetId(40), 500, AggroRangeBand::Ranged, 4);
        let _ = table.tick_decay(boss_a, 2, 5);
        let _ = table.tick_decay(boss_b, 1, 5);
        table.state_hash()
    };

    let mut table = AggroThreatTable::new(cfg);
    table.capture_pie_snapshot();
    let hash_first = run_scenario(&mut table);
    assert_ne!(hash_first, fresh_hash);

    table.reset_for_pie();
    assert_eq!(table.state_hash(), fresh_hash);
    assert_eq!(table.owner_count(), 0);
    assert_eq!(table.config(), cfg);

    let hash_second = run_scenario(&mut table);
    assert_eq!(hash_first, hash_second);

    assert_eq!(table.participant_name(), "aggro_threat_table");
    table.reset_pie_state();
    table.restore_pie_snapshot();
    assert_eq!(table.state_hash(), fresh_hash);
}
