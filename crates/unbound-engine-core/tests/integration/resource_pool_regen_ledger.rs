use unbound_engine_core::{
    MILLI_PER_UNIT, PieParticipant, PoolMutationFailure, RESOURCE_POOL_REGEN_LEDGER_HASH_DOMAIN,
    ReservationId, ResourcePoolConfig, ResourcePoolError, ResourcePoolKey, ResourcePoolRegenLedger,
};

fn stamina_config() -> ResourcePoolConfig {
    ResourcePoolConfig::new(100_000, 20_000, 1_500, 30_000, 5_000, false)
}

#[test]
fn shield_absorbs_first_and_atomic_spend_failure_leaves_state_unchanged() {
    let mut ledger = ResourcePoolRegenLedger::new();
    let key = ResourcePoolKey::new(10, 1);
    assert_eq!(ledger.register_pool(key, stamina_config()), Ok(()));
    assert_eq!(ledger.grant_shield(key, 50_000), Ok(30_000));

    let partial = ledger.spend(key, 45_000, 100);
    assert!(partial.succeeded);
    assert_eq!(partial.shield_spent_milli, 30_000);
    assert_eq!(partial.pool_spent_milli, 15_000);
    assert_eq!(partial.remaining_available_milli, 85_000);
    assert_eq!(partial.remaining_shield_milli, 0);
    assert_eq!(partial.failure, None);

    assert_eq!(ledger.grant_shield(key, 10_000), Ok(10_000));
    let before_fail_snap = ledger.snapshot(key);
    let failed = ledger.spend(key, 100_000, 200);
    assert!(!failed.succeeded);
    assert_eq!(failed.shield_spent_milli, 0);
    assert_eq!(failed.pool_spent_milli, 0);
    assert_eq!(failed.remaining_available_milli, 85_000);
    assert_eq!(failed.remaining_shield_milli, 10_000);
    assert_eq!(
        failed.failure,
        Some(PoolMutationFailure::InsufficientResource)
    );
    assert_eq!(ledger.snapshot(key), before_fail_snap);
}

#[test]
fn debt_mode_allows_overdraft_and_regenerates_back_to_cap() {
    let mut ledger = ResourcePoolRegenLedger::new();
    let key = ResourcePoolKey::new(20, 2);
    let cfg = ResourcePoolConfig::new(50_000, 25_000, 1_000, 10_000, 0, true);
    assert_eq!(ledger.register_pool(key, cfg), Ok(()));
    assert_eq!(ledger.grant_shield(key, 5_000), Ok(5_000));

    let outcome = ledger.spend(key, 80_000, 10);
    assert!(outcome.succeeded);
    assert_eq!(outcome.shield_spent_milli, 5_000);
    assert_eq!(outcome.pool_spent_milli, 75_000);
    assert_eq!(outcome.remaining_available_milli, -25_000);
    assert_eq!(ledger.available_milli(key), Some(-25_000));

    let delay_only = ledger.advance_ms(1_000);
    assert_eq!(delay_only.pools_regenerated, 0);
    assert_eq!(ledger.available_milli(key), Some(-25_000));

    let recover = ledger.advance_ms(2_000);
    assert_eq!(recover.pools_regenerated, 1);
    assert_eq!(ledger.available_milli(key), Some(25_000));

    assert_eq!(ledger.restore(key, 100_000), Ok(25_000));
    assert_eq!(ledger.available_milli(key), Some(50_000));
}

#[test]
fn reservation_commit_refund_and_ttl_expiry_maintain_invariants() {
    let mut ledger = ResourcePoolRegenLedger::new();
    let key = ResourcePoolKey::new(30, 3);
    assert_eq!(ledger.register_pool(key, stamina_config()), Ok(()));

    let res_commit = ledger
        .reserve(key, 40_000, 500, 0)
        .expect("first reservation should succeed");
    let res_refund = ledger
        .reserve(key, 35_000, 500, 0)
        .expect("second reservation should succeed");
    let res_expire = ledger
        .reserve(key, 20_000, 300, 0)
        .expect("third reservation should succeed");

    assert_eq!(ledger.available_milli(key), Some(5_000));
    assert_eq!(
        ledger.reserve(key, 6_000, 500, 0),
        Err(ResourcePoolError::InsufficientAvailable {
            key,
            requested_milli: 6_000,
            available_milli: 5_000,
        })
    );

    assert_eq!(ledger.refund_reservation(res_refund), Ok(35_000));
    assert_eq!(
        ledger.refund_reservation(res_refund),
        Err(ResourcePoolError::ReservationNotFound(res_refund))
    );
    assert_eq!(ledger.available_milli(key), Some(40_000));

    let adv = ledger.advance_ms(300);
    assert_eq!(adv.expired_reservations, 1);
    assert_eq!(ledger.reservation(res_expire), None);
    assert_eq!(ledger.available_milli(key), Some(60_000));

    let committed = ledger
        .commit_reservation(res_commit)
        .expect("unexpired reservation should commit");
    assert!(committed.succeeded);
    assert_eq!(committed.pool_spent_milli, 40_000);
    assert_eq!(committed.remaining_available_milli, 60_000);
    assert_eq!(
        ledger.commit_reservation(res_commit),
        Err(ResourcePoolError::ReservationNotFound(res_commit))
    );

    let snap = ledger.snapshot(key).expect("pool snapshot must exist");
    assert_eq!(snap.current_milli, 60_000);
    assert_eq!(snap.reserved_milli, 0);
    assert_eq!(snap.regen_delay_remaining_ms, 1_500);
    assert_eq!(snap.active_reservation_count, 0);

    let stats = ledger.stats();
    assert_eq!(stats.total_commits, 1);
    assert_eq!(stats.total_refunds, 1);
    assert_eq!(stats.total_expired_reservations, 1);
    assert_eq!(stats.active_reservation_count, 0);
    assert_eq!(stats.total_reserved_milli, 0);
}

#[test]
fn config_shrink_clamps_pool_shield_and_cancels_excess_reservations() {
    let mut ledger = ResourcePoolRegenLedger::new();
    let key = ResourcePoolKey::new(40, 1);
    assert_eq!(ledger.register_pool(key, stamina_config()), Ok(()));
    assert_eq!(ledger.grant_shield(key, 25_000), Ok(25_000));

    let r1 = ledger.reserve(key, 40_000, 1_000, 0).expect("r1");
    let r2 = ledger.reserve(key, 40_000, 1_000, 0).expect("r2");

    let shrunk = ResourcePoolConfig::new(50_000, 10_000, 500, 10_000, 2_000, false);
    let cancelled = ledger
        .update_config(key, shrunk)
        .expect("config update should succeed");
    assert_eq!(cancelled, 1);
    assert!(ledger.reservation(r1).is_some());
    assert!(ledger.reservation(r2).is_none());

    let snap = ledger.snapshot(key).expect("snapshot");
    assert_eq!(snap.current_milli, 50_000);
    assert_eq!(snap.shield_milli, 10_000);
    assert_eq!(snap.reserved_milli, 40_000);
    assert!(snap.reserved_milli <= snap.current_milli as u64);
    assert_eq!(snap.available_milli, 10_000);
}

#[test]
fn remainder_accumulator_has_zero_drift_between_1ms_steps_and_1000ms_step() {
    let key = ResourcePoolKey::new(50, 7);
    let cfg = ResourcePoolConfig::new(
        100 * MILLI_PER_UNIT,
        333,
        250,
        50 * MILLI_PER_UNIT,
        777,
        false,
    );

    let mut stepped = ResourcePoolRegenLedger::new();
    let mut batched = ResourcePoolRegenLedger::new();
    assert_eq!(stepped.register_pool(key, cfg), Ok(()));
    assert_eq!(batched.register_pool(key, cfg), Ok(()));
    assert_eq!(stepped.grant_shield(key, 10_000), Ok(10_000));
    assert_eq!(batched.grant_shield(key, 10_000), Ok(10_000));

    let _ = stepped.spend(key, 20_000, 0);
    let _ = batched.spend(key, 20_000, 0);
    assert_eq!(stepped.grant_shield(key, 5_000), Ok(5_000));
    assert_eq!(batched.grant_shield(key, 5_000), Ok(5_000));

    for _ in 0..1_250 {
        let _ = stepped.advance_ms(1);
    }
    let _ = batched.advance_ms(1_250);

    let snap_stepped = stepped.snapshot(key).expect("stepped snapshot");
    let snap_batched = batched.snapshot(key).expect("batched snapshot");
    assert_eq!(snap_stepped, snap_batched);
    assert_eq!(snap_stepped.current_milli, 90_333);
    assert_eq!(snap_stepped.regen_remainder_milli_ms, 0);
    assert_eq!(snap_stepped.shield_milli, 4_029);
    assert_eq!(snap_stepped.shield_decay_remainder_milli_ms, 250);
    assert_eq!(stepped.state_hash(), batched.state_hash());
}

#[test]
fn boundary_conditions_and_invalid_operations_never_panic() {
    let mut ledger = ResourcePoolRegenLedger::new();
    let missing = ResourcePoolKey::new(999, 9);
    let zero_key = ResourcePoolKey::new(1, 0);

    let miss_spend = ledger.spend(missing, 1_000, 0);
    assert!(!miss_spend.succeeded);
    assert_eq!(miss_spend.failure, Some(PoolMutationFailure::PoolNotFound));
    assert_eq!(
        ledger.restore(missing, 100),
        Err(ResourcePoolError::PoolNotFound(missing))
    );
    assert_eq!(
        ledger.grant_shield(missing, 100),
        Err(ResourcePoolError::PoolNotFound(missing))
    );
    assert_eq!(ledger.available_milli(missing), None);
    assert_eq!(ledger.snapshot(missing), None);
    assert_eq!(ledger.remove_entity(999), 0);
    assert_eq!(
        ledger.commit_reservation(ReservationId(42)),
        Err(ResourcePoolError::ReservationNotFound(ReservationId(42)))
    );
    assert_eq!(
        ledger.refund_reservation(ReservationId(42)),
        Err(ResourcePoolError::ReservationNotFound(ReservationId(42)))
    );

    let zero_cfg = ResourcePoolConfig::new(0, 1_000, 100, 0, 1_000, false);
    assert_eq!(ledger.register_pool(zero_key, zero_cfg), Ok(()));
    assert_eq!(
        ledger.register_pool(zero_key, zero_cfg),
        Err(ResourcePoolError::PoolAlreadyRegistered(zero_key))
    );
    assert_eq!(
        ledger.reserve(zero_key, 0, 100, 0),
        Err(ResourcePoolError::ZeroReservationAmount)
    );
    assert_eq!(
        ledger.reserve(zero_key, 1, 100, 0),
        Err(ResourcePoolError::InsufficientAvailable {
            key: zero_key,
            requested_milli: 1,
            available_milli: 0,
        })
    );
    assert_eq!(ledger.grant_shield(zero_key, 1_000), Ok(0));
    assert_eq!(ledger.restore(zero_key, 1_000), Ok(0));

    let zero_spend = ledger.spend(zero_key, 0, 10);
    assert!(zero_spend.succeeded);
    assert_eq!(zero_spend.remaining_available_milli, 0);

    let removed = ledger.remove_entity(1);
    assert_eq!(removed, 1);
    assert_eq!(ledger.stats().pool_count, 0);
}

#[test]
fn state_hash_is_domain_separated_replay_deterministic_and_pie_zero_residue() {
    assert_eq!(
        RESOURCE_POOL_REGEN_LEDGER_HASH_DOMAIN,
        b"unbound.core.resource_pool_regen_ledger.v1"
    );

    let run_scenario = || {
        let mut ledger = ResourcePoolRegenLedger::new();
        let k1 = ResourcePoolKey::new(101, 1);
        let k2 = ResourcePoolKey::new(102, 2);
        assert_eq!(ledger.register_pool(k1, stamina_config()), Ok(()));
        assert_eq!(ledger.register_pool(k2, stamina_config()), Ok(()));
        assert_eq!(ledger.grant_shield(k1, 12_000), Ok(12_000));
        let _ = ledger.spend(k1, 25_000, 50);
        let res = ledger.reserve(k2, 15_000, 800, 50).expect("res");
        let _ = ledger.advance_ms(400);
        let _ = ledger.commit_reservation(res);
        let _ = ledger.advance_ms(1_700);
        ledger
    };

    let mut run_a = run_scenario();
    let run_b = run_scenario();
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a.state_hash_hex(), run_b.state_hash_hex());
    assert_eq!(run_a.state_hash_hex().len(), 64);

    let fresh_hash = ResourcePoolRegenLedger::new().state_hash();
    assert_ne!(run_a.state_hash(), fresh_hash);

    run_a.capture_pie_snapshot();
    let snapshot_hash = run_a.state_hash();

    let extra_key = ResourcePoolKey::new(777, 5);
    assert_eq!(run_a.register_pool(extra_key, stamina_config()), Ok(()));
    let _ = run_a.spend(extra_key, 10_000, 3_000);
    let _ = run_a.advance_ms(500);
    assert_ne!(run_a.state_hash(), snapshot_hash);

    {
        let participant: &mut dyn PieParticipant = &mut run_a;
        assert_eq!(participant.participant_name(), "resource_pool_regen_ledger");
        participant.reset_pie_state();
        assert_eq!(participant.state_hash(), fresh_hash);
        participant.restore_pie_snapshot();
        assert_eq!(participant.state_hash(), snapshot_hash);
    }

    run_a.reset_for_pie();
    assert_eq!(run_a.state_hash(), fresh_hash);
    assert_eq!(run_a.stats().pool_count, 0);
    assert_eq!(run_a.stats().active_reservation_count, 0);
    assert_eq!(run_a.now_ms(), 0);
}
