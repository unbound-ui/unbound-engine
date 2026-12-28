use unbound_engine_assets::{
    ASSET_REFCOUNT_PIN_LEDGER_STATE_HASH_DOMAIN, AssetRefSummary, AssetRefcountPinLedger,
    PinLeaseId, PinScopeId, RefCountKind, RefLedgerError,
};

#[test]
fn strong_weak_and_evictability_invariants() {
    let mut ledger = AssetRefcountPinLedger::new();

    assert!(ledger.is_evictable(100));
    assert!(ledger.evictable_assets().is_empty());

    assert_eq!(ledger.acquire_weak(100), Ok(1));
    assert!(ledger.is_evictable(100));
    assert_eq!(ledger.evictable_assets(), vec![100]);

    assert_eq!(ledger.acquire_strong(100), Ok(1));
    assert!(!ledger.is_evictable(100));
    assert!(ledger.evictable_assets().is_empty());

    assert_eq!(ledger.acquire_strong(100), Ok(2));
    assert_eq!(ledger.release_strong(100), Ok(1));
    assert!(!ledger.is_evictable(100));

    assert_eq!(ledger.release_strong(100), Ok(0));
    assert!(ledger.is_evictable(100));
    assert_eq!(
        ledger.summary(100),
        Some(AssetRefSummary {
            asset_id: 100,
            strong_count: 0,
            weak_count: 1,
            active_pin_count: 0,
            evictable: true,
        })
    );
}

#[test]
fn scoped_pin_leases_block_eviction_and_release_cleanly() {
    let mut ledger = AssetRefcountPinLedger::new();
    let cutscene_scope = PinScopeId(10);
    let ui_scope = PinScopeId(20);

    let lease_a = ledger.pin_asset(50, cutscene_scope, None);
    let lease_b = ledger.pin_asset(10, cutscene_scope, Some(1000));
    let lease_c = ledger.pin_asset(50, ui_scope, Some(2000));

    assert_eq!(lease_a, PinLeaseId(1));
    assert_eq!(lease_b, PinLeaseId(2));
    assert_eq!(lease_c, PinLeaseId(3));
    assert!(!ledger.is_evictable(50));
    assert!(!ledger.is_evictable(10));
    assert_eq!(ledger.active_lease_count(), 3);
    assert_eq!(ledger.active_scope_count(), 2);

    assert_eq!(ledger.release_scope(cutscene_scope), 2);
    assert_eq!(ledger.release_scope(cutscene_scope), 0);
    assert!(ledger.is_evictable(10));
    assert!(!ledger.is_evictable(50));
    assert_eq!(ledger.active_lease_count(), 1);
    assert_eq!(ledger.active_scope_count(), 1);

    assert_eq!(
        ledger.unpin_lease(lease_a),
        Err(RefLedgerError::LeaseNotFound(lease_a))
    );
    assert_eq!(ledger.unpin_lease(lease_c), Ok(()));
    assert_eq!(
        ledger.unpin_lease(lease_c),
        Err(RefLedgerError::LeaseNotFound(lease_c))
    );
    assert!(ledger.is_evictable(50));
    assert_eq!(ledger.evictable_assets(), vec![10, 50]);
    assert_eq!(ledger.active_scope_count(), 0);
}

#[test]
fn advance_ms_reclaims_expired_leases_in_ascending_lease_id_order() {
    let mut ledger = AssetRefcountPinLedger::new();
    let scope = PinScopeId(7);

    let lease_1 = ledger.pin_asset(300, scope, Some(500));
    let lease_2 = ledger.pin_asset(100, scope, Some(200));
    let lease_3 = ledger.pin_asset(200, scope, None);
    let lease_4 = ledger.pin_asset(400, scope, Some(200));
    let lease_5 = ledger.pin_asset(500, scope, Some(0));

    assert_eq!(ledger.advance_ms(0), vec![lease_5]);
    assert_eq!(ledger.expired_lease_total(), 1);
    assert!(ledger.is_evictable(500));

    assert!(ledger.advance_ms(199).is_empty());
    assert_eq!(ledger.clock_ms(), 199);
    assert!(!ledger.is_evictable(100));
    assert!(!ledger.is_evictable(400));

    assert_eq!(ledger.advance_ms(1), vec![lease_2, lease_4]);
    assert_eq!(ledger.clock_ms(), 200);
    assert_eq!(ledger.expired_lease_total(), 3);
    assert!(ledger.is_evictable(100));
    assert!(ledger.is_evictable(400));
    assert!(!ledger.is_evictable(300));
    assert!(!ledger.is_evictable(200));

    assert_eq!(ledger.advance_ms(u32::MAX), vec![lease_1]);
    assert_eq!(ledger.expired_lease_total(), 4);
    assert!(ledger.is_evictable(300));
    assert!(!ledger.is_evictable(200));
    assert_eq!(ledger.active_leases().len(), 1);
    assert_eq!(ledger.active_leases()[0].lease_id, lease_3);
}

#[test]
fn evictable_assets_ordering_purge_and_orphan_lease_audit() {
    let mut ledger = AssetRefcountPinLedger::new();

    assert_eq!(ledger.acquire_strong(30), Ok(1));
    assert_eq!(ledger.acquire_weak(10), Ok(1));
    assert_eq!(ledger.acquire_strong(20), Ok(1));
    assert_eq!(ledger.release_strong(20), Ok(0));
    let orphan_lease = ledger.pin_asset(40, PinScopeId(9), Some(100));

    assert_eq!(ledger.evictable_assets(), vec![10, 20]);

    let orphans = ledger.orphan_leases();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].lease_id, orphan_lease);
    assert_eq!(orphans[0].asset_id, 40);

    assert_eq!(ledger.purge_unreferenced_records(), 1);
    assert_eq!(ledger.summary(20), None);
    assert!(ledger.summary(10).is_some());
    assert!(ledger.summary(30).is_some());
    assert!(ledger.summary(40).is_some());

    assert_eq!(ledger.unpin_lease(orphan_lease), Ok(()));
    assert!(ledger.orphan_leases().is_empty());
    assert_eq!(ledger.purge_unreferenced_records(), 1);
    assert_eq!(ledger.summary(40), None);
    assert_eq!(ledger.tracked_asset_count(), 2);
}

#[test]
fn boundary_errors_and_empty_operations_never_panic() {
    let mut ledger = AssetRefcountPinLedger::new();

    assert_eq!(
        ledger.release_strong(999),
        Err(RefLedgerError::Underflow {
            asset_id: 999,
            kind: RefCountKind::Strong,
        })
    );
    assert_eq!(
        ledger.release_weak(999),
        Err(RefLedgerError::Underflow {
            asset_id: 999,
            kind: RefCountKind::Weak,
        })
    );
    assert_eq!(
        ledger.unpin_lease(PinLeaseId(1234)),
        Err(RefLedgerError::LeaseNotFound(PinLeaseId(1234)))
    );
    assert_eq!(ledger.release_scope(PinScopeId(888)), 0);
    assert!(ledger.advance_ms(0).is_empty());
    assert!(ledger.advance_ms(u32::MAX).is_empty());
    assert_eq!(ledger.purge_unreferenced_records(), 0);
}

#[test]
fn state_hash_is_deterministic_domain_separated_and_pie_reset_clean() {
    assert_eq!(
        ASSET_REFCOUNT_PIN_LEDGER_STATE_HASH_DOMAIN,
        b"unbound.assets.asset_refcount_pin_ledger.v1"
    );

    let mut left = AssetRefcountPinLedger::new();
    let mut right = AssetRefcountPinLedger::default();
    let baseline_hash = left.state_hash();
    assert_eq!(baseline_hash, right.state_hash());

    let run_scenario = |ledger: &mut AssetRefcountPinLedger| {
        assert_eq!(ledger.acquire_strong(11), Ok(1));
        assert_eq!(ledger.acquire_weak(22), Ok(1));
        let l1 = ledger.pin_asset(11, PinScopeId(1), Some(300));
        let _l2 = ledger.pin_asset(33, PinScopeId(2), None);
        let expired = ledger.advance_ms(300);
        assert_eq!(expired, vec![l1]);
        assert_eq!(ledger.release_strong(11), Ok(0));
        assert_eq!(ledger.purge_unreferenced_records(), 1);
    };

    run_scenario(&mut left);
    run_scenario(&mut right);
    assert_eq!(left.state_hash(), right.state_hash());
    assert_ne!(left.state_hash(), baseline_hash);

    left.reset_for_pie();
    assert_eq!(left.state_hash(), baseline_hash);
    assert_eq!(left.clock_ms(), 0);
    assert_eq!(left.expired_lease_total(), 0);
    assert_eq!(left.tracked_asset_count(), 0);
    assert_eq!(left.active_lease_count(), 0);
    assert_eq!(left.active_scope_count(), 0);

    let reissued = left.pin_asset(11, PinScopeId(1), Some(100));
    assert_eq!(reissued, PinLeaseId(1));
}
