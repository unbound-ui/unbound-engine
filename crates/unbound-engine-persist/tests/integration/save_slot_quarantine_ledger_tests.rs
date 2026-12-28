use unbound_engine_core::PieParticipant;
use unbound_engine_persist::{
    BackupCandidate, BackupGenId, CorruptionReason, QuarantineConfig, RecoveryPlan, SaveSlotId,
    SaveSlotQuarantineLedger, SlotHealthState,
};

fn digest(byte: u8) -> [u8; 32] {
    [byte; 32]
}

#[test]
fn failure_threshold_transitions_to_quarantined_and_success_resets() {
    let config = QuarantineConfig {
        max_consecutive_failures: 3,
        max_quarantined_records: 8,
        cooldown_ticks: 10,
    };
    let mut ledger = SaveSlotQuarantineLedger::new(config);
    let slot = SaveSlotId(1);

    assert_eq!(ledger.slot_health(slot), SlotHealthState::Healthy);

    let s1 = ledger.record_load_failure(slot, digest(0x11), CorruptionReason::ChecksumMismatch, 10);
    assert_eq!(s1, SlotHealthState::Degraded);
    assert_eq!(ledger.consecutive_failures(slot), 1);
    assert!(ledger.quarantined_records().is_empty());

    let s2 = ledger.record_load_failure(slot, digest(0x12), CorruptionReason::TruncatedPayload, 20);
    assert_eq!(s2, SlotHealthState::Degraded);
    assert_eq!(ledger.consecutive_failures(slot), 2);
    assert!(ledger.quarantined_records().is_empty());

    let s3 =
        ledger.record_load_failure(slot, digest(0x13), CorruptionReason::SchemaIncompatible, 30);
    assert_eq!(s3, SlotHealthState::Quarantined);
    assert_eq!(ledger.consecutive_failures(slot), 3);
    assert_eq!(ledger.quarantined_records().len(), 1);
    assert_eq!(ledger.quarantined_records()[0].record_id, 1);
    assert_eq!(ledger.quarantined_records()[0].slot_id, slot);
    assert_eq!(ledger.quarantined_records()[0].corrupt_hash, digest(0x13));
    assert_eq!(
        ledger.quarantined_records()[0].reason,
        CorruptionReason::SchemaIncompatible
    );
    assert_eq!(ledger.quarantined_records()[0].quarantined_at_tick, 30);

    // Further failure while quarantined with no eligible backups enters RecoveryExhausted.
    let s4 = ledger.record_load_failure(slot, digest(0x14), CorruptionReason::IoReadFault, 40);
    assert_eq!(s4, SlotHealthState::RecoveryExhausted);
    assert_eq!(ledger.quarantined_records().len(), 2);

    // Load success clears consecutive failures and restores Healthy.
    ledger.record_load_success(slot, digest(0x99), 50);
    assert_eq!(ledger.slot_health(slot), SlotHealthState::Healthy);
    assert_eq!(ledger.consecutive_failures(slot), 0);
    assert_eq!(ledger.active_hash(slot), Some(digest(0x99)));
}

#[test]
fn recovery_plan_filters_unverified_and_quarantined_and_picks_latest_generation() {
    let config = QuarantineConfig {
        max_consecutive_failures: 1,
        max_quarantined_records: 8,
        cooldown_ticks: 25,
    };
    let mut ledger = SaveSlotQuarantineLedger::new(config);
    let slot = SaveSlotId(4);

    // Unverified newest backup must be ignored.
    ledger.register_backup(
        slot,
        BackupCandidate {
            gen_id: BackupGenId(100),
            content_hash: digest(0xA0),
            verified: false,
            created_tick: 500,
        },
    );
    // Verified backup whose content_hash matches a quarantined corrupt hash must be ignored.
    ledger.register_backup(
        slot,
        BackupCandidate {
            gen_id: BackupGenId(90),
            content_hash: digest(0xBA),
            verified: true,
            created_tick: 400,
        },
    );
    // Two eligible verified backups at the same created_tick: tie breaks by highest BackupGenId.
    ledger.register_backup(
        slot,
        BackupCandidate {
            gen_id: BackupGenId(10),
            content_hash: digest(0x01),
            verified: true,
            created_tick: 200,
        },
    );
    ledger.register_backup(
        slot,
        BackupCandidate {
            gen_id: BackupGenId(12),
            content_hash: digest(0x02),
            verified: true,
            created_tick: 200,
        },
    );
    // Older verified backup.
    ledger.register_backup(
        slot,
        BackupCandidate {
            gen_id: BackupGenId(50),
            content_hash: digest(0x03),
            verified: true,
            created_tick: 100,
        },
    );

    let health =
        ledger.record_load_failure(slot, digest(0xBA), CorruptionReason::ChecksumMismatch, 1000);
    assert_eq!(health, SlotHealthState::Quarantined);

    // Before cooldown elapses -> WaitCooldown.
    assert_eq!(
        ledger.plan_recovery(slot, 1010),
        RecoveryPlan::WaitCooldown {
            ready_at_tick: 1025
        }
    );
    // Attempting promotion before cooldown is rejected.
    assert!(!ledger.commit_backup_promotion(slot, BackupGenId(12), 1010));

    // At ready_at_tick -> selects gen 12 (created_tick 200, highest gen_id).
    assert_eq!(
        ledger.plan_recovery(slot, 1025),
        RecoveryPlan::PromoteBackup(BackupGenId(12))
    );

    // Invalid promotions return false without panicking.
    assert!(!ledger.commit_backup_promotion(slot, BackupGenId(999), 1025));
    assert!(!ledger.commit_backup_promotion(slot, BackupGenId(100), 1025));
    assert!(!ledger.commit_backup_promotion(slot, BackupGenId(90), 1025));

    // Valid promotion restores Healthy and updates active hash.
    assert!(ledger.commit_backup_promotion(slot, BackupGenId(12), 1025));
    assert_eq!(ledger.slot_health(slot), SlotHealthState::Healthy);
    assert_eq!(ledger.consecutive_failures(slot), 0);
    assert_eq!(ledger.active_hash(slot), Some(digest(0x02)));

    // Duplicate promotion of the already-promoted generation while Healthy returns false.
    assert!(!ledger.commit_backup_promotion(slot, BackupGenId(12), 1030));
}

#[test]
fn quarantine_ledger_enforces_fifo_capacity_bound() {
    let config = QuarantineConfig {
        max_consecutive_failures: 1,
        max_quarantined_records: 3,
        cooldown_ticks: 0,
    };
    let mut ledger = SaveSlotQuarantineLedger::new(config);

    for i in 1u8..=5u8 {
        let slot = SaveSlotId(u32::from(i));
        let health = ledger.record_load_failure(
            slot,
            digest(i),
            CorruptionReason::ChecksumMismatch,
            u64::from(i) * 10,
        );
        assert_eq!(health, SlotHealthState::Quarantined);
    }

    let records = ledger.quarantined_records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].record_id, 3);
    assert_eq!(records[1].record_id, 4);
    assert_eq!(records[2].record_id, 5);
    assert_eq!(records[0].slot_id, SaveSlotId(3));
    assert_eq!(records[2].slot_id, SaveSlotId(5));
}

#[test]
fn boundary_zero_values_clock_regression_and_u64_max_never_panic() {
    let config = QuarantineConfig {
        max_consecutive_failures: 0,
        max_quarantined_records: 0,
        cooldown_ticks: 50,
    };
    let mut ledger = SaveSlotQuarantineLedger::new(config);
    let slot = SaveSlotId(7);

    // No backups -> ManualInterventionRequired.
    assert_eq!(
        ledger.plan_recovery(slot, 0),
        RecoveryPlan::ManualInterventionRequired
    );

    // max_consecutive_failures == 0 behaves as 1 (immediate quarantine).
    let state = ledger.record_load_failure(
        slot,
        digest(0xDD),
        CorruptionReason::TruncatedPayload,
        u64::MAX - 10,
    );
    assert_eq!(state, SlotHealthState::Quarantined);
    assert!(ledger.quarantined_records().is_empty());

    // Register a clean backup after quarantine.
    ledger.register_backup(
        slot,
        BackupCandidate {
            gen_id: BackupGenId(1),
            content_hash: digest(0x01),
            verified: true,
            created_tick: 1,
        },
    );

    // Clock regression and u64::MAX saturating cooldown addition stay safe.
    assert_eq!(
        ledger.plan_recovery(slot, 100),
        RecoveryPlan::WaitCooldown {
            ready_at_tick: u64::MAX
        }
    );
    assert_eq!(
        ledger.plan_recovery(slot, u64::MAX),
        RecoveryPlan::PromoteBackup(BackupGenId(1))
    );
    assert!(ledger.commit_backup_promotion(slot, BackupGenId(1), u64::MAX));
}

#[test]
fn deterministic_state_hash_and_pie_zero_residue() {
    let config = QuarantineConfig {
        max_consecutive_failures: 2,
        max_quarantined_records: 16,
        cooldown_ticks: 5,
    };
    let fresh = SaveSlotQuarantineLedger::new(config);
    let fresh_hash = fresh.state_hash();

    let mut a = SaveSlotQuarantineLedger::new(config);
    let mut b = SaveSlotQuarantineLedger::new(config);

    // Register slots and backups in opposite order; BTreeMap ordering keeps state_hash identical.
    a.register_backup(
        SaveSlotId(2),
        BackupCandidate {
            gen_id: BackupGenId(20),
            content_hash: digest(0x20),
            verified: true,
            created_tick: 20,
        },
    );
    a.register_backup(
        SaveSlotId(1),
        BackupCandidate {
            gen_id: BackupGenId(10),
            content_hash: digest(0x10),
            verified: true,
            created_tick: 10,
        },
    );

    b.register_backup(
        SaveSlotId(1),
        BackupCandidate {
            gen_id: BackupGenId(10),
            content_hash: digest(0x10),
            verified: true,
            created_tick: 10,
        },
    );
    b.register_backup(
        SaveSlotId(2),
        BackupCandidate {
            gen_id: BackupGenId(20),
            content_hash: digest(0x20),
            verified: true,
            created_tick: 20,
        },
    );

    assert_eq!(a.state_hash(), b.state_hash());
    assert_ne!(a.state_hash(), fresh_hash);

    // Mutate state heavily via failures and PIE lifecycle.
    a.capture_pie_snapshot();
    let pre_pie_hash = a.state_hash();

    a.record_load_failure(
        SaveSlotId(1),
        digest(0xF1),
        CorruptionReason::ChecksumMismatch,
        100,
    );
    a.record_load_failure(
        SaveSlotId(1),
        digest(0xF2),
        CorruptionReason::IoReadFault,
        101,
    );
    assert_ne!(a.state_hash(), pre_pie_hash);

    // Restore PIE snapshot matches pre-PIE hash byte-for-byte.
    a.restore_pie_snapshot();
    assert_eq!(a.state_hash(), pre_pie_hash);

    // reset_for_pie clears all runtime state while keeping QuarantineConfig, matching fresh instance.
    a.reset_for_pie();
    assert_eq!(a.config(), config);
    assert!(a.quarantined_records().is_empty());
    assert_eq!(a.state_hash(), fresh_hash);
}
