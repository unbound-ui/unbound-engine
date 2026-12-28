use unbound_engine_core::PieParticipant;
use unbound_engine_persist::{
    RecoveryAction, RecoveryPolicy, SAVE_ATOMIC_STAGING_LEDGER_STATE_DOMAIN,
    SaveAtomicStagingLedger, StagingError, StagingPhase, StagingTxId,
};

fn digest(seed: u8) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (idx, byte) in out.iter_mut().enumerate() {
        let offset = u8::try_from(idx).unwrap_or(0);
        *byte = seed.wrapping_add(offset);
    }
    out
}

#[test]
fn two_phase_stage_fsync_commit_and_abort_lifecycle() {
    let mut ledger = SaveAtomicStagingLedger::new();
    assert_eq!(
        SAVE_ATOMIC_STAGING_LEDGER_STATE_DOMAIN,
        b"unbound.persist.save_atomic_staging_ledger.v1"
    );
    assert_eq!(ledger.recovery_policy(), RecoveryPolicy::FinalizeFsynced);
    assert_eq!(ledger.active_stage_count(), 0);

    let Ok(tx1) = ledger.begin_stage("slot_alpha", 4096, digest(0x10), "slot_alpha.tmp.1", 100)
    else {
        panic!("tx1 begin_stage must succeed");
    };
    assert_eq!(tx1, StagingTxId(1));
    assert_eq!(ledger.active_stage_count(), 1);
    assert_eq!(ledger.active_tx_for_slot("slot_alpha"), Some(tx1));

    let Some(entry1) = ledger.entry(tx1) else {
        panic!("entry1 must exist");
    };
    assert_eq!(entry1.phase, StagingPhase::Writing);
    assert_eq!(entry1.target_generation, 1);
    assert_eq!(entry1.payload_bytes, 4096);
    assert_eq!(entry1.payload_blake3, digest(0x10));
    assert_eq!(entry1.created_tick, 100);

    assert!(ledger.mark_fsynced(tx1).is_ok());
    let Ok(committed1) = ledger.commit_stage(tx1) else {
        panic!("tx1 commit_stage must succeed");
    };
    assert_eq!(committed1.generation, 1);
    assert_eq!(committed1.committed_tx_id, tx1);
    assert_eq!(committed1.payload_bytes, 4096);
    assert_eq!(ledger.active_stage_count(), 0);
    assert_eq!(ledger.committed_generation("slot_alpha"), 1);

    let Ok(tx2) = ledger.begin_stage("slot_alpha", 2048, digest(0x20), "slot_alpha.tmp.2", 150)
    else {
        panic!("tx2 begin_stage must succeed");
    };
    assert_eq!(tx2, StagingTxId(2));
    let Ok(aborted2) = ledger.abort_stage(tx2) else {
        panic!("tx2 abort_stage must succeed");
    };
    assert_eq!(aborted2.phase, StagingPhase::Aborted);
    assert_eq!(ledger.active_stage_count(), 0);
    assert_eq!(ledger.committed_generation("slot_alpha"), 1);

    let Ok(tx3) = ledger.begin_stage("slot_alpha", 8192, digest(0x30), "slot_alpha.tmp.2", 200)
    else {
        panic!("reusing token after abort must succeed");
    };
    assert_eq!(tx3, StagingTxId(3));
    assert!(ledger.mark_fsynced(tx3).is_ok());
    let Ok(committed3) = ledger.commit_stage(tx3) else {
        panic!("tx3 commit_stage must succeed");
    };
    assert_eq!(committed3.generation, 2);
    assert_eq!(committed3.payload_blake3, digest(0x30));
    assert_eq!(ledger.committed_generation("slot_alpha"), 2);
}

#[test]
fn illegal_transitions_concurrent_slot_write_and_u64_max_boundary_never_panic() {
    let mut ledger = SaveAtomicStagingLedger::new();

    assert_eq!(
        ledger.begin_stage("", 128, digest(1), "tmp.1", 1),
        Err(StagingError::EmptySlotId)
    );
    assert_eq!(
        ledger.begin_stage("slot_a", 128, digest(1), "", 1),
        Err(StagingError::EmptyTempToken)
    );
    assert_eq!(
        ledger.begin_stage("slot_a", 0, digest(1), "tmp.1", 1),
        Err(StagingError::ZeroPayloadBytes)
    );
    assert_eq!(
        ledger.mark_fsynced(StagingTxId(999)),
        Err(StagingError::TransactionNotFound {
            tx_id: StagingTxId(999),
        })
    );
    assert_eq!(
        ledger.commit_stage(StagingTxId(999)),
        Err(StagingError::TransactionNotFound {
            tx_id: StagingTxId(999),
        })
    );
    assert_eq!(
        ledger.abort_stage(StagingTxId(999)),
        Err(StagingError::TransactionNotFound {
            tx_id: StagingTxId(999),
        })
    );

    let Ok(tx1) = ledger.begin_stage("slot_a", 256, digest(0x41), "tmp.a.1", 10) else {
        panic!("tx1 begin_stage must succeed");
    };
    assert_eq!(
        ledger.begin_stage("slot_a", 256, digest(0x42), "tmp.a.2", 11),
        Err(StagingError::SlotStageInProgress {
            slot_id: String::from("slot_a"),
            active_tx_id: tx1,
        })
    );
    assert_eq!(
        ledger.begin_stage("slot_b", 256, digest(0x43), "tmp.a.1", 12),
        Err(StagingError::DuplicateTempToken {
            temp_token: String::from("tmp.a.1"),
            existing_tx_id: tx1,
        })
    );
    assert_eq!(
        ledger.commit_stage(tx1),
        Err(StagingError::InvalidPhaseTransition {
            tx_id: tx1,
            current: StagingPhase::Writing,
            expected: StagingPhase::Fsynced,
        })
    );

    assert!(ledger.mark_fsynced(tx1).is_ok());
    assert!(ledger.commit_stage(tx1).is_ok());

    assert_eq!(
        ledger.commit_stage(tx1),
        Err(StagingError::InvalidPhaseTransition {
            tx_id: tx1,
            current: StagingPhase::Committed,
            expected: StagingPhase::Fsynced,
        })
    );
    assert_eq!(
        ledger.mark_fsynced(tx1),
        Err(StagingError::InvalidPhaseTransition {
            tx_id: tx1,
            current: StagingPhase::Committed,
            expected: StagingPhase::Writing,
        })
    );
    assert_eq!(
        ledger.abort_stage(tx1),
        Err(StagingError::InvalidPhaseTransition {
            tx_id: tx1,
            current: StagingPhase::Committed,
            expected: StagingPhase::Writing,
        })
    );

    assert!(
        ledger
            .seed_committed_slot("slot_limit", u64::MAX, 512, digest(0xff), 20)
            .is_ok()
    );
    assert_eq!(
        ledger.begin_stage("slot_limit", 512, digest(0xfe), "tmp.limit", 21),
        Err(StagingError::GenerationOverflow {
            slot_id: String::from("slot_limit"),
            current_generation: u64::MAX,
        })
    );
}

#[test]
fn crash_recovery_plan_is_canonical_and_policy_driven() {
    let mut ledger = SaveAtomicStagingLedger::with_recovery_policy(RecoveryPolicy::FinalizeFsynced);

    let Ok(tx_writing) = ledger.begin_stage("slot_1", 100, digest(1), "z_writing.tmp", 10) else {
        panic!("tx_writing must succeed");
    };
    let Ok(tx_fsynced) = ledger.begin_stage("slot_2", 200, digest(2), "a_fsynced.tmp", 11) else {
        panic!("tx_fsynced must succeed");
    };
    assert!(ledger.mark_fsynced(tx_fsynced).is_ok());

    let Ok(tx_aborted) = ledger.begin_stage("slot_3", 300, digest(3), "m_aborted.tmp", 12) else {
        panic!("tx_aborted must succeed");
    };
    assert!(ledger.abort_stage(tx_aborted).is_ok());

    let Ok(tx_committed) = ledger.begin_stage("slot_4", 400, digest(4), "c_committed.tmp", 13)
    else {
        panic!("tx_committed must succeed");
    };
    assert!(ledger.mark_fsynced(tx_committed).is_ok());
    assert!(ledger.commit_stage(tx_committed).is_ok());

    let observed_order_a = vec![
        String::from("z_writing.tmp"),
        String::from(""),
        String::from("   "),
        String::from("b_untracked.tmp"),
        String::from("a_fsynced.tmp"),
        String::from("m_aborted.tmp"),
        String::from("c_committed.tmp"),
        String::from("b_untracked.tmp"),
        String::from("a_fsynced.tmp"),
    ];
    let observed_order_b = vec![
        String::from("a_fsynced.tmp"),
        String::from("c_committed.tmp"),
        String::from("m_aborted.tmp"),
        String::from("b_untracked.tmp"),
        String::from("z_writing.tmp"),
    ];

    let plan_a = ledger.plan_crash_recovery(&observed_order_a);
    let plan_b = ledger.plan_crash_recovery(&observed_order_b);
    assert_eq!(plan_a, plan_b);
    assert_eq!(
        plan_a,
        vec![
            RecoveryAction::FinalizeReplace {
                tx_id: tx_fsynced,
                slot_id: String::from("slot_2"),
                temp_token: String::from("a_fsynced.tmp"),
                target_generation: 1,
            },
            RecoveryAction::DeleteOrphanTemp {
                tx_id: None,
                temp_token: String::from("b_untracked.tmp"),
            },
            RecoveryAction::DeleteOrphanTemp {
                tx_id: Some(tx_committed),
                temp_token: String::from("c_committed.tmp"),
            },
            RecoveryAction::DeleteOrphanTemp {
                tx_id: Some(tx_aborted),
                temp_token: String::from("m_aborted.tmp"),
            },
            RecoveryAction::DeleteOrphanTemp {
                tx_id: Some(tx_writing),
                temp_token: String::from("z_writing.tmp"),
            },
        ]
    );

    ledger.set_recovery_policy(RecoveryPolicy::RollbackFsynced);
    let rollback_plan = ledger.plan_crash_recovery(&observed_order_b);
    assert_eq!(
        rollback_plan[0],
        RecoveryAction::DeleteOrphanTemp {
            tx_id: Some(tx_fsynced),
            temp_token: String::from("a_fsynced.tmp"),
        }
    );

    ledger.set_recovery_policy(RecoveryPolicy::FinalizeFsynced);
    let Ok(applied) = ledger.apply_crash_recovery(&observed_order_a, 500) else {
        panic!("apply_crash_recovery must succeed");
    };
    assert_eq!(applied, plan_a);
    assert_eq!(ledger.active_stage_count(), 0);
    assert_eq!(ledger.committed_generation("slot_2"), 1);
    assert_eq!(ledger.committed_generation("slot_1"), 0);
    assert_eq!(
        ledger.entry(tx_fsynced).map(|entry| entry.phase),
        Some(StagingPhase::Committed)
    );
    assert_eq!(
        ledger.entry(tx_writing).map(|entry| entry.phase),
        Some(StagingPhase::Aborted)
    );
    assert_eq!(ledger.recovery_audits().len(), 1);
    assert_eq!(ledger.recovery_audits()[0].audit_id, 1);
    assert_eq!(ledger.recovery_audits()[0].planned_at_tick, 500);
    assert_eq!(ledger.recovery_audits()[0].observed_token_count, 5);
    assert_eq!(ledger.recovery_audits()[0].finalize_replace_count, 1);
    assert_eq!(ledger.recovery_audits()[0].delete_orphan_count, 4);
}

#[test]
fn dual_run_determinism_and_pie_participant_rollback_zero_residue() {
    fn execute_sequence() -> SaveAtomicStagingLedger {
        let mut ledger = SaveAtomicStagingLedger::new();
        let Ok(tx1) = ledger.begin_stage("slot_main", 512, digest(0x01), "main_1.tmp", 10) else {
            panic!("tx1 failed");
        };
        assert!(ledger.mark_fsynced(tx1).is_ok());
        assert!(ledger.commit_stage(tx1).is_ok());

        let Ok(tx2) = ledger.begin_stage("slot_auto", 1024, digest(0x02), "auto_1.tmp", 20) else {
            panic!("tx2 failed");
        };
        assert!(ledger.mark_fsynced(tx2).is_ok());

        let Ok(_tx3) = ledger.begin_stage("slot_quick", 256, digest(0x03), "quick_1.tmp", 30)
        else {
            panic!("tx3 failed");
        };

        let observed = vec![
            String::from("quick_1.tmp"),
            String::from("auto_1.tmp"),
            String::from("stray_orphan.tmp"),
        ];
        assert!(ledger.apply_crash_recovery(&observed, 40).is_ok());
        ledger
    }

    let run_a = execute_sequence();
    let run_b = execute_sequence();
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_eq!(run_a, run_b);

    let fresh = SaveAtomicStagingLedger::new();
    let mut pie_ledger = execute_sequence();
    let pre_pie_hash = pie_ledger.state_hash();
    assert_ne!(pre_pie_hash, fresh.state_hash());

    pie_ledger.capture_pie_snapshot();
    assert_eq!(pie_ledger.participant_name(), "SaveAtomicStagingLedger");

    let Ok(pie_tx) = pie_ledger.begin_stage("slot_pie_only", 64, digest(0x99), "pie.tmp", 99)
    else {
        panic!("pie_tx failed");
    };
    assert!(pie_ledger.mark_fsynced(pie_tx).is_ok());
    assert!(pie_ledger.commit_stage(pie_tx).is_ok());
    assert_ne!(pie_ledger.state_hash(), pre_pie_hash);

    pie_ledger.restore_pie_snapshot();
    assert_eq!(pie_ledger.state_hash(), pre_pie_hash);
    assert_eq!(pie_ledger.committed_slot("slot_pie_only"), None);

    pie_ledger.reset_pie_state();
    assert_eq!(pie_ledger.state_hash(), fresh.state_hash());
    assert_eq!(PieParticipant::state_hash(&pie_ledger), fresh.state_hash());
}

#[test]
fn missing_temp_file_during_crash_aborts_stale_active_stage() {
    let mut ledger = SaveAtomicStagingLedger::new();
    let Ok(tx_missing_fsynced) =
        ledger.begin_stage("slot_ghost", 512, digest(0x51), "ghost_fsynced.tmp", 10)
    else {
        panic!("tx_missing_fsynced failed");
    };
    assert!(ledger.mark_fsynced(tx_missing_fsynced).is_ok());

    let Ok(tx_missing_writing) =
        ledger.begin_stage("slot_ghost_2", 256, digest(0x52), "ghost_writing.tmp", 11)
    else {
        panic!("tx_missing_writing failed");
    };

    let Ok(actions) = ledger.apply_crash_recovery(&[], 50) else {
        panic!("apply_crash_recovery on empty disk observation must succeed");
    };
    assert!(actions.is_empty());
    assert_eq!(ledger.active_stage_count(), 0);
    assert_eq!(
        ledger.entry(tx_missing_fsynced).map(|e| e.phase),
        Some(StagingPhase::Aborted)
    );
    assert_eq!(
        ledger.entry(tx_missing_writing).map(|e| e.phase),
        Some(StagingPhase::Aborted)
    );
    assert_eq!(ledger.committed_generation("slot_ghost"), 0);

    let Ok(tx_next) = ledger.begin_stage("slot_ghost", 512, digest(0x53), "ghost_new.tmp", 60)
    else {
        panic!("slot_ghost must be unblocked after crash recovery");
    };
    assert!(ledger.mark_fsynced(tx_next).is_ok());
    assert!(ledger.commit_stage(tx_next).is_ok());
    assert_eq!(ledger.committed_generation("slot_ghost"), 1);
}

#[test]
fn rollback_fsynced_policy_preserves_prior_committed_generation() {
    let mut ledger = SaveAtomicStagingLedger::with_recovery_policy(RecoveryPolicy::RollbackFsynced);
    let Ok(tx1) = ledger.begin_stage("slot_safe", 128, digest(0x11), "safe_v1.tmp", 10) else {
        panic!("tx1 failed");
    };
    assert!(ledger.mark_fsynced(tx1).is_ok());
    assert!(ledger.commit_stage(tx1).is_ok());
    assert_eq!(ledger.committed_generation("slot_safe"), 1);

    let Ok(tx2) = ledger.begin_stage("slot_safe", 256, digest(0x22), "safe_v2.tmp", 20) else {
        panic!("tx2 failed");
    };
    assert!(ledger.mark_fsynced(tx2).is_ok());

    let observed = vec![String::from("safe_v2.tmp")];
    let Ok(actions) = ledger.apply_crash_recovery(&observed, 30) else {
        panic!("apply_crash_recovery failed");
    };
    assert_eq!(
        actions,
        vec![RecoveryAction::DeleteOrphanTemp {
            tx_id: Some(tx2),
            temp_token: String::from("safe_v2.tmp"),
        }]
    );
    assert_eq!(ledger.committed_generation("slot_safe"), 1);
    assert_eq!(
        ledger
            .committed_slot("slot_safe")
            .map(|record| record.payload_blake3),
        Some(digest(0x11))
    );
    assert_eq!(
        ledger.entry(tx2).map(|entry| entry.phase),
        Some(StagingPhase::Aborted)
    );
    assert_eq!(ledger.active_stage_count(), 0);
}

#[test]
fn multi_slot_interleaved_commits_and_seed_monotonic_guards() {
    let mut ledger = SaveAtomicStagingLedger::new();
    assert!(
        ledger
            .seed_committed_slot("slot_a", 5, 100, digest(0x05), 10)
            .is_ok()
    );
    assert_eq!(
        ledger.seed_committed_slot("slot_a", 5, 100, digest(0x06), 11),
        Err(StagingError::NonMonotonicGeneration {
            slot_id: String::from("slot_a"),
            current_generation: 5,
            target_generation: 5,
        })
    );

    let Ok(tx_a) = ledger.begin_stage("slot_a", 200, digest(0x0a), "a_6.tmp", 20) else {
        panic!("tx_a failed");
    };
    let Ok(tx_b) = ledger.begin_stage("slot_b", 300, digest(0x0b), "b_1.tmp", 21) else {
        panic!("tx_b failed");
    };
    assert_eq!(ledger.active_stage_count(), 2);

    assert!(ledger.mark_fsynced(tx_b).is_ok());
    assert!(ledger.mark_fsynced(tx_a).is_ok());

    let Ok(rec_b) = ledger.commit_stage(tx_b) else {
        panic!("commit tx_b failed");
    };
    assert_eq!(rec_b.generation, 1);

    let Ok(rec_a) = ledger.commit_stage_at_tick(tx_a, 25) else {
        panic!("commit tx_a failed");
    };
    assert_eq!(rec_a.generation, 6);
    assert_eq!(rec_a.committed_tick, 25);
    assert_eq!(ledger.active_stage_count(), 0);
    assert_eq!(ledger.committed_slots().len(), 2);
}
