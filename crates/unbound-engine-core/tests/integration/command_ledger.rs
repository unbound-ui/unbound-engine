use unbound_engine_core::{
    CommandConflictPolicy, CommandLedger, CommandLedgerConfig, CommandLedgerError,
    CommandLedgerKey, CommandOperation, CommandOutcome, CommandPriority, CommandTarget,
    CommandValue, DeterministicRng, LedgerCommand, MAX_CUSTOM_STAGE_BARRIER, PieParticipant,
    StageBarrier,
};

fn build_attr_command(
    barrier: StageBarrier,
    priority: i32,
    issuer: &str,
    seq: u64,
    entity_id: u64,
    attribute: &str,
    value: i64,
) -> LedgerCommand {
    LedgerCommand::new(
        CommandLedgerKey::new(barrier, CommandPriority::new(priority), issuer, seq)
            .expect("valid key"),
        CommandTarget::entity(entity_id).expect("valid entity"),
        CommandOperation::SetAttribute {
            attribute: attribute.to_string(),
            value: CommandValue::Int(value),
        },
    )
    .expect("valid command")
}

fn build_destroy_command(
    barrier: StageBarrier,
    priority: i32,
    issuer: &str,
    seq: u64,
    entity_id: u64,
) -> LedgerCommand {
    LedgerCommand::new(
        CommandLedgerKey::new(barrier, CommandPriority::new(priority), issuer, seq)
            .expect("valid key"),
        CommandTarget::entity(entity_id).expect("valid entity"),
        CommandOperation::DestroyEntity,
    )
    .expect("valid command")
}

#[test]
fn out_of_order_submission_produces_identical_receipt_and_state_hashes() {
    let custom_barrier = StageBarrier::custom(7).expect("valid custom barrier");
    let commands = vec![
        build_attr_command(StageBarrier::PreSimulation, 10, "ai", 2, 101, "hp", 80),
        build_attr_command(StageBarrier::PreSimulation, -10, "script", 1, 101, "hp", 95),
        build_attr_command(StageBarrier::PreSimulation, 0, "combat", 3, 101, "mp", 40),
        build_destroy_command(StageBarrier::FixedSimulation, 5, "physics", 4, 202),
        build_attr_command(
            StageBarrier::FixedSimulation,
            -20,
            "narrative",
            1,
            202,
            "state",
            1,
        ),
        LedgerCommand::new(
            CommandLedgerKey::new(custom_barrier, CommandPriority::HIGH, "mod_a", 1).expect("key"),
            CommandTarget::named("zone.boss_arena").expect("target"),
            CommandOperation::AddTag {
                tag: "locked".to_string(),
            },
        )
        .expect("cmd"),
        LedgerCommand::new(
            CommandLedgerKey::new(custom_barrier, CommandPriority::LOW, "mod_b", 2).expect("key"),
            CommandTarget::named("zone.boss_arena").expect("target"),
            CommandOperation::RemoveTag {
                tag: "locked".to_string(),
            },
        )
        .expect("cmd"),
    ];

    let mut reversed = commands.clone();
    reversed.reverse();

    let cfg = CommandLedgerConfig {
        conflict_policy: CommandConflictPolicy::DestroyDominates,
        ..CommandLedgerConfig::default()
    };

    let mut ledger_a = CommandLedger::new(cfg).expect("ledger a");
    let mut ledger_b = CommandLedger::new(cfg).expect("ledger b");

    ledger_a.enqueue_batch(commands).expect("batch a");
    ledger_b.enqueue_batch(reversed).expect("batch b");

    assert_eq!(ledger_a.state_hash(), ledger_b.state_hash());
    assert_eq!(ledger_a.state_hash_hex().len(), 64);

    let receipts_a = ledger_a.commit_all_pending().expect("commit a");
    let receipts_b = ledger_b.commit_all_pending().expect("commit b");
    assert_eq!(receipts_a.len(), 3);
    assert_eq!(receipts_a.len(), receipts_b.len());

    for (ra, rb) in receipts_a.iter().zip(receipts_b.iter()) {
        assert_eq!(ra.receipt_hash(), rb.receipt_hash());
        assert_eq!(ra.receipt_hash_hex(), rb.receipt_hash_hex());
        assert_eq!(ra, rb);
    }
    assert_eq!(ledger_a.state_hash(), ledger_b.state_hash());
}

#[test]
fn dual_run_500_ticks_is_bit_for_bit_deterministic_across_policies() {
    fn run_500_ticks(seed: u64) -> ([u8; 32], Vec<[u8; 32]>) {
        let mut rng = DeterministicRng::new(seed);
        let mut ledger = CommandLedger::new(CommandLedgerConfig {
            max_commands_per_tick: 128,
            conflict_policy: CommandConflictPolicy::DestroyDominates,
            max_audit_history: 64,
            max_tx_depth: 8,
        })
        .expect("config");

        let issuers = ["ai", "physics", "script", "narrative"];
        let barriers = [
            StageBarrier::PreSimulation,
            StageBarrier::FixedSimulation,
            StageBarrier::PostSimulation,
            StageBarrier::EndOfTick,
        ];
        let mut checkpoints = Vec::with_capacity(10);

        for tick in 0..500_u64 {
            let policy = match tick % 3 {
                0 => CommandConflictPolicy::LastWriterWins,
                1 => CommandConflictPolicy::FirstWriterWins,
                _ => CommandConflictPolicy::DestroyDominates,
            };
            ledger.set_conflict_policy(policy);

            let count = (rng.next_u64() % 12) + 4;
            let mut batch = Vec::with_capacity(count as usize);
            for seq in 0..count {
                let barrier = barriers[(rng.next_u64() as usize) % barriers.len()];
                let issuer = issuers[(rng.next_u64() as usize) % issuers.len()];
                let prio = ((rng.next_u64() % 5) as i32 - 2) * 10;
                let entity = (rng.next_u64() % 6) + 1;
                let cmd = if rng.next_u64() % 9 == 0 {
                    build_destroy_command(barrier, prio, issuer, seq, entity)
                } else {
                    let attr = if rng.next_u64() % 2 == 0 {
                        "hp"
                    } else {
                        "speed"
                    };
                    let val = (rng.next_u64() % 1000) as i64;
                    build_attr_command(barrier, prio, issuer, seq, entity, attr, val)
                };
                batch.push(cmd);
            }

            if tick % 17 == 0 {
                ledger.begin_tx().expect("begin tx");
                ledger.enqueue_batch(batch.clone()).expect("enqueue tx");
                ledger.rollback_tx().expect("rollback tx");
            }

            ledger.enqueue_batch(batch).expect("enqueue batch");
            let receipts = ledger.commit_all_pending().expect("commit all");
            assert!(!receipts.is_empty());

            if tick % 50 == 49 {
                checkpoints.push(ledger.state_hash());
                if let Some(last) = receipts.last() {
                    checkpoints.push(last.receipt_hash());
                }
            }
            ledger.advance_tick().expect("advance tick");
        }

        assert_eq!(ledger.current_tick(), 500);
        (ledger.state_hash(), checkpoints)
    }

    let (hash_a, checkpoints_a) = run_500_ticks(0x5EED_0730_2026_0001);
    let (hash_b, checkpoints_b) = run_500_ticks(0x5EED_0730_2026_0001);
    assert_eq!(hash_a, hash_b);
    assert_eq!(checkpoints_a, checkpoints_b);

    let (hash_c, _) = run_500_ticks(0x5EED_0730_2026_0002);
    assert_ne!(hash_a, hash_c);
}

#[test]
fn nested_transactions_and_conflict_rejection_prevent_half_committed_state() {
    let mut ledger = CommandLedger::new(CommandLedgerConfig {
        max_commands_per_tick: 16,
        conflict_policy: CommandConflictPolicy::RejectConflict,
        max_audit_history: 32,
        max_tx_depth: 2,
    })
    .expect("config");

    assert_eq!(
        ledger.rollback_tx(),
        Err(CommandLedgerError::NoActiveTransaction)
    );
    assert_eq!(
        ledger.commit_tx(),
        Err(CommandLedgerError::NoActiveTransaction)
    );

    assert_eq!(ledger.begin_tx(), Ok(1));
    ledger
        .enqueue(build_attr_command(
            StageBarrier::PreSimulation,
            0,
            "sys_a",
            1,
            10,
            "armor",
            5,
        ))
        .expect("enqueue outer");
    let after_outer_enqueue = ledger.state_hash();

    assert_eq!(ledger.begin_tx(), Ok(2));
    assert_eq!(
        ledger.begin_tx(),
        Err(CommandLedgerError::TransactionDepthExceeded { limit: 2 })
    );

    ledger
        .enqueue(build_attr_command(
            StageBarrier::PreSimulation,
            0,
            "sys_b",
            1,
            10,
            "armor",
            9,
        ))
        .expect("enqueue inner conflicting");

    let before_reject = ledger.state_hash();
    let reject_err = ledger
        .commit_barrier(StageBarrier::PreSimulation)
        .expect_err("reject policy must fail");
    assert!(matches!(
        reject_err,
        CommandLedgerError::ConflictRejected(_)
    ));
    assert_eq!(ledger.state_hash(), before_reject);
    assert_eq!(ledger.pending_len(), 2);
    assert!(ledger.audit_history().is_empty());

    assert_eq!(ledger.rollback_tx(), Ok(1));
    assert_eq!(ledger.state_hash(), after_outer_enqueue);
    assert_eq!(ledger.pending_len(), 1);

    assert_eq!(
        ledger.advance_tick(),
        Err(CommandLedgerError::UncommittedTransactionActive { depth: 1 })
    );

    assert_eq!(ledger.commit_tx(), Ok(0));
    let receipt = ledger
        .commit_barrier(StageBarrier::PreSimulation)
        .expect("clean commit after inner rollback");
    assert_eq!(receipt.applied_commands.len(), 1);
    assert!(receipt.dropped_commands.is_empty());
    assert!(receipt.conflicts.is_empty());
    assert_eq!(receipt.applied_commands[0].outcome, CommandOutcome::Applied);
}

#[test]
fn out_of_order_barrier_and_invalid_inputs_return_structured_errors() {
    assert_eq!(
        CommandLedger::new(CommandLedgerConfig {
            max_commands_per_tick: 0,
            ..CommandLedgerConfig::default()
        })
        .unwrap_err(),
        CommandLedgerError::ZeroMaxCommandsPerTick
    );
    assert_eq!(
        CommandLedger::new(CommandLedgerConfig {
            max_tx_depth: 0,
            ..CommandLedgerConfig::default()
        })
        .unwrap_err(),
        CommandLedgerError::ZeroMaxTxDepth
    );
    assert_eq!(
        CommandLedgerKey::new(StageBarrier::PreSimulation, CommandPriority::NORMAL, " ", 1),
        Err(CommandLedgerError::EmptyIssuerId)
    );
    assert_eq!(
        StageBarrier::custom(0),
        Err(CommandLedgerError::InvalidStageBarrier {
            barrier: StageBarrier::Custom(0),
        })
    );
    assert_eq!(
        StageBarrier::custom(MAX_CUSTOM_STAGE_BARRIER + 1),
        Err(CommandLedgerError::InvalidStageBarrier {
            barrier: StageBarrier::Custom(MAX_CUSTOM_STAGE_BARRIER + 1),
        })
    );

    let mut ledger = CommandLedger::with_default_config();
    ledger
        .enqueue(build_attr_command(
            StageBarrier::PostSimulation,
            0,
            "sys",
            1,
            1,
            "x",
            1,
        ))
        .expect("enqueue post");
    let _ = ledger
        .commit_barrier(StageBarrier::PostSimulation)
        .expect("commit post");

    let earlier_err = ledger
        .enqueue(build_attr_command(
            StageBarrier::PreSimulation,
            0,
            "sys",
            2,
            1,
            "x",
            2,
        ))
        .expect_err("earlier barrier after post must fail");
    assert_eq!(
        earlier_err,
        CommandLedgerError::OutOfOrderStageBarrier {
            tick: 0,
            requested: StageBarrier::PreSimulation,
            last_committed: StageBarrier::PostSimulation,
        }
    );

    let commit_earlier_err = ledger
        .commit_barrier(StageBarrier::FixedSimulation)
        .expect_err("committing earlier barrier must fail");
    assert_eq!(
        commit_earlier_err,
        CommandLedgerError::OutOfOrderStageBarrier {
            tick: 0,
            requested: StageBarrier::FixedSimulation,
            last_committed: StageBarrier::PostSimulation,
        }
    );
}

#[test]
fn pie_participant_roundtrip_leaves_zero_residual_queues_tx_and_audit() {
    let mut ledger = CommandLedger::with_default_config();
    let pre_pie_hash = ledger.state_hash();

    let participant: &mut dyn PieParticipant = &mut ledger;
    assert_eq!(participant.participant_name(), "command_ledger");
    participant.capture_pie_snapshot();

    ledger
        .enqueue(build_attr_command(
            StageBarrier::PreSimulation,
            0,
            "pie_ai",
            1,
            99,
            "alert",
            1,
        ))
        .expect("enqueue");
    let _ = ledger
        .commit_barrier(StageBarrier::PreSimulation)
        .expect("commit");
    ledger.begin_tx().expect("open tx");
    ledger
        .enqueue(build_attr_command(
            StageBarrier::EndOfTick,
            0,
            "pie_ai",
            2,
            99,
            "alert",
            2,
        ))
        .expect("enqueue pending in tx");
    assert_ne!(ledger.state_hash(), pre_pie_hash);
    assert_eq!(ledger.pending_len(), 1);
    assert_eq!(ledger.tx_depth(), 1);
    assert_eq!(ledger.audit_history().len(), 1);

    let participant: &mut dyn PieParticipant = &mut ledger;
    participant.reset_pie_state();
    participant.restore_pie_snapshot();

    assert_eq!(ledger.state_hash(), pre_pie_hash);
    assert_eq!(ledger.current_tick(), 0);
    assert_eq!(ledger.last_committed_barrier(), None);
    assert_eq!(ledger.pending_len(), 0);
    assert_eq!(ledger.tx_depth(), 0);
    assert!(ledger.audit_history().is_empty());
    assert_eq!(ledger.commit_sequence(), 0);
}
