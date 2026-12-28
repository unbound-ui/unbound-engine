use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    AckTrimDisposition, InputAckTrimmerConfig, InputAckTrimmerError, InputEvictionReason,
    NetClientPredictionInputAckTrimmer, PredictionEntityId,
};

fn make_config() -> InputAckTrimmerConfig {
    InputAckTrimmerConfig {
        max_entities: 16,
        max_unacked_inputs_per_entity: 8,
        max_unacked_bytes_per_entity: 64,
        max_total_unacked_bytes: 128,
        max_single_input_bytes: 32,
    }
}

#[test]
fn multi_entity_enqueue_ack_trim_and_idempotent_out_of_order_acks() {
    let mut trimmer = NetClientPredictionInputAckTrimmer::new(make_config()).unwrap();
    let entity_a = PredictionEntityId::new(10);
    let entity_b = PredictionEntityId::new(20);

    // Register in descending order; BTreeMap guarantees deterministic ascending order.
    trimmer.register_entity(entity_b).unwrap();
    trimmer.register_entity(entity_a).unwrap();
    assert_eq!(trimmer.entity_ids(), vec![entity_a, entity_b]);

    let e1 = trimmer
        .enqueue_input(entity_a, 1, 100, vec![0x01; 8])
        .unwrap();
    assert_eq!(e1.entity_unacked_count, 1);
    assert_eq!(e1.entity_unacked_bytes, 8);
    assert!(e1.evicted.is_empty());

    trimmer
        .enqueue_input(entity_a, 2, 101, vec![0x02; 10])
        .unwrap();
    trimmer
        .enqueue_input(entity_a, 3, 102, vec![0x03; 12])
        .unwrap();
    trimmer
        .enqueue_input(entity_b, 1, 100, vec![0x10; 16])
        .unwrap();
    trimmer
        .enqueue_input(entity_b, 2, 101, vec![0x11; 16])
        .unwrap();

    assert_eq!(trimmer.active_unacked_entities().len(), 2);

    // Authoritative batch ACK: entity_a up to seq 2 (tick 101), entity_b up to seq 1 (tick 100).
    let outcomes = trimmer
        .acknowledge_batch(&[(entity_a, 2, Some(101)), (entity_b, 1, Some(100))])
        .unwrap();
    assert_eq!(outcomes.len(), 2);

    assert_eq!(outcomes[0].disposition, AckTrimDisposition::Advanced);
    assert_eq!(outcomes[0].trimmed_count, 2);
    assert_eq!(outcomes[0].trimmed_bytes, 18);
    assert_eq!(outcomes[0].remaining_unacked_count, 1);
    assert_eq!(outcomes[0].remaining_unacked_bytes, 12);
    assert_eq!(outcomes[0].latest_acked_seq, Some(2));

    assert_eq!(outcomes[1].disposition, AckTrimDisposition::Advanced);
    assert_eq!(outcomes[1].trimmed_count, 1);
    assert_eq!(outcomes[1].trimmed_bytes, 16);
    assert_eq!(outcomes[1].remaining_unacked_count, 1);
    assert_eq!(outcomes[1].remaining_unacked_bytes, 16);

    // Duplicate ACK and out-of-order stale ACK must be idempotently ignored.
    let dup = trimmer
        .acknowledge_and_trim(entity_a, 2, Some(101))
        .unwrap();
    assert_eq!(dup.disposition, AckTrimDisposition::DuplicateIgnored);
    assert_eq!(dup.trimmed_count, 0);
    assert_eq!(dup.trimmed_bytes, 0);
    assert_eq!(dup.remaining_unacked_count, 1);

    let stale = trimmer
        .acknowledge_and_trim(entity_a, 1, Some(100))
        .unwrap();
    assert_eq!(stale.disposition, AckTrimDisposition::StaleIgnored);
    assert_eq!(stale.trimmed_count, 0);
    assert_eq!(stale.trimmed_bytes, 0);
    assert_eq!(stale.latest_acked_seq, Some(2));

    let zero_ack = trimmer.acknowledge_and_trim(entity_a, 0, None).unwrap();
    assert_eq!(zero_ack.disposition, AckTrimDisposition::StaleIgnored);

    // Advancing ACK past all buffered inputs leaves entity empty.
    let clear_ack = trimmer
        .acknowledge_and_trim(entity_a, 5, Some(105))
        .unwrap();
    assert_eq!(clear_ack.disposition, AckTrimDisposition::Advanced);
    assert_eq!(clear_ack.trimmed_count, 1);
    assert_eq!(clear_ack.trimmed_bytes, 12);
    assert_eq!(clear_ack.remaining_unacked_count, 0);
    assert_eq!(clear_ack.remaining_unacked_bytes, 0);
    assert_eq!(trimmer.active_unacked_entities().len(), 1);

    let snap_a = trimmer.entity_snapshot(entity_a).unwrap();
    assert_eq!(snap_a.total_enqueued, 3);
    assert_eq!(snap_a.total_trimmed, 3);
    assert_eq!(snap_a.total_trimmed_bytes, 30);
    assert_eq!(snap_a.total_acks_advanced, 2);
    assert_eq!(snap_a.total_duplicate_acks, 1);
    assert_eq!(snap_a.total_stale_acks, 2);
    assert_eq!(snap_a.last_acked_seq, Some(5));
    assert_eq!(snap_a.last_acked_tick, Some(105));

    let global = trimmer.global_telemetry();
    assert_eq!(global.entity_count, 2);
    assert_eq!(global.active_unacked_entity_count, 1);
    assert_eq!(global.total_unacked_inputs, 1);
    assert_eq!(global.total_unacked_bytes, 16);
    assert_eq!(global.total_trimmed, 4);
    assert_eq!(global.total_trimmed_bytes, 46);
}

#[test]
fn depth_entity_byte_and_global_byte_budget_overflow_evictions_are_deterministic() {
    let cfg = InputAckTrimmerConfig {
        max_entities: 8,
        max_unacked_inputs_per_entity: 3,
        max_unacked_bytes_per_entity: 24,
        max_total_unacked_bytes: 36,
        max_single_input_bytes: 16,
    };
    let mut trimmer = NetClientPredictionInputAckTrimmer::new(cfg).unwrap();
    let e1 = PredictionEntityId::new(1);
    let e2 = PredictionEntityId::new(2);
    trimmer.register_entity(e1).unwrap();
    trimmer.register_entity(e2).unwrap();

    // Fill e1 to max depth (3 entries, 6 bytes each = 18 bytes <= 24).
    trimmer.enqueue_input(e1, 1, 10, vec![1; 6]).unwrap();
    trimmer.enqueue_input(e1, 2, 11, vec![2; 6]).unwrap();
    trimmer.enqueue_input(e1, 3, 12, vec![3; 6]).unwrap();

    // 4th entry triggers EntityDepthLimit eviction of seq 1.
    let depth_out = trimmer.enqueue_input(e1, 4, 13, vec![4; 6]).unwrap();
    assert_eq!(depth_out.evicted.len(), 1);
    assert_eq!(depth_out.evicted[0].entity_id, e1);
    assert_eq!(depth_out.evicted[0].input_seq, 1);
    assert_eq!(
        depth_out.evicted[0].reason,
        InputEvictionReason::EntityDepthLimit
    );
    assert_eq!(depth_out.entity_unacked_count, 3);
    assert_eq!(depth_out.entity_unacked_bytes, 18);

    // Enqueue 16-byte input into e1: depth evicts seq 2 (leaving 12 bytes), then 12 + 16 = 28 > 24
    // so EntityByteBudget evicts seq 3 (leaving 6 bytes + 16 = 22 bytes <= 24).
    let byte_out = trimmer.enqueue_input(e1, 5, 14, vec![5; 16]).unwrap();
    assert_eq!(byte_out.evicted.len(), 2);
    assert_eq!(byte_out.evicted[0].input_seq, 2);
    assert_eq!(
        byte_out.evicted[0].reason,
        InputEvictionReason::EntityDepthLimit
    );
    assert_eq!(byte_out.evicted[1].input_seq, 3);
    assert_eq!(
        byte_out.evicted[1].reason,
        InputEvictionReason::EntityByteBudget
    );
    assert_eq!(byte_out.entity_unacked_count, 2);
    assert_eq!(byte_out.entity_unacked_bytes, 22);

    // Now e1 holds seq 4 (tick 13, 6 bytes) and seq 5 (tick 14, 16 bytes), total = 22 bytes.
    // Enqueue 12 bytes into e2 at tick 15 => total 34 bytes <= 36 (no eviction).
    let e2_first = trimmer.enqueue_input(e2, 1, 15, vec![9; 12]).unwrap();
    assert!(e2_first.evicted.is_empty());
    assert_eq!(e2_first.total_unacked_bytes, 34);

    // Enqueue 10 bytes into e2 at tick 16 => 34 + 10 = 44 > 36 global budget.
    // Globally oldest entry is e1 seq 4 (tick 13, 6 bytes) -> remaining 28 + 10 = 38 > 36,
    // next globally oldest is e1 seq 5 (tick 14, 16 bytes) -> remaining 12 + 10 = 22 <= 36.
    let global_out = trimmer.enqueue_input(e2, 2, 16, vec![10; 10]).unwrap();
    assert_eq!(global_out.evicted.len(), 2);
    assert_eq!(global_out.evicted[0].entity_id, e1);
    assert_eq!(global_out.evicted[0].input_seq, 4);
    assert_eq!(
        global_out.evicted[0].reason,
        InputEvictionReason::GlobalByteBudget
    );
    assert_eq!(global_out.evicted[1].entity_id, e1);
    assert_eq!(global_out.evicted[1].input_seq, 5);
    assert_eq!(
        global_out.evicted[1].reason,
        InputEvictionReason::GlobalByteBudget
    );
    assert_eq!(global_out.total_unacked_bytes, 22);

    let snap_e1 = trimmer.entity_snapshot(e1).unwrap();
    assert_eq!(snap_e1.total_evicted, 5);
    assert_eq!(snap_e1.total_evicted_depth, 2);
    assert_eq!(snap_e1.total_evicted_entity_bytes, 1);
    assert_eq!(snap_e1.total_evicted_global_bytes, 2);
    assert_eq!(snap_e1.unacked_count, 0);
    assert_eq!(snap_e1.unacked_bytes, 0);

    let global = trimmer.global_telemetry();
    assert_eq!(global.total_evicted, 5);
    assert_eq!(global.total_evicted_depth, 2);
    assert_eq!(global.total_evicted_entity_bytes, 1);
    assert_eq!(global.total_evicted_global_bytes, 2);
    assert_eq!(global.total_unacked_bytes, 22);
    assert_eq!(global.peak_total_unacked_bytes, 34);
}

#[test]
fn rollback_replay_slice_extraction_and_multi_entity_plan() {
    let mut trimmer = NetClientPredictionInputAckTrimmer::new(make_config()).unwrap();
    let e1 = PredictionEntityId::new(100);
    let e2 = PredictionEntityId::new(200);
    trimmer.register_entity(e1).unwrap();
    trimmer.register_entity(e2).unwrap();

    trimmer.enqueue_input(e1, 1, 50, vec![1]).unwrap();
    trimmer.enqueue_input(e1, 2, 51, vec![2]).unwrap();
    trimmer.enqueue_input(e1, 3, 52, vec![3]).unwrap();
    trimmer.enqueue_input(e1, 4, 52, vec![4]).unwrap();
    trimmer.enqueue_input(e1, 5, 54, vec![5]).unwrap();

    trimmer.enqueue_input(e2, 1, 51, vec![11]).unwrap();
    trimmer.enqueue_input(e2, 2, 53, vec![12]).unwrap();

    // Trim seq 1 on e1; rollback to tick 52 should return seqs [3, 4, 5].
    trimmer.acknowledge_and_trim(e1, 1, Some(50)).unwrap();

    let replay_from_52: Vec<(u64, u64)> = trimmer
        .replay_inputs_from_tick(e1, 52)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.input_seq, entry.sim_tick))
        .collect();
    assert_eq!(replay_from_52, vec![(3, 52), (4, 52), (5, 54)]);

    let replay_after_52: Vec<u64> = trimmer
        .replay_inputs_after_tick(e1, 52)
        .unwrap()
        .into_iter()
        .map(|entry| entry.input_seq)
        .collect();
    assert_eq!(replay_after_52, vec![5]);

    let replay_range: Vec<u64> = trimmer
        .replay_inputs_in_tick_range(e1, 51, 52)
        .unwrap()
        .into_iter()
        .map(|entry| entry.input_seq)
        .collect();
    assert_eq!(replay_range, vec![2, 3, 4]);

    // Inverted range returns empty slice cleanly.
    assert!(
        trimmer
            .replay_inputs_in_tick_range(e1, 60, 50)
            .unwrap()
            .is_empty()
    );

    // Multi-entity replay plan from tick 53 includes e1 (seq 5) and e2 (seq 2).
    let plan = trimmer.replay_inputs_all_entities_from_tick(53);
    assert_eq!(plan.len(), 2);
    assert_eq!(
        plan[&e1].iter().map(|e| e.input_seq).collect::<Vec<_>>(),
        vec![5]
    );
    assert_eq!(
        plan[&e2].iter().map(|e| e.input_seq).collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn validation_errors_and_determinism_across_registration_order() {
    let mut cfg = make_config();
    cfg.max_entities = 2;

    let mut t1 = NetClientPredictionInputAckTrimmer::new(cfg).unwrap();
    let mut t2 = NetClientPredictionInputAckTrimmer::new(cfg).unwrap();

    let e1 = PredictionEntityId::new(1);
    let e2 = PredictionEntityId::new(2);
    let e3 = PredictionEntityId::new(3);

    t1.register_entity(e1).unwrap();
    t1.register_entity(e2).unwrap();
    assert_eq!(
        t1.register_entity(e1),
        Err(InputAckTrimmerError::EntityAlreadyRegistered { entity_id: e1 })
    );
    assert_eq!(
        t1.register_entity(e3),
        Err(InputAckTrimmerError::EntityCapacityExceeded {
            entity_id: e3,
            max_entities: 2,
        })
    );

    // Register in reverse order in t2; deterministic digest must match identically.
    t2.register_entity(e2).unwrap();
    t2.register_entity(e1).unwrap();
    assert_eq!(t1.state_digest(), t2.state_digest());

    for t in [&mut t1, &mut t2] {
        t.enqueue_input(e1, 1, 10, vec![1, 2, 3]).unwrap();
        t.enqueue_input(e1, 2, 11, vec![4, 5, 6]).unwrap();
        t.enqueue_input(e2, 1, 10, vec![7, 8]).unwrap();
        t.acknowledge_and_trim(e1, 1, Some(10)).unwrap();
    }
    assert_eq!(t1.state_digest(), t2.state_digest());
    assert_eq!(t1.state_hash(), t2.state_hash());
    assert_eq!(t1.state_hash_hex(), t2.state_hash_hex());

    // Sequence, tick, already-acked, and payload size errors leave state untouched.
    let digest_before_errors = t1.state_digest();
    assert!(matches!(
        t1.enqueue_input(e1, 0, 12, vec![1]),
        Err(InputAckTrimmerError::InvalidInputSequence { .. })
    ));
    assert!(matches!(
        t1.enqueue_input(e1, 1, 12, vec![1]),
        Err(InputAckTrimmerError::InputAlreadyAcked { .. })
    ));
    assert!(matches!(
        t1.enqueue_input(e1, 2, 12, vec![1]),
        Err(InputAckTrimmerError::NonMonotonicInputSequence { .. })
    ));
    assert!(matches!(
        t1.enqueue_input(e1, 3, 10, vec![1]),
        Err(InputAckTrimmerError::NonMonotonicInputTick { .. })
    ));
    assert!(matches!(
        t1.enqueue_input(e1, 3, 12, vec![0; 33]),
        Err(InputAckTrimmerError::InputPayloadTooLarge { .. })
    ));
    assert!(matches!(
        t1.replay_inputs_from_tick(e3, 10),
        Err(InputAckTrimmerError::EntityNotFound { .. })
    ));
    assert_eq!(t1.state_digest(), digest_before_errors);

    // Unregistering releases global bytes accurately.
    assert!(t1.unregister_entity(e2));
    assert!(!t1.unregister_entity(e2));
    assert_eq!(t1.global_telemetry().total_unacked_bytes, 3);
}

#[test]
fn pie_participant_normal_and_panic_rollback_restores_exact_deterministic_digest() {
    let mut trimmer = NetClientPredictionInputAckTrimmer::new(make_config()).unwrap();
    assert_eq!(
        trimmer.participant_name(),
        "net_client_prediction_input_ack_trimmer"
    );

    let e1 = PredictionEntityId::new(101);
    let e2 = PredictionEntityId::new(202);
    trimmer.register_entity(e1).unwrap();
    trimmer.register_entity(e2).unwrap();

    trimmer.enqueue_input(e1, 1, 10, vec![0xAA; 8]).unwrap();
    trimmer.enqueue_input(e1, 2, 11, vec![0xBB; 8]).unwrap();
    trimmer.enqueue_input(e2, 1, 10, vec![0xCC; 12]).unwrap();
    trimmer.acknowledge_and_trim(e1, 1, Some(10)).unwrap();

    let baseline_digest = trimmer.state_digest();
    assert_eq!(PieParticipant::state_hash(&trimmer), baseline_digest);

    // Normal PIE session lifecycle: capture -> mutate -> reset -> restore.
    trimmer.capture_pie_snapshot();
    trimmer.enqueue_input(e1, 3, 12, vec![0xDD; 16]).unwrap();
    trimmer.acknowledge_and_trim(e2, 1, Some(10)).unwrap();
    let e3 = PredictionEntityId::new(303);
    trimmer.register_entity(e3).unwrap();
    trimmer.enqueue_input(e3, 1, 12, vec![0xEE; 10]).unwrap();
    assert_ne!(trimmer.state_digest(), baseline_digest);

    trimmer.reset_pie_state();
    assert_eq!(trimmer.entity_count(), 0);
    assert_eq!(trimmer.global_telemetry().total_unacked_bytes, 0);
    assert_ne!(trimmer.state_digest(), baseline_digest);

    trimmer.restore_pie_snapshot();
    assert_eq!(trimmer.state_digest(), baseline_digest);
    assert_eq!(PieParticipant::state_hash(&trimmer), baseline_digest);
    assert_eq!(trimmer.entity_count(), 2);
    assert!(!trimmer.has_entity(e3));
    assert_eq!(trimmer.last_acked_seq(e1), Some(1));
    assert_eq!(
        trimmer.get_pending_input(e1, 2).unwrap().payload,
        vec![0xBB; 8]
    );
    assert_eq!(trimmer.global_telemetry().total_unacked_bytes, 20);

    // Panic PIE session lifecycle: capture -> mutate -> panic mid-tick -> reset + restore.
    trimmer.capture_pie_snapshot();
    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        trimmer.enqueue_input(e1, 3, 12, vec![0x11; 20]).unwrap();
        trimmer.enqueue_input(e1, 4, 13, vec![0x22; 20]).unwrap();
        trimmer.acknowledge_and_trim(e1, 3, Some(12)).unwrap();
        trimmer.unregister_entity(e2);
        panic!("simulated PIE session failure mid-reconciliation");
    }));
    assert!(panic_result.is_err());
    assert_ne!(trimmer.state_digest(), baseline_digest);

    trimmer.reset_pie_state();
    trimmer.restore_pie_snapshot();
    assert_eq!(trimmer.state_digest(), baseline_digest);
    assert_eq!(PieParticipant::state_hash(&trimmer), baseline_digest);
    assert_eq!(trimmer.entity_count(), 2);
    assert!(trimmer.has_entity(e2));
    assert_eq!(trimmer.last_acked_seq(e1), Some(1));
    assert_eq!(trimmer.global_telemetry().total_unacked_bytes, 20);
}
