use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    FragmentConfig, FragmentError, FragmentHeader, FragmentPacket, FragmentRejectReason,
    MAX_ALLOWED_FRAGMENTS_PER_MESSAGE, PACKET_FRAGMENT_REASSEMBLER_HASH_DOMAIN,
    PacketFragmentReassembler, ReassemblyEvent, fragment_message,
};

fn test_config() -> FragmentConfig {
    FragmentConfig {
        max_fragment_payload_bytes: 16,
        max_fragments_per_message: 8,
        max_inflight_messages_per_peer: 3,
        max_total_buffered_bytes: 96,
        reassembly_timeout_ms: 500,
    }
}

fn sample_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i % 251) as u8))
        .collect()
}

#[test]
fn out_of_order_reassembly_and_duplicate_idempotency_succeed() {
    let config = test_config();
    let mut reassembler = match PacketFragmentReassembler::try_new(config) {
        Ok(r) => r,
        Err(err) => panic!("expected valid config, got {err}"),
    };

    let original = sample_payload(50, 17);
    let fragments = match fragment_message(101, 7, &original, config) {
        Ok(f) => f,
        Err(err) => panic!("expected valid fragmentation, got {err}"),
    };
    assert_eq!(fragments.len(), 4);

    assert_eq!(
        reassembler.ingest(fragments[2].clone(), 100),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(reassembler.current_buffered_bytes(), 16);
    assert_eq!(reassembler.inflight_message_count(), 1);
    assert_eq!(reassembler.peer_inflight_message_count(101), 1);

    assert_eq!(
        reassembler.ingest(fragments[2].clone(), 110),
        ReassemblyEvent::DuplicateIgnored
    );
    assert_eq!(reassembler.current_buffered_bytes(), 16);
    assert_eq!(reassembler.telemetry().duplicate_fragments, 1);

    assert_eq!(
        reassembler.ingest(fragments[0].clone(), 120),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(
        reassembler.ingest(fragments[3].clone(), 130),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(reassembler.current_buffered_bytes(), 34);

    assert_eq!(
        reassembler.ingest(fragments[1].clone(), 140),
        ReassemblyEvent::Completed {
            peer_id: 101,
            message_id: 7,
            payload: original,
        }
    );
    assert_eq!(reassembler.current_buffered_bytes(), 0);
    assert_eq!(reassembler.inflight_message_count(), 0);
    assert_eq!(reassembler.peer_inflight_message_count(101), 0);
    assert_eq!(reassembler.telemetry().completed_messages, 1);
    assert_eq!(reassembler.telemetry().duplicate_fragments, 1);
}

#[test]
fn single_fragment_and_empty_messages_complete_without_residual_buffer() {
    let config = test_config();
    let mut reassembler = match PacketFragmentReassembler::try_new(config) {
        Ok(r) => r,
        Err(err) => panic!("expected valid config, got {err}"),
    };

    let empty_packets = match fragment_message(5, 1, &[], config) {
        Ok(p) => p,
        Err(err) => panic!("expected empty payload fragmentation, got {err}"),
    };
    assert_eq!(empty_packets.len(), 1);
    assert_eq!(
        reassembler.ingest(empty_packets[0].clone(), 10),
        ReassemblyEvent::Completed {
            peer_id: 5,
            message_id: 1,
            payload: Vec::new(),
        }
    );

    let small = vec![1, 2, 3, 4, 5];
    let small_packets = match fragment_message(5, 2, &small, config) {
        Ok(p) => p,
        Err(err) => panic!("expected single-fragment payload, got {err}"),
    };
    assert_eq!(small_packets.len(), 1);
    assert_eq!(
        reassembler.ingest(small_packets[0].clone(), 20),
        ReassemblyEvent::Completed {
            peer_id: 5,
            message_id: 2,
            payload: small,
        }
    );
    assert_eq!(reassembler.current_buffered_bytes(), 0);
    assert_eq!(reassembler.inflight_message_count(), 0);
    assert_eq!(reassembler.telemetry().completed_messages, 2);
}

#[test]
fn timeout_eviction_reclaims_exact_bytes_and_handles_clock_regression() {
    let config = test_config();
    let mut reassembler = match PacketFragmentReassembler::try_new(config) {
        Ok(r) => r,
        Err(err) => panic!("expected valid config, got {err}"),
    };

    let frags_a = match fragment_message(1, 10, &sample_payload(32, 1), config) {
        Ok(p) => p,
        Err(err) => panic!("fragmentation failed: {err}"),
    };
    let frags_b = match fragment_message(2, 20, &sample_payload(30, 9), config) {
        Ok(p) => p,
        Err(err) => panic!("fragmentation failed: {err}"),
    };

    assert_eq!(
        reassembler.ingest(frags_a[0].clone(), 1_000),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(
        reassembler.ingest(frags_b[0].clone(), 1_200),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(reassembler.current_buffered_bytes(), 32);
    assert_eq!(reassembler.inflight_message_count(), 2);

    assert_eq!(reassembler.tick(500), 0);
    assert_eq!(reassembler.current_buffered_bytes(), 32);

    assert_eq!(reassembler.tick(1_499), 0);
    assert_eq!(reassembler.current_buffered_bytes(), 32);

    assert_eq!(reassembler.tick(1_500), 1);
    assert_eq!(reassembler.current_buffered_bytes(), 16);
    assert_eq!(reassembler.inflight_message_count(), 1);
    assert_eq!(reassembler.peer_inflight_message_count(1), 0);
    assert_eq!(reassembler.peer_inflight_message_count(2), 1);
    assert_eq!(reassembler.telemetry().expired_messages, 1);

    assert_eq!(reassembler.tick(1_700), 1);
    assert_eq!(reassembler.current_buffered_bytes(), 0);
    assert_eq!(reassembler.inflight_message_count(), 0);
    assert_eq!(reassembler.peer_inflight_message_count(2), 0);
    assert_eq!(reassembler.telemetry().expired_messages, 2);
}

#[test]
fn memory_amplification_guards_enforce_per_peer_and_global_quotas() {
    let config = FragmentConfig {
        max_fragment_payload_bytes: 16,
        max_fragments_per_message: 8,
        max_inflight_messages_per_peer: 2,
        max_total_buffered_bytes: 40,
        reassembly_timeout_ms: 500,
    };
    let mut reassembler = match PacketFragmentReassembler::try_new(config) {
        Ok(r) => r,
        Err(err) => panic!("expected valid config, got {err}"),
    };

    for msg_id in 0..2u32 {
        let frags = match fragment_message(10, msg_id, &sample_payload(32, 3), config) {
            Ok(p) => p,
            Err(err) => panic!("fragmentation failed: {err}"),
        };
        assert_eq!(
            reassembler.ingest(frags[0].clone(), 100),
            ReassemblyEvent::Incomplete
        );
    }
    assert_eq!(reassembler.peer_inflight_message_count(10), 2);
    assert_eq!(reassembler.current_buffered_bytes(), 32);

    let extra_peer_msg = match fragment_message(10, 99, &sample_payload(32, 5), config) {
        Ok(p) => p,
        Err(err) => panic!("fragmentation failed: {err}"),
    };
    assert_eq!(
        reassembler.ingest(extra_peer_msg[0].clone(), 100),
        ReassemblyEvent::Rejected(FragmentRejectReason::PeerInflightLimitExceeded {
            peer_id: 10,
            limit: 2,
        })
    );
    assert_eq!(reassembler.telemetry().rejected_quota, 1);

    let other_peer_msg = match fragment_message(20, 1, &sample_payload(32, 7), config) {
        Ok(p) => p,
        Err(err) => panic!("fragmentation failed: {err}"),
    };
    assert_eq!(
        reassembler.ingest(other_peer_msg[0].clone(), 100),
        ReassemblyEvent::Rejected(FragmentRejectReason::GlobalBufferLimitExceeded {
            required_bytes: 48,
            limit_bytes: 40,
        })
    );
    assert_eq!(reassembler.telemetry().rejected_quota, 2);
    assert_eq!(reassembler.current_buffered_bytes(), 32);

    let small_other = match fragment_message(20, 2, &sample_payload(12, 8), config) {
        Ok(p) => p,
        Err(err) => panic!("fragmentation failed: {err}"),
    };
    assert_eq!(
        reassembler.ingest(small_other[0].clone(), 100),
        ReassemblyEvent::Rejected(FragmentRejectReason::GlobalBufferLimitExceeded {
            required_bytes: 44,
            limit_bytes: 40,
        })
    );

    assert_eq!(reassembler.clear_peer(10), 2);
    assert_eq!(reassembler.current_buffered_bytes(), 0);
    assert_eq!(
        reassembler.ingest(other_peer_msg[0].clone(), 150),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(reassembler.current_buffered_bytes(), 16);
}

#[test]
fn malformed_packets_and_boundary_configs_never_panic() {
    let config = test_config();
    let mut reassembler = match PacketFragmentReassembler::try_new(config) {
        Ok(r) => r,
        Err(err) => panic!("expected valid config, got {err}"),
    };

    assert_eq!(
        reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 1,
                    fragment_index: 0,
                    fragment_count: 0,
                    payload_len: 0,
                },
                payload: Vec::new(),
            },
            10,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::ZeroFragmentCount)
    );

    assert_eq!(
        reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 2,
                    fragment_index: 0,
                    fragment_count: 9,
                    payload_len: 1,
                },
                payload: vec![1],
            },
            10,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::FragmentCountExceedsLimit {
            fragment_count: 9,
            max_fragments: 8,
        })
    );

    assert_eq!(
        reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 3,
                    fragment_index: 3,
                    fragment_count: 3,
                    payload_len: 1,
                },
                payload: vec![1],
            },
            10,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::FragmentIndexOutOfRange {
            fragment_index: 3,
            fragment_count: 3,
        })
    );

    assert_eq!(
        reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 4,
                    fragment_index: 0,
                    fragment_count: 2,
                    payload_len: 10,
                },
                payload: vec![1, 2, 3],
            },
            10,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::PayloadLengthMismatch {
            declared_len: 10,
            actual_len: 3,
        })
    );

    assert_eq!(
        reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 5,
                    fragment_index: 0,
                    fragment_count: 2,
                    payload_len: 20,
                },
                payload: vec![7u8; 20],
            },
            10,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::FragmentPayloadTooLarge {
            payload_len: 20,
            max_fragment_payload_bytes: 16,
        })
    );

    assert_eq!(
        reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 6,
                    fragment_index: 0,
                    fragment_count: 3,
                    payload_len: 4,
                },
                payload: vec![1, 2, 3, 4],
            },
            10,
        ),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(
        reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 6,
                    fragment_index: 1,
                    fragment_count: 4,
                    payload_len: 4,
                },
                payload: vec![5, 6, 7, 8],
            },
            11,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::FragmentCountConflict {
            expected: 3,
            received: 4,
        })
    );
    assert_eq!(reassembler.telemetry().rejected_malformed, 6);

    let zero_payload_config = FragmentConfig {
        max_fragment_payload_bytes: 0,
        ..config
    };
    assert_eq!(
        fragment_message(1, 1, &[1, 2], zero_payload_config),
        Err(FragmentError::ZeroFragmentPayloadBytes)
    );
    let mut invalid_reassembler = PacketFragmentReassembler::new(zero_payload_config);
    assert_eq!(
        invalid_reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 1,
                    fragment_index: 0,
                    fragment_count: 1,
                    payload_len: 1,
                },
                payload: vec![9],
            },
            1,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::InvalidConfig)
    );

    let clamped_config = FragmentConfig {
        max_fragments_per_message: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE + 10,
        ..config
    };
    let mut clamped_reassembler = PacketFragmentReassembler::new(clamped_config);
    assert_eq!(
        clamped_reassembler.ingest(
            FragmentPacket {
                header: FragmentHeader {
                    peer_id: 1,
                    message_id: 1,
                    fragment_index: 0,
                    fragment_count: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE + 1,
                    payload_len: 1,
                },
                payload: vec![9],
            },
            1,
        ),
        ReassemblyEvent::Rejected(FragmentRejectReason::FragmentCountExceedsLimit {
            fragment_count: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE + 1,
            max_fragments: MAX_ALLOWED_FRAGMENTS_PER_MESSAGE,
        })
    );
}

#[test]
fn dual_run_state_hash_determinism_and_pie_zero_residue_hold() {
    assert_eq!(
        PACKET_FRAGMENT_REASSEMBLER_HASH_DOMAIN,
        b"unbound.net.packet_fragment_reassembler.v1"
    );

    let config = test_config();
    let baseline = PacketFragmentReassembler::new(config);
    let baseline_hash = baseline.state_hash();

    let mut run_a = PacketFragmentReassembler::new(config);
    let mut run_b = PacketFragmentReassembler::new(config);
    assert_eq!(run_a.participant_name(), "net_packet_fragment_reassembler");
    assert_eq!(run_a.state_hash(), baseline_hash);
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    let msg1 = match fragment_message(1, 100, &sample_payload(40, 2), config) {
        Ok(p) => p,
        Err(err) => panic!("fragmentation failed: {err}"),
    };
    let msg2 = match fragment_message(2, 200, &sample_payload(45, 5), config) {
        Ok(p) => p,
        Err(err) => panic!("fragmentation failed: {err}"),
    };

    let events: Vec<(FragmentPacket, u64)> = vec![
        (msg1[2].clone(), 100),
        (msg2[0].clone(), 110),
        (msg1[2].clone(), 115),
        (msg1[0].clone(), 120),
        (msg1[1].clone(), 130),
    ];

    for (pkt, ts) in &events {
        let ev_a = run_a.ingest(pkt.clone(), *ts);
        let ev_b = run_b.ingest(pkt.clone(), *ts);
        assert_eq!(ev_a, ev_b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }

    let pre_pie_hash = PieParticipant::state_hash(&run_a);
    assert_ne!(pre_pie_hash, baseline_hash);
    run_a.capture_pie_snapshot();

    assert_eq!(
        run_a.ingest(msg2[1].clone(), 140),
        ReassemblyEvent::Incomplete
    );
    assert_eq!(run_a.tick(700), 1);
    assert_ne!(PieParticipant::state_hash(&run_a), pre_pie_hash);

    run_a.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&run_a), pre_pie_hash);
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    run_a.reset_for_pie();
    assert_eq!(run_a.state_hash(), baseline_hash);
    assert_eq!(run_a.inflight_message_count(), 0);
    assert_eq!(run_a.current_buffered_bytes(), 0);
    assert_eq!(run_a.telemetry().completed_messages, 0);
    assert_eq!(run_a.telemetry().expired_messages, 0);

    run_b.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&run_b), baseline_hash);
}
