use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    DispatchedPacket, PacedPacketId, PacedPacketRequest, PacingConfig, PacingError, PacingPeerId,
    PacketPacingBurstScheduler,
};

#[test]
fn multi_peer_deterministic_pacing_and_cross_instance_hash_replay() {
    let config = PacingConfig {
        default_rate_bytes_per_sec: 10_000,
        max_burst_bytes: 2_000,
        max_peers: 8,
        max_queue_per_peer: 16,
    };

    let run_scenario = || -> (Vec<DispatchedPacket>, [u8; 32]) {
        let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
        let p_high = PacingPeerId::new(20);
        let p_low = PacingPeerId::new(10);

        // Insert in reverse peer order to prove BTreeMap order independence.
        sched.set_peer_rate(p_high, 20_000).expect("set rate high");
        sched.set_peer_rate(p_low, 10_000).expect("set rate low");

        for i in 0..4_u64 {
            sched
                .enqueue(
                    p_high,
                    PacedPacketRequest {
                        packet_id: PacedPacketId::new(200 + i),
                        size_bytes: 1_000,
                        priority: (i as u8) * 10,
                    },
                )
                .expect("enqueue p_high");
            sched
                .enqueue(
                    p_low,
                    PacedPacketRequest {
                        packet_id: PacedPacketId::new(100 + i),
                        size_bytes: 1_000,
                        priority: (i as u8) * 10,
                    },
                )
                .expect("enqueue p_low");
        }

        let mut all_dispatched = Vec::new();
        for step in 0..10_u64 {
            let batch = sched.poll_ready(step * 50_000, 2);
            all_dispatched.extend(batch);
        }
        (all_dispatched, sched.state_hash())
    };

    let (dispatched_a, hash_a) = run_scenario();
    let (dispatched_b, hash_b) = run_scenario();
    assert_eq!(dispatched_a, dispatched_b);
    assert_eq!(hash_a, hash_b);
    assert_eq!(dispatched_a.len(), 8);

    // At t = 0 with max_packets = 2, ascending peer order dispatches p_low (10) before p_high (20),
    // and within each peer the highest priority packet (id *03, priority 30) goes first.
    assert_eq!(dispatched_a[0].peer_id, PacingPeerId::new(10));
    assert_eq!(dispatched_a[0].packet_id, PacedPacketId::new(103));
    assert_eq!(dispatched_a[1].peer_id, PacingPeerId::new(20));
    assert_eq!(dispatched_a[1].packet_id, PacedPacketId::new(203));
}

#[test]
fn next_release_delay_us_matches_exact_token_recovery_boundary() {
    let config = PacingConfig {
        default_rate_bytes_per_sec: 3_000,
        max_burst_bytes: 1_200,
        max_peers: 4,
        max_queue_per_peer: 8,
    };
    let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
    let peer = PacingPeerId::new(42);

    assert_eq!(sched.next_release_delay_us(peer), None);

    // Enqueue a burst-draining packet plus two subsequent packets (one normal, one oversize).
    sched
        .enqueue(
            peer,
            PacedPacketRequest {
                packet_id: PacedPacketId::new(1),
                size_bytes: 1_200,
                priority: 100,
            },
        )
        .expect("enqueue 1");
    sched
        .enqueue(
            peer,
            PacedPacketRequest {
                packet_id: PacedPacketId::new(2),
                size_bytes: 700,
                priority: 50,
            },
        )
        .expect("enqueue 2");
    sched
        .enqueue(
            peer,
            PacedPacketRequest {
                packet_id: PacedPacketId::new(3),
                size_bytes: 2_400,
                priority: 10,
            },
        )
        .expect("enqueue 3");

    let mut now_us = 10_000_u64;
    let first = sched.poll_ready(now_us, 4);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].packet_id, PacedPacketId::new(1));

    // Verify exact boundary for packet 2 (normal).
    let delay2 = sched
        .next_release_delay_us(peer)
        .expect("packet 2 delay must exist");
    assert!(delay2 > 0);
    assert!(sched.poll_ready(now_us + delay2 - 1, 4).is_empty());
    now_us += delay2;
    let second = sched.poll_ready(now_us, 4);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].packet_id, PacedPacketId::new(2));

    // Verify exact boundary for packet 3 (oversize > max_burst_bytes).
    let delay3 = sched
        .next_release_delay_us(peer)
        .expect("packet 3 delay must exist");
    assert!(delay3 > 0);
    assert!(sched.poll_ready(now_us + delay3 - 1, 4).is_empty());
    now_us += delay3;
    let third = sched.poll_ready(now_us, 4);
    assert_eq!(third.len(), 1);
    assert_eq!(third[0].packet_id, PacedPacketId::new(3));
    assert_eq!(sched.peer_tokens_bytes(peer), Some(-1_200));
    assert_eq!(sched.next_release_delay_us(peer), None);
}

#[test]
fn dynamic_rate_updates_and_error_guards_preserve_invariants() {
    let config = PacingConfig {
        default_rate_bytes_per_sec: 1_000,
        max_burst_bytes: 1_000,
        max_peers: 2,
        max_queue_per_peer: 2,
    };
    let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
    let peer = PacingPeerId::new(1);

    sched
        .enqueue(
            peer,
            PacedPacketRequest {
                packet_id: PacedPacketId::new(1),
                size_bytes: 1_000,
                priority: 10,
            },
        )
        .expect("enqueue 1");
    assert_eq!(sched.poll_ready(0, 2).len(), 1);

    sched
        .enqueue(
            peer,
            PacedPacketRequest {
                packet_id: PacedPacketId::new(2),
                size_bytes: 1_000,
                priority: 10,
            },
        )
        .expect("enqueue 2");
    assert_eq!(sched.next_release_delay_us(peer), Some(1_000_000));

    // Double peer rate to 2_000 bytes/sec => delay halves to 500_000 us.
    sched.set_peer_rate(peer, 2_000).expect("rate increase");
    assert_eq!(sched.next_release_delay_us(peer), Some(500_000));
    assert_eq!(sched.set_peer_rate(peer, 0), Err(PacingError::InvalidRate));

    let released = sched.poll_ready(500_000, 2);
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].packet_id, PacedPacketId::new(2));
}

#[test]
fn pie_participant_snapshot_reset_restore_zero_residue() {
    let config = PacingConfig {
        default_rate_bytes_per_sec: 16_000,
        max_burst_bytes: 2_400,
        max_peers: 8,
        max_queue_per_peer: 8,
    };
    let mut sched = PacketPacingBurstScheduler::new(config).expect("valid config");
    assert_eq!(
        sched.participant_name(),
        "net_packet_pacing_burst_scheduler"
    );
    let clean_hash = PieParticipant::state_hash(&sched);

    // Build pre-PIE editor state.
    let editor_peer = PacingPeerId::new(1);
    sched
        .set_peer_rate(editor_peer, 32_000)
        .expect("set editor peer rate");
    sched
        .enqueue(
            editor_peer,
            PacedPacketRequest {
                packet_id: PacedPacketId::new(10),
                size_bytes: 1_000,
                priority: 5,
            },
        )
        .expect("enqueue editor pkt");
    let pre_pie_hash = PieParticipant::state_hash(&sched);
    assert_ne!(pre_pie_hash, clean_hash);

    // Enter PIE: capture snapshot, reset to clean state, mutate during PIE session.
    sched.capture_pie_snapshot();
    sched.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&sched), clean_hash);
    assert_eq!(sched.peer_count(), 0);
    assert_eq!(sched.total_queued_packets(), 0);

    let pie_peer = PacingPeerId::new(99);
    sched
        .enqueue(
            pie_peer,
            PacedPacketRequest {
                packet_id: PacedPacketId::new(999),
                size_bytes: 3_000,
                priority: 255,
            },
        )
        .expect("enqueue pie pkt");
    let _ = sched.poll_ready(50_000, 4);
    assert_ne!(PieParticipant::state_hash(&sched), pre_pie_hash);
    assert_ne!(PieParticipant::state_hash(&sched), clean_hash);

    // Exit PIE: restore snapshot and verify exact byte-for-byte hash match with zero residue.
    sched.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&sched), pre_pie_hash);
    assert_eq!(sched.peer_count(), 1);
    assert_eq!(sched.peer_rate_bytes_per_sec(editor_peer), Some(32_000));
    assert_eq!(sched.peer_rate_bytes_per_sec(pie_peer), None);
    assert_eq!(sched.queued_packets_for_peer(editor_peer), 1);
}
