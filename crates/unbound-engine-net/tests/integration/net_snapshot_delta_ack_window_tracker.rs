use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    ACK_RATE_BPS_SCALE, ACK_RATE_PERMILLE_SCALE, ACK_WINDOW_BITS, AckWindowConfig, AckWindowError,
    NetSnapshotDeltaAckWindowTracker, RemoteAckPacket, SentSnapshotStatus, SnapshotAckPeerId,
};

fn make_config() -> AckWindowConfig {
    AckWindowConfig {
        max_peers: 16,
        ack_timeout_ticks: 12,
        stats_window_size: 32,
        allow_late_ack_baseline_advance: true,
    }
}

#[test]
fn multi_peer_ack_window_sequence_progression_and_baseline_queries() {
    let mut tracker = NetSnapshotDeltaAckWindowTracker::new(make_config()).unwrap();
    let peer_a = SnapshotAckPeerId::new(10);
    let peer_b = SnapshotAckPeerId::new(20);

    tracker.register_peer(peer_b).unwrap();
    tracker.register_peer(peer_a).unwrap();
    // BTreeMap guarantees deterministic ascending peer ordering.
    assert_eq!(tracker.peer_ids(), vec![peer_a, peer_b]);

    let a1 = tracker
        .record_sent_snapshot(peer_a, 100, None, 1, 512)
        .unwrap();
    let a2 = tracker
        .record_sent_snapshot(peer_a, 102, Some(100), 2, 240)
        .unwrap();
    let a3 = tracker
        .record_sent_snapshot(peer_a, 104, Some(100), 3, 220)
        .unwrap();
    assert_eq!((a1.seq, a2.seq, a3.seq), (1, 2, 3));

    let b1 = tracker
        .record_sent_snapshot(peer_b, 200, None, 1, 600)
        .unwrap();
    assert_eq!(b1.seq, 1);

    // Peer A confirms seq 3 and seq 1 (bit 1), skipping seq 2.
    let out_a = tracker
        .process_ack(peer_a, RemoteAckPacket::new(3, 1_u64 << 1), 6)
        .unwrap();
    assert_eq!(out_a.newly_acked_seqs, vec![1, 3]);
    assert_eq!(out_a.latest_acked_seq, Some(3));
    assert_eq!(out_a.latest_acked_baseline_tick, Some(104));
    assert_eq!(tracker.latest_baseline_tick(peer_a), Some(104));
    assert_eq!(tracker.latest_baseline_tick(peer_b), None);
    assert_eq!(tracker.in_flight_count(peer_a), Some(1));
    assert_eq!(tracker.in_flight_count(peer_b), Some(1));

    // Duplicate ACK does not double-count acked frames.
    let dup_a = tracker
        .process_ack(peer_a, RemoteAckPacket::new(3, 1_u64 << 1), 7)
        .unwrap();
    assert!(dup_a.newly_acked_seqs.is_empty());
    assert_eq!(dup_a.duplicate_ack_count, 2);

    // Peer B confirms seq 1.
    let out_b = tracker
        .process_ack(peer_b, RemoteAckPacket::new(1, 0), 5)
        .unwrap();
    assert_eq!(out_b.newly_acked_seqs, vec![1]);
    assert_eq!(tracker.latest_baseline_tick(peer_b), Some(200));

    let snap_a = tracker.peer_snapshot(peer_a).unwrap();
    assert_eq!(snap_a.total_sent, 3);
    assert_eq!(snap_a.total_acked, 2);
    assert_eq!(snap_a.total_duplicate_acks, 2);
    assert_eq!(snap_a.cumulative_ack_rate_bps, ACK_RATE_BPS_SCALE);
    assert_eq!(snap_a.cumulative_ack_rate_permille, ACK_RATE_PERMILLE_SCALE);
    assert_eq!(snap_a.min_rtt_ticks, Some(3));
    assert_eq!(snap_a.max_rtt_ticks, Some(5));
    assert_eq!(snap_a.avg_rtt_ticks, Some(4));

    let global = tracker.global_telemetry();
    assert_eq!(global.peer_count, 2);
    assert_eq!(global.total_sent, 4);
    assert_eq!(global.total_acked, 3);
    assert_eq!(global.total_in_flight, 1);
    assert_eq!(global.global_ack_rate_bps, ACK_RATE_BPS_SCALE);
}

#[test]
fn sixty_four_bit_window_eviction_and_large_sequence_jump() {
    let mut tracker = NetSnapshotDeltaAckWindowTracker::new(make_config()).unwrap();
    let peer = SnapshotAckPeerId::new(42);
    tracker.register_peer(peer).unwrap();

    // Send 70 snapshots: first 6 will be evicted from the 64-entry active window as EvictedLost.
    for seq_idx in 1..=70_u64 {
        let rec = tracker
            .record_sent_snapshot(peer, seq_idx * 2, None, seq_idx, 100)
            .unwrap();
        assert_eq!(rec.seq, seq_idx as u32);
    }

    let snap_before_ack = tracker.peer_snapshot(peer).unwrap();
    assert_eq!(snap_before_ack.tracked_window_len, ACK_WINDOW_BITS as usize);
    assert_eq!(snap_before_ack.total_evicted_lost, 6);
    assert_eq!(snap_before_ack.total_lost, 6);
    assert_eq!(snap_before_ack.in_flight_count, 64);

    // Confirm seq 70 plus all 63 preceding sequences via full u64::MAX bitfield.
    let out = tracker
        .process_ack(peer, RemoteAckPacket::new(70, u64::MAX), 75)
        .unwrap();
    assert_eq!(out.newly_acked_seqs.len(), 64);
    assert_eq!(out.latest_acked_seq, Some(70));
    assert_eq!(out.latest_acked_baseline_tick, Some(140));
    assert_eq!(tracker.is_seq_acked(peer, 70), Some(true));
    assert_eq!(tracker.is_seq_acked(peer, 7), Some(true));
    assert_eq!(tracker.is_seq_acked(peer, 6), Some(true));
    assert_eq!(tracker.is_seq_acked(peer, 5), Some(false));

    let snap_after_ack = tracker.peer_snapshot(peer).unwrap();
    assert_eq!(snap_after_ack.total_acked, 64);
    assert_eq!(snap_after_ack.total_lost, 6);
    // 64 / 70 = 9142 bps, 914 permille (integer floor division).
    assert_eq!(snap_after_ack.cumulative_ack_rate_bps, 9_142);
    assert_eq!(snap_after_ack.cumulative_ack_rate_permille, 914);
}

#[test]
fn timeout_marking_late_ack_baseline_advance_and_expired_pruning() {
    let mut tracker = NetSnapshotDeltaAckWindowTracker::new(make_config()).unwrap();
    let peer = SnapshotAckPeerId::new(9);
    tracker.register_peer(peer).unwrap();

    tracker
        .record_sent_snapshot(peer, 50, None, 10, 300)
        .unwrap();
    tracker
        .record_sent_snapshot(peer, 55, Some(50), 12, 180)
        .unwrap();
    tracker
        .record_sent_snapshot(peer, 60, Some(50), 20, 180)
        .unwrap();

    // At tick 23: seq 1 (age 13 >= 12) times out; seq 2 (age 11) and seq 3 (age 3) remain in-flight.
    let sweep1 = tracker.sweep_timeouts(23);
    assert_eq!(sweep1.total_timed_out, 1);
    assert_eq!(sweep1.peers[0].timed_out_seqs, vec![1]);
    assert_eq!(
        tracker.sent_record(peer, 1).unwrap().status,
        SentSnapshotStatus::TimedOutLost
    );

    // Late ACK arrives for seq 1: allowed to advance baseline tick.
    let late = tracker
        .process_ack(peer, RemoteAckPacket::new(1, 0), 24)
        .unwrap();
    assert_eq!(late.late_acked_seqs, vec![1]);
    assert_eq!(tracker.latest_baseline_tick(peer), Some(50));
    assert_eq!(
        tracker.sent_record(peer, 1).unwrap().status,
        SentSnapshotStatus::Acknowledged
    );

    // At tick 35: seq 2 (sent 12, age 23) and seq 3 (sent 20, age 15) both time out.
    // Prune with retention 8 ticks => cutoff age = 12 + 8 = 20, so seq 2 is pruned while seq 3 stays.
    let pruned = tracker.prune_expired_unacked(35, 8);
    assert_eq!(pruned, 1);
    assert_eq!(tracker.sent_record(peer, 2), None);
    assert_eq!(
        tracker.sent_record(peer, 3).unwrap().status,
        SentSnapshotStatus::TimedOutLost
    );
}

#[test]
fn error_paths_and_determinism_across_insertion_order() {
    let mut cfg = make_config();
    cfg.max_peers = 2;

    let mut t1 = NetSnapshotDeltaAckWindowTracker::new(cfg).unwrap();
    let mut t2 = NetSnapshotDeltaAckWindowTracker::new(cfg).unwrap();

    let p1 = SnapshotAckPeerId::new(1);
    let p2 = SnapshotAckPeerId::new(2);
    let p3 = SnapshotAckPeerId::new(3);

    t1.register_peer(p1).unwrap();
    t1.register_peer(p2).unwrap();
    assert_eq!(
        t1.register_peer(p1),
        Err(AckWindowError::PeerAlreadyRegistered { peer_id: p1 })
    );
    assert_eq!(
        t1.register_peer(p3),
        Err(AckWindowError::PeerCapacityExceeded {
            peer_id: p3,
            max_peers: 2,
        })
    );

    // Register in reverse order in t2; deterministic BTreeMap state digest must match identically.
    t2.register_peer(p2).unwrap();
    t2.register_peer(p1).unwrap();
    assert_eq!(t1.state_digest(), t2.state_digest());

    for t in [&mut t1, &mut t2] {
        t.record_sent_snapshot(p1, 10, None, 1, 64).unwrap();
        t.record_sent_snapshot(p2, 20, None, 2, 96).unwrap();
        t.process_ack(p1, RemoteAckPacket::new(1, 0), 4).unwrap();
        t.sweep_timeouts(20);
    }
    assert_eq!(t1.state_digest(), t2.state_digest());
    assert_eq!(t1.state_hash(), t2.state_hash());
    assert_eq!(t1.state_hash_hex(), t2.state_hash_hex());

    // Invalid ACK sequence rejected cleanly.
    assert!(matches!(
        t1.process_ack(p1, RemoteAckPacket::new(0, 0), 21),
        Err(AckWindowError::InvalidAckPacket { .. })
    ));
    assert!(matches!(
        t1.process_ack(p1, RemoteAckPacket::new(99, 0), 21),
        Err(AckWindowError::InvalidAckPacket { .. })
    ));
    // Non-monotonic snapshot tick rejected.
    assert!(matches!(
        t1.record_sent_snapshot(p1, 10, None, 22, 64),
        Err(AckWindowError::NonMonotonicSnapshotTick { .. })
    ));
}

#[test]
fn pie_participant_snapshot_mutate_reset_and_rollback_restores_exact_digest() {
    let mut tracker = NetSnapshotDeltaAckWindowTracker::new(make_config()).unwrap();
    assert_eq!(
        tracker.participant_name(),
        "net_snapshot_delta_ack_window_tracker"
    );

    let p1 = SnapshotAckPeerId::new(101);
    let p2 = SnapshotAckPeerId::new(202);
    tracker.register_peer(p1).unwrap();
    tracker.register_peer(p2).unwrap();

    tracker
        .record_sent_snapshot(p1, 1000, None, 10, 400)
        .unwrap();
    tracker
        .record_sent_snapshot(p1, 1001, Some(1000), 11, 200)
        .unwrap();
    tracker
        .record_sent_snapshot(p2, 2000, None, 10, 350)
        .unwrap();
    tracker
        .process_ack(p1, RemoteAckPacket::new(1, 0), 13)
        .unwrap();

    // Capture PIE snapshot and record golden digest.
    let baseline_digest = tracker.state_digest();
    assert_eq!(PieParticipant::state_hash(&tracker), baseline_digest);
    tracker.capture_pie_snapshot();

    // Mutate heavily during PIE session.
    tracker
        .record_sent_snapshot(p1, 1002, Some(1000), 14, 180)
        .unwrap();
    tracker
        .process_ack(p1, RemoteAckPacket::new(3, 0b11), 16)
        .unwrap();
    tracker.sweep_timeouts(50);
    let p3 = SnapshotAckPeerId::new(303);
    tracker.register_peer(p3).unwrap();
    assert_ne!(tracker.state_digest(), baseline_digest);

    // Reset PIE state clears transient state.
    tracker.reset_pie_state();
    assert_eq!(tracker.peer_count(), 0);
    assert_ne!(tracker.state_digest(), baseline_digest);

    // Restore PIE snapshot brings back the exact pre-PIE digest and peer state.
    tracker.restore_pie_snapshot();
    assert_eq!(tracker.state_digest(), baseline_digest);
    assert_eq!(PieParticipant::state_hash(&tracker), baseline_digest);
    assert_eq!(tracker.peer_count(), 2);
    assert_eq!(tracker.latest_baseline_tick(p1), Some(1000));
    assert_eq!(tracker.latest_baseline_tick(p2), None);
    assert!(!tracker.has_peer(p3));
}
