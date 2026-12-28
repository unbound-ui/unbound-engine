use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    HeartbeatConfig, HeartbeatConfigError, HeartbeatEvent, HeartbeatSeq, MAX_ALLOWED_PEERS,
    MAX_ALLOWED_PENDING_PINGS, MAX_ALLOWED_RTT_WINDOW_SIZE, PeerHeartbeatTimeoutMonitor, PeerId,
    PeerLivenessState,
};

fn test_config() -> HeartbeatConfig {
    HeartbeatConfig {
        ping_interval_ms: 100,
        suspect_after_ms: 300,
        grace_after_ms: 600,
        disconnect_after_ms: 1_000,
        rtt_window_size: 5,
        max_pending_pings: 4,
        max_peers: 8,
    }
}

#[test]
fn invalid_configs_return_errors_without_panicking() {
    let base = test_config();

    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            ping_interval_ms: 0,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::ZeroPingInterval
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            suspect_after_ms: 0,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::ZeroSuspectThreshold
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            suspect_after_ms: 600,
            grace_after_ms: 600,
            disconnect_after_ms: 1_000,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::InvalidTimeoutThresholds {
            suspect_after_ms: 600,
            grace_after_ms: 600,
            disconnect_after_ms: 1_000,
        }
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            suspect_after_ms: 300,
            grace_after_ms: 1_000,
            disconnect_after_ms: 900,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::InvalidTimeoutThresholds {
            suspect_after_ms: 300,
            grace_after_ms: 1_000,
            disconnect_after_ms: 900,
        }
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            rtt_window_size: 0,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::ZeroRttWindowSize
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            rtt_window_size: MAX_ALLOWED_RTT_WINDOW_SIZE + 1,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::RttWindowSizeExceedsLimit {
            requested: MAX_ALLOWED_RTT_WINDOW_SIZE + 1,
            limit: MAX_ALLOWED_RTT_WINDOW_SIZE,
        }
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            max_pending_pings: 0,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::ZeroMaxPendingPings
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            max_pending_pings: MAX_ALLOWED_PENDING_PINGS + 1,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::MaxPendingPingsExceedsLimit {
            requested: MAX_ALLOWED_PENDING_PINGS + 1,
            limit: MAX_ALLOWED_PENDING_PINGS,
        }
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            max_peers: 0,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::ZeroMaxPeers
    );
    assert_eq!(
        PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
            max_peers: MAX_ALLOWED_PEERS + 1,
            ..base
        })
        .unwrap_err(),
        HeartbeatConfigError::MaxPeersExceedsLimit {
            requested: MAX_ALLOWED_PEERS + 1,
            limit: MAX_ALLOWED_PEERS,
        }
    );
}

#[test]
fn liveness_state_machine_transitions_and_terminal_disconnect() {
    let mut monitor = PeerHeartbeatTimeoutMonitor::new(test_config()).unwrap();
    let peer = PeerId(1);
    assert!(monitor.register_peer(peer));
    assert_eq!(monitor.peer_state(peer), Some(PeerLivenessState::Healthy));

    // At 100ms and 200ms: still Healthy, emitting pings 1 and 2.
    let ev1 = monitor.tick(100);
    assert_eq!(
        ev1,
        vec![HeartbeatEvent::SendPing {
            peer,
            seq: HeartbeatSeq(1),
        }]
    );
    let ev2 = monitor.tick(100);
    assert_eq!(
        ev2,
        vec![HeartbeatEvent::SendPing {
            peer,
            seq: HeartbeatSeq(2),
        }]
    );
    assert_eq!(monitor.peer_state(peer), Some(PeerLivenessState::Healthy));

    // At 300ms: transitions Healthy -> Suspect and emits ping 3.
    let ev3 = monitor.tick(100);
    assert_eq!(
        ev3,
        vec![
            HeartbeatEvent::StateChanged {
                peer,
                from: PeerLivenessState::Healthy,
                to: PeerLivenessState::Suspect,
            },
            HeartbeatEvent::SendPing {
                peer,
                seq: HeartbeatSeq(3),
            },
        ]
    );
    assert_eq!(monitor.peer_state(peer), Some(PeerLivenessState::Suspect));

    // Advance to 600ms: transitions Suspect -> Grace.
    let _ = monitor.tick(200);
    assert_eq!(monitor.peer_state(peer), Some(PeerLivenessState::Suspect));
    let ev_grace = monitor.tick(100);
    assert!(ev_grace.contains(&HeartbeatEvent::StateChanged {
        peer,
        from: PeerLivenessState::Suspect,
        to: PeerLivenessState::Grace,
    }));
    assert_eq!(monitor.peer_state(peer), Some(PeerLivenessState::Grace));

    // Advance to 1000ms: transitions Grace -> Disconnected and stops sending pings.
    let _ = monitor.tick(300);
    assert_eq!(monitor.peer_state(peer), Some(PeerLivenessState::Grace));
    let ev_disc = monitor.tick(100);
    assert_eq!(
        ev_disc,
        vec![HeartbeatEvent::StateChanged {
            peer,
            from: PeerLivenessState::Grace,
            to: PeerLivenessState::Disconnected,
        }]
    );
    assert_eq!(
        monitor.peer_state(peer),
        Some(PeerLivenessState::Disconnected)
    );
    assert_eq!(monitor.pending_ping_count(peer), Some(0));

    // Once Disconnected, neither on_pong nor on_activity can auto-revive the peer.
    assert_eq!(monitor.on_pong(peer, HeartbeatSeq(3)), None);
    monitor.on_activity(peer);
    assert_eq!(
        monitor.peer_state(peer),
        Some(PeerLivenessState::Disconnected)
    );
    assert!(monitor.tick(500).is_empty());

    // Explicit reconnect requires unregister + register.
    assert!(!monitor.register_peer(peer));
    assert!(monitor.unregister_peer(peer));
    assert_eq!(monitor.peer_state(peer), None);
    assert!(monitor.register_peer(peer));
    assert_eq!(monitor.peer_state(peer), Some(PeerLivenessState::Healthy));
}

#[test]
fn suspect_and_grace_recover_on_valid_activity_or_pong() {
    let mut monitor = PeerHeartbeatTimeoutMonitor::new(test_config()).unwrap();
    let p_activity = PeerId(10);
    let p_pong = PeerId(20);
    assert!(monitor.register_peer(p_activity));
    assert!(monitor.register_peer(p_pong));

    // Advance to 300ms: both become Suspect.
    let _ = monitor.tick(300);
    assert_eq!(
        monitor.peer_state(p_activity),
        Some(PeerLivenessState::Suspect)
    );
    assert_eq!(monitor.peer_state(p_pong), Some(PeerLivenessState::Suspect));

    // Recover p_activity via on_activity.
    monitor.on_activity(p_activity);
    assert_eq!(
        monitor.peer_state(p_activity),
        Some(PeerLivenessState::Healthy)
    );

    // Advance another 300ms (now_ms = 600ms): p_activity stays Healthy (emits recovery event),
    // while p_pong enters Grace and gets a fresh ping seq 2.
    let events = monitor.tick(300);
    assert!(events.contains(&HeartbeatEvent::StateChanged {
        peer: p_activity,
        from: PeerLivenessState::Suspect,
        to: PeerLivenessState::Healthy,
    }));
    assert!(events.contains(&HeartbeatEvent::StateChanged {
        peer: p_pong,
        from: PeerLivenessState::Suspect,
        to: PeerLivenessState::Grace,
    }));
    assert_eq!(monitor.peer_state(p_pong), Some(PeerLivenessState::Grace));

    // Advance 45ms and reply with valid Pong for p_pong seq 2 (sent at 600ms -> RTT = 45ms).
    let _ = monitor.tick(45);
    let rtt_event = monitor.on_pong(p_pong, HeartbeatSeq(2));
    assert_eq!(
        rtt_event,
        Some(HeartbeatEvent::RttUpdated {
            peer: p_pong,
            median_rtt_ms: 45,
            jitter_ms: 0,
        })
    );
    assert_eq!(monitor.peer_state(p_pong), Some(PeerLivenessState::Healthy));
    assert_eq!(monitor.median_rtt_ms(p_pong), Some(45));

    // Next tick flushes Grace -> Healthy StateChanged event.
    let flush = monitor.tick(10);
    assert!(flush.contains(&HeartbeatEvent::StateChanged {
        peer: p_pong,
        from: PeerLivenessState::Grace,
        to: PeerLivenessState::Healthy,
    }));
}

#[test]
fn rtt_sliding_median_resists_outliers_and_rejects_forged_duplicate_expired_pongs() {
    let mut monitor = PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
        ping_interval_ms: 100,
        suspect_after_ms: 1_000,
        grace_after_ms: 2_000,
        disconnect_after_ms: 3_000,
        rtt_window_size: 5,
        max_pending_pings: 2,
        max_peers: 4,
    })
    .unwrap();
    let peer = PeerId(42);
    assert!(monitor.register_peer(peer));

    // Forged pong before any ping is sent: silently dropped.
    assert_eq!(monitor.on_pong(peer, HeartbeatSeq(0)), None);
    assert_eq!(monitor.on_pong(peer, HeartbeatSeq(999)), None);
    assert_eq!(monitor.median_rtt_ms(peer), None);

    // Feed 5 RTT samples including a massive outlier: [30, 32, 34, 31, 800].
    let target_rtts = [30u32, 32, 34, 31, 800];
    let mut last_seq = HeartbeatSeq(0);
    for (idx, &rtt) in target_rtts.iter().enumerate() {
        // Trigger a ping.
        let evs = monitor.tick(100);
        let seq = evs
            .iter()
            .find_map(|e| match *e {
                HeartbeatEvent::SendPing { seq, .. } => Some(seq),
                _ => None,
            })
            .expect("expected SendPing event");
        last_seq = seq;

        let _ = monitor.tick(rtt);
        let pong = monitor.on_pong(peer, seq);
        assert!(matches!(pong, Some(HeartbeatEvent::RttUpdated { .. })));

        // Duplicate pong for the same seq must be silently dropped.
        assert_eq!(monitor.on_pong(peer, seq), None);

        // Advance so next iteration triggers the next ping cleanly.
        if idx + 1 < target_rtts.len() {
            let _ = monitor.tick(100 - rtt.min(99));
        }
    }

    // Sliding median of [30, 32, 34, 31, 800] is 32, unaffected by the 800ms spike!
    assert_eq!(monitor.median_rtt_ms(peer), Some(32));
    // Deviations from 32: [2, 0, 2, 1, 768] -> sorted [0, 1, 2, 2, 768] -> MAD = 2.
    assert_eq!(monitor.jitter_ms(peer), Some(2));
    // Replaying last_seq again is still rejected.
    assert_eq!(monitor.on_pong(peer, last_seq), None);

    // Verify pending ping queue eviction (max_pending_pings = 2):
    // Emit 3 pings without replying; the oldest ping must be evicted and rejected if late.
    let mut emitted_seqs = Vec::new();
    for _ in 0..3 {
        let evs = monitor.tick(100);
        if let Some(seq) = evs.iter().find_map(|e| match *e {
            HeartbeatEvent::SendPing { seq, .. } => Some(seq),
            _ => None,
        }) {
            emitted_seqs.push(seq);
        }
    }
    assert_eq!(emitted_seqs.len(), 3);
    assert_eq!(monitor.pending_ping_count(peer), Some(2));
    // Oldest seq was evicted -> silently ignored and does not alter median RTT.
    let before_hash = monitor.state_hash();
    assert_eq!(monitor.on_pong(peer, emitted_seqs[0]), None);
    assert_eq!(monitor.state_hash(), before_hash);
}

#[test]
fn peer_capacity_limit_is_enforced_deterministically() {
    let mut monitor = PeerHeartbeatTimeoutMonitor::new(HeartbeatConfig {
        max_peers: 3,
        ..test_config()
    })
    .unwrap();

    assert!(monitor.register_peer(PeerId(3)));
    assert!(monitor.register_peer(PeerId(1)));
    assert!(monitor.register_peer(PeerId(2)));
    assert!(!monitor.register_peer(PeerId(4)));
    assert_eq!(monitor.peer_count(), 3);

    // Events must be emitted in deterministic BTreeMap PeerId order: 1, 2, 3.
    let events = monitor.tick(100);
    let ordered_peers: Vec<PeerId> = events
        .iter()
        .filter_map(|e| match *e {
            HeartbeatEvent::SendPing { peer, .. } => Some(peer),
            _ => None,
        })
        .collect();
    assert_eq!(ordered_peers, vec![PeerId(1), PeerId(2), PeerId(3)]);

    // Unregistering frees a slot.
    assert!(monitor.unregister_peer(PeerId(2)));
    assert!(!monitor.unregister_peer(PeerId(2)));
    assert!(monitor.register_peer(PeerId(4)));
    assert_eq!(monitor.peer_count(), 3);
}

#[test]
fn deterministic_state_hash_and_pie_zero_residue() {
    let cfg = test_config();
    let fresh = PeerHeartbeatTimeoutMonitor::new(cfg).unwrap();
    let fresh_hash = fresh.state_hash();

    let mut run_a = PeerHeartbeatTimeoutMonitor::new(cfg).unwrap();
    let mut run_b = PeerHeartbeatTimeoutMonitor::new(cfg).unwrap();

    // Register peers in opposite orders; BTreeMap guarantees identical state_hash.
    assert!(run_a.register_peer(PeerId(10)));
    assert!(run_a.register_peer(PeerId(20)));
    assert!(run_b.register_peer(PeerId(20)));
    assert!(run_b.register_peer(PeerId(10)));
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    // Capture PIE snapshot before simulation.
    run_a.capture_pie_snapshot();
    let snapshot_hash = run_a.state_hash();

    // Drive identical traffic on both instances.
    for m in [&mut run_a, &mut run_b] {
        let _ = m.tick(100);
        let _ = m.tick(25);
        assert!(m.on_pong(PeerId(10), HeartbeatSeq(1)).is_some());
        let _ = m.tick(250);
        m.on_activity(PeerId(20));
        let _ = m.tick(50);
    }
    assert_eq!(run_a.state_hash(), run_b.state_hash());
    assert_ne!(run_a.state_hash(), fresh_hash);

    // Restore PIE snapshot matches pre-simulation state bit-for-bit.
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), snapshot_hash);

    // reset_for_pie clears all peers and resets logical clock to 0 -> matches fresh instance.
    run_a.reset_for_pie();
    assert_eq!(run_a.now_ms(), 0);
    assert_eq!(run_a.peer_count(), 0);
    assert_eq!(run_a.state_hash(), fresh_hash);
}
