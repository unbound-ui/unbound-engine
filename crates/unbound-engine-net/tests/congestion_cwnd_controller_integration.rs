use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    CongestionCwndController, CongestionPhase, CwndConfig, CwndError, NetPeerId,
};

#[test]
fn end_to_end_aimd_lifecycle_slow_start_avoidance_fast_recovery_and_timeout() {
    let config = CwndConfig {
        mss_bytes: 1_200,
        initial_cwnd_bytes: 4_800,
        min_cwnd_bytes: 2_400,
        max_cwnd_bytes: 48_000,
        initial_ssthresh_bytes: 9_600,
        backoff_permille: 500,
        rtt_inflation_threshold_permille: 2_000,
    };
    let mut ctrl = CongestionCwndController::new(config).expect("valid config");
    let peer = NetPeerId::new(42);
    ctrl.register_peer(peer);

    // 1. SlowStart: grow cwnd from 4_800 -> 9_600 across two flights.
    assert!(ctrl.can_send_bytes(peer, 4_800));
    assert!(!ctrl.can_send_bytes(peer, 4_801));
    ctrl.on_packet_sent(peer, 4_800).expect("send full window");
    assert_eq!(
        ctrl.on_packet_sent(peer, 1),
        Err(CwndError::WindowExceeded {
            peer,
            requested_bytes: 1,
            available_window_bytes: 0,
        })
    );

    let snap = ctrl.on_ack(peer, 4_800, 30, 100).expect("ack");
    assert_eq!(snap.cwnd_bytes, 9_600);
    assert_eq!(snap.phase, CongestionPhase::CongestionAvoidance);
    assert_eq!(snap.available_window_bytes, 9_600);

    // 2. CongestionAvoidance: linear growth.
    ctrl.on_packet_sent(peer, 4_800).expect("send");
    let snap = ctrl.on_ack(peer, 4_800, 30, 130).expect("ack");
    // (1_200 * 4_800) / 9_600 = 600
    assert_eq!(snap.cwnd_bytes, 10_200);
    assert_eq!(snap.phase, CongestionPhase::CongestionAvoidance);

    // 3. Loss -> FastRecovery with multiplicative backoff (10_200 * 500 / 1_000 = 5_100).
    ctrl.on_packet_sent(peer, 3_600).expect("send");
    let snap = ctrl.on_loss(peer, 1_200, 160).expect("loss");
    assert_eq!(snap.phase, CongestionPhase::FastRecovery);
    assert_eq!(snap.cwnd_bytes, 5_100);
    assert_eq!(snap.ssthresh_bytes, 5_100);
    assert_eq!(snap.bytes_in_flight, 2_400);

    // ACK before cooldown expires keeps FastRecovery without growing cwnd.
    let snap = ctrl.on_ack(peer, 1_200, 30, 175).expect("ack in cooldown");
    assert_eq!(snap.phase, CongestionPhase::FastRecovery);
    assert_eq!(snap.cwnd_bytes, 5_100);

    // ACK after cooldown (160 + 30 = 190) exits FastRecovery into CongestionAvoidance.
    let snap = ctrl
        .on_ack(peer, 1_200, 30, 200)
        .expect("ack after cooldown");
    assert_eq!(snap.phase, CongestionPhase::CongestionAvoidance);
    assert!(snap.cwnd_bytes > 5_100);

    // 4. Timeout resets cwnd to min_cwnd_bytes and returns to SlowStart.
    let pre_timeout_cwnd = snap.cwnd_bytes;
    ctrl.on_packet_sent(peer, 2_400).expect("send");
    let snap = ctrl.on_timeout(peer, 400).expect("timeout");
    assert_eq!(snap.phase, CongestionPhase::SlowStart);
    assert_eq!(snap.cwnd_bytes, config.min_cwnd_bytes);
    assert_eq!(
        snap.ssthresh_bytes,
        (pre_timeout_cwnd / 2).max(config.min_cwnd_bytes)
    );
    assert_eq!(snap.bytes_in_flight, 0);
}

#[test]
fn multi_peer_isolation_and_order_independent_state_hash() {
    let config = CwndConfig::default();
    let mut ctrl_a = CongestionCwndController::new(config).expect("valid config");
    let mut ctrl_b = CongestionCwndController::new(config).expect("valid config");

    let p1 = NetPeerId::new(101);
    let p2 = NetPeerId::new(202);

    // Register in opposite orders.
    ctrl_a.register_peer(p1);
    ctrl_a.register_peer(p2);

    ctrl_b.register_peer(p2);
    ctrl_b.register_peer(p1);

    // Apply interleaved events in different peer orderings.
    ctrl_a.on_packet_sent(p1, 2_400).expect("send p1");
    ctrl_a.on_ack(p1, 2_400, 25, 100).expect("ack p1");
    ctrl_a.on_packet_sent(p2, 3_600).expect("send p2");
    ctrl_a.on_loss(p2, 1_200, 120).expect("loss p2");

    ctrl_b.on_packet_sent(p2, 3_600).expect("send p2");
    ctrl_b.on_loss(p2, 1_200, 120).expect("loss p2");
    ctrl_b.on_packet_sent(p1, 2_400).expect("send p1");
    ctrl_b.on_ack(p1, 2_400, 25, 100).expect("ack p1");

    assert_eq!(ctrl_a.peer_snapshot(p1), ctrl_b.peer_snapshot(p1));
    assert_eq!(ctrl_a.peer_snapshot(p2), ctrl_b.peer_snapshot(p2));
    assert_eq!(ctrl_a.state_hash(), ctrl_b.state_hash());

    // Unregistering p2 does not perturb p1.
    let p1_before = ctrl_a.peer_snapshot(p1);
    assert!(ctrl_a.unregister_peer(p2));
    assert!(!ctrl_a.unregister_peer(p2));
    assert_eq!(ctrl_a.peer_snapshot(p1), p1_before);
    assert_eq!(ctrl_a.peer_snapshot(p2), None);
    assert_eq!(ctrl_a.on_timeout(p2, 200), Err(CwndError::UnknownPeer(p2)));
}

#[test]
fn pie_participant_rollback_restores_exact_hash_and_zero_residue() {
    let config = CwndConfig::default();
    let mut ctrl = CongestionCwndController::new(config).expect("valid config");
    let baseline_peer = NetPeerId::new(1);
    let transient_peer = NetPeerId::new(2);

    ctrl.register_peer(baseline_peer);
    ctrl.on_packet_sent(baseline_peer, 2_400).expect("send");
    ctrl.on_ack(baseline_peer, 2_400, 20, 50).expect("ack");

    let captured_hash = PieParticipant::state_hash(&ctrl);
    assert_eq!(ctrl.participant_name(), "net_congestion_cwnd_controller");
    ctrl.capture_pie_snapshot();

    // Mutate state during PIE session.
    ctrl.register_peer(transient_peer);
    ctrl.on_packet_sent(transient_peer, 4_800).expect("send");
    ctrl.on_loss(baseline_peer, 1_200, 100).expect("loss");
    assert_ne!(PieParticipant::state_hash(&ctrl), captured_hash);

    // Reset clears all runtime peers while preserving config.
    ctrl.reset_pie_state();
    assert_eq!(ctrl.peer_count(), 0);
    assert_eq!(ctrl.peer_snapshot(baseline_peer), None);
    assert_eq!(ctrl.peer_snapshot(transient_peer), None);

    // Restore returns bit-identical state hash and eliminates transient peer.
    ctrl.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&ctrl), captured_hash);
    assert_eq!(ctrl.peer_count(), 1);
    assert!(ctrl.peer_snapshot(baseline_peer).is_some());
    assert_eq!(ctrl.peer_snapshot(transient_peer), None);
}
