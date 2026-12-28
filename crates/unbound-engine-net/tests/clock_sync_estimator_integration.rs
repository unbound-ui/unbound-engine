use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    CLOCK_SYNC_BPS_SCALE, ClockSample, ClockSyncAction, ClockSyncConfig, ClockSyncError,
    ClockSyncEstimator, MAX_CLOCK_SYNC_PEERS, PlayerHandle,
};

fn make_sample(
    local_send_us: i64,
    rtt_us: i64,
    remote_proc_us: i64,
    true_offset_us: i64,
    asymmetry_us: i64,
) -> ClockSample {
    let outbound = (rtt_us / 2) + asymmetry_us;
    let t2 = local_send_us + outbound + true_offset_us;
    let t3 = t2 + remote_proc_us;
    let t4 = local_send_us + rtt_us + remote_proc_us;
    ClockSample {
        t1_send_us: local_send_us,
        t2_recv_us: t2,
        t3_send_us: t3,
        t4_recv_us: t4,
    }
}

#[test]
fn mad_filter_rejects_jitter_spikes_and_converges_offset() {
    let mut est = ClockSyncEstimator::new(ClockSyncConfig::default()).expect("default config");
    let peer = PlayerHandle::new(1);

    // Feed 12 clean samples around +4_000 us with minor +/-120 us jitter.
    for i in 0_i64..12 {
        let jitter = ((i % 3) - 1) * 120;
        let sample = make_sample(1_000_000 + i * 50_000, 30_000, 200, 4_000, jitter);
        let advice = est.record_sample(peer, sample).expect("valid sample");
        assert_eq!(advice.action, ClockSyncAction::Slew);
    }

    // Inject two severe asymmetric network spikes (+45_000 us and -60_000 us).
    let spike_hi = make_sample(1_650_000, 120_000, 200, 4_000, 45_000);
    let advice_hi = est.record_sample(peer, spike_hi).expect("spike ingested");
    assert!((advice_hi.offset_us - 4_000).abs() <= 200);
    assert!(advice_hi.outlier_count >= 1);
    assert_eq!(advice_hi.action, ClockSyncAction::Slew);

    let spike_lo = make_sample(1_700_000, 150_000, 200, 4_000, -60_000);
    let advice_lo = est.record_sample(peer, spike_lo).expect("spike ingested");
    assert!((advice_lo.offset_us - 4_000).abs() <= 200);
    assert!(advice_lo.outlier_count >= 2);
    assert_eq!(advice_lo.action, ClockSyncAction::Slew);
    assert!(advice_lo.slew_us_per_tick.abs() <= est.config().max_slew_us_per_tick());
    assert!(
        advice_lo.confidence_bps > 0 && advice_lo.confidence_bps <= CLOCK_SYNC_BPS_SCALE as u16
    );

    let telem = est.peer_telemetry(peer).expect("peer telemetry");
    assert_eq!(telem.total_samples, 14);
    assert!(telem.total_outliers_filtered >= 2);
}

#[test]
fn hard_snap_threshold_switches_between_slew_and_snap() {
    let config = ClockSyncConfig {
        hard_snap_threshold_us: 20_000,
        max_slew_ppm: 50_000,
        tick_duration_us: 16_000,
        ..ClockSyncConfig::default()
    };
    let max_slew = config.max_slew_us_per_tick();
    assert_eq!(max_slew, 800);

    let mut est = ClockSyncEstimator::new(config).expect("valid config");
    let peer_slew = PlayerHandle::new(1);
    let peer_snap = PlayerHandle::new(2);

    // Peer 1: 12_000 us offset (< 20_000 us) -> bounded Slew.
    for i in 0_i64..6 {
        let advice = est
            .record_sample(
                peer_slew,
                make_sample(100_000 + i * 20_000, 20_000, 100, 12_000, 0),
            )
            .expect("valid sample");
        assert_eq!(advice.action, ClockSyncAction::Slew);
        assert_eq!(advice.slew_us_per_tick, max_slew);
    }

    // Peer 2: -75_000 us offset (> 20_000 us) -> explicit Snap.
    for i in 0_i64..6 {
        let advice = est
            .record_sample(
                peer_snap,
                make_sample(100_000 + i * 20_000, 20_000, 100, -75_000, 0),
            )
            .expect("valid sample");
        assert_eq!(advice.action, ClockSyncAction::Snap);
        assert_eq!(advice.offset_us, -75_000);
        assert_eq!(advice.slew_us_per_tick, -75_000);
    }
}

#[test]
fn estimates_linear_clock_drift_ppm_accurately() {
    let mut est = ClockSyncEstimator::new(ClockSyncConfig::default()).expect("default config");
    let peer = PlayerHandle::new(3);

    // True drift = +2_000 PPM (+200 us per 100_000 us elapsed).
    let mut last_advice = None;
    for i in 0_i64..16 {
        let t1 = 1_000_000 + i * 100_000;
        let true_offset = 1_000 + i * 200;
        let advice = est
            .record_sample(peer, make_sample(t1, 20_000, 100, true_offset, 0))
            .expect("valid sample");
        last_advice = Some(advice);
    }

    let advice = last_advice.expect("advice produced");
    assert!(
        (advice.drift_ppm - 2_000).abs() <= 50,
        "expected drift_ppm ~2000, got {}",
        advice.drift_ppm
    );
}

#[test]
fn rejects_invalid_samples_and_extreme_i64_without_mutating_state() {
    let mut est = ClockSyncEstimator::new(ClockSyncConfig::default()).expect("default config");
    let peer = PlayerHandle::new(0);
    est.register_peer(peer).expect("register peer");
    let hash_before = est.state_hash();

    // Backward t4 < t1
    let err = est
        .record_sample(
            peer,
            ClockSample {
                t1_send_us: 5_000,
                t2_recv_us: 5_100,
                t3_send_us: 5_200,
                t4_recv_us: 4_999,
            },
        )
        .expect_err("must reject t4 < t1");
    assert!(matches!(err, ClockSyncError::BackwardTimestamp { .. }));

    // Backward t3 < t2
    let err = est
        .record_sample(
            peer,
            ClockSample {
                t1_send_us: 5_000,
                t2_recv_us: 5_200,
                t3_send_us: 5_199,
                t4_recv_us: 5_500,
            },
        )
        .expect_err("must reject t3 < t2");
    assert!(matches!(err, ClockSyncError::BackwardTimestamp { .. }));

    // Negative RTT (remote processing exceeds local elapsed)
    let err = est
        .record_sample(
            peer,
            ClockSample {
                t1_send_us: 5_000,
                t2_recv_us: 5_000,
                t3_send_us: 5_500,
                t4_recv_us: 5_100,
            },
        )
        .expect_err("must reject negative rtt");
    assert!(matches!(err, ClockSyncError::NegativeRtt { .. }));

    // Extreme i64 overflow on local elapsed
    let err = est
        .record_sample(
            peer,
            ClockSample {
                t1_send_us: i64::MIN,
                t2_recv_us: 0,
                t3_send_us: 0,
                t4_recv_us: i64::MAX,
            },
        )
        .expect_err("must reject i64 overflow");
    assert!(matches!(err, ClockSyncError::TimestampOverflow { .. }));

    // Extreme i64 overflow on offset_us
    let err = est
        .record_sample(
            peer,
            ClockSample {
                t1_send_us: i64::MIN,
                t2_recv_us: i64::MAX,
                t3_send_us: i64::MAX,
                t4_recv_us: i64::MIN + 100,
            },
        )
        .expect_err("must reject offset overflow");
    assert!(matches!(err, ClockSyncError::TimestampOverflow { .. }));

    // State must remain completely untouched after rejected samples.
    assert_eq!(est.state_hash(), hash_before);
    let advice = est.advice_for_peer(peer).expect("peer registered");
    assert_eq!(advice.action, ClockSyncAction::Hold);
    assert_eq!(advice.confidence_bps, 0);
}

#[test]
fn deterministic_blake3_hash_across_out_of_order_registration_and_500_samples() {
    let config = ClockSyncConfig::default();
    let mut est_a = ClockSyncEstimator::new(config).expect("valid config");
    let mut est_b = ClockSyncEstimator::new(config).expect("valid config");

    // Register peers in different orders.
    for id in [0_u8, 1, 2, 3] {
        est_a.register_peer(PlayerHandle::new(id)).expect("reg a");
    }
    for id in [3_u8, 1, 0, 2] {
        est_b.register_peer(PlayerHandle::new(id)).expect("reg b");
    }
    assert_eq!(est_a.state_hash(), est_b.state_hash());

    // Replay 500 deterministic samples across 4 peers (including periodic jitter spikes).
    for step in 0_i64..500 {
        let peer_id = (step % 4) as u8;
        let peer = PlayerHandle::new(peer_id);
        let base_offset = match peer_id {
            0 => 2_500,
            1 => -8_200,
            2 => 15_000,
            _ => -3_100,
        };
        let drift_delta = (step / 4) * i64::from(peer_id) * 5;
        let asymmetry = if step % 23 == 0 {
            42_000 * if step % 2 == 0 { 1 } else { -1 }
        } else {
            ((step * 37) % 300) - 150
        };
        let rtt = 24_000 + ((step * 17) % 6_000);
        let sample = make_sample(
            10_000_000 + step * 16_667,
            rtt,
            150,
            base_offset + drift_delta,
            asymmetry,
        );

        let adv_a = est_a.record_sample(peer, sample).expect("sample a");
        let adv_b = est_b.record_sample(peer, sample).expect("sample b");
        assert_eq!(adv_a, adv_b);
    }

    assert_eq!(est_a.state_hash(), est_b.state_hash());
    assert_eq!(est_a.telemetry(), est_b.telemetry());
    assert_eq!(est_a.telemetry().total_samples_accepted, 500);
}

#[test]
fn pie_participant_zero_residue_on_restore_and_reset() {
    let mut est = ClockSyncEstimator::new(ClockSyncConfig::default()).expect("default config");
    let p1 = PlayerHandle::new(1);
    let p2 = PlayerHandle::new(2);

    // Pre-PIE state: 3 samples on peer 1.
    for i in 0_i64..3 {
        est.record_sample(p1, make_sample(500_000 + i * 20_000, 20_000, 100, 3_000, 0))
            .expect("pre-pie sample");
    }
    let pre_pie_hash = est.state_hash();
    let pre_pie_telemetry = est.telemetry();

    est.capture_pie_snapshot();
    assert_eq!(est.participant_name(), "net_clock_sync_estimator");

    // Mutate heavily during PIE: add new peer, inject snaps & drift.
    for i in 0_i64..40 {
        est.record_sample(
            p1,
            make_sample(1_000_000 + i * 20_000, 30_000, 100, 90_000 + i * 500, 0),
        )
        .expect("pie sample p1");
        est.record_sample(
            p2,
            make_sample(1_000_000 + i * 20_000, 40_000, 150, -45_000, 0),
        )
        .expect("pie sample p2");
    }
    assert_ne!(est.state_hash(), pre_pie_hash);
    assert_eq!(est.tracked_peer_count(), 2);

    // Restore PIE snapshot -> bit-exact match with pre-PIE state, zero residue.
    est.restore_pie_snapshot();
    assert_eq!(est.state_hash(), pre_pie_hash);
    assert_eq!(est.telemetry(), pre_pie_telemetry);
    assert_eq!(est.tracked_peer_count(), 1);
    assert_eq!(est.advice_for_peer(p2), None);

    // Reset PIE state -> matches fresh estimator bit-for-bit.
    est.reset_pie_state();
    let fresh = ClockSyncEstimator::new(ClockSyncConfig::default()).expect("fresh");
    assert_eq!(est.state_hash(), fresh.state_hash());
    assert_eq!(est.tracked_peer_count(), 0);
}

#[test]
fn config_and_peer_capacity_validation() {
    let invalid = ClockSyncConfig {
        max_tracked_peers: MAX_CLOCK_SYNC_PEERS + 1,
        ..ClockSyncConfig::default()
    };
    assert!(matches!(
        ClockSyncEstimator::new(invalid),
        Err(ClockSyncError::InvalidConfig {
            field: "max_tracked_peers",
            ..
        })
    ));

    let small_cap = ClockSyncConfig {
        max_tracked_peers: 2,
        ..ClockSyncConfig::default()
    };
    let mut est = ClockSyncEstimator::new(small_cap).expect("valid config");
    est.register_peer(PlayerHandle::new(0)).expect("p0");
    est.register_peer(PlayerHandle::new(1)).expect("p1");
    assert!(matches!(
        est.register_peer(PlayerHandle::new(2)),
        Err(ClockSyncError::PeerCapacityExceeded {
            max_tracked_peers: 2,
            ..
        })
    ));
}
