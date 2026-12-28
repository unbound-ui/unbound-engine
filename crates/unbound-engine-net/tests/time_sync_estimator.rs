use unbound_engine_net::{
    DEFAULT_TIME_SYNC_TICK_DURATION_US, MAX_TIME_SYNC_DRIFT_PPM, MAX_TIME_SYNC_WINDOW_SIZE,
    MIN_TIME_SYNC_WINDOW_SIZE, NetError, PPM_SCALE, PlayerHandle, RollbackConfig, RollbackSession,
    TimeSyncConfig, TimeSyncEstimator, TimeSyncHint, TimeSyncSample, TimeSyncSampleVerdict,
};

fn build_sample(
    local_send_us: u64,
    one_way_up_us: u64,
    remote_proc_us: u64,
    one_way_down_us: u64,
    offset_us: i64,
) -> TimeSyncSample {
    let remote_recv_us =
        (i128::from(local_send_us) + i128::from(one_way_up_us) + i128::from(offset_us)) as u64;
    let remote_send_us = remote_recv_us + remote_proc_us;
    let local_recv_us = local_send_us + one_way_up_us + remote_proc_us + one_way_down_us;
    TimeSyncSample::new(local_send_us, remote_recv_us, remote_send_us, local_recv_us)
}

#[test]
fn stable_latency_converges_rtt_offset_and_tick_prediction() {
    let cfg = TimeSyncConfig::default_60hz();
    let mut estimator = TimeSyncEstimator::new(cfg).unwrap();

    let true_offset_us: i64 = 50_001;
    let one_way_us: u64 = 15_000;
    let proc_us: u64 = 1_200;

    for i in 0..20_u64 {
        let t1 = 500_000 + i * 50_000;
        let sample = build_sample(t1, one_way_us, proc_us, one_way_us, true_offset_us);
        let verdict = estimator.record_sample(sample);
        assert_eq!(
            verdict,
            TimeSyncSampleVerdict::Accepted {
                rtt_us: one_way_us * 2,
                offset_us: true_offset_us,
            }
        );
    }

    let snap = estimator.snapshot();
    assert!(snap.is_synchronized);
    assert_eq!(snap.accepted_samples, 20);
    assert_eq!(snap.smoothed_rtt_us, 30_000);
    assert_eq!(snap.min_rtt_us, 30_000);
    assert_eq!(snap.median_rtt_us, 30_000);
    assert_eq!(snap.jitter_us, 0);
    assert_eq!(snap.clock_offset_us, true_offset_us);
    assert_eq!(snap.drift_ppm, 0);
    assert_eq!(snap.recommended_tick_offset, 3);
    assert_eq!(snap.hint, TimeSyncHint::CatchUpOneFrame);
    assert_eq!(
        estimator.predict_remote_tick(100, snap.anchor_local_us + 100_000),
        103
    );
    assert_eq!(
        estimator.predict_remote_time_us(snap.anchor_local_us + 100_000),
        snap.anchor_local_us + 100_000 + true_offset_us as u64
    );
}

#[test]
fn asymmetric_jitter_and_spikes_are_rejected_without_corrupting_estimate() {
    let mut cfg = TimeSyncConfig::default_60hz();
    cfg.outlier_min_margin_us = 15_000;
    cfg.max_consecutive_outliers = 4;
    let mut estimator = TimeSyncEstimator::new(cfg).unwrap();

    let true_offset_us: i64 = -33_334;
    for i in 0..12_u64 {
        let t1 = 1_000_000 + i * 100_000;
        let jitter = if i % 2 == 0 { 1_000 } else { 0 };
        let sample = build_sample(t1, 10_000 + jitter, 500, 10_000, true_offset_us);
        assert!(matches!(
            estimator.record_sample(sample),
            TimeSyncSampleVerdict::Accepted { .. }
        ));
    }

    let before = estimator.snapshot();
    assert!(before.is_synchronized);
    assert_eq!(before.hint, TimeSyncHint::HoldOneFrame);
    assert_eq!(before.recommended_tick_offset, -2);

    for spike_idx in 0..3_u64 {
        let t1 = 2_500_000 + spike_idx * 100_000;
        let spike = build_sample(t1, 180_000, 500, 10_000, true_offset_us);
        assert!(matches!(
            estimator.record_sample(spike),
            TimeSyncSampleVerdict::RejectedOutlier { .. }
        ));
    }

    let after_spikes = estimator.snapshot();
    assert_eq!(after_spikes.rejected_outliers, 3);
    assert_eq!(after_spikes.clock_offset_us, before.clock_offset_us);
    assert_eq!(after_spikes.smoothed_rtt_us, before.smoothed_rtt_us);
    assert_eq!(after_spikes.drift_ppm, before.drift_ppm);

    let normal_after = build_sample(3_000_000, 10_000, 500, 10_000, true_offset_us);
    assert!(matches!(
        estimator.record_sample(normal_after),
        TimeSyncSampleVerdict::Accepted { .. }
    ));

    let mut resync_triggered = false;
    for step in 0..=u64::from(cfg.max_consecutive_outliers) {
        let t1 = 3_500_000 + step * 100_000;
        let shifted_route = build_sample(t1, 80_000, 500, 80_000, true_offset_us);
        if matches!(
            estimator.record_sample(shifted_route),
            TimeSyncSampleVerdict::AcceptedResync { .. }
        ) {
            resync_triggered = true;
        }
    }
    assert!(resync_triggered);
    let after_resync = estimator.snapshot();
    assert_eq!(after_resync.resync_count, 1);
    assert_eq!(after_resync.smoothed_rtt_us, 160_000);
    assert_eq!(after_resync.clock_offset_us, true_offset_us);
}

#[test]
fn linear_clock_drift_tracking_for_positive_and_negative_slopes() {
    for &true_drift_ppm in &[800_i64, -650_i64] {
        let cfg = TimeSyncConfig::default_60hz();
        let mut estimator = TimeSyncEstimator::new(cfg).unwrap();

        let origin_us: u64 = 10_000_000;
        let base_offset_us: i64 = 25_000;
        let one_way_us: u64 = 12_000;

        for i in 0..24_u64 {
            let t1 = origin_us + i * 250_000;
            let mid_local = t1 + one_way_us;
            let elapsed = (mid_local - origin_us) as i64;
            let offset_at_mid = base_offset_us + (elapsed * true_drift_ppm) / i64::from(PPM_SCALE);
            let sample = build_sample(t1, one_way_us, 0, one_way_us, offset_at_mid);
            assert!(matches!(
                estimator.record_sample(sample),
                TimeSyncSampleVerdict::Accepted { .. }
            ));
        }

        let snap = estimator.snapshot();
        assert!(snap.is_synchronized);
        assert!(
            (i64::from(snap.drift_ppm) - true_drift_ppm).abs() <= 5,
            "expected drift near {true_drift_ppm}, got {}",
            snap.drift_ppm
        );

        let future_local = snap.anchor_local_us + 2_000_000;
        let expected_future_offset = base_offset_us
            + ((future_local - origin_us) as i64 * true_drift_ppm) / i64::from(PPM_SCALE);
        let predicted_offset = estimator.predict_offset_us_at(future_local);
        assert!(
            (predicted_offset - expected_future_offset).abs() <= 200,
            "expected future offset near {expected_future_offset}, got {predicted_offset}"
        );

        let expected_tick_offset = (expected_future_offset as f64
            / DEFAULT_TIME_SYNC_TICK_DURATION_US as f64)
            .round() as i64;
        assert_eq!(
            estimator.predict_tick_offset_at(future_local),
            expected_tick_offset
        );
    }
}

#[test]
fn deterministic_replay_is_bit_identical_across_independent_runs() {
    let cfg = TimeSyncConfig::default_60hz();
    let samples = vec![
        build_sample(1_000_000, 11_000, 300, 12_000, 12_000),
        build_sample(1_100_000, 13_000, 400, 11_000, 12_040),
        build_sample(1_200_000, 10_000, 200, 12_500, 12_080),
        build_sample(1_300_000, 11_500, 350, 11_500, 12_120),
        TimeSyncSample::new(1_350_000, 1_360_000, 1_359_000, 1_370_000),
        build_sample(1_250_000, 11_000, 100, 11_000, 12_100),
        build_sample(1_400_000, 220_000, 200, 15_000, 12_160),
        build_sample(1_500_000, 12_000, 300, 11_000, 12_200),
        build_sample(1_600_000, 11_000, 300, 12_000, 12_240),
    ];

    let run = || {
        let mut est = TimeSyncEstimator::new(cfg).unwrap();
        let verdicts: Vec<TimeSyncSampleVerdict> = samples
            .iter()
            .copied()
            .map(|s| est.record_sample(s))
            .collect();
        (verdicts, est.snapshot(), est.deterministic_digest())
    };

    let (v1, s1, d1) = run();
    let (v2, s2, d2) = run();
    assert_eq!(v1, v2);
    assert_eq!(s1, s2);
    assert_eq!(d1, d2);
    assert_eq!(s1.rejected_invalid, 1);
    assert_eq!(s1.rejected_out_of_order, 1);
    assert_eq!(s1.rejected_outliers, 1);
}

#[test]
fn boundary_and_malformed_inputs_are_guarded_without_panics() {
    let mut bad_tick = TimeSyncConfig::default_60hz();
    bad_tick.tick_duration_us = 0;
    assert!(matches!(
        TimeSyncEstimator::new(bad_tick),
        Err(NetError::InvalidConfig {
            field: "tick_duration_us",
            ..
        })
    ));

    let mut bad_win_small = TimeSyncConfig::default_60hz();
    bad_win_small.window_size = MIN_TIME_SYNC_WINDOW_SIZE - 1;
    assert!(matches!(
        TimeSyncEstimator::new(bad_win_small),
        Err(NetError::InvalidConfig {
            field: "window_size",
            ..
        })
    ));

    let mut bad_win_large = TimeSyncConfig::default_60hz();
    bad_win_large.window_size = MAX_TIME_SYNC_WINDOW_SIZE + 1;
    assert!(matches!(
        TimeSyncEstimator::new(bad_win_large),
        Err(NetError::InvalidConfig {
            field: "window_size",
            ..
        })
    ));

    let mut bad_drift = TimeSyncConfig::default_60hz();
    bad_drift.max_drift_ppm = MAX_TIME_SYNC_DRIFT_PPM + 1;
    assert!(matches!(
        TimeSyncEstimator::new(bad_drift),
        Err(NetError::InvalidConfig {
            field: "max_drift_ppm",
            ..
        })
    ));

    let mut est = TimeSyncEstimator::new(TimeSyncConfig::default_60hz()).unwrap();
    assert_eq!(est.predict_offset_us_at(999_999), 0);
    assert_eq!(est.predict_tick_offset_at(999_999), 0);
    assert_eq!(est.time_sync_hint_at(999_999), TimeSyncHint::Steady);

    assert_eq!(
        est.record_sample(TimeSyncSample::new(1000, 1000, 1000, 999)),
        TimeSyncSampleVerdict::RejectedInvalidTimestamps
    );
    assert_eq!(
        est.record_sample(TimeSyncSample::new(1000, 2000, 1999, 1500)),
        TimeSyncSampleVerdict::RejectedInvalidTimestamps
    );
    assert_eq!(
        est.record_sample(TimeSyncSample::new(1000, 1000, 1600, 1500)),
        TimeSyncSampleVerdict::RejectedInvalidTimestamps
    );

    for _ in 0..5 {
        assert!(matches!(
            est.record_sample(TimeSyncSample::from_ping_pong(10_000, 20_000, 10_000)),
            TimeSyncSampleVerdict::Accepted {
                rtt_us: 0,
                offset_us: 10_000,
            }
        ));
    }
    assert_eq!(est.drift_ppm(), 0);
    assert_eq!(est.predict_remote_time_us(u64::MAX), u64::MAX);
    assert_eq!(est.predict_remote_tick(u64::MAX, 10_000), u64::MAX);

    est.reset();
    assert_eq!(est.accepted_samples(), 0);
    assert!(!est.is_synchronized());
}

#[test]
fn rollback_session_tracks_independent_peer_time_sync_estimators() {
    let config = RollbackConfig {
        player_count: 3,
        local_player: PlayerHandle(0),
        max_rollback_frames: 16,
        input_delay: 2,
        max_prediction_frames: 12,
        checksum_interval_ticks: 15,
        disconnect_timeout_ticks: 120,
        frame_advantage_limit: 8,
        redundant_input_window: 16,
    };
    let mut session = RollbackSession::new(config).unwrap();
    session
        .configure_time_sync(TimeSyncConfig::default_60hz())
        .unwrap();

    assert!(matches!(
        session.record_peer_time_sync_sample(
            PlayerHandle(0),
            TimeSyncSample::from_ping_pong(100, 100, 120)
        ),
        Err(NetError::InvalidConfig { field: "peer", .. })
    ));
    assert!(matches!(
        session.record_peer_time_sync_sample(
            PlayerHandle(9),
            TimeSyncSample::from_ping_pong(100, 100, 120)
        ),
        Err(NetError::UnknownPlayer { .. })
    ));

    for i in 0..6_u64 {
        let t1 = 1_000_000 + i * 50_000;
        session
            .record_peer_time_sync_sample(
                PlayerHandle(1),
                build_sample(t1, 10_000, 0, 10_000, -25_000),
            )
            .unwrap();
        session
            .record_peer_time_sync_sample(
                PlayerHandle(2),
                build_sample(t1, 15_000, 0, 15_000, 30_000),
            )
            .unwrap();
    }

    let snap1 = session.peer_time_sync_snapshot(PlayerHandle(1)).unwrap();
    let snap2 = session.peer_time_sync_snapshot(PlayerHandle(2)).unwrap();
    assert!(snap1.is_synchronized);
    assert!(snap2.is_synchronized);
    assert_eq!(snap1.smoothed_rtt_us, 20_000);
    assert_eq!(snap2.smoothed_rtt_us, 30_000);
    assert_eq!(
        session
            .peer_time_sync_hint(PlayerHandle(1), snap1.anchor_local_us)
            .unwrap(),
        TimeSyncHint::HoldOneFrame
    );
    assert_eq!(
        session
            .peer_time_sync_hint(PlayerHandle(2), snap2.anchor_local_us)
            .unwrap(),
        TimeSyncHint::CatchUpOneFrame
    );
}
