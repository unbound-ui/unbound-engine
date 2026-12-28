use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    MAX_ALLOWED_FRAME_ADVANTAGE, MAX_ALLOWED_INPUT_DELAY, MAX_ALLOWED_JITTER_US,
    MAX_ALLOWED_PREDICTION_FRAMES, MAX_ALLOWED_PREDICTION_TICK_DURATION_US, MAX_ALLOWED_RTT_US,
    MAX_PREDICTION_WINDOW_SIZE, MAX_TRACKED_PEERS, MIN_PREDICTION_WINDOW_SIZE, PPM_SCALE,
    PacingAction, PeerSyncSample, PlayerHandle, PredictionWindowConfig, PredictionWindowController,
    PredictionWindowError,
};

fn default_controller() -> PredictionWindowController {
    PredictionWindowController::new(PredictionWindowConfig::default())
        .expect("default config should be valid")
}

fn sample(
    peer_id: u8,
    rtt_us: u64,
    jitter_us: u64,
    remote_confirmed_tick: u64,
    local_frame_advantage: i32,
    remote_frame_advantage: i32,
) -> PeerSyncSample {
    PeerSyncSample {
        peer: PlayerHandle::new(peer_id),
        rtt_us,
        jitter_us,
        remote_confirmed_tick,
        local_frame_advantage,
        remote_frame_advantage,
    }
}

#[test]
fn hysteresis_prevents_boundary_oscillation_under_jitter() {
    let config = PredictionWindowConfig {
        tick_duration_us: 16_000,
        min_input_delay_frames: 0,
        max_input_delay_frames: 6,
        initial_input_delay_frames: 2,
        increase_hysteresis_us: 4_000,
        decrease_hysteresis_us: 6_000,
        increase_hold_ticks: 3,
        decrease_hold_ticks: 6,
        sample_window_size: 8,
        ..PredictionWindowConfig::default()
    };
    let mut ctrl = PredictionWindowController::new(config).expect("valid config");

    for tick in 1_u64..=120 {
        let rtt_us = if tick % 2 == 0 { 66_000 } else { 58_000 };
        let jitter_us = if tick % 3 == 0 { 2_500 } else { 1_000 };
        ctrl.record_peer_sample(sample(1, rtt_us, jitter_us, tick.saturating_sub(1), 0, 0))
            .expect("valid sample");
        let decision = ctrl.evaluate_tick(tick).expect("within prediction window");
        assert_eq!(decision.recommended_input_delay, 2);
        assert!(!decision.delay_changed);
    }

    let telemetry = ctrl.telemetry();
    assert_eq!(telemetry.delay_increase_count, 0);
    assert_eq!(telemetry.delay_decrease_count, 0);
    assert_eq!(telemetry.current_input_delay, 2);
}

#[test]
fn adaptive_delay_steps_up_and_down_with_asymmetric_hold() {
    let config = PredictionWindowConfig {
        tick_duration_us: 16_000,
        min_input_delay_frames: 0,
        max_input_delay_frames: 5,
        initial_input_delay_frames: 1,
        increase_hysteresis_us: 2_000,
        decrease_hysteresis_us: 4_000,
        increase_hold_ticks: 3,
        decrease_hold_ticks: 6,
        sample_window_size: 5,
        ..PredictionWindowConfig::default()
    };
    let mut ctrl = PredictionWindowController::new(config).expect("valid config");

    let mut tick = 0_u64;
    for _ in 0..10 {
        tick += 1;
        ctrl.record_peer_sample(sample(1, 90_000, 12_000, tick, 0, 0))
            .expect("valid sample");
        let _ = ctrl.evaluate_tick(tick).expect("step");
    }
    assert!(ctrl.current_input_delay() >= 3);
    let peak_delay = ctrl.current_input_delay();

    for _ in 0..3 {
        tick += 1;
        ctrl.record_peer_sample(sample(1, 8_000, 500, tick, 0, 0))
            .expect("valid sample");
        let _ = ctrl.evaluate_tick(tick).expect("step");
    }
    assert_eq!(ctrl.current_input_delay(), peak_delay);

    for _ in 0..30 {
        tick += 1;
        ctrl.record_peer_sample(sample(1, 8_000, 500, tick, 0, 0))
            .expect("valid sample");
        let _ = ctrl.evaluate_tick(tick).expect("step");
    }
    assert!(ctrl.current_input_delay() < peak_delay);
    let telemetry = ctrl.telemetry();
    assert!(telemetry.delay_increase_count > 0);
    assert!(telemetry.delay_decrease_count > 0);
}

#[test]
fn prediction_window_exhausted_is_explicitly_reported_never_silently_dropped() {
    let config = PredictionWindowConfig {
        max_prediction_frames: 6,
        ..PredictionWindowConfig::default()
    };
    let mut ctrl = PredictionWindowController::new(config).expect("valid config");

    ctrl.record_peer_sample(sample(1, 40_000, 2_000, 10, 1, 0))
        .expect("peer 1");
    ctrl.record_peer_sample(sample(2, 50_000, 3_000, 14, 0, 0))
        .expect("peer 2");

    let ok_decision = ctrl.evaluate_tick(15).expect("depth 5 < 6");
    assert_eq!(ok_decision.prediction_depth, 5);
    assert_eq!(ok_decision.remaining_prediction_headroom, 1);

    let err = ctrl
        .evaluate_tick(16)
        .expect_err("depth 6 >= max_prediction_frames must fail explicitly");
    assert_eq!(
        err,
        PredictionWindowError::PredictionWindowExhausted {
            local_tick: 16,
            confirmed_tick: 10,
            prediction_depth: 6,
            max_prediction_frames: 6,
            bottleneck_peer: PlayerHandle::new(1),
        }
    );

    let telemetry = ctrl.telemetry();
    assert_eq!(telemetry.exhausted_count, 1);
    assert_eq!(telemetry.max_observed_prediction_depth, 6);

    ctrl.record_peer_sample(sample(1, 40_000, 2_000, 13, 0, 0))
        .expect("peer 1 catches up");
    let recovered = ctrl.evaluate_tick(17).expect("depth 4 < 6");
    assert_eq!(recovered.prediction_depth, 4);
    assert_eq!(recovered.remaining_prediction_headroom, 2);
}

#[test]
fn frame_advantage_pacing_emits_advance_hold_and_fast_forward_with_cooldown() {
    let config = PredictionWindowConfig {
        advantage_ewma_alpha_ppm: 500_000,
        hold_advantage_threshold_milli: 1_500,
        fast_forward_advantage_threshold_milli: 1_500,
        pacing_cooldown_ticks: 3,
        ..PredictionWindowConfig::default()
    };
    let mut ctrl = PredictionWindowController::new(config).expect("valid config");

    ctrl.record_peer_sample(sample(1, 30_000, 1_000, 10, 0, 0))
        .expect("neutral");
    let d1 = ctrl.evaluate_tick(10).expect("tick 10");
    assert_eq!(d1.pacing_action, PacingAction::Advance);

    ctrl.record_peer_sample(sample(1, 30_000, 1_000, 11, 4, 0))
        .expect("ahead");
    let d2 = ctrl.evaluate_tick(11).expect("tick 11");
    assert_eq!(d2.pacing_action, PacingAction::HoldOneTick);

    for t in 12_u64..=14 {
        ctrl.record_peer_sample(sample(1, 30_000, 1_000, t, 4, 0))
            .expect("cooldown");
        let d = ctrl.evaluate_tick(t).expect("cooldown tick");
        assert_eq!(d.pacing_action, PacingAction::Advance);
    }

    for t in 15_u64..=20 {
        ctrl.record_peer_sample(sample(1, 30_000, 1_000, t, 0, 6))
            .expect("behind");
        let _ = ctrl.evaluate_tick(t).expect("behind tick");
    }

    let telemetry = ctrl.telemetry();
    assert!(telemetry.advance_count > 0);
    assert!(telemetry.hold_one_tick_count > 0);
    assert!(telemetry.fast_forward_count > 0);
}

#[test]
fn deterministic_dual_run_and_pie_participant_zero_residual_isolation() {
    fn run_workload(ctrl: &mut PredictionWindowController) -> [u8; 32] {
        for tick in 1_u64..=40 {
            let p1_rtt = 35_000 + (tick % 7) * 5_000;
            let p2_rtt = 55_000 + (tick % 5) * 4_000;
            let p1_adv = if tick % 9 == 0 { 3 } else { 0 };
            let p2_adv = if tick % 11 == 0 { -3 } else { 0 };
            ctrl.record_peer_sample(sample(1, p1_rtt, 2_000, tick.saturating_sub(1), p1_adv, 0))
                .expect("p1");
            ctrl.record_peer_sample(sample(2, p2_rtt, 3_500, tick.saturating_sub(2), p2_adv, 0))
                .expect("p2");
            let _ = ctrl.evaluate_tick(tick).expect("tick");
        }
        ctrl.state_hash()
    }

    let mut run_a = default_controller();
    let mut run_b = default_controller();
    let initial_hash = run_a.state_hash();
    assert_eq!(initial_hash, run_b.state_hash());
    assert_eq!(run_a.participant_name(), "net_prediction_window");

    run_a.capture_pie_snapshot();
    let hash_a = run_workload(&mut run_a);
    let hash_b = run_workload(&mut run_b);
    assert_eq!(hash_a, hash_b);
    assert_ne!(hash_a, initial_hash);
    assert_eq!(run_a.telemetry().state_hash, hash_a);

    run_a.reset_pie_state();
    assert_eq!(run_a.state_hash(), initial_hash);
    assert_eq!(run_a.tracked_peer_count(), 0);
    assert_eq!(run_a.telemetry().accepted_samples, 0);

    let hash_a_replay = run_workload(&mut run_a);
    assert_eq!(hash_a_replay, hash_a);

    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), initial_hash);
    assert_eq!(run_a.tracked_peer_count(), 0);
}

#[test]
fn invalid_configs_and_boundary_samples_never_panic() {
    let invalid_configs = [
        PredictionWindowConfig {
            tick_duration_us: 0,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            tick_duration_us: MAX_ALLOWED_PREDICTION_TICK_DURATION_US + 1,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            min_input_delay_frames: 4,
            max_input_delay_frames: 2,
            initial_input_delay_frames: 3,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            max_input_delay_frames: MAX_ALLOWED_INPUT_DELAY + 1,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            min_input_delay_frames: 2,
            max_input_delay_frames: 4,
            initial_input_delay_frames: 1,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            max_prediction_frames: 0,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            max_prediction_frames: MAX_ALLOWED_PREDICTION_FRAMES + 1,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            sample_window_size: MIN_PREDICTION_WINDOW_SIZE - 1,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            sample_window_size: MAX_PREDICTION_WINDOW_SIZE + 1,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            increase_hold_ticks: 0,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            decrease_hold_ticks: 0,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            advantage_ewma_alpha_ppm: 0,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            advantage_ewma_alpha_ppm: PPM_SCALE + 1,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            hold_advantage_threshold_milli: 0,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            fast_forward_advantage_threshold_milli: -10,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            max_tracked_peers: 0,
            ..PredictionWindowConfig::default()
        },
        PredictionWindowConfig {
            max_tracked_peers: MAX_TRACKED_PEERS + 1,
            ..PredictionWindowConfig::default()
        },
    ];

    for bad in invalid_configs {
        assert!(matches!(
            PredictionWindowController::new(bad),
            Err(PredictionWindowError::InvalidConfig { .. })
        ));
    }

    let mut ctrl = PredictionWindowController::new(PredictionWindowConfig {
        max_tracked_peers: 1,
        ..PredictionWindowConfig::default()
    })
    .expect("valid");

    assert!(matches!(
        ctrl.record_peer_sample(sample(1, MAX_ALLOWED_RTT_US + 1, 0, 0, 0, 0)),
        Err(PredictionWindowError::InvalidSample {
            field: "rtt_us",
            ..
        })
    ));
    assert!(matches!(
        ctrl.record_peer_sample(sample(1, 0, MAX_ALLOWED_JITTER_US + 1, 0, 0, 0)),
        Err(PredictionWindowError::InvalidSample {
            field: "jitter_us",
            ..
        })
    ));
    assert!(matches!(
        ctrl.record_peer_sample(sample(1, 0, 0, 0, i32::MIN, 0)),
        Err(PredictionWindowError::InvalidSample {
            field: "local_frame_advantage",
            ..
        })
    ));
    assert!(matches!(
        ctrl.record_peer_sample(sample(1, 0, 0, 0, 0, MAX_ALLOWED_FRAME_ADVANTAGE + 1)),
        Err(PredictionWindowError::InvalidSample {
            field: "remote_frame_advantage",
            ..
        })
    ));

    ctrl.record_peer_sample(sample(1, 10_000, 500, 10, 0, 0))
        .expect("peer 1 ok");
    assert!(matches!(
        ctrl.record_peer_sample(sample(2, 10_000, 500, 10, 0, 0)),
        Err(PredictionWindowError::PeerCapacityExceeded {
            max_tracked_peers: 1,
            ..
        })
    ));

    ctrl.record_peer_sample(sample(1, 10_000, 500, 5, 0, 0))
        .expect("out-of-order confirmation should not panic");
    assert_eq!(ctrl.telemetry().out_of_order_confirmations, 1);

    let _ = ctrl.evaluate_tick(12).expect("tick 12");
    assert!(matches!(
        ctrl.evaluate_tick(11),
        Err(PredictionWindowError::NonMonotonicTick {
            previous_tick: 12,
            provided_tick: 11,
        })
    ));

    assert!(ctrl.remove_peer(PlayerHandle::new(1)));
    assert!(!ctrl.remove_peer(PlayerHandle::new(1)));
    let _ = ctrl
        .evaluate_tick(u64::MAX)
        .expect("u64::MAX tick without peers");
}
