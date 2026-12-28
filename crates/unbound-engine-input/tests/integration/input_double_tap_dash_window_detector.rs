use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    DOUBLE_TAP_DASH_BPS_SCALE, DashDetectorPhase, DashDirectionBps, DashPlayerChannelId,
    DashRejectionReason, DoubleTapDashConfig, DoubleTapDashError,
    INPUT_DOUBLE_TAP_DASH_WINDOW_DETECTOR_HASH_DOMAIN, InputDoubleTapDashWindowDetector,
};

#[test]
fn integration_multi_player_isolation_and_full_double_tap_lifecycle() {
    let cfg_p1 = DoubleTapDashConfig::new(6_000, 2_000, 6, 2, 10, 7_071, 15);
    let cfg_p2 = DoubleTapDashConfig::new(7_000, 2_500, 4, 1, 8, 8_660, 10);
    let p1 = DashPlayerChannelId::new(1);
    let p2 = DashPlayerChannelId::new(2);

    let mut detector = InputDoubleTapDashWindowDetector::new();
    assert_eq!(detector.register_channel_with_config(p1, cfg_p1), Ok(()));
    assert_eq!(detector.register_channel_with_config(p2, cfg_p2), Ok(()));
    assert_eq!(detector.channel_count(), 2);

    let r1 = detector
        .update_batch(
            10,
            &[
                (p1, DashDirectionBps::new(10_000, 0)),
                (p2, DashDirectionBps::new(0, -10_000)),
            ],
        )
        .unwrap_or_else(|err| panic!("tick 10 failed: {err}"));
    assert_eq!(r1.len(), 2);
    assert!(matches!(
        r1[0].phase,
        DashDetectorPhase::FirstTapHeld { .. }
    ));
    assert!(matches!(
        r1[1].phase,
        DashDetectorPhase::FirstTapHeld { .. }
    ));

    let r2 = detector
        .update_channel(p1, 14, DashDirectionBps::new(1_000, 0))
        .unwrap_or_else(|err| panic!("tick 14 p1 failed: {err}"));
    assert!(matches!(
        r2.phase,
        DashDetectorPhase::AwaitingSecondTap { .. }
    ));

    let p2_mid = detector
        .channel_state(p2)
        .unwrap_or_else(|| panic!("missing p2 state"));
    assert!(matches!(
        p2_mid.phase,
        DashDetectorPhase::FirstTapHeld { press_tick: 10, .. }
    ));

    let r3 = detector
        .update_batch(
            18,
            &[
                (p1, DashDirectionBps::new(8_000, 6_000)),
                (p2, DashDirectionBps::zero()),
            ],
        )
        .unwrap_or_else(|err| panic!("tick 18 failed: {err}"));
    let p1_trigger = r3[0]
        .triggered
        .unwrap_or_else(|| panic!("expected p1 dash trigger"));
    assert_eq!(p1_trigger.channel, p1);
    assert_eq!(p1_trigger.first_press_tick, 10);
    assert_eq!(p1_trigger.first_release_tick, 14);
    assert_eq!(p1_trigger.triggered_tick, 18);
    assert_eq!(p1_trigger.cooldown_until_tick, 33);
    assert_eq!(
        r3[0].phase,
        DashDetectorPhase::Cooldown {
            triggered_tick: 18,
            until_tick: 33,
        }
    );

    assert!(r3[1].triggered.is_none());
    assert_eq!(
        r3[1].rejection,
        Some(DashRejectionReason::FirstTapHoldExpired)
    );
    assert_eq!(r3[1].phase, DashDetectorPhase::Idle);

    assert_eq!(detector.total_triggers_emitted(), 1);
    assert_eq!(detector.total_rejections(), 1);
}

#[test]
fn integration_window_boundaries_direction_tolerance_cooldown_and_auto_expiry() {
    let cfg = DoubleTapDashConfig::new(6_000, 2_000, 5, 2, 8, 7_071, 10);
    let p1 = DashPlayerChannelId::new(10);
    let mut detector = InputDoubleTapDashWindowDetector::with_default_config(cfg)
        .unwrap_or_else(|err| panic!("init failed: {err}"));
    assert_eq!(detector.register_channel(p1), Ok(()));

    let _ = detector
        .update_channel(p1, 1, DashDirectionBps::new(10_000, 0))
        .unwrap_or_else(|err| panic!("{err}"));
    let _ = detector
        .update_channel(p1, 4, DashDirectionBps::zero())
        .unwrap_or_else(|err| panic!("{err}"));
    let too_short = detector
        .update_channel(p1, 5, DashDirectionBps::new(10_000, 0))
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(too_short.triggered.is_none());
    assert_eq!(
        too_short.rejection,
        Some(DashRejectionReason::InterTapGapTooShort)
    );
    assert_eq!(too_short.phase, DashDetectorPhase::Idle);

    let _ = detector
        .update_channel(p1, 10, DashDirectionBps::zero())
        .unwrap_or_else(|err| panic!("{err}"));
    let _ = detector
        .update_channel(p1, 11, DashDirectionBps::new(10_000, 0))
        .unwrap_or_else(|err| panic!("{err}"));
    let _ = detector
        .update_channel(p1, 13, DashDirectionBps::zero())
        .unwrap_or_else(|err| panic!("{err}"));
    let mismatch = detector
        .update_channel(p1, 17, DashDirectionBps::new(0, 10_000))
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(mismatch.triggered.is_none());
    assert_eq!(
        mismatch.rejection,
        Some(DashRejectionReason::DirectionMismatch)
    );
    assert_eq!(
        mismatch.phase,
        DashDetectorPhase::FirstTapHeld {
            press_tick: 17,
            direction: DashDirectionBps::new(0, 10_000),
        }
    );

    let _ = detector
        .update_channel(p1, 20, DashDirectionBps::zero())
        .unwrap_or_else(|err| panic!("{err}"));
    let second_dir = DashDirectionBps::new(5_000, 8_660);
    let triggered_north = detector
        .update_channel(p1, 24, second_dir)
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(triggered_north.triggered.is_some());
    assert_eq!(
        triggered_north.phase,
        DashDetectorPhase::Cooldown {
            triggered_tick: 24,
            until_tick: 34,
        }
    );

    let _ = detector
        .update_channel(p1, 26, DashDirectionBps::zero())
        .unwrap_or_else(|err| panic!("{err}"));
    let in_cd = detector
        .update_channel(p1, 28, DashDirectionBps::new(0, 10_000))
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(in_cd.triggered.is_none());
    assert_eq!(in_cd.rejection, Some(DashRejectionReason::InCooldown));

    let _ = detector
        .update_channel(p1, 30, DashDirectionBps::zero())
        .unwrap_or_else(|err| panic!("{err}"));
    let post_cd_first = detector
        .update_channel(p1, 34, DashDirectionBps::new(-10_000, 0))
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(post_cd_first.rejection.is_none());
    assert_eq!(
        post_cd_first.phase,
        DashDetectorPhase::FirstTapHeld {
            press_tick: 34,
            direction: DashDirectionBps::new(-10_000, 0),
        }
    );

    let _ = detector
        .update_channel(p1, 37, DashDirectionBps::zero())
        .unwrap_or_else(|err| panic!("{err}"));
    let expiries = detector
        .advance_tick(46)
        .unwrap_or_else(|err| panic!("advance_tick failed: {err}"));
    assert_eq!(expiries.len(), 1);
    assert_eq!(expiries[0].channel, p1);
    assert_eq!(expiries[0].tick, 46);
    assert_eq!(
        expiries[0].reason,
        DashRejectionReason::InterTapWindowExpired
    );
    assert_eq!(
        detector.channel_state(p1).map(|s| s.phase),
        Some(DashDetectorPhase::Idle)
    );
}

#[test]
fn integration_dual_run_determinism_batch_order_independence_and_error_atomicity() {
    assert_eq!(
        INPUT_DOUBLE_TAP_DASH_WINDOW_DETECTOR_HASH_DOMAIN,
        "unbound.input.input_double_tap_dash_window_detector.v1"
    );

    let p1 = DashPlayerChannelId::new(101);
    let p2 = DashPlayerChannelId::new(202);
    let p3 = DashPlayerChannelId::new(303);

    let cfg1 = DoubleTapDashConfig::new(6_000, 2_000, 6, 2, 10, 7_071, 12);
    let cfg2 = DoubleTapDashConfig::new(5_500, 1_500, 8, 1, 12, 8_000, 8);
    let cfg3 = DoubleTapDashConfig::new(7_000, 2_500, 5, 2, 9, 7_500, 0);

    let mut run_a = InputDoubleTapDashWindowDetector::new();
    assert_eq!(run_a.register_channel_with_config(p1, cfg1), Ok(()));
    assert_eq!(run_a.register_channel_with_config(p2, cfg2), Ok(()));
    assert_eq!(run_a.register_channel_with_config(p3, cfg3), Ok(()));

    let mut run_b = InputDoubleTapDashWindowDetector::new();
    assert_eq!(run_b.register_channel_with_config(p3, cfg3), Ok(()));
    assert_eq!(run_b.register_channel_with_config(p1, cfg1), Ok(()));
    assert_eq!(run_b.register_channel_with_config(p2, cfg2), Ok(()));

    assert_eq!(run_a.state_digest(), run_b.state_digest());
    assert_eq!(run_a.state_hash(), run_b.state_hash());

    type TickBatchPair<'a> = (
        u64,
        &'a [(DashPlayerChannelId, DashDirectionBps)],
        &'a [(DashPlayerChannelId, DashDirectionBps)],
    );
    let script: &[TickBatchPair<'_>] = &[
        (
            1,
            &[
                (p1, DashDirectionBps::new(10_000, 0)),
                (p2, DashDirectionBps::new(0, 10_000)),
                (p3, DashDirectionBps::new(-10_000, 0)),
            ],
            &[
                (p3, DashDirectionBps::new(-10_000, 0)),
                (p1, DashDirectionBps::new(10_000, 0)),
                (p2, DashDirectionBps::new(0, 10_000)),
            ],
        ),
        (
            4,
            &[
                (p1, DashDirectionBps::zero()),
                (p2, DashDirectionBps::zero()),
                (p3, DashDirectionBps::zero()),
            ],
            &[
                (p2, DashDirectionBps::zero()),
                (p3, DashDirectionBps::zero()),
                (p1, DashDirectionBps::zero()),
            ],
        ),
        (
            7,
            &[
                (p1, DashDirectionBps::new(9_000, 4_000)),
                (p2, DashDirectionBps::new(0, 9_500)),
                (p3, DashDirectionBps::new(-9_000, -3_000)),
            ],
            &[
                (p3, DashDirectionBps::new(-9_000, -3_000)),
                (p2, DashDirectionBps::new(0, 9_500)),
                (p1, DashDirectionBps::new(9_000, 4_000)),
            ],
        ),
    ];

    for &(tick, ordered, scrambled) in script {
        let out_a = run_a
            .update_batch(tick, ordered)
            .unwrap_or_else(|err| panic!("run_a tick {tick} failed: {err}"));
        let out_b = run_b
            .update_batch(tick, scrambled)
            .unwrap_or_else(|err| panic!("run_b tick {tick} failed: {err}"));
        assert_eq!(out_a, out_b);
        assert_eq!(run_a.state_digest(), run_b.state_digest());
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }

    assert_eq!(run_a.total_triggers_emitted(), 3);

    let frozen_digest = run_a.state_digest();
    assert_eq!(
        run_a.update_channel(p1, 6, DashDirectionBps::zero()),
        Err(DoubleTapDashError::NonMonotonicTick {
            current_tick: 7,
            provided_tick: 6,
        })
    );
    assert_eq!(
        run_a.update_channel(
            p1,
            8,
            DashDirectionBps::new(DOUBLE_TAP_DASH_BPS_SCALE + 1, 0)
        ),
        Err(DoubleTapDashError::DirectionOutOfRange {
            channel: p1,
            direction: DashDirectionBps::new(DOUBLE_TAP_DASH_BPS_SCALE + 1, 0),
        })
    );
    assert_eq!(
        run_a.update_batch(
            8,
            &[
                (p1, DashDirectionBps::zero()),
                (p1, DashDirectionBps::new(10_000, 0)),
            ]
        ),
        Err(DoubleTapDashError::DuplicateChannelInBatch(p1))
    );
    assert_eq!(
        run_a.update_batch(
            8,
            &[
                (p1, DashDirectionBps::zero()),
                (DashPlayerChannelId::new(999), DashDirectionBps::zero()),
            ]
        ),
        Err(DoubleTapDashError::ChannelNotFound(
            DashPlayerChannelId::new(999)
        ))
    );
    assert_eq!(run_a.state_digest(), frozen_digest);
}

#[test]
fn integration_pie_snapshot_zero_leak_normal_and_panic_rollback() {
    let base_player = DashPlayerChannelId::new(1);
    let transient_player = DashPlayerChannelId::new(2);
    let mut detector = InputDoubleTapDashWindowDetector::new();
    assert_eq!(detector.register_channel(base_player), Ok(()));
    assert_eq!(
        detector.participant_name(),
        "input_double_tap_dash_window_detector"
    );

    let pre_enter_hash = detector.state_hash();
    let mutate_during_pie = |d: &mut InputDoubleTapDashWindowDetector| {
        let _ = d.register_channel(transient_player);
        let _ = d.update_batch(
            1,
            &[
                (base_player, DashDirectionBps::new(10_000, 0)),
                (transient_player, DashDirectionBps::new(0, 10_000)),
            ],
        );
        let _ = d.update_batch(
            3,
            &[
                (base_player, DashDirectionBps::zero()),
                (transient_player, DashDirectionBps::zero()),
            ],
        );
        let _ = d.update_batch(
            6,
            &[
                (base_player, DashDirectionBps::new(9_000, 3_000)),
                (transient_player, DashDirectionBps::new(0, 9_500)),
            ],
        );
    };

    {
        let participant: &mut dyn PieParticipant = &mut detector;
        participant.capture_pie_snapshot();
    }
    mutate_during_pie(&mut detector);
    assert_ne!(detector.state_hash(), pre_enter_hash);
    assert_eq!(detector.channel_count(), 2);
    assert_eq!(detector.total_triggers_emitted(), 2);

    {
        let participant: &mut dyn PieParticipant = &mut detector;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }
    assert_eq!(detector.state_hash(), pre_enter_hash);
    assert_eq!(detector.channel_count(), 1);
    assert!(detector.channel_state(transient_player).is_none());
    assert_eq!(detector.total_triggers_emitted(), 0);
    assert_eq!(detector.total_rejections(), 0);
    assert_eq!(detector.last_tick(), None);

    detector.capture_pie_snapshot();
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        mutate_during_pie(&mut detector);
        panic!("simulated gameplay panic inside PIE double-tap dash detector");
    }));
    assert!(panic_res.is_err());

    <InputDoubleTapDashWindowDetector as PieParticipant>::reset_pie_state(&mut detector);
    detector.restore_pie_snapshot();
    assert_eq!(detector.state_hash(), pre_enter_hash);
    assert_eq!(detector.channel_count(), 1);
    assert!(detector.channel_state(transient_player).is_none());
    assert_eq!(detector.total_triggers_emitted(), 0);
    assert_eq!(detector.total_rejections(), 0);
    assert_eq!(detector.last_tick(), None);
}
