use unbound_engine_core::pie::PieParticipant;
use unbound_engine_input::{
    OctantDirection, RadialStickFlickDetector, StickChannelId, StickFlickConfig, StickFlickError,
    StickFlickEvent, StickSample,
};

fn standard_config() -> StickFlickConfig {
    StickFlickConfig {
        neutral_radius: 2_000,
        outer_threshold: 8_000,
        max_flick_window_ms: 120,
        double_tap_window_ms: 260,
        rearm_cooldown_ms: 35,
    }
}

#[test]
fn multi_channel_independent_flicks_and_per_channel_override() {
    let mut detector =
        RadialStickFlickDetector::new(standard_config()).unwrap_or_else(|_| unreachable!());
    let left = StickChannelId(1);
    let right = StickChannelId(2);

    let strict_right = StickFlickConfig {
        neutral_radius: 1_500,
        outer_threshold: 9_000,
        max_flick_window_ms: 80,
        double_tap_window_ms: 180,
        rearm_cooldown_ms: 50,
    };
    assert_eq!(detector.configure_channel(right, strict_right), Ok(()));

    let samples = [
        (
            left,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 0,
            },
        ),
        (
            right,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 0,
            },
        ),
        (
            left,
            StickSample {
                x: -8_500,
                y: 0,
                timestamp_ms: 40,
            },
        ),
        (
            right,
            StickSample {
                x: 8_500,
                y: 0,
                timestamp_ms: 40,
            },
        ),
        (
            right,
            StickSample {
                x: 9_200,
                y: 0,
                timestamp_ms: 60,
            },
        ),
        (
            left,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 90,
            },
        ),
        (
            left,
            StickSample {
                x: -9_000,
                y: 0,
                timestamp_ms: 130,
            },
        ),
    ];

    let events = detector.push_batch(&samples);
    assert_eq!(
        events,
        vec![
            StickFlickEvent::SingleFlick {
                channel: left,
                direction: OctantDirection::West,
                peak_mag: 8_500,
                elapsed_ms: 40,
            },
            StickFlickEvent::SingleFlick {
                channel: right,
                direction: OctantDirection::East,
                peak_mag: 9_200,
                elapsed_ms: 20,
            },
            StickFlickEvent::DoubleTapFlick {
                channel: left,
                direction: OctantDirection::West,
                gap_ms: 90,
            },
        ]
    );
    assert_eq!(
        detector.last_flick_direction(left),
        Some(OctantDirection::West)
    );
    assert_eq!(
        detector.last_flick_direction(right),
        Some(OctantDirection::East)
    );
    assert_eq!(detector.trigger_count(), 3);

    assert!(detector.remove_channel(right));
    assert!(!detector.remove_channel(right));
    assert_eq!(detector.last_flick_direction(right), None);
}

#[test]
fn direction_change_resets_double_tap_and_window_expiry_emits_single_flick() {
    let mut detector =
        RadialStickFlickDetector::new(standard_config()).unwrap_or_else(|_| unreachable!());
    let ch = StickChannelId(10);

    let events = detector.push_batch(&[
        (
            ch,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 0,
            },
        ),
        (
            ch,
            StickSample {
                x: 7_000,
                y: 7_000,
                timestamp_ms: 25,
            },
        ),
        (
            ch,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 70,
            },
        ),
        (
            ch,
            StickSample {
                x: 7_000,
                y: -7_000,
                timestamp_ms: 100,
            },
        ),
        (
            ch,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 150,
            },
        ),
        (
            ch,
            StickSample {
                x: 7_000,
                y: -7_000,
                timestamp_ms: 400,
            },
        ),
        (
            ch,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 450,
            },
        ),
        (
            ch,
            StickSample {
                x: 7_000,
                y: -7_000,
                timestamp_ms: 520,
            },
        ),
    ]);

    assert_eq!(
        events,
        vec![
            StickFlickEvent::SingleFlick {
                channel: ch,
                direction: OctantDirection::NorthEast,
                peak_mag: 9_899,
                elapsed_ms: 25,
            },
            StickFlickEvent::SingleFlick {
                channel: ch,
                direction: OctantDirection::SouthEast,
                peak_mag: 9_899,
                elapsed_ms: 30,
            },
            StickFlickEvent::SingleFlick {
                channel: ch,
                direction: OctantDirection::SouthEast,
                peak_mag: 9_899,
                elapsed_ms: 70,
            },
        ]
    );
}

#[test]
fn deterministic_state_hash_matches_across_independent_runs() {
    let mut det_a =
        RadialStickFlickDetector::new(standard_config()).unwrap_or_else(|_| unreachable!());
    let mut det_b =
        RadialStickFlickDetector::new(standard_config()).unwrap_or_else(|_| unreachable!());

    let c1 = StickChannelId(1);
    let c2 = StickChannelId(2);
    let trace = [
        (
            c1,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 10,
            },
        ),
        (
            c2,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 10,
            },
        ),
        (
            c1,
            StickSample {
                x: 5_000,
                y: 0,
                timestamp_ms: 25,
            },
        ),
        (
            c1,
            StickSample {
                x: 9_500,
                y: 1_000,
                timestamp_ms: 45,
            },
        ),
        (
            c2,
            StickSample {
                x: -6_500,
                y: -6_500,
                timestamp_ms: 50,
            },
        ),
        (
            c1,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 95,
            },
        ),
        (
            c1,
            StickSample {
                x: 9_500,
                y: 500,
                timestamp_ms: 130,
            },
        ),
        (
            c2,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 140,
            },
        ),
        (
            c2,
            StickSample {
                x: i32::MIN,
                y: i32::MAX,
                timestamp_ms: 170,
            },
        ),
    ];

    let events_a = det_a.push_batch(&trace);
    let events_b = det_b.push_batch(&trace);

    assert_eq!(events_a, events_b);
    assert_eq!(det_a.state_hash(), det_b.state_hash());
}

#[test]
fn pie_participant_rollback_restores_config_and_zeroes_runtime_state() {
    let mut detector =
        RadialStickFlickDetector::new(standard_config()).unwrap_or_else(|_| unreachable!());
    let ch0 = StickChannelId(0);
    let ch1 = StickChannelId(1);
    let pre_pie_override = StickFlickConfig {
        neutral_radius: 1_800,
        outer_threshold: 8_200,
        max_flick_window_ms: 100,
        double_tap_window_ms: 220,
        rearm_cooldown_ms: 30,
    };
    assert_eq!(detector.configure_channel(ch0, pre_pie_override), Ok(()));
    assert_eq!(detector.participant_name(), "radial_stick_flick_detector");

    let baseline_hash = PieParticipant::state_hash(&detector);
    detector.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&detector), baseline_hash);

    let in_pie_override = StickFlickConfig {
        neutral_radius: 1_000,
        outer_threshold: 7_000,
        max_flick_window_ms: 150,
        double_tap_window_ms: 300,
        rearm_cooldown_ms: 20,
    };
    assert_eq!(detector.configure_channel(ch1, in_pie_override), Ok(()));
    let _ = detector.push_batch(&[
        (
            ch0,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 0,
            },
        ),
        (
            ch0,
            StickSample {
                x: 9_000,
                y: 0,
                timestamp_ms: 20,
            },
        ),
        (
            ch1,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 0,
            },
        ),
        (
            ch1,
            StickSample {
                x: 0,
                y: -8_500,
                timestamp_ms: 30,
            },
        ),
    ]);
    assert_ne!(PieParticipant::state_hash(&detector), baseline_hash);
    assert_eq!(detector.trigger_count(), 2);

    detector.reset_pie_state();
    assert_eq!(detector.trigger_count(), 0);
    assert_eq!(detector.last_flick_direction(ch0), None);
    assert_eq!(detector.last_flick_direction(ch1), None);

    detector.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&detector), baseline_hash);
    assert_eq!(detector.trigger_count(), 0);
    assert!(!detector.remove_channel(ch1));
    assert!(detector.remove_channel(ch0));
}

#[test]
fn rejects_invalid_config_and_ignores_regressed_timestamps() {
    let invalid = StickFlickConfig {
        neutral_radius: 8_000,
        outer_threshold: 7_500,
        max_flick_window_ms: 100,
        double_tap_window_ms: 200,
        rearm_cooldown_ms: 20,
    };
    assert_eq!(
        RadialStickFlickDetector::new(invalid),
        Err(StickFlickError::InvalidConfig)
    );

    let mut detector =
        RadialStickFlickDetector::new(standard_config()).unwrap_or_else(|_| unreachable!());
    let ch = StickChannelId(7);
    assert_eq!(
        detector.push_sample(
            ch,
            StickSample {
                x: 0,
                y: 0,
                timestamp_ms: 1_000
            }
        ),
        None
    );
    let hash_before = detector.state_hash();
    assert_eq!(
        detector.push_sample(
            ch,
            StickSample {
                x: 9_500,
                y: 0,
                timestamp_ms: 900
            }
        ),
        None
    );
    assert_eq!(detector.state_hash(), hash_before);
}
