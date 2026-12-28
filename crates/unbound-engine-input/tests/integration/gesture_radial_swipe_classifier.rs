use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_input::{
    GestureRadialSwipeClassifier, RadialSectorLayout, RadialSwipeCancelReason, RadialSwipeConfig,
    RadialSwipeEvent, RadialSwipePhase, RadialSwipeSample, RadialSwipeSector, SwipeChannelId,
    classify_radial_sector,
};

#[test]
fn radial_swipe_classifier_all_eight_sectors_and_four_way_multi_channel_flow() {
    let mut classifier = GestureRadialSwipeClassifier::new(RadialSwipeConfig {
        layout: RadialSectorLayout::EightWay,
        min_displacement_permille: 600,
        start_deadzone_permille: 150,
        max_duration_ticks: 15,
        cooldown_ticks: 10,
        cancel_on_reversal: true,
    })
    .unwrap_or_else(|err| panic!("failed to construct classifier: {err}"));

    let ch_eight = SwipeChannelId(0);
    let ch_four = SwipeChannelId(1);
    classifier
        .set_channel_config(
            ch_four,
            RadialSwipeConfig {
                layout: RadialSectorLayout::FourWay,
                min_displacement_permille: 500,
                start_deadzone_permille: 100,
                max_duration_ticks: 12,
                cooldown_ticks: 6,
                cancel_on_reversal: true,
            },
        )
        .unwrap_or_else(|err| panic!("failed to configure 4-way channel: {err}"));

    let directions = [
        ((700, 0), RadialSwipeSector::East),
        ((500, 500), RadialSwipeSector::NorthEast),
        ((0, 700), RadialSwipeSector::North),
        ((-500, 500), RadialSwipeSector::NorthWest),
        ((-700, 0), RadialSwipeSector::West),
        ((-500, -500), RadialSwipeSector::SouthWest),
        ((0, -700), RadialSwipeSector::South),
        ((500, -500), RadialSwipeSector::SouthEast),
    ];

    let mut tick = 10_u64;
    for ((dx, dy), expected_sector) in directions {
        // Start with half-way sample inside tracking band, then commit.
        assert_eq!(classifier.feed_sample(ch_eight, dx / 2, dy / 2, tick), None);
        assert_eq!(
            classifier.channel_phase(ch_eight),
            RadialSwipePhase::Tracking
        );
        let recognized = classifier.feed_sample(ch_eight, dx, dy, tick + 3);
        match recognized {
            Some(RadialSwipeEvent::Recognized {
                channel,
                sector,
                start_tick,
                end_tick,
                duration_ticks,
                displacement_permille,
            }) => {
                assert_eq!(channel, ch_eight);
                assert_eq!(sector, expected_sector);
                assert_eq!(start_tick, tick);
                assert_eq!(end_tick, tick + 3);
                assert_eq!(duration_ticks, 3);
                assert!(displacement_permille >= 600);
            }
            other => panic!("expected Recognized({expected_sector:?}), got {other:?}"),
        }

        // Rebound during cooldown must be suppressed.
        assert_eq!(classifier.feed_sample(ch_eight, -dx, -dy, tick + 7), None);
        tick += 20;
    }

    assert_eq!(classifier.recognized_count(), 8);
    assert_eq!(classifier.suppressed_cooldown_count(), 8);

    // 4-way channel maps diagonal (500, 400) to East and (-200, 600) to North.
    let east_evt = classifier.feed_sample_struct(ch_four, RadialSwipeSample::new(500, 400, 50));
    assert!(matches!(
        east_evt,
        Some(RadialSwipeEvent::Recognized {
            channel,
            sector: RadialSwipeSector::East,
            ..
        }) if channel == ch_four
    ));

    let north_evt = classifier.feed_sample_struct(ch_four, RadialSwipeSample::new(-200, 600, 60));
    assert!(matches!(
        north_evt,
        Some(RadialSwipeEvent::Recognized {
            channel,
            sector: RadialSwipeSector::North,
            ..
        }) if channel == ch_four
    ));
}

#[test]
fn radial_swipe_classifier_out_of_order_ticks_timeout_and_pie_panic_rollback() {
    let mut classifier = GestureRadialSwipeClassifier::default();
    let ch = SwipeChannelId(4);

    let baseline_hash = classifier.state_hash();
    classifier.capture_pie_snapshot();

    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        // Noise filtered
        assert_eq!(classifier.feed_sample(ch, 80, -80, 10), None);
        // Out-of-order tick ignored
        assert_eq!(classifier.feed_sample(ch, 900, 0, 5), None);
        assert_eq!(classifier.recognized_count(), 0);

        // Start swipe at tick 20, time out at tick 40 (> default 18 ticks)
        assert_eq!(classifier.feed_sample(ch, 300, 0, 20), None);
        let timed_out = classifier.feed_sample(ch, 700, 0, 40);
        assert_eq!(
            timed_out,
            Some(RadialSwipeEvent::Cancelled {
                channel: ch,
                reason: RadialSwipeCancelReason::TimedOut,
                start_tick: 20,
                end_tick: 40,
                duration_ticks: 20,
            })
        );

        // Mutate default config during PIE before simulated panic
        classifier
            .set_default_config(RadialSwipeConfig {
                layout: RadialSectorLayout::FourWay,
                ..RadialSwipeConfig::default()
            })
            .unwrap_or_else(|err| panic!("unexpected config error: {err}"));

        panic!("simulated PIE gameplay panic");
    }));
    assert!(panic_res.is_err());

    let participant: &mut dyn PieParticipant = &mut classifier;
    participant.reset_pie_state();
    participant.restore_pie_snapshot();

    assert_eq!(classifier.state_hash(), baseline_hash);
    assert_eq!(classifier.default_config(), RadialSwipeConfig::default());
    assert_eq!(classifier.recognized_count(), 0);
    assert_eq!(classifier.cancelled_count(), 0);
    assert_eq!(classifier.tracked_channel_count(), 0);
    assert_eq!(
        classify_radial_sector(700, 700, RadialSectorLayout::EightWay),
        Some(RadialSwipeSector::NorthEast)
    );
}
