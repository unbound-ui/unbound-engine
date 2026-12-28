use unbound_engine_core::Vec2;
use unbound_engine_input::{
    ActionId, FourWayInput, MotionActionEvent, MotionDefinition, MotionId, MotionInputRecognizer,
    MotionStep, MotionTriggerKind, NumpadDirection, SocdCleaner, SocdMode,
};

#[test]
fn socd_neutral_up_priority_and_last_input_wins_opposing_inputs() {
    let mut neutral = SocdCleaner::new(SocdMode::Neutral);
    assert_eq!(
        neutral.clean_discrete_code(FourWayInput::new(false, false, true, true), 1, true),
        5
    );
    assert_eq!(
        neutral.clean_discrete_code(FourWayInput::new(true, true, false, false), 2, true),
        5
    );
    assert_eq!(
        neutral.clean_discrete_code(FourWayInput::new(true, true, true, true), 3, true),
        5
    );

    let mut up_priority = SocdCleaner::new(SocdMode::UpPriority);
    assert_eq!(
        up_priority.clean_discrete_code(FourWayInput::new(false, false, true, true), 1, true),
        5
    );
    assert_eq!(
        up_priority.clean_discrete_code(FourWayInput::new(true, true, false, false), 2, true),
        8
    );
    assert_eq!(
        up_priority.clean_discrete_code(FourWayInput::new(true, true, true, true), 3, true),
        8
    );

    let mut liw = SocdCleaner::new(SocdMode::LastInputWins);
    assert_eq!(
        liw.clean_discrete_code(FourWayInput::new(false, false, true, false), 10, true),
        4
    );
    assert_eq!(
        liw.clean_discrete_code(FourWayInput::new(false, false, true, true), 12, true),
        6
    );
    assert_eq!(
        liw.clean_discrete_code(FourWayInput::new(false, false, true, false), 14, true),
        4
    );
    assert_eq!(
        liw.clean_discrete_code(FourWayInput::new(true, false, false, false), 20, true),
        8
    );
    assert_eq!(
        liw.clean_discrete_code(FourWayInput::new(true, true, false, false), 22, true),
        2
    );
    assert_eq!(
        liw.clean_discrete_code(FourWayInput::new(true, false, false, false), 24, true),
        8
    );
}

#[test]
fn socd_analog_quantization_and_facing_mirror() {
    let mut cleaner = SocdCleaner::new(SocdMode::Neutral);
    assert_eq!(cleaner.clean_analog_code(Vec2::new(0.1, 0.1), 1, true), 5);
    assert_eq!(
        cleaner.clean_analog_code(Vec2::new(f32::NAN, 1.0), 2, true),
        5
    );
    assert_eq!(cleaner.clean_analog_code(Vec2::new(0.0, -0.9), 3, true), 2);
    assert_eq!(cleaner.clean_analog_code(Vec2::new(0.8, -0.8), 4, true), 3);
    assert_eq!(cleaner.clean_analog_code(Vec2::new(0.9, 0.0), 5, true), 6);

    assert_eq!(
        cleaner.clean_analog_code(Vec2::new(-0.8, -0.8), 6, false),
        3
    );
    assert_eq!(cleaner.clean_analog_code(Vec2::new(-0.9, 0.0), 7, false), 6);
    assert_eq!(cleaner.clean_analog_code(Vec2::new(0.9, 0.0), 8, false), 4);
}

#[test]
fn facing_right_236_and_facing_left_214_match_same_forward_motion() {
    let punch = ActionId::from_name("punch");
    let hadouken = MotionId::from_name("hadouken");

    let mut recognizer = MotionInputRecognizer::new(SocdMode::Neutral);
    recognizer.register_motion(MotionDefinition::quarter_circle_forward(
        hadouken, punch, 10, 18,
    ));

    assert!(
        recognizer
            .feed_discrete(10, FourWayInput::new(false, true, false, false), true, &[])
            .is_none()
    );
    assert!(
        recognizer
            .feed_discrete(12, FourWayInput::new(false, true, false, true), true, &[])
            .is_none()
    );
    let right_match = recognizer.feed_discrete(
        14,
        FourWayInput::new(false, false, false, true),
        true,
        &[MotionActionEvent::pressed(punch)],
    );
    let right_match = right_match.expect("facing right 2-3-6+punch should match");
    assert_eq!(right_match.motion_id, hadouken);
    assert_eq!(right_match.trigger_action, punch);
    assert!(!right_match.triggered_by_release);

    recognizer.reset_for_pie();
    assert!(recognizer.is_pristine());

    assert!(
        recognizer
            .feed_discrete(10, FourWayInput::new(false, true, false, false), false, &[])
            .is_none()
    );
    assert!(
        recognizer
            .feed_discrete(12, FourWayInput::new(false, true, true, false), false, &[])
            .is_none()
    );
    let left_match = recognizer.feed_discrete(
        14,
        FourWayInput::new(false, false, true, false),
        false,
        &[MotionActionEvent::pressed(punch)],
    );
    let left_match = left_match.expect("facing left 2-1-4+punch should match same 236 motion");
    assert_eq!(left_match.motion_id, hadouken);
    assert_eq!(left_match.trigger_action, punch);
    assert!(!left_match.triggered_by_release);
}

#[test]
fn timeout_window_prevents_stale_motion_trigger() {
    let punch = ActionId::from_name("punch");
    let qcf = MotionId::from_name("qcf");

    let mut recognizer = MotionInputRecognizer::new(SocdMode::Neutral);
    recognizer.register_motion(MotionDefinition::quarter_circle_forward(qcf, punch, 10, 10));

    let _ = recognizer.feed_discrete(0, FourWayInput::new(false, true, false, false), true, &[]);
    let _ = recognizer.feed_discrete(1, FourWayInput::neutral(), true, &[]);
    let _ = recognizer.feed_discrete(8, FourWayInput::new(false, true, false, true), true, &[]);
    let result = recognizer.feed_discrete(
        11,
        FourWayInput::new(false, false, false, true),
        true,
        &[MotionActionEvent::pressed(punch)],
    );
    assert!(result.is_none());
}

#[test]
fn dragon_punch_623_wins_priority_over_qcf_236() {
    let punch = ActionId::from_name("punch");
    let qcf = MotionId::from_name("hadouken");
    let dp = MotionId::from_name("shoryuken");

    let mut recognizer = MotionInputRecognizer::new(SocdMode::Neutral);
    recognizer.register_motion(MotionDefinition::quarter_circle_forward(qcf, punch, 10, 20));
    recognizer.register_motion(MotionDefinition::dragon_punch(dp, punch, 30, 20));

    let _ = recognizer.feed_discrete(10, FourWayInput::new(false, false, false, true), true, &[]);
    let _ = recognizer.feed_discrete(12, FourWayInput::new(false, true, false, false), true, &[]);
    let _ = recognizer.feed_discrete(14, FourWayInput::new(false, true, false, true), true, &[]);

    let all = recognizer.feed_discrete_all(
        16,
        FourWayInput::new(false, false, false, true),
        true,
        &[MotionActionEvent::pressed(punch)],
    );
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].motion_id, dp);
    assert_eq!(all[0].priority, 30);
    assert_eq!(all[1].motion_id, qcf);
    assert_eq!(all[1].priority, 10);
}

#[test]
fn half_circle_41236_and_charge_4_6_and_negative_edge_trigger() {
    let kick = ActionId::from_name("kick");
    let punch = ActionId::from_name("punch");
    let hcf = MotionId::from_name("half_circle_forward");
    let sonic_boom = MotionId::from_name("sonic_boom");
    let qcb_neg = MotionId::from_name("qcb_negative_edge");

    let mut recognizer = MotionInputRecognizer::new(SocdMode::Neutral);
    recognizer.register_motion(MotionDefinition::half_circle_forward(hcf, kick, 25, 24));
    recognizer.register_motion(MotionDefinition::charge_back_forward(
        sonic_boom, punch, 20, 30, 12,
    ));
    recognizer.register_motion(
        MotionDefinition::quarter_circle_back(qcb_neg, punch, 15, 16)
            .with_trigger_kind(MotionTriggerKind::PressOrRelease),
    );

    let _ = recognizer.feed_discrete(1, FourWayInput::new(false, false, true, false), true, &[]);
    let _ = recognizer.feed_discrete(3, FourWayInput::new(false, true, true, false), true, &[]);
    let _ = recognizer.feed_discrete(5, FourWayInput::new(false, true, false, false), true, &[]);
    let _ = recognizer.feed_discrete(7, FourWayInput::new(false, true, false, true), true, &[]);
    let hcf_hit = recognizer
        .feed_discrete(
            9,
            FourWayInput::new(false, false, false, true),
            true,
            &[MotionActionEvent::pressed(kick)],
        )
        .expect("4-1-2-3-6+kick should trigger");
    assert_eq!(hcf_hit.motion_id, hcf);

    recognizer.reset_for_pie();
    for tick in 0..29 {
        let _ = recognizer.feed_discrete(
            tick,
            FourWayInput::new(false, false, true, false),
            true,
            &[],
        );
    }
    assert!(
        recognizer
            .feed_discrete(
                29,
                FourWayInput::new(false, false, false, true),
                true,
                &[MotionActionEvent::pressed(punch)],
            )
            .is_none()
    );

    recognizer.reset_for_pie();
    for tick in 0..30 {
        let _ = recognizer.feed_discrete(
            tick,
            FourWayInput::new(false, false, true, false),
            true,
            &[],
        );
    }
    let charge_hit = recognizer
        .feed_discrete(
            30,
            FourWayInput::new(false, false, false, true),
            true,
            &[MotionActionEvent::pressed(punch)],
        )
        .expect("30-tick [4]6+punch charge should trigger");
    assert_eq!(charge_hit.motion_id, sonic_boom);
    assert_eq!(charge_hit.start_tick, 0);
    assert_eq!(charge_hit.triggered_tick, 30);

    recognizer.reset_for_pie();
    let _ = recognizer.feed_discrete(50, FourWayInput::new(false, true, false, false), true, &[]);
    let _ = recognizer.feed_discrete(52, FourWayInput::new(false, true, true, false), true, &[]);
    let neg_hit = recognizer
        .feed_discrete(
            54,
            FourWayInput::new(false, false, true, false),
            true,
            &[MotionActionEvent::released(punch)],
        )
        .expect("2-1-4 + negative edge release should trigger");
    assert_eq!(neg_hit.motion_id, qcb_neg);
    assert!(neg_hit.triggered_by_release);
}

#[test]
fn dual_run_determinism_and_pie_reset_hash_match() {
    fn run_script() -> (u64, [u8; 32], Vec<Option<MotionId>>) {
        let punch = ActionId::from_name("punch");
        let kick = ActionId::from_name("kick");
        let qcf = MotionId::from_name("qcf");
        let dp = MotionId::from_name("dp");
        let custom = MotionId::from_name("custom_strict");

        let mut rec = MotionInputRecognizer::new(SocdMode::LastInputWins);
        rec.register_motion(MotionDefinition::quarter_circle_forward(qcf, punch, 10, 16));
        rec.register_motion(MotionDefinition::dragon_punch(dp, punch, 20, 16));
        rec.register_motion(
            MotionDefinition::new(
                custom,
                vec![
                    MotionStep::Direction(NumpadDirection::Down),
                    MotionStep::Direction(NumpadDirection::Up),
                ],
                kick,
                15,
                12,
            )
            .with_allow_intermediate_directions(false)
            .with_trigger_kind(MotionTriggerKind::ReleaseOnly),
        );

        let initial_hash = rec.state_hash_u64();
        let initial_b3 = rec.state_hash_blake3();

        let results = vec![
            rec.feed_discrete(1, FourWayInput::new(false, false, false, true), true, &[])
                .map(|m| m.motion_id),
            rec.feed_discrete(3, FourWayInput::new(false, true, false, false), true, &[])
                .map(|m| m.motion_id),
            rec.feed_discrete(5, FourWayInput::new(false, true, false, true), true, &[])
                .map(|m| m.motion_id),
            rec.feed_discrete(
                7,
                FourWayInput::new(false, false, false, true),
                true,
                &[MotionActionEvent::pressed(punch)],
            )
            .map(|m| m.motion_id),
            rec.feed_analog(10, Vec2::new(0.0, -0.9), true, &[])
                .map(|m| m.motion_id),
            rec.feed_analog(
                12,
                Vec2::new(0.0, 0.9),
                true,
                &[MotionActionEvent::released(kick)],
            )
            .map(|m| m.motion_id),
        ];

        let end_hash = rec.state_hash_u64();
        let end_b3 = rec.state_hash_blake3();

        rec.reset_for_pie();
        assert!(rec.is_pristine());
        assert_eq!(rec.state_hash_u64(), initial_hash);
        assert_eq!(rec.state_hash_blake3(), initial_b3);

        (end_hash, end_b3, results)
    }

    let (hash_a, b3_a, res_a) = run_script();
    let (hash_b, b3_b, res_b) = run_script();

    assert_eq!(hash_a, hash_b);
    assert_eq!(b3_a, b3_b);
    assert_eq!(res_a, res_b);
    assert_eq!(res_a[3], Some(MotionId::from_name("dp")));
    assert_eq!(res_a[5], Some(MotionId::from_name("custom_strict")));
}
