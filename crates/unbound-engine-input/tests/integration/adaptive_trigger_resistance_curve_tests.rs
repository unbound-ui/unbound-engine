use unbound_engine_core::pie::PieParticipant;
use unbound_engine_input::{
    ADAPTIVE_TRIGGER_RESISTANCE_CURVE_HASH_DOMAIN, AdaptiveTriggerError,
    AdaptiveTriggerResistanceCurve, ResistanceControlPoint, TRIGGER_BPS_SCALE, TriggerChannelKey,
    TriggerFeedbackCommand, TriggerProfile, TriggerSide,
};

fn heavy_rifle_profile() -> TriggerProfile {
    TriggerProfile {
        points: vec![
            ResistanceControlPoint {
                travel_bps: 0,
                force_bps: 500,
            },
            ResistanceControlPoint {
                travel_bps: 4_000,
                force_bps: 2_500,
            },
            ResistanceControlPoint {
                travel_bps: 7_000,
                force_bps: 8_500,
            },
            ResistanceControlPoint {
                travel_bps: 10_000,
                force_bps: 2_500,
            },
        ],
        break_wall_travel_bps: 7_200,
        reset_travel_bps: 3_500,
        break_pulse_force_bps: 3_000,
        break_pulse_ticks: 3,
    }
}

fn bow_tension_profile() -> TriggerProfile {
    TriggerProfile {
        points: vec![
            ResistanceControlPoint {
                travel_bps: 0,
                force_bps: 0,
            },
            ResistanceControlPoint {
                travel_bps: 10_000,
                force_bps: 10_000,
            },
        ],
        break_wall_travel_bps: 9_000,
        reset_travel_bps: 2_000,
        break_pulse_force_bps: 2_500,
        break_pulse_ticks: 1,
    }
}

#[test]
fn adaptive_trigger_resistance_curve_multi_player_isolation_and_capacity() {
    assert_eq!(
        ADAPTIVE_TRIGGER_RESISTANCE_CURVE_HASH_DOMAIN,
        b"unbound.input.adaptive_trigger_resistance_curve.v1"
    );
    assert_eq!(TRIGGER_BPS_SCALE, 10_000);

    let mut curve = AdaptiveTriggerResistanceCurve::new(2).unwrap_or_else(|_| unreachable!());
    let p0_right = TriggerChannelKey {
        player_id: 0,
        side: TriggerSide::Right,
    };
    let p1_left = TriggerChannelKey {
        player_id: 1,
        side: TriggerSide::Left,
    };
    let p2_right = TriggerChannelKey {
        player_id: 2,
        side: TriggerSide::Right,
    };

    assert_eq!(
        curve.sample(p0_right, 0),
        Err(AdaptiveTriggerError::ChannelNotConfigured(p0_right))
    );

    assert!(curve.set_profile(p0_right, heavy_rifle_profile()).is_ok());
    assert!(curve.set_profile(p1_left, bow_tension_profile()).is_ok());
    assert_eq!(
        curve.set_profile(p2_right, bow_tension_profile()),
        Err(AdaptiveTriggerError::CapacityExceeded)
    );

    // 更新已有通道不触发容量超限
    assert!(curve.set_profile(p1_left, heavy_rifle_profile()).is_ok());

    // 玩家 0 击破击发墙，不影响玩家 1
    let p0_break = curve
        .sample(p0_right, 7_500)
        .unwrap_or_else(|_| unreachable!());
    assert!(p0_break.wall_broken);
    assert!(p0_break.just_broke_wall);
    assert_eq!(p0_break.pulse_force_bps, 3_000);

    let p1_idle = curve
        .sample(p1_left, 2_000)
        .unwrap_or_else(|_| unreachable!());
    assert!(!p1_idle.wall_broken);
    assert!(!p1_idle.just_broke_wall);
    assert_eq!(p1_idle.base_force_bps, 1_500);
    assert_eq!(p1_idle.pulse_force_bps, 0);
    assert_eq!(p1_idle.total_force_bps, 1_500);
}

#[test]
fn adaptive_trigger_resistance_curve_deterministic_replay_and_key_order_invariance() {
    let ch_a = TriggerChannelKey {
        player_id: 0,
        side: TriggerSide::Left,
    };
    let ch_b = TriggerChannelKey {
        player_id: 0,
        side: TriggerSide::Right,
    };
    let ch_c = TriggerChannelKey {
        player_id: 3,
        side: TriggerSide::Left,
    };

    let mut run_a = AdaptiveTriggerResistanceCurve::new(4).unwrap_or_else(|_| unreachable!());
    let mut run_b = AdaptiveTriggerResistanceCurve::new(4).unwrap_or_else(|_| unreachable!());

    // 刻意按不同插入顺序注册通道，验证 BTreeMap 键序使状态哈希完全一致
    assert!(run_a.set_profile(ch_a, heavy_rifle_profile()).is_ok());
    assert!(run_a.set_profile(ch_b, bow_tension_profile()).is_ok());
    assert!(run_a.set_profile(ch_c, heavy_rifle_profile()).is_ok());

    assert!(run_b.set_profile(ch_c, heavy_rifle_profile()).is_ok());
    assert!(run_b.set_profile(ch_a, heavy_rifle_profile()).is_ok());
    assert!(run_b.set_profile(ch_b, bow_tension_profile()).is_ok());

    assert_eq!(run_a.state_hash(), run_b.state_hash());

    let script: &[(TriggerChannelKey, u16)] = &[
        (ch_a, 0),
        (ch_a, 2_000),
        (ch_a, 5_500),
        (ch_a, 7_200),
        (ch_a, 6_000),
        (ch_a, 7_500),
        (ch_a, 3_500),
        (ch_a, 8_000),
        (ch_b, 9_500),
        (ch_b, 12_000),
        (ch_c, 10_000),
        (ch_c, 1_000),
    ];

    let mut cmds_a: Vec<TriggerFeedbackCommand> = Vec::new();
    let mut cmds_b: Vec<TriggerFeedbackCommand> = Vec::new();
    for &(ch, travel) in script {
        cmds_a.push(run_a.sample(ch, travel).unwrap_or_else(|_| unreachable!()));
        cmds_b.push(run_b.sample(ch, travel).unwrap_or_else(|_| unreachable!()));
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }
    assert_eq!(cmds_a, cmds_b);
}

#[test]
fn adaptive_trigger_resistance_curve_pie_roundtrip_and_zero_pulse_ticks() {
    let mut curve = AdaptiveTriggerResistanceCurve::new(2).unwrap_or_else(|_| unreachable!());
    let ch = TriggerChannelKey {
        player_id: 7,
        side: TriggerSide::Right,
    };
    let mut profile = bow_tension_profile();
    profile.break_pulse_ticks = 0;
    assert!(curve.set_profile(ch, profile).is_ok());

    let pre_pie_hash = curve.state_hash();
    {
        let participant: &mut dyn PieParticipant = &mut curve;
        assert_eq!(
            participant.participant_name(),
            "adaptive_trigger_resistance_curve"
        );
        participant.capture_pie_snapshot();
    }

    // break_pulse_ticks == 0 时仍标记击破，但不产生瞬态脉冲
    let cmd = curve.sample(ch, 9_500).unwrap_or_else(|_| unreachable!());
    assert!(cmd.wall_broken);
    assert!(cmd.just_broke_wall);
    assert_eq!(cmd.base_force_bps, 9_500);
    assert_eq!(cmd.pulse_force_bps, 0);
    assert_eq!(cmd.total_force_bps, 9_500);
    assert_ne!(curve.state_hash(), pre_pie_hash);

    {
        let participant: &mut dyn PieParticipant = &mut curve;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
        assert_eq!(participant.state_hash(), pre_pie_hash);
    }

    // PIE 复位后可再次干净触发击发墙
    let after_pie = curve.sample(ch, 9_500).unwrap_or_else(|_| unreachable!());
    assert!(after_pie.wall_broken);
    assert!(after_pie.just_broke_wall);
}
