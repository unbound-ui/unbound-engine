use std::collections::BTreeMap;

use unbound_engine_animation::{
    HandPlacementTarget, HandReachClampReason, HandReachConfig, HandReachState, HandSide,
    IK_HAND_WEIGHT_BPS_SCALE, IkHandPlacementReachGovernor, MillimeterVec3,
};
use unbound_engine_core::PieParticipant;

#[test]
fn ik_hand_placement_dual_arm_envelope_clamp_and_deterministic_replay() {
    let run_scenario = || {
        let cfg = HandReachConfig {
            min_reach_mm: 180,
            max_reach_mm: 720,
            hyperextension_limit_mm: 660,
            max_elbow_abduction_mdeg: 120_000,
            weight_fade_in_bps_per_tick: 2_500,
            weight_fade_out_bps_per_tick: 2_500,
            lock_weight_threshold_bps: 10_000,
            overreach_release_ticks: 2,
        };
        let mut gov = IkHandPlacementReachGovernor::new(cfg).expect("valid config");
        let left_shoulder = MillimeterVec3::new(-220, 1400, 0);
        let right_shoulder = MillimeterVec3::new(220, 1400, 0);

        gov.set_hand_target(
            HandSide::Left,
            HandPlacementTarget::new(
                MillimeterVec3::new(-220, 1400, 500),
                130_000,
                IK_HAND_WEIGHT_BPS_SCALE,
            ),
        )
        .expect("left target");
        gov.set_hand_target(
            HandSide::Right,
            HandPlacementTarget::new(
                MillimeterVec3::new(220, 1400, 950),
                95_000,
                IK_HAND_WEIGHT_BPS_SCALE,
            ),
        )
        .expect("right target");

        let mut shoulders = BTreeMap::new();
        shoulders.insert(HandSide::Left, left_shoulder);
        shoulders.insert(HandSide::Right, right_shoulder);

        let r1 = gov.step_with_shoulders(&shoulders);
        assert_eq!(r1.hands[&HandSide::Left].state, HandReachState::Reaching);
        assert_eq!(
            r1.hands[&HandSide::Left].clamp_reason,
            HandReachClampReason::WithinReachShell
        );
        assert_eq!(
            r1.hands[&HandSide::Left].clamped_elbow_abduction_mdeg,
            120_000
        );
        assert!(r1.hands[&HandSide::Left].elbow_limit_clamped);
        assert_eq!(
            r1.hands[&HandSide::Right].clamp_reason,
            HandReachClampReason::ClampedOuterReach
        );
        assert!(r1.hands[&HandSide::Right].hyperextension_guarded);
        assert_eq!(r1.hands[&HandSide::Right].clamped_distance_mm, 660);

        let r2 = gov.step_with_shoulders(&shoulders);
        assert_eq!(r2.hands[&HandSide::Right].state, HandReachState::Idle);
        assert_eq!(r2.hands[&HandSide::Right].weight_bps, 0);
        assert_eq!(r2.hands[&HandSide::Left].weight_bps, 5_000);

        for _ in 0..2 {
            gov.step_with_shoulders(&shoulders);
        }
        assert_eq!(gov.hand_state(HandSide::Left), HandReachState::Locked);
        assert_eq!(
            gov.hand_weight_bps(HandSide::Left),
            IK_HAND_WEIGHT_BPS_SCALE
        );

        gov.set_hand_target(
            HandSide::Right,
            HandPlacementTarget::new(MillimeterVec3::new(220, 1400, 0), 45_000, 5_000),
        )
        .expect("inner clamp target");
        let r_inner = gov.step_with_shoulders(&shoulders);
        assert_eq!(
            r_inner.hands[&HandSide::Right].clamp_reason,
            HandReachClampReason::ClampedInnerShell
        );
        assert_eq!(r_inner.hands[&HandSide::Right].clamped_distance_mm, 180);

        gov.state_hash()
    };

    assert_eq!(run_scenario(), run_scenario());
}

#[test]
fn ik_hand_placement_pie_snapshot_reset_and_restore_zero_residue() {
    let cfg = HandReachConfig::default();
    let fresh_hash = IkHandPlacementReachGovernor::new(cfg)
        .expect("fresh governor")
        .state_hash();

    let mut gov = IkHandPlacementReachGovernor::new(cfg).expect("governor");
    let left_sh = MillimeterVec3::new(-200, 1400, 0);
    let right_sh = MillimeterVec3::new(200, 1400, 0);

    gov.set_hand_target(
        HandSide::Left,
        HandPlacementTarget::new(MillimeterVec3::new(-200, 1400, 480), 80_000, 10_000),
    )
    .expect("set left");
    gov.step(left_sh, right_sh);
    gov.step(left_sh, right_sh);
    let snapshot_hash = PieParticipant::state_hash(&gov);
    assert_ne!(snapshot_hash, fresh_hash);

    gov.capture_pie_snapshot();
    gov.set_hand_target(
        HandSide::Right,
        HandPlacementTarget::new(MillimeterVec3::new(200, 1400, 700), 100_000, 10_000),
    )
    .expect("set right");
    gov.step(left_sh, right_sh);
    assert_ne!(gov.state_hash(), snapshot_hash);

    gov.reset_pie_state();
    assert_eq!(gov.state_hash(), fresh_hash);
    assert_eq!(gov.hand_state(HandSide::Left), HandReachState::Idle);
    assert_eq!(gov.hand_state(HandSide::Right), HandReachState::Idle);

    gov.restore_pie_snapshot();
    assert_eq!(gov.participant_name(), "ik_hand_placement_reach_governor");
    assert_eq!(gov.state_hash(), snapshot_hash);
    assert_eq!(gov.hand_state(HandSide::Left), HandReachState::Reaching);
    assert_eq!(gov.hand_weight_bps(HandSide::Left), 5_000);
}
