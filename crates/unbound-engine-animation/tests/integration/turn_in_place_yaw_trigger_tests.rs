use unbound_engine_animation::{
    CharacterRigId, HALF_TURN_MDEG, TurnAction, TurnInPlaceConfig, TurnInPlaceError,
    TurnInPlaceYawTrigger,
};
use unbound_engine_core::PieParticipant;

fn test_config() -> TurnInPlaceConfig {
    TurnInPlaceConfig {
        trigger_90_mdeg: 65_000,
        trigger_180_mdeg: 135_000,
        settle_epsilon_mdeg: 1_500,
        max_turn_rate_mdeg_per_sec: 180_000,
        retrigger_cooldown_ms: 100,
        max_rigs: 4,
    }
}

#[test]
fn turn_in_place_90_and_180_hysteresis_cooldown_and_convergence() {
    let mut trigger = TurnInPlaceYawTrigger::new(test_config()).expect("valid config");
    let rig = CharacterRigId(101);
    trigger.sync_moving_yaw(rig, 0).expect("sync moving");

    // Below 90-degree trigger threshold: stays Idle and reports aim yaw error.
    let idle = trigger
        .step_idle(rig, 64_999, 16)
        .expect("step below threshold");
    assert_eq!(idle.action, TurnAction::Idle);
    assert!(!idle.just_triggered);
    assert!(!idle.just_settled);
    assert_eq!(idle.root_yaw_mdeg, 0);
    assert_eq!(idle.remaining_yaw_error_mdeg, 64_999);

    // Reaching 90-degree threshold triggers TurnRight90.
    let trig = trigger
        .step_idle(rig, 90_000, 100)
        .expect("trigger right 90");
    assert_eq!(trig.action, TurnAction::TurnRight90);
    assert!(trig.just_triggered);
    assert!(!trig.just_settled);
    assert_eq!(trig.root_yaw_mdeg, 18_000);
    assert_eq!(trig.remaining_yaw_error_mdeg, 72_000);

    // Continue stepping until settled (4 more steps of 100ms = 72_000 mdeg).
    let mut settled_output = None;
    for _ in 0..4 {
        let out = trigger.step_idle(rig, 90_000, 100).expect("step turning");
        if out.just_settled {
            settled_output = Some(out);
            break;
        }
        assert_eq!(out.action, TurnAction::TurnRight90);
        assert!(!out.just_triggered);
    }
    let settled = settled_output.expect("turn should settle");
    assert_eq!(settled.action, TurnAction::Idle);
    assert_eq!(settled.root_yaw_mdeg, 90_000);
    assert_eq!(settled.remaining_yaw_error_mdeg, 0);
    assert!(settled.just_settled);

    // Immediately requesting a 180-degree turn during cooldown is suppressed.
    let suppressed = trigger
        .step_idle(rig, -90_000, 50)
        .expect("cooldown active");
    assert_eq!(suppressed.action, TurnAction::Idle);
    assert!(!suppressed.just_triggered);
    assert_eq!(suppressed.root_yaw_mdeg, 90_000);
    assert_eq!(suppressed.remaining_yaw_error_mdeg, HALF_TURN_MDEG);

    // Once cooldown reaches zero (another 50ms), exact 180° tie picks TurnRight180.
    let trig_180 = trigger
        .step_idle(rig, -90_000, 50)
        .expect("cooldown elapsed");
    assert_eq!(trig_180.action, TurnAction::TurnRight180);
    assert!(trig_180.just_triggered);
    assert_eq!(trig_180.root_yaw_mdeg, 99_000);
    assert_eq!(trig_180.remaining_yaw_error_mdeg, 171_000);
}

#[test]
fn turn_in_place_left_turns_cross_wrap_seam_without_overshoot() {
    let mut trigger = TurnInPlaceYawTrigger::new(test_config()).expect("valid config");
    let rig = CharacterRigId(202);
    trigger.sync_moving_yaw(rig, -150_000).expect("sync moving");

    // Target +130_000 is -80_000 mdeg away across the ±180° seam => TurnLeft90.
    let trig = trigger
        .step_idle(rig, 130_000, 100)
        .expect("trigger left 90");
    assert_eq!(trig.action, TurnAction::TurnLeft90);
    assert!(trig.just_triggered);
    assert_eq!(trig.root_yaw_mdeg, -168_000);
    assert_eq!(trig.remaining_yaw_error_mdeg, -62_000);

    // Next step crosses -180_000 -> wraps into (+174_000).
    let wrap = trigger.step_idle(rig, 130_000, 100).expect("cross seam");
    assert_eq!(wrap.action, TurnAction::TurnLeft90);
    assert_eq!(wrap.root_yaw_mdeg, 174_000);
    assert_eq!(wrap.remaining_yaw_error_mdeg, -44_000);

    // Step until settled and ensure exact alignment without overshoot.
    let mut final_out = wrap;
    for _ in 0..10 {
        final_out = trigger.step_idle(rig, 130_000, 100).expect("step");
        if final_out.just_settled {
            break;
        }
    }
    assert!(final_out.just_settled);
    assert_eq!(final_out.action, TurnAction::Idle);
    assert_eq!(final_out.root_yaw_mdeg, 130_000);
    assert_eq!(final_out.remaining_yaw_error_mdeg, 0);

    // Trigger TurnLeft180 (-150° delta from +130_000 -> -20_000).
    let _cool = trigger
        .step_idle(rig, -20_000, 100)
        .expect("cooldown expire");
    assert_eq!(_cool.action, TurnAction::TurnLeft180);
    assert!(_cool.just_triggered);
}

#[test]
fn turn_in_place_capacity_enforcement_and_moving_reset() {
    let cfg = TurnInPlaceConfig {
        max_rigs: 2,
        ..test_config()
    };
    let mut trigger = TurnInPlaceYawTrigger::new(cfg).expect("valid config");
    trigger
        .sync_moving_yaw(CharacterRigId(1), 0)
        .expect("rig 1");
    trigger
        .step_idle(CharacterRigId(2), 10_000, 16)
        .expect("rig 2");

    assert_eq!(
        trigger.sync_moving_yaw(CharacterRigId(3), 0),
        Err(TurnInPlaceError::CapacityExceeded)
    );
    assert_eq!(
        trigger.step_idle(CharacterRigId(3), 0, 16),
        Err(TurnInPlaceError::CapacityExceeded)
    );

    // Updating existing rig still succeeds at capacity.
    trigger
        .sync_moving_yaw(CharacterRigId(1), 45_000)
        .expect("existing rig update");
    assert_eq!(trigger.rig_count(), 2);
}

#[test]
fn turn_in_place_dual_run_determinism_and_pie_rollback() {
    let run_scenario = || {
        let mut trigger = TurnInPlaceYawTrigger::new(test_config()).expect("valid config");
        let r1 = CharacterRigId(10);
        let r2 = CharacterRigId(20);
        trigger.sync_moving_yaw(r1, 0).expect("r1 sync");
        trigger.sync_moving_yaw(r2, -175_000).expect("r2 sync");

        let mut outputs = Vec::new();
        for tick in 0..12 {
            let aim1 = if tick < 6 { 180_000 } else { -45_000 };
            let aim2 = if tick < 4 { 40_000 } else { 10_000 };
            outputs.push(trigger.step_idle(r1, aim1, 50).expect("r1 step"));
            outputs.push(trigger.step_idle(r2, aim2, 50).expect("r2 step"));
            if tick == 5 {
                trigger.sync_moving_yaw(r2, 25_000).expect("r2 move");
            }
        }
        (outputs, trigger.state_hash())
    };

    let (out_a, hash_a) = run_scenario();
    let (out_b, hash_b) = run_scenario();
    assert_eq!(out_a, out_b);
    assert_eq!(hash_a, hash_b);

    // PIE capture -> mutate -> reset -> restore roundtrip.
    let cfg = test_config();
    let mut participant = TurnInPlaceYawTrigger::new(cfg.clone()).expect("valid config");
    let empty_hash = TurnInPlaceYawTrigger::new(cfg).expect("empty").state_hash();

    let rig = CharacterRigId(77);
    participant.sync_moving_yaw(rig, 20_000).expect("sync");
    let pre_pie_hash = PieParticipant::state_hash(&participant);
    assert_ne!(pre_pie_hash, empty_hash);

    participant.capture_pie_snapshot();
    participant
        .step_idle(rig, -160_000, 100)
        .expect("turn during pie");
    assert_ne!(PieParticipant::state_hash(&participant), pre_pie_hash);

    participant.reset_pie_state();
    assert_eq!(participant.rig_count(), 0);
    assert_eq!(PieParticipant::state_hash(&participant), empty_hash);

    participant.restore_pie_snapshot();
    assert_eq!(participant.participant_name(), "turn_in_place_yaw_trigger");
    assert_eq!(PieParticipant::state_hash(&participant), pre_pie_hash);
    assert_eq!(participant.rig_count(), 1);
}
