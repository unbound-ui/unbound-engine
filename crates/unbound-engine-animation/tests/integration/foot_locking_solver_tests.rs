use std::collections::BTreeMap;

use glam::Vec3;
use unbound_engine_animation::{
    FOOT_LOCKING_SNAPSHOT_VERSION, FootId, FootLockBlendCurve, FootLockConfig, FootLockError,
    FootLockPhase, FootLockSample, FootLockingSolver,
};
use unbound_engine_core::PieParticipant;

#[test]
fn foot_locking_hysteresis_prevents_threshold_chatter() {
    let cfg = FootLockConfig {
        lock_height_threshold: 0.03,
        unlock_height_threshold: 0.08,
        hysteresis_time_sec: 0.05,
        blend_in_rate: 20.0,
        blend_out_rate: 20.0,
        blend_curve: FootLockBlendCurve::Smoothstep,
        ..FootLockConfig::default()
    };
    let mut solver = FootLockingSolver::new(cfg).expect("solver");
    let foot = FootId::new(10);
    solver.register_foot(foot).expect("reg");

    let dt = 0.02_f32;
    let mut samples = BTreeMap::new();

    // Alternate grounded/ungrounded faster than hysteresis_time_sec (0.02 < 0.05).
    for tick in 0..12 {
        let grounded = tick % 2 == 0;
        let y = if grounded { 0.02 } else { 0.10 };
        samples.insert(
            foot,
            FootLockSample::new(grounded, Vec3::new(0.0, y, 0.0), Vec3::ZERO, 0.0),
        );
        let report = solver.step(dt, &samples).expect("chatter step");
        assert_eq!(report.outputs[&foot].phase, FootLockPhase::Unlocked);
        assert_eq!(report.outputs[&foot].weight, 0.0);
    }

    // Now hold grounded past hysteresis_time_sec to enter Locking/Locked.
    samples.insert(
        foot,
        FootLockSample::new(true, Vec3::new(0.2, 0.01, 0.3), Vec3::ZERO, 0.0),
    );
    for _ in 0..6 {
        solver.step(dt, &samples).expect("lock step");
    }
    assert_eq!(
        solver.foot_state(foot).expect("state").phase,
        FootLockPhase::Locked
    );

    // Oscillate inside the deadband (between 0.03 and 0.08): must stay Locked!
    for tick in 0..10 {
        let y = if tick % 2 == 0 { 0.04 } else { 0.07 };
        samples.insert(
            foot,
            FootLockSample::new(true, Vec3::new(0.2, y, 0.3), Vec3::ZERO, 0.0),
        );
        let report = solver.step(dt, &samples).expect("deadband step");
        assert_eq!(report.outputs[&foot].phase, FootLockPhase::Locked);
        assert_eq!(
            report.outputs[&foot].target_position,
            Vec3::new(0.2, 0.01, 0.3)
        );
    }
}

#[test]
fn foot_locking_force_unlocks_when_exceeding_max_lock_distance() {
    let cfg = FootLockConfig {
        max_lock_distance: 0.30,
        hysteresis_time_sec: 0.0,
        blend_in_rate: 100.0,
        blend_out_rate: 10.0,
        blend_curve: FootLockBlendCurve::Linear,
        ..FootLockConfig::default()
    };
    let mut solver = FootLockingSolver::new(cfg).expect("solver");
    let foot = FootId::new(1);
    solver.register_foot(foot).expect("reg");

    let dt = 0.02_f32;
    let anchor = Vec3::new(0.0, 0.0, 0.0);
    let mut samples = BTreeMap::new();
    samples.insert(foot, FootLockSample::new(true, anchor, Vec3::ZERO, 0.0));
    let locked_report = solver.step(dt, &samples).expect("lock");
    assert_eq!(locked_report.outputs[&foot].phase, FootLockPhase::Locked);
    assert_eq!(solver.force_unlock_count(), 0);

    // Pull foot far away while still grounded -> triggers immediate force unlock.
    let far_pos = Vec3::new(0.75, 0.0, 0.0);
    samples.insert(foot, FootLockSample::new(true, far_pos, Vec3::ZERO, 0.0));
    let force_report = solver.step(dt, &samples).expect("force unlock");
    assert_eq!(force_report.force_unlocks_this_step, 1);
    assert_eq!(solver.force_unlock_count(), 1);
    assert_eq!(force_report.outputs[&foot].phase, FootLockPhase::Unlocking);
    assert!(force_report.outputs[&foot].force_unlocked);

    // Continue blending out (4 more ticks at 0.2/tick: 0.8 -> 0.0) until completely unlocked.
    for _ in 0..4 {
        solver.step(dt, &samples).expect("blend out");
    }
    assert_eq!(
        solver.foot_state(foot).expect("state").phase,
        FootLockPhase::Unlocked
    );
    assert_eq!(
        solver.foot_state(foot).expect("state").effective_weight,
        0.0
    );
}

fn run_dual_foot_walk_scenario(reverse_registration: bool) -> (Vec<[u8; 32]>, [u8; 32], u64) {
    let mut solver = FootLockingSolver::new(FootLockConfig::default()).expect("solver");
    let left = FootId::new(10);
    let right = FootId::new(20);
    if reverse_registration {
        solver.register_foot(right).expect("reg right");
        solver.register_foot(left).expect("reg left");
    } else {
        solver.register_foot(left).expect("reg left");
        solver.register_foot(right).expect("reg right");
    }

    let dt = 1.0_f32 / 60.0_f32;
    let mut hashes = Vec::with_capacity(240);

    for tick in 0..240u32 {
        let t = tick as f32 * dt;
        let phase = (t * 2.0) % 1.0;

        let left_grounded = phase < 0.5;
        let right_grounded = !left_grounded;

        let left_y = if left_grounded { 0.01 } else { 0.18 };
        let right_y = if right_grounded { 0.01 } else { 0.18 };

        let left_pos = Vec3::new(-0.15, left_y, t * 0.4);
        let right_pos = Vec3::new(0.15, right_y, t * 0.4);

        let left_vel = if left_grounded {
            Vec3::new(0.0, 0.0, 0.2)
        } else {
            Vec3::new(0.0, 0.0, 1.8)
        };
        let right_vel = if right_grounded {
            Vec3::new(0.0, 0.0, 0.2)
        } else {
            Vec3::new(0.0, 0.0, 1.8)
        };

        let mut samples = BTreeMap::new();
        samples.insert(
            left,
            FootLockSample::new(left_grounded, left_pos, left_vel, 0.0),
        );
        samples.insert(
            right,
            FootLockSample::new(right_grounded, right_pos, right_vel, 0.0),
        );

        let report = solver.step(dt, &samples).expect("walk step");
        hashes.push(report.state_hash);
    }

    (hashes, solver.state_hash(), solver.force_unlock_count())
}

#[test]
fn foot_locking_dual_run_and_reversed_registration_are_bit_identical() {
    let (hashes_a, final_a, force_a) = run_dual_foot_walk_scenario(false);
    let (hashes_b, final_b, force_b) = run_dual_foot_walk_scenario(false);
    let (hashes_rev, final_rev, force_rev) = run_dual_foot_walk_scenario(true);

    assert_eq!(force_a, force_b);
    assert_eq!(force_a, force_rev);
    assert_eq!(final_a, final_b);
    assert_eq!(final_a, final_rev);
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(hashes_a, hashes_rev);
}

#[test]
fn foot_locking_failed_step_is_atomic_on_nan_zero_dt_and_unknown_foot() {
    let mut solver = FootLockingSolver::new(FootLockConfig::default()).expect("solver");
    let left = FootId::new(1);
    solver.register_foot(left).expect("reg");

    let mut valid = BTreeMap::new();
    valid.insert(
        left,
        FootLockSample::new(true, Vec3::new(0.1, 0.0, 0.2), Vec3::ZERO, 0.0),
    );
    for _ in 0..5 {
        solver.step(1.0 / 60.0, &valid).expect("warmup");
    }
    let hash_before = solver.state_hash();

    assert_eq!(
        solver.step(0.0, &valid),
        Err(FootLockError::InvalidTimestep)
    );
    assert_eq!(solver.state_hash(), hash_before);

    let mut nan_vel = BTreeMap::new();
    nan_vel.insert(
        left,
        FootLockSample::new(true, Vec3::ZERO, Vec3::new(0.0, f32::INFINITY, 0.0), 0.0),
    );
    assert_eq!(
        solver.step(1.0 / 60.0, &nan_vel),
        Err(FootLockError::NonFiniteValue {
            field: "foot_velocity",
        })
    );
    assert_eq!(solver.state_hash(), hash_before);

    let mut unknown = valid.clone();
    unknown.insert(
        FootId::new(77),
        FootLockSample::new(true, Vec3::ZERO, Vec3::ZERO, 0.0),
    );
    assert_eq!(
        solver.step(1.0 / 60.0, &unknown),
        Err(FootLockError::UnknownFootId {
            foot_id: FootId::new(77),
        })
    );
    assert_eq!(solver.state_hash(), hash_before);
}

#[test]
fn foot_locking_pie_participant_zero_residue_across_multiple_cycles() {
    let mut solver = FootLockingSolver::new(FootLockConfig::default()).expect("solver");
    let left = FootId::new(1);
    let right = FootId::new(2);
    solver.register_foot(left).expect("reg left");
    solver.register_foot(right).expect("reg right");

    assert_eq!(solver.participant_name(), "foot_locking_solver");
    let initial_hash = PieParticipant::state_hash(&solver);

    for cycle in 0..2u32 {
        solver.capture_pie_snapshot();
        for tick in 0..45u32 {
            let mut samples = BTreeMap::new();
            samples.insert(
                left,
                FootLockSample::new(
                    true,
                    Vec3::new(0.0, 0.0, tick as f32 * 0.005),
                    Vec3::ZERO,
                    0.0,
                ),
            );
            samples.insert(
                right,
                FootLockSample::new(
                    true,
                    Vec3::new(0.3, 0.0, 0.1 + tick as f32 * 0.005),
                    Vec3::ZERO,
                    0.0,
                ),
            );
            solver.step(1.0 / 60.0, &samples).expect("pie step");
        }
        assert_ne!(
            PieParticipant::state_hash(&solver),
            initial_hash,
            "cycle {cycle}: PIE must mutate state hash"
        );

        let mid_snap = solver.capture_snapshot();
        assert_eq!(mid_snap.version(), FOOT_LOCKING_SNAPSHOT_VERSION);
        assert_eq!(mid_snap.state_hash(), solver.state_hash());

        solver.restore_pie_snapshot();
        assert_eq!(
            PieParticipant::state_hash(&solver),
            initial_hash,
            "cycle {cycle}: PIE restore must match initial hash bit-for-bit"
        );
        assert_eq!(solver.tick_count(), 0);
        assert_eq!(solver.force_unlock_count(), 0);
        for foot in [left, right] {
            let state = solver.foot_state(foot).expect("state");
            assert_eq!(state.phase, FootLockPhase::Unlocked);
            assert_eq!(state.anchor_position, Vec3::ZERO);
            assert_eq!(state.effective_weight, 0.0);
        }

        solver.restore_snapshot(&mid_snap).expect("restore mid");
        assert_eq!(solver.state_hash(), mid_snap.state_hash());
        solver.reset_pie_state();
        assert_eq!(PieParticipant::state_hash(&solver), initial_hash);
    }
}
