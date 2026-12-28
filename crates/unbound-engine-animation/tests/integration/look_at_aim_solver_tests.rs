use std::collections::BTreeMap;

use unbound_engine_animation::{
    AimChainConfig, AimJointConfig, AimTargetRequest, LOOK_AT_AIM_HASH_DOMAIN, LookAtAimSolver,
    MAX_AIM_ENTITIES, MAX_AIM_JOINTS, WEIGHT_BPS_SCALE, angle_delta_mdeg, normalize_angle_mdeg,
};
use unbound_engine_core::PieParticipant;

fn make_spine_neck_head_chain() -> AimChainConfig {
    AimChainConfig::new(
        vec![
            AimJointConfig::new(10, 2_000, -25_000, 25_000, -15_000, 15_000, 60_000),
            AimJointConfig::new(11, 3_000, -35_000, 35_000, -20_000, 20_000, 90_000),
            AimJointConfig::new(12, 5_000, -45_000, 45_000, -30_000, 30_000, 120_000),
        ],
        60_000,
        75_000,
        200_000,
        250_000,
    )
}

#[test]
fn multi_joint_weight_normalization_and_speed_limiting() {
    let mut solver = LookAtAimSolver::new();
    let cfg = AimChainConfig::new(
        vec![
            AimJointConfig::new(1, 100, -90_000, 90_000, -90_000, 90_000, 100_000),
            AimJointConfig::new(2, 300, -90_000, 90_000, -90_000, 90_000, 100_000),
        ],
        90_000,
        100_000,
        0,
        0,
    );
    assert!(solver.register_entity(42, cfg));

    let req = AimTargetRequest::new(80_000, 40_000, true, 1);
    let out1 = solver.step_entity(42, req, 100_000).expect("step 1");
    assert!(out1.engaged);
    assert_eq!(out1.blend_weight_bps, WEIGHT_BPS_SCALE);
    assert_eq!(out1.joints.len(), 2);
    assert_eq!(out1.joints[0].applied_yaw_mdeg, 10_000);
    assert_eq!(out1.joints[0].applied_pitch_mdeg, 10_000);
    assert_eq!(out1.joints[1].applied_yaw_mdeg, 10_000);
    assert_eq!(out1.joints[1].applied_pitch_mdeg, 10_000);

    for _ in 0..10 {
        solver.step_entity(42, req, 100_000).expect("converge");
    }
    let settled = solver.step_entity(42, req, 100_000).expect("settled");
    assert_eq!(settled.joints[0].applied_yaw_mdeg, 20_000);
    assert_eq!(settled.joints[0].applied_pitch_mdeg, 10_000);
    assert_eq!(settled.joints[1].applied_yaw_mdeg, 60_000);
    assert_eq!(settled.joints[1].applied_pitch_mdeg, 30_000);
    assert!(!settled.joints[0].clamped);
    assert!(!settled.joints[1].clamped);
}

#[test]
fn hysteresis_cone_prevents_jitter_and_blends_out_on_disengage() {
    let mut solver = LookAtAimSolver::new();
    assert!(solver.register_entity(7, make_spine_neck_head_chain()));

    let outside_engage = AimTargetRequest::new(65_000, 0, true, 1);
    let r0 = solver
        .step_entity(7, outside_engage, 50_000)
        .expect("outside engage");
    assert!(!r0.engaged);
    assert_eq!(r0.blend_weight_bps, 0);
    assert!(r0.joints.iter().all(|j| j.applied_yaw_mdeg == 0));

    let inside_engage = AimTargetRequest::new(50_000, 10_000, true, 1);
    for _ in 0..8 {
        let r = solver
            .step_entity(7, inside_engage, 50_000)
            .expect("engage");
        assert!(r.engaged);
    }
    let st_engaged = solver.entity_state(7).expect("state");
    assert_eq!(st_engaged.blend_weight_bps, WEIGHT_BPS_SCALE);
    assert!(st_engaged.joints[2].current_yaw_mdeg > 0);

    let hysteresis_band = AimTargetRequest::new(70_000, 0, true, 1);
    let r_band = solver
        .step_entity(7, hysteresis_band, 50_000)
        .expect("hysteresis band");
    assert!(r_band.engaged);
    assert_eq!(r_band.blend_weight_bps, WEIGHT_BPS_SCALE);

    let beyond_disengage = AimTargetRequest::new(80_000, 0, true, 1);
    let r_lost = solver
        .step_entity(7, beyond_disengage, 50_000)
        .expect("beyond disengage");
    assert!(!r_lost.engaged);
    assert!(r_lost.blend_weight_bps < WEIGHT_BPS_SCALE);
    assert!(r_lost.blend_weight_bps > 0);

    for _ in 0..20 {
        solver
            .step_entity(7, beyond_disengage, 50_000)
            .expect("blend out");
    }
    let final_st = solver.entity_state(7).expect("final");
    assert!(!final_st.engaged);
    assert_eq!(final_st.blend_weight_bps, 0);
    for j in &final_st.joints {
        assert_eq!(j.current_yaw_mdeg, 0);
        assert_eq!(j.current_pitch_mdeg, 0);
    }
}

#[test]
fn joint_angle_limits_clamp_and_flag_clamped() {
    let mut solver = LookAtAimSolver::new();
    let cfg = AimChainConfig::new(
        vec![AimJointConfig::new(
            1, 10_000, -15_000, 15_000, -10_000, 10_000, 500_000,
        )],
        90_000,
        100_000,
        0,
        0,
    );
    assert!(solver.register_entity(1, cfg));

    let out = solver
        .step_entity(
            1,
            AimTargetRequest::new(45_000, -30_000, true, 5),
            1_000_000,
        )
        .expect("clamped step");
    assert_eq!(out.joints[0].applied_yaw_mdeg, 15_000);
    assert_eq!(out.joints[0].applied_pitch_mdeg, -10_000);
    assert!(out.joints[0].clamped);
}

#[test]
fn zero_panic_boundary_inputs_and_degenerate_configs() {
    let mut solver = LookAtAimSolver::new();

    let empty_cfg = AimChainConfig::new(Vec::new(), -5_000, -10_000, 0, 0);
    assert!(solver.register_entity(1, empty_cfg));
    let r_empty = solver
        .step_entity(1, AimTargetRequest::new(i32::MAX, i32::MIN, true, 1), 0)
        .expect("empty chain");
    assert!(r_empty.joints.is_empty());

    let zero_weight_cfg = AimChainConfig::new(
        vec![
            AimJointConfig::new(1, 0, 30_000, -30_000, 20_000, -20_000, 0),
            AimJointConfig::new(2, 0, i32::MAX, i32::MIN, i32::MAX, i32::MIN, u32::MAX),
        ],
        180_000,
        180_000,
        100_000,
        100_000,
    );
    assert!(solver.register_entity(2, zero_weight_cfg));
    let r_zero_dt = solver
        .step_entity(2, AimTargetRequest::new(i32::MIN, i32::MAX, true, 2), 0)
        .expect("zero dt");
    assert_eq!(r_zero_dt.blend_weight_bps, 0);
    assert_eq!(r_zero_dt.joints[0].applied_yaw_mdeg, 0);

    let r_max_dt = solver
        .step_entity(
            2,
            AimTargetRequest::new(i32::MAX, i32::MIN, true, 2),
            u32::MAX,
        )
        .expect("max dt");
    assert_eq!(r_max_dt.blend_weight_bps, WEIGHT_BPS_SCALE);
    assert_eq!(r_max_dt.joints[0].applied_yaw_mdeg, 0);
    assert_eq!(r_max_dt.joints[1].applied_yaw_mdeg, 0);

    let inverted_bounds_cfg = AimChainConfig::new(
        vec![AimJointConfig::new(
            99, 5_000, 20_000, -20_000, 10_000, -10_000, 1_000_000,
        )],
        180_000,
        90_000,
        0,
        0,
    );
    assert!(solver.register_entity(3, inverted_bounds_cfg));
    let r_inv = solver
        .step_entity(
            3,
            AimTargetRequest::new(50_000, -25_000, true, 1),
            1_000_000,
        )
        .expect("inverted bounds");
    assert_eq!(r_inv.joints[0].applied_yaw_mdeg, 20_000);
    assert_eq!(r_inv.joints[0].applied_pitch_mdeg, -10_000);
    assert!(r_inv.joints[0].clamped);

    let oversized_joints: Vec<AimJointConfig> = (0..(MAX_AIM_JOINTS + 10) as u32)
        .map(|id| AimJointConfig::new(id, 500, -40_000, 40_000, -20_000, 20_000, 80_000))
        .collect();
    assert!(solver.register_entity(
        4,
        AimChainConfig::new(oversized_joints, 90_000, 100_000, 50_000, 50_000)
    ));
    let r_over = solver
        .step_entity(4, AimTargetRequest::new(30_000, 10_000, true, 1), 16_667)
        .expect("oversized joints");
    assert_eq!(r_over.joints.len(), MAX_AIM_JOINTS);

    assert_eq!(normalize_angle_mdeg(540_000), 180_000);
    assert_eq!(angle_delta_mdeg(-175_000, 175_000), -10_000);
}

#[test]
fn multi_entity_cap_and_dual_run_determinism_blake3_hash() {
    let run_sim = || -> [u8; 32] {
        let mut solver = LookAtAimSolver::new();
        for id in [30_u64, 10_u64, 20_u64] {
            assert!(solver.register_entity(id, make_spine_neck_head_chain()));
        }
        let mut reqs = BTreeMap::new();
        reqs.insert(10, AimTargetRequest::new(35_000, 12_000, true, 3));
        reqs.insert(20, AimTargetRequest::new(-40_000, -8_000, true, 1));
        reqs.insert(30, AimTargetRequest::new(15_000, 5_000, true, 2));

        for tick in 0..30_u32 {
            if tick == 15 {
                reqs.insert(20, AimTargetRequest::inactive());
            }
            let out = solver.step_all(&reqs, 16_667);
            assert_eq!(out.len(), 3);
        }
        solver.state_hash()
    };

    let hash_a = run_sim();
    let hash_b = run_sim();
    assert_eq!(hash_a, hash_b);
    assert_ne!(hash_a, LookAtAimSolver::new().state_hash());
    assert_eq!(
        LOOK_AT_AIM_HASH_DOMAIN,
        b"unbound.animation.look_at_aim_solver.v1"
    );

    let mut capped = LookAtAimSolver::new();
    for id in 0..MAX_AIM_ENTITIES as u64 {
        assert!(capped.register_entity(id, make_spine_neck_head_chain()));
    }
    assert!(!capped.register_entity(10_000, make_spine_neck_head_chain()));
    assert_eq!(capped.entity_count(), MAX_AIM_ENTITIES);
    assert!(capped.unregister_entity(0));
    assert!(capped.register_entity(10_000, make_spine_neck_head_chain()));
}

#[test]
fn pie_participant_zero_residue_reset_and_snapshot_roundtrip() {
    let mut solver = LookAtAimSolver::new();
    let empty_baseline_hash = solver.state_hash();
    assert_eq!(solver.participant_name(), "look_at_aim_solver");

    assert!(solver.register_entity(101, make_spine_neck_head_chain()));
    assert!(solver.register_entity(202, make_spine_neck_head_chain()));
    let pre_pie_hash = PieParticipant::state_hash(&solver);
    assert_ne!(pre_pie_hash, empty_baseline_hash);

    solver.capture_pie_snapshot();

    let mut reqs = BTreeMap::new();
    reqs.insert(101, AimTargetRequest::new(45_000, 15_000, true, 5));
    reqs.insert(202, AimTargetRequest::new(-30_000, 10_000, true, 2));
    for _ in 0..20 {
        solver.step_all(&reqs, 16_667);
    }
    assert_ne!(PieParticipant::state_hash(&solver), pre_pie_hash);
    assert!(solver.tick_count() == 20);

    solver.reset_pie_state();
    assert_eq!(solver.entity_count(), 0);
    assert_eq!(solver.tick_count(), 0);
    assert_eq!(solver.state_hash(), empty_baseline_hash);

    solver.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&solver), pre_pie_hash);
    assert_eq!(solver.entity_count(), 2);
    assert_eq!(solver.tick_count(), 0);

    solver.reset_for_pie();
    assert_eq!(solver.entity_count(), 0);
    assert_eq!(solver.tick_count(), 0);
    assert_eq!(solver.state_hash(), empty_baseline_hash);
}
