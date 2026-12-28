use unbound_engine_animation::{
    ProceduralRecoilSpringSolver, RecoilError, RecoilImpulse, RecoilPoseOffset, RecoilRigId,
    RecoilSpringProfile,
};
use unbound_engine_core::PieParticipant;

#[test]
fn first_shot_scale_retriggers_after_full_settle() {
    let mut solver = ProceduralRecoilSpringSolver::new();
    let rig = RecoilRigId(100);
    let profile = RecoilSpringProfile {
        stiffness_permille: 50_000,
        damping_permille: 14_000,
        max_linear_um: 100_000,
        max_angle_mdeg: 50_000,
        settle_epsilon: 5,
        first_shot_scale_permille: 2_000,
    };
    solver.register_rig(rig, profile).unwrap();

    let shot = RecoilImpulse {
        linear_vel_um_s: [60_000, 30_000, 10_000],
        angular_vel_mdeg_s: [20_000, 5_000, -4_000],
    };

    // First shot gets 2.0x scaling.
    solver.apply_impulse(rig, shot.clone()).unwrap();
    let first_kick = solver.step_all(16)[&rig];

    // Second shot while still unsettled gets 1.0x scaling; compare against fresh 1.0x baseline.
    let mut baseline = ProceduralRecoilSpringSolver::new();
    let baseline_profile = RecoilSpringProfile {
        first_shot_scale_permille: 1_000,
        ..RecoilSpringProfile {
            stiffness_permille: 50_000,
            damping_permille: 14_000,
            max_linear_um: 100_000,
            max_angle_mdeg: 50_000,
            settle_epsilon: 5,
            first_shot_scale_permille: 2_000,
        }
    };
    baseline.register_rig(rig, baseline_profile).unwrap();
    baseline.apply_impulse(rig, shot.clone()).unwrap();
    let unscaled_kick = baseline.step_all(16)[&rig];
    assert!(first_kick.kick_back_um > unscaled_kick.kick_back_um);
    assert!(first_kick.pitch_mdeg > unscaled_kick.pitch_mdeg);

    // Let rig fully settle back to exact zero.
    for _ in 0..250 {
        solver.step_all(16);
    }
    assert_eq!(solver.is_settled(rig), Some(true));
    assert_eq!(
        solver.current_offset(rig),
        Some(RecoilPoseOffset::default())
    );

    // Next shot after settling must re-trigger first_shot_scale_permille identically.
    solver.apply_impulse(rig, shot).unwrap();
    let retriggered_kick = solver.step_all(16)[&rig];
    assert_eq!(retriggered_kick, first_kick);
}

#[test]
fn burst_fire_accumulates_and_clamps_within_hard_limits() {
    let mut solver = ProceduralRecoilSpringSolver::new();
    let rig = RecoilRigId(202);
    let profile = RecoilSpringProfile {
        stiffness_permille: 25_000,
        damping_permille: 8_000,
        max_linear_um: 20_000,
        max_angle_mdeg: 8_000,
        settle_epsilon: 10,
        first_shot_scale_permille: 1_500,
    };
    solver.register_rig(rig, profile.clone()).unwrap();

    let shot = RecoilImpulse {
        linear_vel_um_s: [500_000, -400_000, 300_000],
        angular_vel_mdeg_s: [250_000, -250_000, 200_000],
    };

    for _ in 0..10 {
        solver.apply_impulse(rig, shot.clone()).unwrap();
        let step_map = solver.step_all(16);
        let pose = step_map[&rig];
        assert!(pose.kick_back_um.abs() <= profile.max_linear_um);
        assert!(pose.kick_up_um.abs() <= profile.max_linear_um);
        assert!(pose.kick_side_um.abs() <= profile.max_linear_um);
        assert!(pose.pitch_mdeg.abs() <= profile.max_angle_mdeg);
        assert!(pose.yaw_mdeg.abs() <= profile.max_angle_mdeg);
        assert!(pose.roll_mdeg.abs() <= profile.max_angle_mdeg);
    }

    // Verify recovery after burst ends.
    for _ in 0..300 {
        solver.step_all(16);
    }
    assert_eq!(solver.is_settled(rig), Some(true));
    assert_eq!(
        solver.current_offset(rig),
        Some(RecoilPoseOffset::default())
    );
}

#[test]
fn large_dt_substep_splitting_matches_explicit_16ms_steps() {
    let profile = RecoilSpringProfile {
        stiffness_permille: 55_000,
        damping_permille: 13_000,
        max_linear_um: 80_000,
        max_angle_mdeg: 25_000,
        settle_epsilon: 8,
        first_shot_scale_permille: 1_400,
    };
    let impulse = RecoilImpulse {
        linear_vel_um_s: [90_000, 45_000, -15_000],
        angular_vel_mdeg_s: [35_000, -12_000, 9_000],
    };
    let rig = RecoilRigId(55);

    let mut coarse = ProceduralRecoilSpringSolver::new();
    coarse.register_rig(rig, profile.clone()).unwrap();
    coarse.apply_impulse(rig, impulse.clone()).unwrap();
    let coarse_out = coarse.step_all(160);

    let mut fine = ProceduralRecoilSpringSolver::new();
    fine.register_rig(rig, profile).unwrap();
    fine.apply_impulse(rig, impulse).unwrap();
    let mut fine_out = Default::default();
    for _ in 0..10 {
        fine_out = fine.step_all(16);
    }

    assert_eq!(coarse_out, fine_out);
    assert_eq!(coarse.state_hash(), fine.state_hash());
}

#[test]
fn registration_order_invariance_and_hash_determinism() {
    let ids_asc = [RecoilRigId(1), RecoilRigId(2), RecoilRigId(3)];
    let ids_desc = [RecoilRigId(3), RecoilRigId(1), RecoilRigId(2)];

    let mut a = ProceduralRecoilSpringSolver::new();
    let mut b = ProceduralRecoilSpringSolver::new();

    for &id in &ids_asc {
        let profile = RecoilSpringProfile {
            stiffness_permille: 40_000 + (id.0 as u32) * 5_000,
            damping_permille: 10_000 + (id.0 as u32) * 1_000,
            max_linear_um: 50_000,
            max_angle_mdeg: 15_000,
            settle_epsilon: 10,
            first_shot_scale_permille: 1_500,
        };
        a.register_rig(id, profile).unwrap();
    }

    for &id in &ids_desc {
        let profile = RecoilSpringProfile {
            stiffness_permille: 40_000 + (id.0 as u32) * 5_000,
            damping_permille: 10_000 + (id.0 as u32) * 1_000,
            max_linear_um: 50_000,
            max_angle_mdeg: 15_000,
            settle_epsilon: 10,
            first_shot_scale_permille: 1_500,
        };
        b.register_rig(id, profile).unwrap();
    }

    for &id in &ids_asc {
        let imp = RecoilImpulse {
            linear_vel_um_s: [50_000 * id.0 as i64, 20_000, -5_000],
            angular_vel_mdeg_s: [15_000 * id.0 as i64, 3_000, 1_000],
        };
        a.apply_impulse(id, imp).unwrap();
    }
    for &id in &ids_desc {
        let imp = RecoilImpulse {
            linear_vel_um_s: [50_000 * id.0 as i64, 20_000, -5_000],
            angular_vel_mdeg_s: [15_000 * id.0 as i64, 3_000, 1_000],
        };
        b.apply_impulse(id, imp).unwrap();
    }

    for _ in 0..20 {
        let out_a = a.step_all(16);
        let out_b = b.step_all(16);
        assert_eq!(out_a, out_b);
        assert_eq!(a.state_hash(), b.state_hash());
    }
}

#[test]
fn missing_rig_and_pie_reset_restore_contracts() {
    let mut solver = ProceduralRecoilSpringSolver::new();
    let missing = RecoilRigId(999);
    assert_eq!(
        solver.apply_impulse(missing, RecoilImpulse::default()),
        Err(RecoilError::RigNotFound(missing))
    );
    assert_eq!(solver.current_offset(missing), None);
    assert_eq!(solver.is_settled(missing), None);

    let rig = RecoilRigId(11);
    solver
        .register_rig(rig, RecoilSpringProfile::default())
        .unwrap();
    let pre_pie_hash = PieParticipant::state_hash(&solver);

    solver.capture_pie_snapshot();
    solver
        .apply_impulse(
            rig,
            RecoilImpulse {
                linear_vel_um_s: [70_000, 35_000, 0],
                angular_vel_mdeg_s: [25_000, 0, 0],
            },
        )
        .unwrap();
    solver.step_all(32);
    assert_ne!(PieParticipant::state_hash(&solver), pre_pie_hash);

    solver.reset_for_pie();
    assert_eq!(solver.current_offset(rig), None);
    assert_eq!(solver.is_settled(rig), None);
    assert_eq!(
        solver.state_hash(),
        ProceduralRecoilSpringSolver::new().state_hash()
    );

    solver.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&solver), pre_pie_hash);
    assert_eq!(solver.is_settled(rig), Some(true));
}

#[test]
fn procedural_recoil_pie_participant_rollback_leaves_zero_residue() {
    let mut solver = ProceduralRecoilSpringSolver::new();
    let rig = RecoilRigId(303);
    solver
        .register_rig(rig, RecoilSpringProfile::default())
        .expect("register recoil rig");

    let pre_pie_hash = PieParticipant::state_hash(&solver);

    for _ in 0..2 {
        solver.capture_pie_snapshot();
        solver
            .apply_impulse(
                rig,
                RecoilImpulse {
                    linear_vel_um_s: [85_000, 42_000, -12_000],
                    angular_vel_mdeg_s: [30_000, 8_000, -3_000],
                },
            )
            .expect("apply recoil impulse");
        solver.step_all(48);
        assert_ne!(PieParticipant::state_hash(&solver), pre_pie_hash);

        solver.reset_pie_state();
        assert_eq!(solver.current_offset(rig), None);
        assert_eq!(
            solver.state_hash(),
            ProceduralRecoilSpringSolver::new().state_hash()
        );

        solver.restore_pie_snapshot();
        assert_eq!(solver.participant_name(), "procedural_recoil_spring_solver");
        assert_eq!(PieParticipant::state_hash(&solver), pre_pie_hash);
        assert_eq!(solver.is_settled(rig), Some(true));
    }
}
