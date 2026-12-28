use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    FRICTION_BPS_SCALE, FrictionRegime, SlipStepInput, SurfaceBodyId, SurfaceFrictionProfile,
    SurfaceFrictionSlipSolver, SurfaceMaterialId,
};

fn concrete_profile() -> SurfaceFrictionProfile {
    SurfaceFrictionProfile {
        material_id: SurfaceMaterialId::new(1),
        static_mu_bps: 8_000,
        dynamic_mu_bps: 6_000,
        slip_entry_speed_mm_s: 600,
        grip_recovery_speed_mm_s: 200,
        grip_recovery_rate_bps_per_sec: 5_000,
    }
}

fn ice_profile() -> SurfaceFrictionProfile {
    SurfaceFrictionProfile {
        material_id: SurfaceMaterialId::new(2),
        static_mu_bps: 1_500,
        dynamic_mu_bps: 500,
        slip_entry_speed_mm_s: 250,
        grip_recovery_speed_mm_s: 100,
        grip_recovery_rate_bps_per_sec: 2_000,
    }
}

fn mud_profile() -> SurfaceFrictionProfile {
    SurfaceFrictionProfile {
        material_id: SurfaceMaterialId::new(3),
        static_mu_bps: 5_000,
        dynamic_mu_bps: 2_500,
        slip_entry_speed_mm_s: 400,
        grip_recovery_speed_mm_s: 150,
        grip_recovery_rate_bps_per_sec: 2_500,
    }
}

#[test]
fn static_hold_holds_on_gentle_slope_and_enters_slip_when_steep() {
    let mut solver = SurfaceFrictionSlipSolver::new();
    solver.register_profile(concrete_profile());
    let body = SurfaceBodyId::new(10);

    let gentle = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: SurfaceMaterialId::new(1),
        tangent_vel_mm_s: [0, 0],
        slope_sin_bps: 5_000,
        slope_cos_bps: 8_660,
        gravity_mm_s2: 9_810,
        dt_us: 16_667,
    });
    assert_eq!(gentle.regime, FrictionRegime::StaticHold);
    assert_eq!(gentle.grip_factor_bps, FRICTION_BPS_SCALE);
    assert_eq!(gentle.next_tangent_vel_mm_s, [0, 0]);
    assert!(gentle.stopped);
    assert_eq!(solver.body_slip_count(body), Some(0));

    let steep = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: SurfaceMaterialId::new(1),
        tangent_vel_mm_s: [300, 0],
        slope_sin_bps: 7_071,
        slope_cos_bps: 7_071,
        gravity_mm_s2: 9_810,
        dt_us: 16_667,
    });
    assert_eq!(steep.regime, FrictionRegime::DynamicSlip);
    assert!(steep.grip_factor_bps < FRICTION_BPS_SCALE);
    assert_eq!(solver.body_regime(body), Some(FrictionRegime::DynamicSlip));
    assert_eq!(solver.body_slip_count(body), Some(1));
}

#[test]
fn speed_threshold_triggers_slip_hysteresis_and_gradual_grip_recovery() {
    let mut solver = SurfaceFrictionSlipSolver::new();
    solver.register_profile(mud_profile());
    let body = SurfaceBodyId::new(20);
    let mat = SurfaceMaterialId::new(3);

    let slip = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: mat,
        tangent_vel_mm_s: [1_000, 0],
        slope_sin_bps: 0,
        slope_cos_bps: FRICTION_BPS_SCALE,
        gravity_mm_s2: 10_000,
        dt_us: 100_000,
    });
    assert_eq!(slip.regime, FrictionRegime::DynamicSlip);
    assert_eq!(slip.grip_factor_bps, 5_000);
    assert_eq!(slip.applied_decel_mm_s2, 2_500);
    assert_eq!(slip.next_tangent_vel_mm_s, [750, 0]);
    assert!(!slip.stopped);

    let mid = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: mat,
        tangent_vel_mm_s: [350, 0],
        slope_sin_bps: 0,
        slope_cos_bps: FRICTION_BPS_SCALE,
        gravity_mm_s2: 10_000,
        dt_us: 50_000,
    });
    assert_eq!(mid.regime, FrictionRegime::DynamicSlip);
    assert_eq!(mid.grip_factor_bps, 5_000);
    assert_eq!(solver.body_slip_count(body), Some(1));

    let recovering = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: mat,
        tangent_vel_mm_s: [100, 0],
        slope_sin_bps: 0,
        slope_cos_bps: FRICTION_BPS_SCALE,
        gravity_mm_s2: 10_000,
        dt_us: 500_000,
    });
    assert_eq!(recovering.regime, FrictionRegime::RecoveringGrip);
    assert_eq!(recovering.grip_factor_bps, 6_250);
    assert_eq!(recovering.next_tangent_vel_mm_s, [0, 0]);
    assert!(recovering.stopped);

    let recovering_more = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: mat,
        tangent_vel_mm_s: [0, 0],
        slope_sin_bps: 0,
        slope_cos_bps: FRICTION_BPS_SCALE,
        gravity_mm_s2: 10_000,
        dt_us: 1_000_000,
    });
    assert_eq!(recovering_more.regime, FrictionRegime::RecoveringGrip);
    assert_eq!(recovering_more.grip_factor_bps, 8_750);

    let recovered = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: mat,
        tangent_vel_mm_s: [0, 0],
        slope_sin_bps: 0,
        slope_cos_bps: FRICTION_BPS_SCALE,
        gravity_mm_s2: 10_000,
        dt_us: 1_000_000,
    });
    assert_eq!(recovered.regime, FrictionRegime::StaticHold);
    assert_eq!(recovered.grip_factor_bps, FRICTION_BPS_SCALE);
    assert_eq!(solver.body_regime(body), Some(FrictionRegime::StaticHold));
    assert_eq!(solver.body_slip_count(body), Some(1));
}

#[test]
fn deceleration_clamps_to_zero_without_reversing_sign_on_diagonal_velocity() {
    let mut solver = SurfaceFrictionSlipSolver::new();
    solver.register_profile(concrete_profile());
    let body = SurfaceBodyId::new(30);

    let mut vel = [-3_000_i64, 4_000_i64];
    let mut saw_stopped = false;
    for _ in 0..40 {
        let out = solver.step_body(SlipStepInput {
            body_id: body,
            material_id: SurfaceMaterialId::new(1),
            tangent_vel_mm_s: vel,
            slope_sin_bps: 0,
            slope_cos_bps: FRICTION_BPS_SCALE,
            gravity_mm_s2: 9_810,
            dt_us: 50_000,
        });
        assert!(out.next_tangent_vel_mm_s[0] <= 0);
        assert!(out.next_tangent_vel_mm_s[1] >= 0);
        vel = out.next_tangent_vel_mm_s;
        if out.stopped {
            assert_eq!(vel, [0, 0]);
            saw_stopped = true;
            break;
        }
    }
    assert!(saw_stopped);
}

#[test]
fn boundary_inputs_zero_dt_zero_cos_unknown_material_and_extreme_velocities_never_panic() {
    let mut solver = SurfaceFrictionSlipSolver::new();
    let body = SurfaceBodyId::new(40);
    let unknown_mat = SurfaceMaterialId::new(999);

    let zero_dt = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: unknown_mat,
        tangent_vel_mm_s: [400, -300],
        slope_sin_bps: 2_000,
        slope_cos_bps: 9_800,
        gravity_mm_s2: 9_810,
        dt_us: 0,
    });
    assert_eq!(zero_dt.next_tangent_vel_mm_s, [400, -300]);
    assert_eq!(zero_dt.applied_decel_mm_s2, 0);
    assert!(!zero_dt.stopped);

    let zero_cos = solver.step_body(SlipStepInput {
        body_id: body,
        material_id: unknown_mat,
        tangent_vel_mm_s: [1_000, 0],
        slope_sin_bps: 25_000,
        slope_cos_bps: 0,
        gravity_mm_s2: 9_810,
        dt_us: 100_000,
    });
    assert_eq!(zero_cos.regime, FrictionRegime::DynamicSlip);
    assert_eq!(zero_cos.applied_decel_mm_s2, 0);
    assert_eq!(zero_cos.next_tangent_vel_mm_s, [1_000, 0]);
    assert!(!zero_cos.stopped);

    let extreme = solver.step_body(SlipStepInput {
        body_id: SurfaceBodyId::new(41),
        material_id: unknown_mat,
        tangent_vel_mm_s: [i64::MAX, i64::MIN],
        slope_sin_bps: u32::MAX,
        slope_cos_bps: u32::MAX,
        gravity_mm_s2: u32::MAX,
        dt_us: u32::MAX,
    });
    assert_eq!(extreme.regime, FrictionRegime::DynamicSlip);
    assert!(extreme.next_tangent_vel_mm_s[0] >= 0);
    assert!(extreme.next_tangent_vel_mm_s[1] <= 0);

    assert!(solver.remove_body(body));
    assert!(!solver.remove_body(body));
    assert_eq!(solver.body_regime(body), None);
}

#[test]
fn ice_slides_much_longer_than_concrete_under_identical_initial_speed() {
    let mut concrete_solver = SurfaceFrictionSlipSolver::new();
    concrete_solver.register_profile(concrete_profile());
    let mut ice_solver = SurfaceFrictionSlipSolver::new();
    ice_solver.register_profile(ice_profile());

    let mut vel_c = [5_000_i64, 0];
    let mut vel_i = [5_000_i64, 0];
    let mut ticks_c = 0_u32;
    let mut ticks_i = 0_u32;

    for _ in 0..400 {
        if vel_c != [0, 0] {
            let out = concrete_solver.step_body(SlipStepInput {
                body_id: SurfaceBodyId::new(1),
                material_id: SurfaceMaterialId::new(1),
                tangent_vel_mm_s: vel_c,
                slope_sin_bps: 0,
                slope_cos_bps: FRICTION_BPS_SCALE,
                gravity_mm_s2: 9_810,
                dt_us: 50_000,
            });
            vel_c = out.next_tangent_vel_mm_s;
            ticks_c += 1;
        }
        if vel_i != [0, 0] {
            let out = ice_solver.step_body(SlipStepInput {
                body_id: SurfaceBodyId::new(1),
                material_id: SurfaceMaterialId::new(2),
                tangent_vel_mm_s: vel_i,
                slope_sin_bps: 0,
                slope_cos_bps: FRICTION_BPS_SCALE,
                gravity_mm_s2: 9_810,
                dt_us: 50_000,
            });
            vel_i = out.next_tangent_vel_mm_s;
            ticks_i += 1;
        }
    }

    assert_eq!(vel_c, [0, 0]);
    assert_eq!(vel_i, [0, 0]);
    assert!(ticks_i > ticks_c * 5);
}

#[test]
fn deterministic_state_hash_and_pie_reset_and_snapshot_rollback() {
    let mut solver_a = SurfaceFrictionSlipSolver::new();
    let mut solver_b = SurfaceFrictionSlipSolver::new();

    solver_a.register_profile(concrete_profile());
    solver_a.register_profile(ice_profile());
    solver_b.register_profile(ice_profile());
    solver_b.register_profile(concrete_profile());

    let baseline_hash = solver_a.state_hash();
    assert_eq!(baseline_hash, solver_b.state_hash());
    assert_eq!(solver_a.state_hash_hex(), solver_b.state_hash_hex());

    let inputs = [
        SlipStepInput {
            body_id: SurfaceBodyId::new(2),
            material_id: SurfaceMaterialId::new(2),
            tangent_vel_mm_s: [1_500, -500],
            slope_sin_bps: 2_500,
            slope_cos_bps: 9_682,
            gravity_mm_s2: 9_810,
            dt_us: 16_667,
        },
        SlipStepInput {
            body_id: SurfaceBodyId::new(1),
            material_id: SurfaceMaterialId::new(1),
            tangent_vel_mm_s: [800, 0],
            slope_sin_bps: 0,
            slope_cos_bps: FRICTION_BPS_SCALE,
            gravity_mm_s2: 9_810,
            dt_us: 16_667,
        },
    ];

    for input in inputs {
        let out_a = solver_a.step_body(input);
        let out_b = solver_b.step_body(input);
        assert_eq!(out_a, out_b);
    }
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());
    assert_ne!(solver_a.state_hash(), baseline_hash);

    solver_a.capture_pie_snapshot();
    let mid_hash = solver_a.state_hash();

    let _ = solver_a.step_body(SlipStepInput {
        body_id: SurfaceBodyId::new(99),
        material_id: SurfaceMaterialId::new(2),
        tangent_vel_mm_s: [4_000, 0],
        slope_sin_bps: 5_000,
        slope_cos_bps: 8_660,
        gravity_mm_s2: 9_810,
        dt_us: 50_000,
    });
    assert_ne!(solver_a.state_hash(), mid_hash);

    solver_a.restore_pie_snapshot();
    assert_eq!(solver_a.state_hash(), mid_hash);
    assert_eq!(solver_a.body_regime(SurfaceBodyId::new(99)), None);

    solver_a.reset_for_pie();
    assert_eq!(solver_a.body_count(), 0);
    assert_eq!(solver_a.profile_count(), 2);
    assert_eq!(solver_a.state_hash(), baseline_hash);

    let mut fresh = SurfaceFrictionSlipSolver::new();
    fresh.register_profile(concrete_profile());
    fresh.register_profile(ice_profile());
    assert_eq!(solver_a.state_hash(), fresh.state_hash());
}
