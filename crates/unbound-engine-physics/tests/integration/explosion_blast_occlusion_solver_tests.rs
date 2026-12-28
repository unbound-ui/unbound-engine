use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    BLAST_BPS_SCALE, BlastFalloffCurve, BlastSpec, BlastTargetCandidate,
    ExplosionBlastOcclusionSolver, ExplosionBlastSolverConfig,
};

fn make_spec(falloff: BlastFalloffCurve) -> BlastSpec {
    BlastSpec {
        blast_id: 1,
        origin_mm: [0, 0, 0],
        inner_radius_mm: 2_000,
        outer_radius_mm: 10_000,
        peak_impulse_ns_milli: 20_000,
        upward_lift_bps: 0,
        falloff,
        max_affected_targets: 16,
    }
}

#[test]
fn falloff_curves_inner_full_outer_attenuation_and_out_of_range_filtering() {
    let candidates = [
        BlastTargetCandidate {
            body_id: 1,
            position_mm: [1_000, 0, 0],
            mass_grams: 2_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 2,
            position_mm: [6_000, 0, 0],
            mass_grams: 2_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 3,
            position_mm: [12_000, 0, 0],
            mass_grams: 2_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
    ];

    let mut linear_solver = ExplosionBlastOcclusionSolver::default();
    let linear_out = linear_solver.solve_blast(&make_spec(BlastFalloffCurve::Linear), &candidates);
    assert_eq!(linear_out.len(), 2);
    assert_eq!(linear_out[0].body_id, 1);
    assert_eq!(linear_out[0].distance_mm, 1_000);
    assert_eq!(linear_out[0].effective_scale_bps, BLAST_BPS_SCALE);
    assert_eq!(linear_out[0].impulse_vec_milli, [20_000, 0, 0]);
    assert_eq!(linear_out[0].delta_velocity_mm_s, [10_000, 0, 0]);
    assert_eq!(linear_out[1].body_id, 2);
    assert_eq!(linear_out[1].distance_mm, 6_000);
    assert_eq!(linear_out[1].effective_scale_bps, 5_000);
    assert_eq!(linear_out[1].impulse_vec_milli, [10_000, 0, 0]);
    assert_eq!(linear_out[1].delta_velocity_mm_s, [5_000, 0, 0]);

    let summary = linear_solver
        .last_blast_summary()
        .expect("summary must be recorded");
    assert_eq!(summary.blast_id, 1);
    assert_eq!(summary.total_candidates, 3);
    assert_eq!(summary.affected_count, 2);
    assert_eq!(summary.skipped_out_of_range, 1);
    assert_eq!(summary.skipped_occluded, 0);
    assert_eq!(summary.skipped_immovable, 0);
    assert_eq!(summary.truncated_by_cap, 0);
    assert_eq!(linear_solver.total_blasts_solved(), 1);

    let mut quad_solver = ExplosionBlastOcclusionSolver::default();
    let quad_out = quad_solver.solve_blast(&make_spec(BlastFalloffCurve::Quadratic), &candidates);
    assert_eq!(quad_out.len(), 2);
    assert_eq!(quad_out[0].effective_scale_bps, BLAST_BPS_SCALE);
    assert_eq!(quad_out[1].effective_scale_bps, 2_500);
    assert_eq!(quad_out[1].impulse_vec_milli, [5_000, 0, 0]);

    let mut step_solver = ExplosionBlastOcclusionSolver::default();
    let step_out = step_solver.solve_blast(&make_spec(BlastFalloffCurve::StepTier), &candidates);
    assert_eq!(step_out.len(), 2);
    assert_eq!(step_out[0].effective_scale_bps, BLAST_BPS_SCALE);
    assert_eq!(step_out[1].effective_scale_bps, 5_000);
}

#[test]
fn occlusion_resistance_immovable_filtering_and_upward_lift_compensation() {
    let mut solver = ExplosionBlastOcclusionSolver::default();
    let mut spec = make_spec(BlastFalloffCurve::Linear);
    spec.upward_lift_bps = 5_000;

    let candidates = [
        BlastTargetCandidate {
            body_id: 10,
            position_mm: [2_000, 0, 0],
            mass_grams: 1_000,
            occlusion_bps: 5_000,
            blast_resistance_bps: 2_000,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 11,
            position_mm: [1_500, 0, 0],
            mass_grams: 1_000,
            occlusion_bps: 10_000,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 12,
            position_mm: [1_000, 0, 0],
            mass_grams: 1_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: true,
        },
        BlastTargetCandidate {
            body_id: 13,
            position_mm: [1_800, 0, 0],
            mass_grams: 1_000,
            occlusion_bps: 12_500,
            blast_resistance_bps: 0,
            immovable: false,
        },
    ];

    let outputs = solver.solve_blast(&spec, &candidates);
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].body_id, 10);
    assert_eq!(outputs[0].effective_scale_bps, 4_000);
    assert!(outputs[0].impulse_vec_milli[0] > 0);
    assert!(outputs[0].impulse_vec_milli[1] > 0);
    assert_eq!(outputs[0].impulse_vec_milli[2], 0);
    assert!(outputs[0].delta_velocity_mm_s[0] > 0);
    assert!(outputs[0].delta_velocity_mm_s[1] > 0);

    let summary = solver
        .last_blast_summary()
        .expect("summary must be present");
    assert_eq!(summary.skipped_occluded, 2);
    assert_eq!(summary.skipped_immovable, 1);
    assert_eq!(summary.affected_count, 1);
}

#[test]
fn stable_sorting_truncation_and_mass_clamping() {
    let config = ExplosionBlastSolverConfig {
        min_mass_grams: 500,
        max_impulse_ns_milli: 15_000,
        max_delta_velocity_mm_s: 20_000,
        max_affected_targets_cap: 16,
    };
    let mut solver = ExplosionBlastOcclusionSolver::new(config);
    let mut spec = make_spec(BlastFalloffCurve::Linear);
    spec.max_affected_targets = 3;

    let candidates = [
        BlastTargetCandidate {
            body_id: 30,
            position_mm: [3_000, 0, 0],
            mass_grams: 5_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 20,
            position_mm: [2_000, 0, 0],
            mass_grams: 0,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 10,
            position_mm: [0, 2_000, 0],
            mass_grams: 1_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 40,
            position_mm: [5_000, 0, 0],
            mass_grams: 1_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
    ];

    let outputs = solver.solve_blast(&spec, &candidates);
    assert_eq!(outputs.len(), 3);
    assert_eq!(outputs[0].body_id, 10);
    assert_eq!(outputs[1].body_id, 20);
    assert_eq!(outputs[2].body_id, 30);

    assert_eq!(outputs[0].impulse_vec_milli, [0, 15_000, 0]);
    assert_eq!(outputs[0].delta_velocity_mm_s, [0, 15_000, 0]);

    assert_eq!(outputs[1].impulse_vec_milli, [15_000, 0, 0]);
    assert_eq!(outputs[1].delta_velocity_mm_s, [20_000, 0, 0]);

    assert!(outputs[2].delta_velocity_mm_s[0] < outputs[0].delta_velocity_mm_s[1]);

    let summary = solver
        .last_blast_summary()
        .expect("summary must be present");
    assert_eq!(summary.truncated_by_cap, 1);
}

#[test]
fn boundary_zero_distance_zero_radius_inverted_radii_empty_and_extreme_coords_never_panic() {
    let mut solver = ExplosionBlastOcclusionSolver::default();

    let empty_out = solver.solve_blast(&make_spec(BlastFalloffCurve::Linear), &[]);
    assert!(empty_out.is_empty());

    let mut zero_radius_spec = make_spec(BlastFalloffCurve::Linear);
    zero_radius_spec.outer_radius_mm = 0;
    let zero_rad_out = solver.solve_blast(
        &zero_radius_spec,
        &[BlastTargetCandidate {
            body_id: 1,
            position_mm: [0, 0, 0],
            mass_grams: 1_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        }],
    );
    assert!(zero_rad_out.is_empty());

    let mut inverted_spec = make_spec(BlastFalloffCurve::Quadratic);
    inverted_spec.inner_radius_mm = 15_000;
    inverted_spec.outer_radius_mm = 5_000;
    let at_origin_out = solver.solve_blast(
        &inverted_spec,
        &[BlastTargetCandidate {
            body_id: 7,
            position_mm: [0, 0, 0],
            mass_grams: 0,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        }],
    );
    assert_eq!(at_origin_out.len(), 1);
    assert_eq!(at_origin_out[0].distance_mm, 0);
    assert_eq!(at_origin_out[0].effective_scale_bps, BLAST_BPS_SCALE);
    assert_eq!(at_origin_out[0].impulse_vec_milli, [0, 20_000, 0]);
    assert!(at_origin_out[0].delta_velocity_mm_s[1] > 0);

    let extreme_spec = BlastSpec {
        blast_id: 99,
        origin_mm: [i64::MIN, i64::MAX, 0],
        inner_radius_mm: u64::MAX,
        outer_radius_mm: u64::MAX,
        peak_impulse_ns_milli: u64::MAX,
        upward_lift_bps: u16::MAX,
        falloff: BlastFalloffCurve::StepTier,
        max_affected_targets: u32::MAX,
    };
    let extreme_out = solver.solve_blast(
        &extreme_spec,
        &[BlastTargetCandidate {
            body_id: u64::MAX,
            position_mm: [i64::MAX, i64::MIN, i64::MAX],
            mass_grams: 0,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        }],
    );
    assert!(extreme_out.is_empty());
}

#[test]
fn permutation_invariance_state_hash_and_pie_reset_zero_residue() {
    let spec = BlastSpec {
        blast_id: 42,
        origin_mm: [1_000, 500, -1_000],
        inner_radius_mm: 2_000,
        outer_radius_mm: 12_000,
        peak_impulse_ns_milli: 35_000,
        upward_lift_bps: 3_000,
        falloff: BlastFalloffCurve::Quadratic,
        max_affected_targets: 4,
    };

    let order_a = [
        BlastTargetCandidate {
            body_id: 101,
            position_mm: [4_000, 500, -1_000],
            mass_grams: 2_500,
            occlusion_bps: 1_500,
            blast_resistance_bps: 500,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 102,
            position_mm: [1_000, 500, -1_000],
            mass_grams: 1_200,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 103,
            position_mm: [1_000, 3_500, -1_000],
            mass_grams: 3_000,
            occlusion_bps: 2_000,
            blast_resistance_bps: 1_000,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 104,
            position_mm: [8_000, 500, -1_000],
            mass_grams: 4_000,
            occlusion_bps: 0,
            blast_resistance_bps: 0,
            immovable: false,
        },
        BlastTargetCandidate {
            body_id: 105,
            position_mm: [9_000, 500, -1_000],
            mass_grams: 4_000,
            occlusion_bps: 10_000,
            blast_resistance_bps: 0,
            immovable: false,
        },
    ];

    let order_b = [order_a[4], order_a[2], order_a[0], order_a[3], order_a[1]];

    let mut solver_a = ExplosionBlastOcclusionSolver::default();
    let mut solver_b = ExplosionBlastOcclusionSolver::default();
    let fresh_hash = solver_a.state_hash();
    assert_eq!(fresh_hash, solver_b.state_hash());

    let out_a = solver_a.solve_blast(&spec, &order_a);
    let out_b = solver_b.solve_blast(&spec, &order_b);
    assert_eq!(out_a, out_b);
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());
    assert_eq!(solver_a.state_hash_hex(), solver_b.state_hash_hex());
    assert_ne!(solver_a.state_hash(), fresh_hash);

    solver_a.capture_pie_snapshot();
    let mid_hash = solver_a.state_hash();

    let mut next_spec = spec;
    next_spec.blast_id = 43;
    let _ = solver_a.solve_blast(&next_spec, &order_a);
    assert_ne!(solver_a.state_hash(), mid_hash);

    solver_a.restore_pie_snapshot();
    assert_eq!(solver_a.state_hash(), mid_hash);
    assert_eq!(solver_a.total_blasts_solved(), 1);

    solver_a.reset_for_pie();
    assert_eq!(solver_a.total_blasts_solved(), 0);
    assert_eq!(solver_a.last_blast_summary(), None);
    assert_eq!(solver_a.state_hash(), fresh_hash);
}
