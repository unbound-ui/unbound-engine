use std::collections::BTreeMap;

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    GrappleTetherConstraintSolver, TetherBodySample, TetherError, TetherId, TetherSpec,
    TetherState, Vec3Mm,
};

fn make_spec(anchor_mm: Vec3Mm, rest_length_mm: u64, snap_tension_threshold: u64) -> TetherSpec {
    TetherSpec {
        anchor_mm,
        rest_length_mm,
        min_length_mm: 500,
        max_length_mm: 12_000,
        stiffness_permille: 1_000,
        damping_permille: 250,
        snap_tension_threshold,
    }
}

#[test]
fn grapple_tether_unilateral_slack_taut_and_inward_pull() {
    let mut solver = GrappleTetherConstraintSolver::new();
    solver
        .attach_tether(TetherId(1), make_spec(Vec3Mm::new(0, 10_000, 0), 5_000, 0))
        .expect("attach must succeed");

    let mut samples = BTreeMap::new();
    // Distance = 3_000 mm <= 5_000 mm -> Slack (zero push!)
    samples.insert(
        TetherId(1),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(0, 7_000, 0),
            body_vel_mm_s: Vec3Mm::new(0, -1_000, 0),
            inv_mass_micro: 1_000_000,
        },
    );
    let slack_out = solver.step_all(&samples, 16);
    assert_eq!(slack_out.len(), 1);
    assert_eq!(slack_out[0].state, TetherState::Slack);
    assert_eq!(slack_out[0].current_length_mm, 3_000);
    assert_eq!(slack_out[0].stretch_mm, 0);
    assert_eq!(slack_out[0].tension_magnitude, 0);
    assert_eq!(slack_out[0].delta_vel_mm_s, Vec3Mm::ZERO);
    assert_eq!(slack_out[0].pos_correction_mm, Vec3Mm::ZERO);
    assert_eq!(solver.tether_state(TetherId(1)), Some(TetherState::Slack));

    // Distance = 8_000 mm > 5_000 mm -> Taut, pulls +Y toward anchor at y=10_000
    samples.insert(
        TetherId(1),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(0, 2_000, 0),
            body_vel_mm_s: Vec3Mm::new(0, -2_000, 0),
            inv_mass_micro: 1_000_000,
        },
    );
    let taut_out = solver.step_all(&samples, 16);
    assert_eq!(taut_out.len(), 1);
    assert_eq!(taut_out[0].state, TetherState::Taut);
    assert_eq!(taut_out[0].current_length_mm, 8_000);
    assert_eq!(taut_out[0].stretch_mm, 3_000);
    // spring = 3_000 * 1_000 / 1_000 = 3_000; outward vel = 2_000 -> damping = 500; total = 3_500
    assert_eq!(taut_out[0].tension_magnitude, 3_500);
    assert_eq!(taut_out[0].delta_vel_mm_s, Vec3Mm::new(0, 56, 0));
    assert_eq!(taut_out[0].pos_correction_mm, Vec3Mm::new(0, 3_000, 0));
    assert_eq!(solver.tether_state(TetherId(1)), Some(TetherState::Taut));
}

#[test]
fn grapple_tether_reel_anchor_update_and_irreversible_snap() {
    let mut solver = GrappleTetherConstraintSolver::new();
    solver
        .attach_tether(TetherId(10), make_spec(Vec3Mm::ZERO, 4_000, 5_000))
        .expect("attach");

    assert_eq!(solver.reel_length_mm(TetherId(10), -10_000), Ok(500));
    assert_eq!(solver.reel_length_mm(TetherId(10), 50_000), Ok(12_000));
    assert_eq!(solver.reel_length_mm(TetherId(10), -9_000), Ok(3_000));

    solver
        .update_anchor_mm(TetherId(10), Vec3Mm::new(1_000, 0, 0))
        .expect("update anchor");

    let mut samples = BTreeMap::new();
    // Distance from (1_000, 0, 0) to (10_000, 0, 0) is 9_000 mm -> stretch = 6_000 mm -> tension = 6_000 > 5_000 -> Snapped
    samples.insert(
        TetherId(10),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(10_000, 0, 0),
            body_vel_mm_s: Vec3Mm::ZERO,
            inv_mass_micro: 1_000_000,
        },
    );
    let snap_out = solver.step_all(&samples, 16);
    assert_eq!(snap_out[0].state, TetherState::Snapped);
    assert_eq!(snap_out[0].tension_magnitude, 6_000);
    assert_eq!(snap_out[0].delta_vel_mm_s, Vec3Mm::ZERO);
    assert_eq!(snap_out[0].pos_correction_mm, Vec3Mm::ZERO);

    // Move closer to anchor: snapped tether must stay Snapped and never re-engage
    samples.insert(
        TetherId(10),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(2_000, 0, 0),
            body_vel_mm_s: Vec3Mm::ZERO,
            inv_mass_micro: 1_000_000,
        },
    );
    let post_snap = solver.step_all(&samples, 16);
    assert_eq!(post_snap[0].state, TetherState::Snapped);
    assert_eq!(post_snap[0].delta_vel_mm_s, Vec3Mm::ZERO);
    assert_eq!(post_snap[0].pos_correction_mm, Vec3Mm::ZERO);
    assert_eq!(
        solver.reel_length_mm(TetherId(10), 100),
        Err(TetherError::TetherSnapped(TetherId(10)))
    );
}

#[test]
fn grapple_tether_insertion_order_independence_and_zero_mass_dt_guards() {
    let ids_a = [TetherId(30), TetherId(10), TetherId(20)];
    let ids_b = [TetherId(10), TetherId(20), TetherId(30)];

    let mut solver_a = GrappleTetherConstraintSolver::new();
    let mut solver_b = GrappleTetherConstraintSolver::new();

    for &id in &ids_a {
        solver_a
            .attach_tether(
                id,
                make_spec(Vec3Mm::new(id.0 as i64 * 100, 0, 0), 2_000, 20_000),
            )
            .expect("attach a");
    }
    for &id in &ids_b {
        solver_b
            .attach_tether(
                id,
                make_spec(Vec3Mm::new(id.0 as i64 * 100, 0, 0), 2_000, 20_000),
            )
            .expect("attach b");
    }
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());

    let mut samples = BTreeMap::new();
    samples.insert(
        TetherId(10),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(5_000, 3_000, 0),
            body_vel_mm_s: Vec3Mm::new(500, 500, 0),
            inv_mass_micro: 0, // infinite mass -> zero impulse
        },
    );
    samples.insert(
        TetherId(20),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(2_000, 0, 0), // coincident -> Slack
            body_vel_mm_s: Vec3Mm::ZERO,
            inv_mass_micro: 1_000_000,
        },
    );
    samples.insert(
        TetherId(30),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(9_000, 4_000, 0),
            body_vel_mm_s: Vec3Mm::new(1_000, 0, 0),
            inv_mass_micro: 500_000,
        },
    );

    let out_a = solver_a.step_all(&samples, 16);
    let out_b = solver_b.step_all(&samples, 16);

    assert_eq!(out_a, out_b);
    assert_eq!(
        out_a.iter().map(|o| o.tether_id).collect::<Vec<_>>(),
        vec![TetherId(10), TetherId(20), TetherId(30)]
    );
    // Infinite-mass body gets zero velocity/position correction even while Taut
    assert_eq!(out_a[0].state, TetherState::Taut);
    assert_eq!(out_a[0].delta_vel_mm_s, Vec3Mm::ZERO);
    assert_eq!(out_a[0].pos_correction_mm, Vec3Mm::ZERO);
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());
}

#[test]
fn grapple_tether_pie_participant_snapshot_reset_and_restore_zero_residue() {
    let fresh_hash = GrappleTetherConstraintSolver::new().state_hash();

    let mut solver = GrappleTetherConstraintSolver::new();
    assert_eq!(
        solver.participant_name(),
        "physics.grapple_tether_constraint_solver"
    );

    solver
        .attach_tether(TetherId(1), make_spec(Vec3Mm::ZERO, 3_000, 15_000))
        .expect("attach");

    let mut samples = BTreeMap::new();
    samples.insert(
        TetherId(1),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(4_500, 0, 0),
            body_vel_mm_s: Vec3Mm::new(200, 0, 0),
            inv_mass_micro: 1_000_000,
        },
    );
    let _ = solver.step_all(&samples, 16);
    let pre_pie_hash = PieParticipant::state_hash(&solver);
    assert_ne!(pre_pie_hash, fresh_hash);

    // Capture PIE snapshot, mutate heavily (add tether, snap tether 1, step)
    solver.capture_pie_snapshot();
    solver
        .attach_tether(TetherId(2), make_spec(Vec3Mm::new(100, 200, 300), 1_000, 0))
        .expect("attach 2");
    samples.insert(
        TetherId(1),
        TetherBodySample {
            body_pos_mm: Vec3Mm::new(30_000, 0, 0),
            body_vel_mm_s: Vec3Mm::ZERO,
            inv_mass_micro: 1_000_000,
        },
    );
    let _ = solver.step_all(&samples, 16);
    assert_eq!(solver.tether_state(TetherId(1)), Some(TetherState::Snapped));
    assert_ne!(solver.state_hash(), pre_pie_hash);

    // Reset PIE state -> must match brand new solver hash with zero residue
    solver.reset_pie_state();
    assert_eq!(solver.len(), 0);
    assert_eq!(solver.step_count(), 0);
    assert_eq!(solver.state_hash(), fresh_hash);

    // Restore PIE snapshot -> must match pre-PIE hash bit-for-bit
    solver.restore_pie_snapshot();
    assert_eq!(solver.tether_state(TetherId(1)), Some(TetherState::Taut));
    assert_eq!(solver.tether_state(TetherId(2)), None);
    assert_eq!(solver.state_hash(), pre_pie_hash);
}
