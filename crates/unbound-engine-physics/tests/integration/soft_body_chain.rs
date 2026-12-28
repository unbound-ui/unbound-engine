use std::f32::consts::FRAC_PI_4;

use glam::Vec3;
use unbound_engine_core::PieParticipant;
use unbound_engine_physics::{
    AngleLimitConstraint, ChainId, ChainNode, ChainState, DistanceConstraint,
    SOFT_BODY_CHAIN_HASH_DOMAIN, SoftBodyChainConfig, SoftBodyChainError, SoftBodyChainSolver,
    det_acos, det_sqrt,
};

fn build_multi_chain_solver() -> SoftBodyChainSolver {
    let config = SoftBodyChainConfig {
        damping: 0.02,
        gravity: [0.0, -9.81, 0.0],
        solver_iterations: 10,
        max_speed: 40.0,
        max_stretch_ratio: 1.1,
    };

    let rope_a = ChainState::rope(
        [0.0, 5.0, 0.0],
        [4.0, 5.0, 0.0],
        8,
        0.5,
        true,
        false,
        config,
    );
    let mut rope_b = ChainState::rope(
        [-2.0, 4.0, 1.0],
        [2.0, 4.0, 1.0],
        6,
        0.8,
        true,
        true,
        config,
    );
    rope_b
        .angle_constraints
        .push(AngleLimitConstraint::new(0, 1, 2, FRAC_PI_4).with_stiffness(0.8));

    // Deliberately pass out-of-order ChainIds to verify BTreeMap ordering independence.
    SoftBodyChainSolver::with_chains(
        config,
        [(ChainId::new(20), rope_b), (ChainId::new(10), rope_a)],
    )
}

#[test]
fn multi_chain_deterministic_replay_and_insertion_order_independence() {
    assert_eq!(
        SOFT_BODY_CHAIN_HASH_DOMAIN,
        b"unbound.physics.soft_body_chain.v1"
    );

    let config = SoftBodyChainConfig {
        damping: 0.02,
        gravity: [0.0, -9.81, 0.0],
        solver_iterations: 10,
        max_speed: 40.0,
        max_stretch_ratio: 1.1,
    };

    let rope_a = ChainState::rope(
        [0.0, 5.0, 0.0],
        [4.0, 5.0, 0.0],
        8,
        0.5,
        true,
        false,
        config,
    );
    let rope_b = ChainState::rope(
        [-2.0, 4.0, 1.0],
        [2.0, 4.0, 1.0],
        6,
        0.8,
        true,
        true,
        config,
    );

    let mut solver_ab = SoftBodyChainSolver::with_chains(
        config,
        [
            (ChainId::new(1), rope_a.clone()),
            (ChainId::new(2), rope_b.clone()),
        ],
    );
    let mut solver_ba = SoftBodyChainSolver::with_chains(
        config,
        [(ChainId::new(2), rope_b), (ChainId::new(1), rope_a)],
    );

    assert_eq!(solver_ab.state_hash(), solver_ba.state_hash());
    let dt = 1.0 / 60.0;

    for tick in 0..120_u32 {
        let wind = [1.5, 0.0, if tick % 30 < 15 { 0.8 } else { -0.8 }];
        if tick == 20 {
            solver_ab
                .apply_node_impulse(ChainId::new(1), 4, [0.0, 2.0, 1.5])
                .expect("impulse on solver_ab must succeed");
            solver_ba
                .apply_node_impulse(ChainId::new(1), 4, [0.0, 2.0, 1.5])
                .expect("impulse on solver_ba must succeed");
        }
        if tick == 50 {
            solver_ab
                .set_node_anchor(ChainId::new(1), 0, [0.5, 5.2, 0.0], true)
                .expect("anchor update on solver_ab must succeed");
            solver_ba
                .set_node_anchor(ChainId::new(1), 0, [0.5, 5.2, 0.0], true)
                .expect("anchor update on solver_ba must succeed");
        }

        let rep_ab = solver_ab.step_with_wind(dt, wind);
        let rep_ba = solver_ba.step_with_wind(dt, wind);
        assert_eq!(rep_ab, rep_ba, "step report diverged at tick {tick}");
    }

    assert_eq!(solver_ab.state_hash(), solver_ba.state_hash());
    assert_eq!(solver_ab.state_hash_hex(), solver_ba.state_hash_hex());
}

#[test]
fn hanging_rope_anchor_update_wind_impulse_and_overstretch_rebound() {
    let config = SoftBodyChainConfig {
        damping: 0.01,
        gravity: [0.0, -9.81, 0.0],
        solver_iterations: 1,
        max_speed: 100.0,
        max_stretch_ratio: 1.05,
    };

    // Build a 2-node rope with soft stiffness so an extreme impulse triggers hard rebound.
    let mut chain = ChainState::new(config);
    chain.nodes.push(ChainNode::pinned([0.0, 10.0, 0.0]));
    chain.nodes.push(ChainNode::dynamic([0.0, 9.0, 0.0], 1.0));
    chain.distance_constraints.push(
        DistanceConstraint::new(0, 1, 1.0)
            .with_stiffness(0.1)
            .with_max_stretch_ratio(1.05),
    );

    let mut solver = SoftBodyChainSolver::new(config);
    solver
        .insert_chain(ChainId::new(7), chain)
        .expect("insert chain must succeed");

    // Apply strong downward impulse to overstretch beyond 1.05 * rest_length.
    solver
        .apply_node_impulse(ChainId::new(7), 1, [0.0, -50.0, 0.0])
        .expect("impulse must succeed");
    let report = solver.step(1.0 / 60.0);
    assert!(
        report.total_rebound_corrections >= 1,
        "extreme downward impulse must trigger overstretch rebound clamp"
    );

    let updated = solver.chain(ChainId::new(7)).expect("chain must exist");
    let p0 = Vec3::from_array(updated.nodes[0].position);
    let p1 = Vec3::from_array(updated.nodes[1].position);
    let dist = det_sqrt((p1 - p0).length_squared());
    assert!(
        dist <= 1.05 + 1.0e-4,
        "rebound clamp must enforce max stretch <= 1.05m, got {dist}"
    );
    assert_eq!(updated.nodes[0].position, [0.0, 10.0, 0.0]);

    // Move pinned anchor and inject lateral wind force.
    solver
        .set_node_anchor(ChainId::new(7), 0, [2.0, 10.0, 0.0], true)
        .expect("anchor update must succeed");
    solver
        .apply_chain_force(ChainId::new(7), [15.0, 0.0, 0.0])
        .expect("chain force must succeed");
    let _ = solver.step(1.0 / 60.0);

    let after_wind = solver.chain(ChainId::new(7)).expect("chain must exist");
    assert_eq!(after_wind.nodes[0].position, [2.0, 10.0, 0.0]);
    assert!(
        after_wind.nodes[1].position[0] > 0.0,
        "anchor move + positive X force must pull dynamic node toward +X"
    );
}

#[test]
fn angle_limit_constraint_restricts_sharp_bend() {
    let config = SoftBodyChainConfig {
        damping: 0.0,
        gravity: [0.0, 0.0, 0.0],
        solver_iterations: 12,
        max_speed: 50.0,
        max_stretch_ratio: 2.0,
    };

    let mut chain = ChainState::new(config);
    // 90-degree bend: A(0, 1, 0) -> Pivot(0, 0, 0) -> B(1, 0, 0)
    chain.nodes.push(ChainNode::pinned([0.0, 1.0, 0.0]));
    chain.nodes.push(ChainNode::pinned([0.0, 0.0, 0.0]));
    chain.nodes.push(ChainNode::dynamic([1.0, 0.0, 0.0], 1.0));
    chain
        .distance_constraints
        .push(DistanceConstraint::new(1, 2, 1.0));

    let mut solver = SoftBodyChainSolver::new(config);
    solver
        .insert_chain(ChainId::new(3), chain)
        .expect("insert chain must succeed");
    solver
        .add_angle_constraint(
            ChainId::new(3),
            AngleLimitConstraint::new(0, 1, 2, FRAC_PI_4).with_stiffness(1.0),
        )
        .expect("angle constraint must succeed");

    let _ = solver.step(1.0 / 60.0);

    let state = solver.chain(ChainId::new(3)).expect("chain must exist");
    let p0 = Vec3::from_array(state.nodes[0].position);
    let p1 = Vec3::from_array(state.nodes[1].position);
    let p2 = Vec3::from_array(state.nodes[2].position);
    let u1 = (p1 - p0).normalize();
    let u2 = (p2 - p1).normalize();
    let bend_angle = det_acos(u1.dot(u2).clamp(-1.0, 1.0));
    assert!(
        bend_angle <= FRAC_PI_4 + 1.0e-3,
        "angle constraint must limit bend to <= pi/4 ({FRAC_PI_4}), got {bend_angle}"
    );
}

#[test]
fn extreme_edge_cases_zero_panic_and_explicit_errors() {
    let bad_config = SoftBodyChainConfig {
        damping: f32::NAN,
        gravity: [f32::NAN, f32::NEG_INFINITY, f32::INFINITY],
        solver_iterations: 9_999,
        max_speed: f32::NAN,
        max_stretch_ratio: -5.0,
    };

    // Empty chain, single-node chain, and zero-rest-length coincident chain.
    let empty_chain = ChainState::new(bad_config);
    let single_node = ChainState::rope(
        [1.0, 2.0, 3.0],
        [1.0, 2.0, 3.0],
        0,
        1.0,
        false,
        false,
        bad_config,
    );
    let mut degenerate = ChainState::new(bad_config);
    degenerate.nodes.push(ChainNode {
        pinned: false,
        inv_mass: f32::NAN,
        position: [f32::NAN, 0.0, 0.0],
        prev_position: [f32::INFINITY, 0.0, 0.0],
    });
    degenerate.nodes.push(ChainNode {
        pinned: false,
        inv_mass: 1.0,
        position: [0.0, 0.0, 0.0],
        prev_position: [0.0, 0.0, 0.0],
    });
    degenerate
        .distance_constraints
        .push(DistanceConstraint::new(0, 1, 0.0));
    degenerate
        .distance_constraints
        .push(DistanceConstraint::new(0, 1, 1.0));

    let mut solver = SoftBodyChainSolver::with_chains(
        bad_config,
        [
            (ChainId::new(1), empty_chain),
            (ChainId::new(2), single_node),
            (ChainId::new(3), degenerate),
        ],
    );

    // Explicit error validation checks.
    assert!(matches!(
        solver.step_checked(0.0, [0.0, 0.0, 0.0]),
        Err(SoftBodyChainError::InvalidTimestep(_))
    ));
    assert!(matches!(
        solver.step_checked(-0.016, [0.0, 0.0, 0.0]),
        Err(SoftBodyChainError::InvalidTimestep(_))
    ));
    assert!(matches!(
        solver.step_checked(f32::NAN, [0.0, 0.0, 0.0]),
        Err(SoftBodyChainError::InvalidTimestep(_))
    ));
    assert!(matches!(
        solver.step_checked(1.0 / 60.0, [f32::NAN, 0.0, 0.0]),
        Err(SoftBodyChainError::NonFiniteInput {
            field: "wind_force"
        })
    ));
    assert!(matches!(
        solver.set_node_anchor(ChainId::new(2), 0, [f32::INFINITY, 0.0, 0.0], true),
        Err(SoftBodyChainError::NonFiniteInput { field: "position" })
    ));
    assert!(matches!(
        solver.apply_chain_force(ChainId::new(999), [1.0, 0.0, 0.0]),
        Err(SoftBodyChainError::ChainNotFound(ChainId(999)))
    ));
    assert!(matches!(
        solver.add_distance_constraint(ChainId::new(3), DistanceConstraint::new(0, 1, -1.0)),
        Err(SoftBodyChainError::InvalidRestLength(_))
    ));

    // Tolerant step API must never panic and must keep all node coordinates finite.
    for &dt in &[0.0_f32, -1.0 / 60.0, f32::NAN, f32::INFINITY, 1.0 / 60.0] {
        let rep = solver.step_with_wind(dt, [f32::NAN, f32::INFINITY, -f32::INFINITY]);
        assert!(rep.sanitized_input_count > 0);
        assert!(rep.max_stretch_error.is_finite());
        for chain in solver.chains().values() {
            for node in &chain.nodes {
                assert!(node.position.iter().all(|c| c.is_finite()));
                assert!(node.prev_position.iter().all(|c| c.is_finite()));
            }
        }
    }
}

#[test]
fn pie_snapshot_restore_and_zero_residue_reset() {
    let mut solver = build_multi_chain_solver();
    let initial_hash = solver.state_hash();
    let initial_hex = solver.state_hash_hex();
    let dt = 1.0 / 60.0;

    assert_eq!(solver.participant_name(), "physics.soft_body_chain_solver");

    // Advance 30 ticks and capture mid-run PIE snapshot.
    for _ in 0..30 {
        let _ = solver.step_with_wind(dt, [0.5, 0.0, 0.25]);
    }
    solver.capture_pie_snapshot();
    let mid_hash = solver.state_hash();
    assert_ne!(mid_hash, initial_hash);

    // Mutate further: add a temporary chain, inject impulses, move anchor, step 40 more ticks.
    solver
        .insert_chain(
            ChainId::new(99),
            ChainState::rope(
                [0.0, 2.0, 0.0],
                [1.0, 2.0, 0.0],
                3,
                1.0,
                true,
                false,
                SoftBodyChainConfig::default(),
            ),
        )
        .expect("temp chain insert must succeed");
    solver
        .apply_node_impulse(ChainId::new(10), 4, [3.0, 5.0, -2.0])
        .expect("impulse must succeed");
    for _ in 0..40 {
        let _ = solver.step_with_wind(dt, [-2.0, 0.0, 1.0]);
    }
    assert_ne!(solver.state_hash(), mid_hash);

    // Restore PIE snapshot -> exact mid-run state_hash and chain count.
    solver.restore_pie_snapshot();
    assert_eq!(solver.state_hash(), mid_hash);
    assert_eq!(solver.chain_count(), 2);
    assert_eq!(solver.step_count(), 30);

    // Zero-residue PIE reset -> exact initial state_hash and deterministic replay parity.
    solver.reset_pie_state();
    assert_eq!(solver.step_count(), 0);
    assert_eq!(solver.total_sanitized_inputs(), 0);
    assert_eq!(solver.chain_count(), 2);
    assert_eq!(solver.state_hash(), initial_hash);
    assert_eq!(solver.state_hash_hex(), initial_hex);

    // Replaying 15 ticks after PIE reset must match a brand-new solver bit-for-bit.
    let mut fresh = build_multi_chain_solver();
    for tick in 0..15_u32 {
        let wind = [0.75, 0.0, -0.3];
        let post_reset = solver.step_with_wind(dt, wind);
        let fresh_rep = fresh.step_with_wind(dt, wind);
        assert_eq!(
            post_reset, fresh_rep,
            "post-PIE-reset replay diverged at tick {tick}"
        );
    }
}
