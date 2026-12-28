use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_nav::{
    OrcaAgent, OrcaAgentId, OrcaConfig, OrcaCrowdSolver, OrcaDeadlockStatus, OrcaObstacleId,
    OrcaStaticSegment,
};

fn build_narrow_corridor_solver(reverse_registration: bool) -> OrcaCrowdSolver {
    let config = OrcaConfig {
        time_horizon: 2.0,
        time_horizon_obst: 0.8,
        neighbor_distance: 6.0,
        max_neighbors: 12,
        vertical_clearance: 2.0,
        deadlock_stall_ticks: 3,
        deadlock_progress_ratio: 0.30,
        deadlock_sidestep_strength: 0.70,
        deadlock_release_ticks: 6,
        min_clearance_margin: 0.02,
    };
    let mut solver = OrcaCrowdSolver::new(config);

    let walls = [
        OrcaStaticSegment::new(
            OrcaObstacleId(1),
            Vec2::new(-8.0, 1.05),
            Vec2::new(8.0, 1.05),
        ),
        OrcaStaticSegment::new(
            OrcaObstacleId(2),
            Vec2::new(-8.0, -1.05),
            Vec2::new(8.0, -1.05),
        ),
    ];

    let agents = [
        OrcaAgent::new(
            OrcaAgentId(101),
            Vec3::new(-3.0, 0.0, 0.0),
            Vec3::new(1.8, 0.0, 0.0),
            0.40,
            2.0,
        )
        .with_velocity(Vec3::new(1.8, 0.0, 0.0)),
        OrcaAgent::new(
            OrcaAgentId(202),
            Vec3::new(3.0, 0.0, 0.0),
            Vec3::new(-1.8, 0.0, 0.0),
            0.40,
            2.0,
        )
        .with_velocity(Vec3::new(-1.8, 0.0, 0.0)),
    ];

    if reverse_registration {
        for wall in walls.iter().rev() {
            solver.upsert_obstacle(*wall);
        }
        for agent in agents.iter().rev() {
            solver.upsert_agent(*agent);
        }
    } else {
        for wall in &walls {
            solver.upsert_obstacle(*wall);
        }
        for agent in &agents {
            solver.upsert_agent(*agent);
        }
    }

    solver
}

#[test]
fn narrow_corridor_deadlock_resolves_deterministically_without_wall_penetration() {
    let mut solver = build_narrow_corridor_solver(false);
    let mut saw_deadlock_or_clear_pass = false;
    let mut min_agent_dist = f32::MAX;

    for _ in 0..160 {
        let report = solver.step(0.05);
        if report.deadlock_resolutions > 0 {
            saw_deadlock_or_clear_pass = true;
        }
        let a = report.results[&OrcaAgentId(101)];
        let b = report.results[&OrcaAgentId(202)];

        // Static walls at z = +/-1.05, radius = 0.40 -> agent center must stay within |z| <= 0.65.
        assert!(
            a.position.z.abs() <= 0.65 + 1.0e-3,
            "agent 101 penetrated corridor wall: z={}",
            a.position.z
        );
        assert!(
            b.position.z.abs() <= 0.65 + 1.0e-3,
            "agent 202 penetrated corridor wall: z={}",
            b.position.z
        );

        let dist = (Vec2::new(a.position.x, a.position.z) - Vec2::new(b.position.x, b.position.z))
            .length();
        min_agent_dist = min_agent_dist.min(dist);
    }

    let final_a = solver.agent(OrcaAgentId(101)).unwrap();
    let final_b = solver.agent(OrcaAgentId(202)).unwrap();
    if final_a.position.x > 1.5 && final_b.position.x < -1.5 {
        saw_deadlock_or_clear_pass = true;
    }

    assert!(
        saw_deadlock_or_clear_pass,
        "expected agents to pass or trigger deadlock sidestep resolution"
    );
    assert!(
        final_a.position.x > 1.0 && final_b.position.x < -1.0,
        "opposing agents failed to clear narrow corridor: a.x={}, b.x={}",
        final_a.position.x,
        final_b.position.x
    );
    assert!(
        min_agent_dist >= 0.68,
        "excessive inter-agent overlap in narrow corridor: min_dist={min_agent_dist}"
    );
}

#[test]
fn double_run_and_out_of_order_registration_are_bit_for_bit_identical() {
    let mut solver_a = build_narrow_corridor_solver(false);
    let mut solver_b = build_narrow_corridor_solver(false);
    let mut solver_rev = build_narrow_corridor_solver(true);

    // Add an extra cluster of agents in different orders.
    let extra = [
        OrcaAgent::new(
            OrcaAgentId(50),
            Vec3::new(-4.5, 0.0, 0.25),
            Vec3::new(1.5, 0.0, 0.0),
            0.35,
            1.8,
        )
        .with_priority_weight(2.0),
        OrcaAgent::new(
            OrcaAgentId(12),
            Vec3::new(4.5, 0.0, -0.25),
            Vec3::new(-1.5, 0.0, 0.0),
            0.35,
            1.8,
        )
        .with_priority_weight(0.5),
        OrcaAgent::new(
            OrcaAgentId(77),
            Vec3::new(0.0, 3.5, 0.0),
            Vec3::new(1.0, 0.0, 0.0),
            0.40,
            2.0,
        ),
    ];

    for agent in &extra {
        solver_a.upsert_agent(*agent);
        solver_b.upsert_agent(*agent);
    }
    for agent in extra.iter().rev() {
        solver_rev.upsert_agent(*agent);
    }

    assert_eq!(solver_a.state_hash(), solver_b.state_hash());
    assert_eq!(solver_a.state_hash(), solver_rev.state_hash());

    for _ in 0..60 {
        let ra = solver_a.step(0.05);
        let rb = solver_b.step(0.05);
        let rr = solver_rev.step(0.05);
        assert_eq!(ra.state_hash, rb.state_hash);
        assert_eq!(ra.state_hash, rr.state_hash);
        assert_eq!(ra.results.len(), rr.results.len());
        for (id, res_a) in &ra.results {
            let res_r = &rr.results[id];
            assert_eq!(res_a.position.x.to_bits(), res_r.position.x.to_bits());
            assert_eq!(res_a.position.y.to_bits(), res_r.position.y.to_bits());
            assert_eq!(res_a.position.z.to_bits(), res_r.position.z.to_bits());
            assert_eq!(res_a.velocity.x.to_bits(), res_r.velocity.x.to_bits());
            assert_eq!(res_a.velocity.y.to_bits(), res_r.velocity.y.to_bits());
            assert_eq!(res_a.velocity.z.to_bits(), res_r.velocity.z.to_bits());
            assert_eq!(res_a.sidestep_sign, res_r.sidestep_sign);
            assert_eq!(res_a.deadlock_active, res_r.deadlock_active);
        }
    }
}

#[test]
fn static_obstacle_blocks_high_speed_tunneling_and_penetration() {
    let mut solver = OrcaCrowdSolver::new(OrcaConfig::default());
    // Solid wall along x = 1.0 from z = -5.0 to z = 5.0
    solver.upsert_obstacle(OrcaStaticSegment::new(
        OrcaObstacleId(7),
        Vec2::new(1.0, -5.0),
        Vec2::new(1.0, 5.0),
    ));
    solver.upsert_agent(
        OrcaAgent::new(
            OrcaAgentId(1),
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(20.0, 0.0, 0.0),
            0.4,
            20.0,
        )
        .with_velocity(Vec3::new(20.0, 0.0, 0.0)),
    );

    for _ in 0..20 {
        let report = solver.step(0.2);
        let agent = report.results[&OrcaAgentId(1)];
        assert!(
            agent.position.x <= 1.0 - 0.4 + 1.0e-3,
            "agent crossed or penetrated static wall at x=1.0: pos.x={}",
            agent.position.x
        );
    }
}

#[test]
fn time_horizon_changes_early_avoidance_response() {
    let mut short_horizon = OrcaCrowdSolver::new(OrcaConfig {
        time_horizon: 0.4,
        ..OrcaConfig::default()
    });
    let mut long_horizon = OrcaCrowdSolver::new(OrcaConfig {
        time_horizon: 3.0,
        ..OrcaConfig::default()
    });

    for solver in [&mut short_horizon, &mut long_horizon] {
        solver.upsert_agent(
            OrcaAgent::new(
                OrcaAgentId(1),
                Vec3::new(-2.5, 0.0, 0.0),
                Vec3::new(2.0, 0.0, 0.0),
                0.4,
                2.0,
            )
            .with_velocity(Vec3::new(2.0, 0.0, 0.0)),
        );
        solver.upsert_agent(
            OrcaAgent::new(
                OrcaAgentId(2),
                Vec3::new(2.5, 0.0, 0.0),
                Vec3::new(-2.0, 0.0, 0.0),
                0.4,
                2.0,
            )
            .with_velocity(Vec3::new(-2.0, 0.0, 0.0)),
        );
    }

    let v_short = short_horizon.solve_velocities(0.05)[&OrcaAgentId(1)];
    let v_long = long_horizon.solve_velocities(0.05)[&OrcaAgentId(1)];
    let dev_short = (Vec2::new(v_short.x, v_short.z) - Vec2::new(2.0, 0.0)).length();
    let dev_long = (Vec2::new(v_long.x, v_long.z) - Vec2::new(2.0, 0.0)).length();
    assert!(
        dev_long > dev_short,
        "longer time_horizon should start steering earlier: dev_long={dev_long}, dev_short={dev_short}"
    );
}

#[test]
fn pie_participant_zero_residue_snapshot_and_reset() {
    let mut solver = build_narrow_corridor_solver(false);
    // Advance a few ticks so internal state (tick, positions, deadlock records) is non-trivial.
    for _ in 0..10 {
        let _ = solver.step(0.05);
    }

    let before_hash = PieParticipant::state_hash(&solver);
    assert_eq!(
        solver.participant_name(),
        "unbound_engine_nav::crowd_orca::solver"
    );
    solver.capture_pie_snapshot();

    // Mutate heavily during PIE play session.
    solver.upsert_agent(OrcaAgent::new(
        OrcaAgentId(999),
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::new(1.0, 0.0, 0.0),
        0.5,
        3.0,
    ));
    solver.upsert_obstacle(OrcaStaticSegment::new(
        OrcaObstacleId(99),
        Vec2::new(-1.0, 0.5),
        Vec2::new(1.0, 0.5),
    ));
    for _ in 0..25 {
        let _ = solver.step(0.05);
    }
    assert_ne!(PieParticipant::state_hash(&solver), before_hash);

    // Restore snapshot: hash and full state must match bit-for-bit with zero residue.
    solver.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&solver), before_hash);
    assert!(solver.agent(OrcaAgentId(999)).is_none());
    assert!(!solver.obstacles().contains_key(&OrcaObstacleId(99)));
    assert_eq!(solver.tick(), 10);

    // Reset PIE state should match a clean solver with the same config.
    let fresh = OrcaCrowdSolver::new(solver.config());
    solver.reset_pie_state();
    assert_eq!(solver.state_hash(), fresh.state_hash());
    assert_eq!(
        solver.deadlock_status(OrcaAgentId(101)),
        OrcaDeadlockStatus::Clear
    );
}
