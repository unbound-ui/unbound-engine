use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    BASELINE_COST_MULTIPLIER_BPS, CongestionConfig, CorridorEdgeId, CorridorSpec, NavAgentId,
    NavCongestionReroutePlanner, RerouteDirective,
};

fn default_test_config() -> CongestionConfig {
    CongestionConfig {
        congestion_threshold_bps: 15_000,
        clear_threshold_bps: 10_000,
        decay_per_tick: 2_500,
        max_reroutes_per_tick: 4,
        reroute_cooldown_ticks: 2,
    }
}

#[test]
fn unregistered_corridor_returns_baseline_and_safe_defaults() {
    let mut planner = NavCongestionReroutePlanner::new(default_test_config());
    let unknown = CorridorEdgeId(999);

    assert_eq!(
        planner.corridor_cost_multiplier_bps(unknown),
        BASELINE_COST_MULTIPLIER_BPS
    );
    assert!(!planner.is_congested(unknown));
    assert!(!planner.is_corrupted_or_congested(unknown));
    assert_eq!(planner.corridor_occupancy(unknown), 0);
    assert_eq!(planner.corridor_heat_bps(unknown), 0);

    planner.report_agent_corridor(NavAgentId(1), unknown, true);
    assert_eq!(planner.agent_count(), 0);
    assert!(!planner.remove_agent(NavAgentId(1)));
    assert!(planner.tick().is_empty());
}

#[test]
fn zero_capacity_and_sub_baseline_penalty_are_clamped_without_panic() {
    let mut planner = NavCongestionReroutePlanner::new(CongestionConfig {
        congestion_threshold_bps: 15_000,
        clear_threshold_bps: 10_000,
        decay_per_tick: 5_000,
        max_reroutes_per_tick: 8,
        reroute_cooldown_ticks: 1,
    });
    let edge = CorridorEdgeId(1);
    planner.register_corridor(CorridorSpec {
        edge_id: edge,
        nominal_capacity: 0,
        max_penalty_bps: 2_500,
    });

    let sanitized = planner.corridor_spec(edge).expect("corridor registered");
    assert_eq!(sanitized.nominal_capacity, 1);
    assert_eq!(sanitized.max_penalty_bps, BASELINE_COST_MULTIPLIER_BPS);

    planner.report_agent_corridor(NavAgentId(1), edge, false);
    planner.report_agent_corridor(NavAgentId(2), edge, true);

    let directives = planner.tick();
    assert!(planner.is_congested(edge));
    assert!(planner.is_corrupted_or_congested(edge));
    assert_eq!(
        planner.corridor_cost_multiplier_bps(edge),
        BASELINE_COST_MULTIPLIER_BPS
    );
    assert_eq!(directives.len(), 2);
    assert!(
        directives
            .iter()
            .all(|d| d.penalty_bps == BASELINE_COST_MULTIPLIER_BPS)
    );
}

#[test]
fn hysteresis_and_heat_decay_prevent_congestion_chatter() {
    let mut planner = NavCongestionReroutePlanner::new(CongestionConfig {
        congestion_threshold_bps: 15_000,
        clear_threshold_bps: 10_000,
        decay_per_tick: 2_000,
        max_reroutes_per_tick: 0,
        reroute_cooldown_ticks: 0,
    });
    let edge = CorridorEdgeId(10);
    planner.register_corridor(CorridorSpec {
        edge_id: edge,
        nominal_capacity: 2,
        max_penalty_bps: 25_000,
    });

    // 2/2 = 10,000 bps -> below 15,000 threshold, not congested.
    planner.report_agent_corridor(NavAgentId(1), edge, false);
    planner.report_agent_corridor(NavAgentId(2), edge, false);
    let _ = planner.tick();
    assert!(!planner.is_congested(edge));
    assert_eq!(planner.corridor_heat_bps(edge), 10_000);
    assert_eq!(planner.corridor_cost_multiplier_bps(edge), 10_000);

    // 3/2 = 15,000 bps -> crosses threshold, congested!
    planner.report_agent_corridor(NavAgentId(3), edge, false);
    let _ = planner.tick();
    assert!(planner.is_congested(edge));
    assert_eq!(planner.corridor_heat_bps(edge), 15_000);
    assert_eq!(planner.corridor_cost_multiplier_bps(edge), 15_000);

    // Drop back to 2/2 = 10,000 bps; heat decays 15,000 -> 13,000 -> 11,000 -> 10,000.
    assert!(planner.remove_agent(NavAgentId(3)));
    let _ = planner.tick();
    assert_eq!(planner.corridor_heat_bps(edge), 13_000);
    assert!(planner.is_congested(edge));
    assert_eq!(planner.corridor_cost_multiplier_bps(edge), 13_000);

    let _ = planner.tick();
    assert_eq!(planner.corridor_heat_bps(edge), 11_000);
    assert!(planner.is_congested(edge));

    let _ = planner.tick();
    assert_eq!(planner.corridor_heat_bps(edge), 10_000);
    assert!(!planner.is_congested(edge));
    assert_eq!(planner.corridor_cost_multiplier_bps(edge), 10_000);

    // Remove remaining agents and verify heat decays monotonically down to 0.
    assert!(planner.remove_agent(NavAgentId(1)));
    assert!(planner.remove_agent(NavAgentId(2)));
    for expected in [8_000, 6_000, 4_000, 2_000, 0, 0] {
        let _ = planner.tick();
        assert_eq!(planner.corridor_heat_bps(edge), expected);
        assert_eq!(
            planner.corridor_cost_multiplier_bps(edge),
            BASELINE_COST_MULTIPLIER_BPS
        );
    }
}

#[test]
fn reroute_budget_priority_ordering_and_cooldown_are_deterministic() {
    let mut planner = NavCongestionReroutePlanner::new(CongestionConfig {
        congestion_threshold_bps: 15_000,
        clear_threshold_bps: 10_000,
        decay_per_tick: 1_000,
        max_reroutes_per_tick: 3,
        reroute_cooldown_ticks: 2,
    });
    let edge_a = CorridorEdgeId(1); // will reach 20,000 bps (4/2)
    let edge_b = CorridorEdgeId(2); // will reach 15,000 bps (3/2)

    planner.register_corridor(CorridorSpec {
        edge_id: edge_a,
        nominal_capacity: 2,
        max_penalty_bps: 30_000,
    });
    planner.register_corridor(CorridorSpec {
        edge_id: edge_b,
        nominal_capacity: 2,
        max_penalty_bps: 25_000,
    });

    // Edge A: agents 10 (not stalled), 20 (stalled), 30 (not stalled), 5 (stalled)
    planner.report_agent_corridor(NavAgentId(10), edge_a, false);
    planner.report_agent_corridor(NavAgentId(20), edge_a, true);
    planner.report_agent_corridor(NavAgentId(30), edge_a, false);
    planner.report_agent_corridor(NavAgentId(5), edge_a, true);

    // Edge B: agents 1 (stalled), 2 (not stalled), 3 (not stalled)
    planner.report_agent_corridor(NavAgentId(1), edge_b, true);
    planner.report_agent_corridor(NavAgentId(2), edge_b, false);
    planner.report_agent_corridor(NavAgentId(3), edge_b, false);

    // Tick 1: stalled first, then higher overload (edge A 20k > edge B 15k), then NavAgentId asc:
    // 1. (stalled=true, 20k, id=5)
    // 2. (stalled=true, 20k, id=20)
    // 3. (stalled=true, 15k, id=1)
    let tick1 = planner.tick();
    assert_eq!(
        tick1,
        vec![
            RerouteDirective {
                agent_id: NavAgentId(5),
                congested_edge: edge_a,
                penalty_bps: 20_000,
            },
            RerouteDirective {
                agent_id: NavAgentId(20),
                congested_edge: edge_a,
                penalty_bps: 20_000,
            },
            RerouteDirective {
                agent_id: NavAgentId(1),
                congested_edge: edge_b,
                penalty_bps: 15_000,
            },
        ]
    );
    assert!(planner.is_agent_on_cooldown(NavAgentId(5)));
    assert!(planner.is_agent_on_cooldown(NavAgentId(20)));
    assert!(planner.is_agent_on_cooldown(NavAgentId(1)));

    // Tick 2: agents 5, 20, 1 are on cooldown (until tick 3), so non-stalled agents win:
    // Edge A (20k): 10, 30; Edge B (15k): 2
    let tick2 = planner.tick();
    assert_eq!(
        tick2.iter().map(|d| d.agent_id).collect::<Vec<_>>(),
        vec![NavAgentId(10), NavAgentId(30), NavAgentId(2)]
    );

    // Tick 3: agents 5, 20, 1 are STILL on their 2nd cooldown tick; agents 10, 30, 2 on 1st cooldown tick.
    // Only agent 3 is eligible.
    let tick3 = planner.tick();
    assert_eq!(
        tick3.iter().map(|d| d.agent_id).collect::<Vec<_>>(),
        vec![NavAgentId(3)]
    );

    // Tick 4: agents 5, 20, 1 exit cooldown and win priority again.
    let tick4 = planner.tick();
    assert_eq!(
        tick4.iter().map(|d| d.agent_id).collect::<Vec<_>>(),
        vec![NavAgentId(5), NavAgentId(20), NavAgentId(1)]
    );
}

#[test]
fn cost_multiplier_clamps_to_max_penalty_and_agent_migration_updates_occupancy() {
    let mut planner = NavCongestionReroutePlanner::new(default_test_config());
    let edge_a = CorridorEdgeId(1);
    let edge_b = CorridorEdgeId(2);
    planner.register_corridor(CorridorSpec {
        edge_id: edge_a,
        nominal_capacity: 1,
        max_penalty_bps: 18_000,
    });
    planner.register_corridor(CorridorSpec {
        edge_id: edge_b,
        nominal_capacity: 2,
        max_penalty_bps: 22_000,
    });

    for id in 1..=5 {
        planner.report_agent_corridor(NavAgentId(id), edge_a, false);
    }
    let _ = planner.tick();
    // 5/1 = 50,000 bps heat, clamped to max_penalty_bps = 18,000.
    assert_eq!(planner.corridor_cost_multiplier_bps(edge_a), 18_000);
    assert_eq!(planner.corridor_occupancy(edge_a), 5);

    // Move agents 1..=3 to edge_b.
    for id in 1..=3 {
        planner.report_agent_corridor(NavAgentId(id), edge_b, false);
    }
    assert_eq!(planner.corridor_occupancy(edge_a), 2);
    assert_eq!(planner.corridor_occupancy(edge_b), 3);
    assert_eq!(planner.agent_count(), 5);

    let _ = planner.tick();
    assert!(planner.is_congested(edge_b));
    assert_eq!(planner.corridor_cost_multiplier_bps(edge_b), 15_000);
}

#[test]
fn deterministic_replay_and_pie_reset_and_snapshot_restore() {
    let config = default_test_config();
    let specs = [
        CorridorSpec {
            edge_id: CorridorEdgeId(100),
            nominal_capacity: 2,
            max_penalty_bps: 30_000,
        },
        CorridorSpec {
            edge_id: CorridorEdgeId(200),
            nominal_capacity: 3,
            max_penalty_bps: 25_000,
        },
    ];

    let mut fresh = NavCongestionReroutePlanner::new(config);
    for spec in specs {
        fresh.register_corridor(spec);
    }
    let baseline_hash = fresh.state_hash();

    let mut run_a = NavCongestionReroutePlanner::new(config);
    let mut run_b = NavCongestionReroutePlanner::new(config);
    for spec in specs {
        run_a.register_corridor(spec);
        run_b.register_corridor(spec);
    }
    assert_eq!(run_a.state_hash(), baseline_hash);
    assert_eq!(run_b.state_hash(), baseline_hash);

    // Capture PIE snapshot before mutating run_a.
    run_a.capture_pie_snapshot();

    // Feed identical sequence in opposite insertion order on run_a vs run_b.
    let reports = [
        (NavAgentId(11), CorridorEdgeId(100), true),
        (NavAgentId(22), CorridorEdgeId(100), false),
        (NavAgentId(33), CorridorEdgeId(100), true),
        (NavAgentId(44), CorridorEdgeId(200), false),
        (NavAgentId(55), CorridorEdgeId(200), true),
        (NavAgentId(66), CorridorEdgeId(200), false),
        (NavAgentId(77), CorridorEdgeId(200), true),
        (NavAgentId(88), CorridorEdgeId(200), false),
    ];
    for &(agent, edge, stalled) in &reports {
        run_a.report_agent_corridor(agent, edge, stalled);
    }
    for &(agent, edge, stalled) in reports.iter().rev() {
        run_b.report_agent_corridor(agent, edge, stalled);
    }

    for _ in 0..5 {
        let out_a = run_a.tick();
        let out_b = run_b.tick();
        assert_eq!(out_a, out_b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }
    assert_ne!(run_a.state_hash(), baseline_hash);

    // reset_for_pie restores exact post-registration baseline hash.
    run_b.reset_for_pie();
    assert_eq!(run_b.current_tick(), 0);
    assert_eq!(run_b.agent_count(), 0);
    assert_eq!(run_b.corridor_count(), 2);
    assert_eq!(run_b.state_hash(), baseline_hash);

    // PieParticipant restore_pie_snapshot also restores exact pre-PIE baseline hash.
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), baseline_hash);

    // PieParticipant reset_pie_state matches reset_for_pie.
    run_a.report_agent_corridor(NavAgentId(11), CorridorEdgeId(100), true);
    let _ = run_a.tick();
    assert_ne!(run_a.state_hash(), baseline_hash);
    run_a.reset_pie_state();
    assert_eq!(run_a.state_hash(), baseline_hash);
}
