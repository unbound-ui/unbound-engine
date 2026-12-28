use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    EscortAgentId, EscortLeashConfig, EscortLeashError, EscortLeashState, LeaderId,
    NavEscortLeashTetherPlanner, Pos3Mm,
};

fn standard_config() -> EscortLeashConfig {
    EscortLeashConfig {
        follow_radius_mm: 2_000,
        wait_radius_mm: 5_000,
        catchup_radius_mm: 10_000,
        teleport_radius_mm: 20_000,
        hysteresis_mm: 500,
        replan_cooldown_ticks: 8,
        max_wait_ticks_before_warn: 12,
        max_pairs: 4,
    }
}

#[test]
fn nav_escort_leash_tether_planner_full_state_transitions_and_hysteresis() {
    let mut planner = NavEscortLeashTetherPlanner::new(standard_config())
        .unwrap_or_else(|err| panic!("planner init failed: {err}"));
    let agent = EscortAgentId(10);
    let leader = LeaderId(1);
    assert_eq!(planner.register_pair(agent, leader), Ok(()));

    // Close range -> Follow, no replan required.
    let d0 = planner
        .evaluate_tick(1, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(1_000, 0, 0))
        .unwrap_or_else(|err| panic!("tick 1 failed: {err}"));
    assert_eq!(d0.state, EscortLeashState::Follow);
    assert!(!d0.should_replan);
    assert!(!d0.wait_warning);
    assert_eq!(d0.dist_sq_mm, 1_000_000);

    // Follow band beyond follow_radius_mm -> Follow with replan.
    let d1 = planner
        .evaluate_tick(2, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(3_000, 0, 0))
        .unwrap_or_else(|err| panic!("tick 2 failed: {err}"));
    assert_eq!(d1.state, EscortLeashState::Follow);
    assert!(d1.should_replan);

    // Escalate to HoldAndWait -> wait ticks accumulate until warning.
    let d2 = planner
        .evaluate_tick(3, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(6_000, 0, 0))
        .unwrap_or_else(|err| panic!("tick 3 failed: {err}"));
    assert_eq!(d2.state, EscortLeashState::HoldAndWait);
    assert!(!d2.should_replan);
    assert!(!d2.wait_warning);

    let d3 = planner
        .evaluate_tick(15, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(4_800, 0, 0))
        .unwrap_or_else(|err| panic!("tick 15 failed: {err}"));
    assert_eq!(d3.state, EscortLeashState::HoldAndWait);
    assert!(d3.wait_warning);

    // Escalate to CatchUpSprint -> clears wait warning and triggers replan.
    let d4 = planner
        .evaluate_tick(16, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(11_000, 0, 0))
        .unwrap_or_else(|err| panic!("tick 16 failed: {err}"));
    assert_eq!(d4.state, EscortLeashState::CatchUpSprint);
    assert!(d4.should_replan);
    assert!(!d4.wait_warning);

    // Within cooldown, escalate to TeleportRecover -> bypasses cooldown.
    let d5 = planner
        .evaluate_tick(18, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(25_000, 0, 0))
        .unwrap_or_else(|err| panic!("tick 18 failed: {err}"));
    assert_eq!(d5.state, EscortLeashState::TeleportRecover);
    assert!(d5.should_replan);

    // Drop to 19_600 (inside TeleportRecover hysteresis band >= 19_500): stays TeleportRecover.
    let d6 = planner
        .evaluate_tick(19, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(19_600, 0, 0))
        .unwrap_or_else(|err| panic!("tick 19 failed: {err}"));
    assert_eq!(d6.state, EscortLeashState::TeleportRecover);
    assert!(!d6.should_replan);

    // Drop to 19_499 -> falls back to CatchUpSprint.
    let d7 = planner
        .evaluate_tick(26, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(19_499, 0, 0))
        .unwrap_or_else(|err| panic!("tick 26 failed: {err}"));
    assert_eq!(d7.state, EscortLeashState::CatchUpSprint);
    assert!(d7.should_replan);

    // Drop below wait_radius - hysteresis -> directly returns to Follow.
    let d8 = planner
        .evaluate_tick(27, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(1_500, 0, 0))
        .unwrap_or_else(|err| panic!("tick 27 failed: {err}"));
    assert_eq!(d8.state, EscortLeashState::Follow);
    assert!(!d8.should_replan);
}

#[test]
fn nav_escort_leash_tether_planner_capacity_unregistered_and_order_independent_hash() {
    let mut cfg = standard_config();
    cfg.max_pairs = 2;

    let mut planner_a = NavEscortLeashTetherPlanner::new(cfg.clone())
        .unwrap_or_else(|err| panic!("planner_a init failed: {err}"));
    let mut planner_b = NavEscortLeashTetherPlanner::new(cfg)
        .unwrap_or_else(|err| panic!("planner_b init failed: {err}"));

    assert_eq!(
        planner_a.evaluate_tick(
            1,
            EscortAgentId(99),
            Pos3Mm::new(0, 0, 0),
            Pos3Mm::new(0, 0, 0),
        ),
        Err(EscortLeashError::AgentNotRegistered(EscortAgentId(99)))
    );

    assert_eq!(
        planner_a.register_pair(EscortAgentId(1), LeaderId(10)),
        Ok(())
    );
    assert_eq!(
        planner_a.register_pair(EscortAgentId(2), LeaderId(20)),
        Ok(())
    );
    assert_eq!(
        planner_a.register_pair(EscortAgentId(3), LeaderId(30)),
        Err(EscortLeashError::CapacityExceeded)
    );

    // Reverse registration order on planner_b produces identical state_hash.
    assert_eq!(
        planner_b.register_pair(EscortAgentId(2), LeaderId(20)),
        Ok(())
    );
    assert_eq!(
        planner_b.register_pair(EscortAgentId(1), LeaderId(10)),
        Ok(())
    );
    assert_eq!(planner_a.state_hash(), planner_b.state_hash());

    let _ = planner_a.evaluate_tick(
        5,
        EscortAgentId(1),
        Pos3Mm::new(0, 0, 0),
        Pos3Mm::new(12_000, 0, 0),
    );
    let _ = planner_a.evaluate_tick(
        5,
        EscortAgentId(2),
        Pos3Mm::new(0, 0, 0),
        Pos3Mm::new(6_000, 0, 0),
    );
    let _ = planner_b.evaluate_tick(
        5,
        EscortAgentId(2),
        Pos3Mm::new(0, 0, 0),
        Pos3Mm::new(6_000, 0, 0),
    );
    let _ = planner_b.evaluate_tick(
        5,
        EscortAgentId(1),
        Pos3Mm::new(0, 0, 0),
        Pos3Mm::new(12_000, 0, 0),
    );
    assert_eq!(planner_a.state_hash(), planner_b.state_hash());

    assert!(planner_a.unregister_agent(EscortAgentId(1)));
    assert!(!planner_a.unregister_agent(EscortAgentId(1)));
    assert_eq!(
        planner_a.register_pair(EscortAgentId(3), LeaderId(30)),
        Ok(())
    );
}

#[test]
fn nav_escort_leash_tether_planner_pie_snapshot_reset_restore_zero_residue() {
    let mut planner = NavEscortLeashTetherPlanner::new(standard_config())
        .unwrap_or_else(|err| panic!("planner init failed: {err}"));
    let empty_hash = planner.state_hash();

    assert_eq!(
        planner.register_pair(EscortAgentId(1), LeaderId(10)),
        Ok(())
    );
    let _ = planner.evaluate_tick(
        10,
        EscortAgentId(1),
        Pos3Mm::new(0, 0, 0),
        Pos3Mm::new(6_000, 0, 0),
    );
    let pre_pie_hash = planner.state_hash();
    assert_ne!(pre_pie_hash, empty_hash);

    // Capture PIE snapshot via PieParticipant trait object.
    {
        let participant: &mut dyn PieParticipant = &mut planner;
        assert_eq!(
            participant.participant_name(),
            "unbound_engine_nav::nav_escort_leash_tether_planner"
        );
        participant.capture_pie_snapshot();
        assert_eq!(participant.state_hash(), pre_pie_hash);
    }

    // Mutate state during PIE session.
    assert_eq!(
        planner.register_pair(EscortAgentId(2), LeaderId(20)),
        Ok(())
    );
    let _ = planner.evaluate_tick(
        30,
        EscortAgentId(1),
        Pos3Mm::new(0, 0, 0),
        Pos3Mm::new(25_000, 0, 0),
    );
    assert_ne!(planner.state_hash(), pre_pie_hash);

    // Reset PIE state -> must return cleanly to initial empty hash.
    planner.reset_pie_state();
    assert_eq!(planner.state_hash(), empty_hash);
    assert_eq!(
        planner.evaluate_tick(
            31,
            EscortAgentId(1),
            Pos3Mm::new(0, 0, 0),
            Pos3Mm::new(0, 0, 0),
        ),
        Err(EscortLeashError::AgentNotRegistered(EscortAgentId(1)))
    );

    // Restore PIE snapshot -> exact hash & state recovery.
    planner.restore_pie_snapshot();
    assert_eq!(planner.state_hash(), pre_pie_hash);
    let resumed = planner
        .evaluate_tick(
            22,
            EscortAgentId(1),
            Pos3Mm::new(0, 0, 0),
            Pos3Mm::new(6_000, 0, 0),
        )
        .unwrap_or_else(|err| panic!("resumed evaluate_tick failed: {err}"));
    assert_eq!(resumed.state, EscortLeashState::HoldAndWait);
    assert!(resumed.wait_warning);
}
