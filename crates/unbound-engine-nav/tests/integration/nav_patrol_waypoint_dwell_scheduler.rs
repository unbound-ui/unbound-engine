use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    NavAgentId, NavPatrolWaypointDwellScheduler, PatrolDwellDirection, PatrolDwellError,
    PatrolDwellEventKind, PatrolDwellMode, PatrolDwellPhase, PatrolDwellRoute, PatrolDwellRouteId,
    PatrolDwellWaypoint, PatrolInterruptReason, PatrolPointMm, PatrolResumePolicy,
};

fn build_route(
    id: u64,
    mode: PatrolDwellMode,
    specs: &[(u32, i64, i64, i64, u64, i64)],
) -> PatrolDwellRoute {
    let waypoints = specs
        .iter()
        .map(|&(wp_id, x, y, z, dwell, radius)| {
            PatrolDwellWaypoint::new(wp_id, PatrolPointMm::new(x, y, z), dwell, radius)
        })
        .collect();
    PatrolDwellRoute::new(PatrolDwellRouteId(id), mode, waypoints)
}

#[test]
fn nav_patrol_waypoint_dwell_loop_pingpong_once_and_single_waypoint_semantics() {
    let mut sched = NavPatrolWaypointDwellScheduler::new();

    let loop_route = build_route(
        1,
        PatrolDwellMode::Loop,
        &[
            (101, 0, 0, 0, 3, 250),
            (102, 5_000, 0, 0, 0, 250),
            (103, 10_000, 0, 0, 2, 250),
        ],
    );
    let pingpong_route = build_route(
        2,
        PatrolDwellMode::PingPong,
        &[(201, 0, 0, 0, 2, 200), (202, 4_000, 0, 0, 1, 200)],
    );
    let once_route = build_route(
        3,
        PatrolDwellMode::Once,
        &[(301, 0, 0, 0, 1, 100), (302, 3_000, 0, 0, 2, 100)],
    );
    let single_once = build_route(4, PatrolDwellMode::Once, &[(401, 0, 0, 0, 1, 100)]);

    sched
        .register_route(loop_route)
        .unwrap_or_else(|e| panic!("register loop_route failed: {e}"));
    sched
        .register_route(pingpong_route)
        .unwrap_or_else(|e| panic!("register pingpong_route failed: {e}"));
    sched
        .register_route(once_route)
        .unwrap_or_else(|e| panic!("register once_route failed: {e}"));
    sched
        .register_route(single_once)
        .unwrap_or_else(|e| panic!("register single_once failed: {e}"));

    let a_loop = NavAgentId(1);
    let a_pp = NavAgentId(2);
    let a_once = NavAgentId(3);
    let a_single = NavAgentId(4);

    sched
        .assign_agent(
            a_loop,
            PatrolDwellRouteId(1),
            0,
            PatrolDwellDirection::Backward,
        )
        .unwrap_or_else(|e| panic!("assign a_loop failed: {e}"));
    sched
        .assign_agent(
            a_pp,
            PatrolDwellRouteId(2),
            0,
            PatrolDwellDirection::Forward,
        )
        .unwrap_or_else(|e| panic!("assign a_pp failed: {e}"));
    sched
        .assign_agent(
            a_once,
            PatrolDwellRouteId(3),
            1,
            PatrolDwellDirection::Backward,
        )
        .unwrap_or_else(|e| panic!("assign a_once failed: {e}"));
    sched
        .assign_agent(
            a_single,
            PatrolDwellRouteId(4),
            0,
            PatrolDwellDirection::Forward,
        )
        .unwrap_or_else(|e| panic!("assign a_single failed: {e}"));

    // Loop backward from index 0: arrives at 0 (dwell 3) -> wraps to index 2
    assert_eq!(
        sched.report_agent_position(a_loop, PatrolPointMm::new(500, 0, 0)),
        Ok(false)
    );
    assert_eq!(
        sched.report_agent_position(a_loop, PatrolPointMm::new(250, 0, 0)),
        Ok(true)
    );
    let _ = sched.step_ticks(3);
    let loop_st = sched.agent_state(a_loop).copied();
    assert_eq!(loop_st.map(|s| s.waypoint_index), Some(2));
    assert_eq!(
        loop_st.map(|s| s.direction),
        Some(PatrolDwellDirection::Backward)
    );

    // PingPong: 0 -> 1 -> (reverse) 0 -> (reverse) 1
    sched
        .notify_waypoint_arrived(a_pp)
        .unwrap_or_else(|e| panic!("arrive a_pp 0 failed: {e}"));
    let _ = sched.step_ticks(2);
    assert_eq!(sched.agent_state(a_pp).map(|s| s.waypoint_index), Some(1));
    sched
        .notify_waypoint_arrived(a_pp)
        .unwrap_or_else(|e| panic!("arrive a_pp 1 failed: {e}"));
    let _ = sched.step_one_tick();
    assert_eq!(
        sched
            .agent_state(a_pp)
            .map(|s| (s.waypoint_index, s.direction)),
        Some((0, PatrolDwellDirection::Backward))
    );
    sched
        .notify_waypoint_arrived(a_pp)
        .unwrap_or_else(|e| panic!("arrive a_pp 0 rev failed: {e}"));
    let _ = sched.step_ticks(2);
    assert_eq!(
        sched
            .agent_state(a_pp)
            .map(|s| (s.waypoint_index, s.direction)),
        Some((1, PatrolDwellDirection::Forward))
    );

    // Once backward from index 1 -> 0 -> Completed
    sched
        .notify_waypoint_arrived(a_once)
        .unwrap_or_else(|e| panic!("arrive a_once 1 failed: {e}"));
    let _ = sched.step_ticks(2);
    assert_eq!(sched.agent_state(a_once).map(|s| s.waypoint_index), Some(0));
    sched
        .notify_waypoint_arrived(a_once)
        .unwrap_or_else(|e| panic!("arrive a_once 0 failed: {e}"));
    let rep = sched.step_one_tick();
    assert_eq!(rep.patrols_completed, 1);
    assert_eq!(
        sched.agent_state(a_once).map(|s| s.phase),
        Some(PatrolDwellPhase::Completed)
    );

    // Single-waypoint Once completes after its dwell
    sched
        .notify_waypoint_arrived(a_single)
        .unwrap_or_else(|e| panic!("arrive a_single failed: {e}"));
    let rep2 = sched.step_one_tick();
    assert_eq!(rep2.patrols_completed, 1);
    assert_eq!(
        sched.agent_state(a_single).map(|s| s.phase),
        Some(PatrolDwellPhase::Completed)
    );

    // Route in use cannot be unregistered until agents are unassigned
    assert_eq!(
        sched.unregister_route(PatrolDwellRouteId(4)),
        Err(PatrolDwellError::RouteInUse(PatrolDwellRouteId(4)))
    );
    assert!(sched.unassign_agent(a_single));
    assert!(sched.unregister_route(PatrolDwellRouteId(4)).is_ok());
}

#[test]
fn nav_patrol_waypoint_dwell_interrupt_resume_and_event_log_determinism() {
    let run_scenario = |reverse_assign_order: bool| -> ([u8; 32], Vec<PatrolDwellEventKind>) {
        let mut sched = NavPatrolWaypointDwellScheduler::with_event_log_capacity(64);
        let route = build_route(
            77,
            PatrolDwellMode::Loop,
            &[(1, 0, 0, 0, 5, 300), (2, 2_000, 0, 0, 4, 300)],
        );
        sched
            .register_route(route)
            .unwrap_or_else(|e| panic!("register route failed: {e}"));

        let a1 = NavAgentId(10);
        let a2 = NavAgentId(20);
        let a3 = NavAgentId(30);

        if reverse_assign_order {
            sched
                .assign_agent(a3, PatrolDwellRouteId(77), 0, PatrolDwellDirection::Forward)
                .unwrap_or_else(|e| panic!("assign a3 failed: {e}"));
            sched
                .assign_agent(a2, PatrolDwellRouteId(77), 0, PatrolDwellDirection::Forward)
                .unwrap_or_else(|e| panic!("assign a2 failed: {e}"));
            sched
                .assign_agent(a1, PatrolDwellRouteId(77), 0, PatrolDwellDirection::Forward)
                .unwrap_or_else(|e| panic!("assign a1 failed: {e}"));
        } else {
            sched
                .assign_agent(a1, PatrolDwellRouteId(77), 0, PatrolDwellDirection::Forward)
                .unwrap_or_else(|e| panic!("assign a1 failed: {e}"));
            sched
                .assign_agent(a2, PatrolDwellRouteId(77), 0, PatrolDwellDirection::Forward)
                .unwrap_or_else(|e| panic!("assign a2 failed: {e}"));
            sched
                .assign_agent(a3, PatrolDwellRouteId(77), 0, PatrolDwellDirection::Forward)
                .unwrap_or_else(|e| panic!("assign a3 failed: {e}"));
        }
        // Clear initial assignment events so event sequences match regardless of assignment order
        sched.clear_events();

        // a1 and a2 enter Dwelling (5 ticks), a3 stays Moving
        sched
            .notify_waypoint_arrived(a1)
            .unwrap_or_else(|e| panic!("arrive a1 failed: {e}"));
        sched
            .notify_waypoint_arrived(a2)
            .unwrap_or_else(|e| panic!("arrive a2 failed: {e}"));
        let _ = sched.step_ticks(2); // remaining dwell = 3 for a1, a2

        // Interrupt all three: a1 Alert -> Combat, a2 Combat, a3 Custom(9)
        sched
            .interrupt_agent(a1, PatrolInterruptReason::Alert)
            .unwrap_or_else(|e| panic!("interrupt a1 alert failed: {e}"));
        sched
            .interrupt_agent(a1, PatrolInterruptReason::Combat)
            .unwrap_or_else(|e| panic!("interrupt a1 combat failed: {e}"));
        sched
            .interrupt_agent(a2, PatrolInterruptReason::Combat)
            .unwrap_or_else(|e| panic!("interrupt a2 combat failed: {e}"));
        sched
            .interrupt_agent(a3, PatrolInterruptReason::Custom(9))
            .unwrap_or_else(|e| panic!("interrupt a3 custom failed: {e}"));

        // Idle ticks while suspended do not advance dwell timers
        let _ = sched.step_ticks(6);

        // Resume: a1 continues (3 ticks left), a2 resets dwell timer (5 ticks), a3 continues Moving
        sched
            .resume_agent(a1, PatrolResumePolicy::ContinueCurrentWaypoint)
            .unwrap_or_else(|e| panic!("resume a1 failed: {e}"));
        sched
            .resume_agent(a2, PatrolResumePolicy::ResetDwellTimer)
            .unwrap_or_else(|e| panic!("resume a2 failed: {e}"));
        sched
            .resume_agent(a3, PatrolResumePolicy::ContinueCurrentWaypoint)
            .unwrap_or_else(|e| panic!("resume a3 failed: {e}"));

        assert_eq!(
            sched
                .agent_state(a1)
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Dwelling, 3))
        );
        assert_eq!(
            sched
                .agent_state(a2)
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Dwelling, 5))
        );
        assert_eq!(
            sched
                .agent_state(a3)
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Moving, 0))
        );

        let _ = sched.step_ticks(3);
        // a1 finished dwell and advanced to wp 1; a2 still dwelling with 2 ticks left
        assert_eq!(
            sched.agent_state(a1).map(|s| (s.phase, s.waypoint_index)),
            Some((PatrolDwellPhase::Moving, 1))
        );
        assert_eq!(
            sched
                .agent_state(a2)
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Dwelling, 2))
        );

        let _ = sched.step_ticks(2);
        assert_eq!(
            sched.agent_state(a2).map(|s| (s.phase, s.waypoint_index)),
            Some((PatrolDwellPhase::Moving, 1))
        );

        let events: Vec<PatrolDwellEventKind> = sched.events().iter().map(|e| e.kind).collect();
        // Verify monotonic event sequence numbers
        for pair in sched.events().iter().collect::<Vec<_>>().windows(2) {
            assert!(pair[0].seq < pair[1].seq);
            assert!(pair[0].tick <= pair[1].tick);
        }

        (sched.state_digest(), events)
    };

    let (digest_a, events_a) = run_scenario(false);
    let (digest_b, events_b) = run_scenario(true);
    assert_eq!(digest_a, digest_b);
    assert_eq!(events_a, events_b);
    assert!(events_a.iter().any(|k| matches!(
        k,
        PatrolDwellEventKind::InterruptUpdated {
            from: PatrolInterruptReason::Alert,
            to: PatrolInterruptReason::Combat,
        }
    )));
}

#[test]
fn nav_patrol_waypoint_dwell_pie_participant_snapshot_reset_rollback_zero_residue() {
    let mut sched = NavPatrolWaypointDwellScheduler::new();
    let route = build_route(
        500,
        PatrolDwellMode::PingPong,
        &[
            (10, 0, 0, 0, 4, 200),
            (20, 4_000, 0, 0, 6, 200),
            (30, 8_000, 0, 0, 3, 200),
        ],
    );
    sched
        .register_route(route)
        .unwrap_or_else(|e| panic!("register route failed: {e}"));
    sched
        .assign_agent(
            NavAgentId(42),
            PatrolDwellRouteId(500),
            0,
            PatrolDwellDirection::Forward,
        )
        .unwrap_or_else(|e| panic!("assign agent failed: {e}"));
    sched
        .notify_waypoint_arrived(NavAgentId(42))
        .unwrap_or_else(|e| panic!("arrive failed: {e}"));
    let _ = sched.step_ticks(2);

    let baseline_digest = sched.state_digest();
    assert_eq!(baseline_digest, sched.state_hash());

    {
        let participant: &mut dyn PieParticipant = &mut sched;
        assert_eq!(
            participant.participant_name(),
            "unbound_engine_nav::nav_patrol_waypoint_dwell_scheduler"
        );
        assert_eq!(participant.state_hash(), baseline_digest);
        participant.capture_pie_snapshot();
    }

    // Mutate heavily during PIE session
    sched
        .interrupt_agent(NavAgentId(42), PatrolInterruptReason::Combat)
        .unwrap_or_else(|e| panic!("interrupt failed: {e}"));
    let _ = sched.step_ticks(12);
    sched
        .resume_agent(NavAgentId(42), PatrolResumePolicy::ResetDwellTimer)
        .unwrap_or_else(|e| panic!("resume failed: {e}"));
    let _ = sched.step_ticks(5);
    assert_ne!(sched.state_digest(), baseline_digest);
    assert_ne!(sched.state_hash(), baseline_digest);

    // Reset must clear all live state with zero residue
    sched.reset_pie_state();
    assert_eq!(sched.current_tick(), 0);
    assert_eq!(sched.route_count(), 0);
    assert_eq!(sched.agent_count(), 0);
    assert_eq!(sched.event_count(), 0);
    assert_ne!(sched.state_digest(), baseline_digest);

    // Restore must bring back exact pre-PIE digest and internal state
    sched.restore_pie_snapshot();
    assert_eq!(sched.state_digest(), baseline_digest);
    assert_eq!(sched.state_hash(), baseline_digest);
    assert_eq!(sched.current_tick(), 2);
    assert_eq!(sched.route_count(), 1);
    assert_eq!(sched.agent_count(), 1);
    assert_eq!(
        sched.agent_state(NavAgentId(42)).map(|s| (
            s.phase,
            s.remaining_dwell_ticks,
            s.waypoint_index
        )),
        Some((PatrolDwellPhase::Dwelling, 2, 0))
    );

    // Restoring when no snapshot is held safely resets to clean empty state
    sched.restore_pie_snapshot();
    assert_eq!(sched.current_tick(), 0);
    assert_eq!(sched.route_count(), 0);
    assert_eq!(sched.agent_count(), 0);
    assert_eq!(sched.event_count(), 0);
}
