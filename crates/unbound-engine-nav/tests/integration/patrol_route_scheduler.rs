use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;
use unbound_engine_core::math::Vec3;
use unbound_engine_nav::{
    PatrolAgentId, PatrolAnchorPolicy, PatrolDirection, PatrolLoopMode, PatrolPhase,
    PatrolReturnAnchor, PatrolRouteId, PatrolRouteScheduler, PatrolSchedulerError,
    PatrolTransitionEvent, PatrolWaypoint,
};

fn must_wp(pos: Vec3, radius: f32, dwell_ticks: u64, facing: Option<Vec3>) -> PatrolWaypoint {
    match PatrolWaypoint::new(pos, radius, dwell_ticks, facing) {
        Ok(wp) => wp,
        Err(err) => panic!("failed to construct valid waypoint: {err}"),
    }
}

fn must_ok<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

#[test]
fn loop_mode_dwell_countdown_and_ascending_agent_order() {
    let mut scheduler = PatrolRouteScheduler::new();
    let route_id = PatrolRouteId::new(1);
    must_ok(
        scheduler.register_route(
            route_id,
            PatrolLoopMode::Loop,
            vec![
                must_wp(Vec3::new(0.0, 0.0, 0.0), 0.5, 2, Some(Vec3::X)),
                must_wp(Vec3::new(10.0, 0.0, 0.0), 0.5, 0, Some(Vec3::Z)),
            ],
        ),
        "register loop route",
    );

    let agent_hi = PatrolAgentId::new(20);
    let agent_lo = PatrolAgentId::new(5);
    must_ok(
        scheduler.register_agent(agent_hi, route_id, 0, 0),
        "register agent_hi",
    );
    must_ok(
        scheduler.register_agent(agent_lo, route_id, 0, 0),
        "register agent_lo",
    );

    let mut positions = BTreeMap::new();
    positions.insert(agent_hi, Vec3::new(0.1, 0.0, 0.0));
    positions.insert(agent_lo, Vec3::new(0.0, 0.0, 0.0));

    let ev1 = must_ok(scheduler.step(1, &positions), "step 1");
    assert_eq!(
        ev1,
        vec![
            PatrolTransitionEvent::WaypointReached {
                agent_id: agent_lo,
                route_id,
                waypoint_index: 0,
                tick: 1,
            },
            PatrolTransitionEvent::DwellStarted {
                agent_id: agent_lo,
                route_id,
                waypoint_index: 0,
                dwell_ticks: 2,
                tick: 1,
            },
            PatrolTransitionEvent::WaypointReached {
                agent_id: agent_hi,
                route_id,
                waypoint_index: 0,
                tick: 1,
            },
            PatrolTransitionEvent::DwellStarted {
                agent_id: agent_hi,
                route_id,
                waypoint_index: 0,
                dwell_ticks: 2,
                tick: 1,
            },
        ]
    );

    let ev_same_tick = must_ok(scheduler.step(1, &positions), "same tick idempotent");
    assert!(ev_same_tick.is_empty());
    assert_eq!(
        scheduler
            .agent_state(agent_lo)
            .map(|s| s.remaining_dwell_ticks),
        Some(2)
    );

    let ev2 = must_ok(scheduler.step(2, &positions), "step 2");
    assert!(ev2.is_empty());
    assert_eq!(
        scheduler
            .agent_state(agent_lo)
            .map(|s| s.remaining_dwell_ticks),
        Some(1)
    );

    let ev3 = must_ok(scheduler.step(3, &positions), "step 3");
    assert_eq!(
        ev3,
        vec![
            PatrolTransitionEvent::DwellCompleted {
                agent_id: agent_lo,
                route_id,
                waypoint_index: 0,
                tick: 3,
            },
            PatrolTransitionEvent::WaypointAdvanced {
                agent_id: agent_lo,
                route_id,
                from_waypoint_index: 0,
                to_waypoint_index: 1,
                direction: PatrolDirection::Forward,
                tick: 3,
            },
            PatrolTransitionEvent::DwellCompleted {
                agent_id: agent_hi,
                route_id,
                waypoint_index: 0,
                tick: 3,
            },
            PatrolTransitionEvent::WaypointAdvanced {
                agent_id: agent_hi,
                route_id,
                from_waypoint_index: 0,
                to_waypoint_index: 1,
                direction: PatrolDirection::Forward,
                tick: 3,
            },
        ]
    );
    assert_eq!(
        scheduler.target_position(agent_lo),
        Some(Vec3::new(10.0, 0.0, 0.0))
    );
    assert_eq!(scheduler.target_facing(agent_lo), Some(Vec3::Z));

    positions.insert(agent_lo, Vec3::new(10.0, 0.0, 0.0));
    positions.insert(agent_hi, Vec3::new(5.0, 0.0, 0.0));
    let ev4 = must_ok(scheduler.step(4, &positions), "step 4 wrap");
    assert_eq!(
        ev4,
        vec![
            PatrolTransitionEvent::WaypointReached {
                agent_id: agent_lo,
                route_id,
                waypoint_index: 1,
                tick: 4,
            },
            PatrolTransitionEvent::WaypointAdvanced {
                agent_id: agent_lo,
                route_id,
                from_waypoint_index: 1,
                to_waypoint_index: 0,
                direction: PatrolDirection::Forward,
                tick: 4,
            },
        ]
    );
    let lo_state = match scheduler.agent_state(agent_lo) {
        Some(s) => *s,
        None => panic!("agent_lo missing"),
    };
    assert_eq!(lo_state.phase, PatrolPhase::MovingToWaypoint);
    assert_eq!(lo_state.waypoint_index, 0);
    assert_eq!(lo_state.completed_cycles, 1);
}

#[test]
fn ping_pong_reverses_at_endpoints_without_duplicate_dwell() {
    let mut scheduler = PatrolRouteScheduler::new();
    let route_id = PatrolRouteId::new(2);
    let waypoints = vec![
        must_wp(Vec3::new(0.0, 0.0, 0.0), 0.5, 1, None),
        must_wp(Vec3::new(5.0, 0.0, 0.0), 0.5, 1, None),
        must_wp(Vec3::new(10.0, 0.0, 0.0), 0.5, 1, None),
    ];
    must_ok(
        scheduler.register_route(route_id, PatrolLoopMode::PingPong, waypoints.clone()),
        "register pingpong route",
    );

    let agent = PatrolAgentId::new(1);
    must_ok(
        scheduler.register_agent(agent, route_id, 0, 0),
        "register pingpong agent",
    );

    let mut dwell_sequence = Vec::new();
    let mut tick = 0u64;
    for _ in 0..6 {
        let target = match scheduler.target_position(agent) {
            Some(pos) => pos,
            None => panic!("expected active target"),
        };
        let mut pos_map = BTreeMap::new();
        pos_map.insert(agent, target);

        tick += 1;
        let reach_events = must_ok(scheduler.step(tick, &pos_map), "reach waypoint");
        for ev in reach_events {
            if let PatrolTransitionEvent::DwellStarted { waypoint_index, .. } = ev {
                dwell_sequence.push(waypoint_index);
            }
        }
        assert_eq!(
            scheduler.agent_state(agent).map(|s| s.phase),
            Some(PatrolPhase::Dwelling)
        );

        tick += 1;
        let _ = must_ok(scheduler.step(tick, &pos_map), "finish dwell");
        assert_eq!(
            scheduler.agent_state(agent).map(|s| s.phase),
            Some(PatrolPhase::MovingToWaypoint)
        );
    }

    assert_eq!(dwell_sequence, vec![0, 1, 2, 1, 0, 1]);
    let state = match scheduler.agent_state(agent) {
        Some(s) => *s,
        None => panic!("agent missing"),
    };
    assert_eq!(state.waypoint_index, 2);
    assert_eq!(state.direction, PatrolDirection::Forward);
    assert_eq!(state.completed_cycles, 1);
}

#[test]
fn one_shot_completes_cleanly_at_final_waypoint() {
    let mut scheduler = PatrolRouteScheduler::new();
    let route_id = PatrolRouteId::new(3);
    must_ok(
        scheduler.register_route(
            route_id,
            PatrolLoopMode::OneShot,
            vec![
                must_wp(Vec3::new(0.0, 0.0, 0.0), 0.5, 0, None),
                must_wp(Vec3::new(4.0, 0.0, 0.0), 0.5, 2, None),
            ],
        ),
        "register oneshot route",
    );

    let agent = PatrolAgentId::new(7);
    must_ok(
        scheduler.register_agent(agent, route_id, 0, 0),
        "register oneshot agent",
    );

    let mut pos = BTreeMap::new();
    pos.insert(agent, Vec3::new(0.0, 0.0, 0.0));
    let ev1 = must_ok(scheduler.step(1, &pos), "step wp0");
    assert_eq!(ev1.len(), 2);
    assert_eq!(
        scheduler.agent_state(agent).map(|s| s.waypoint_index),
        Some(1)
    );

    pos.insert(agent, Vec3::new(4.0, 0.0, 0.0));
    let _ = must_ok(scheduler.step(2, &pos), "reach wp1");
    assert_eq!(
        scheduler.agent_state(agent).map(|s| s.phase),
        Some(PatrolPhase::Dwelling)
    );

    let ev_done = must_ok(scheduler.step(4, &pos), "complete dwell wp1");
    assert_eq!(
        ev_done,
        vec![
            PatrolTransitionEvent::DwellCompleted {
                agent_id: agent,
                route_id,
                waypoint_index: 1,
                tick: 4,
            },
            PatrolTransitionEvent::RouteCompleted {
                agent_id: agent,
                route_id,
                final_waypoint_index: 1,
                tick: 4,
            },
        ]
    );
    assert_eq!(
        scheduler.agent_state(agent).map(|s| s.phase),
        Some(PatrolPhase::Completed)
    );
    assert_eq!(scheduler.target_position(agent), None);
    assert_eq!(
        scheduler.interrupt_agent(
            agent,
            Vec3::new(4.0, 0.0, 0.0),
            PatrolAnchorPolicy::CurrentWaypoint,
            5,
        ),
        Err(PatrolSchedulerError::AgentAlreadyCompleted(agent))
    );

    let ev_idle = must_ok(scheduler.step(10, &pos), "completed agent stays idle");
    assert!(ev_idle.is_empty());
}

#[test]
fn alert_interruption_and_return_anchor_recovery_policies() {
    let mut scheduler = PatrolRouteScheduler::new();
    let route_id = PatrolRouteId::new(4);
    must_ok(
        scheduler.register_route(
            route_id,
            PatrolLoopMode::Loop,
            vec![
                must_wp(Vec3::new(0.0, 0.0, 0.0), 0.5, 3, None),
                must_wp(Vec3::new(10.0, 0.0, 0.0), 0.5, 2, None),
                must_wp(Vec3::new(20.0, 0.0, 0.0), 0.5, 1, None),
            ],
        ),
        "register route",
    );

    let a_pos = PatrolAgentId::new(100);
    let a_near = PatrolAgentId::new(101);
    must_ok(scheduler.register_agent(a_pos, route_id, 1, 0), "reg a_pos");
    must_ok(
        scheduler.register_agent(a_near, route_id, 0, 0),
        "reg a_near",
    );

    let interrupt_coord = Vec3::new(6.0, 0.0, 2.0);
    let ev_int_pos = must_ok(
        scheduler.interrupt_agent(
            a_pos,
            interrupt_coord,
            PatrolAnchorPolicy::InterruptPosition {
                arrival_radius: 0.75,
            },
            5,
        ),
        "interrupt a_pos",
    );
    assert_eq!(
        ev_int_pos,
        PatrolTransitionEvent::AlertInterrupted {
            agent_id: a_pos,
            route_id,
            anchor: PatrolReturnAnchor {
                position: interrupt_coord,
                arrival_radius: 0.75,
                resume_waypoint_index: 1,
            },
            tick: 5,
        }
    );
    assert_eq!(
        scheduler.agent_state(a_pos).map(|s| s.phase),
        Some(PatrolPhase::Interrupted)
    );
    assert_eq!(scheduler.target_position(a_pos), None);

    let ev_int_near = must_ok(
        scheduler.interrupt_agent(
            a_near,
            Vec3::new(19.0, 0.0, 0.0),
            PatrolAnchorPolicy::NearestWaypoint,
            5,
        ),
        "interrupt a_near",
    );
    assert_eq!(
        ev_int_near,
        PatrolTransitionEvent::AlertInterrupted {
            agent_id: a_near,
            route_id,
            anchor: PatrolReturnAnchor {
                position: Vec3::new(20.0, 0.0, 0.0),
                arrival_radius: 0.5,
                resume_waypoint_index: 2,
            },
            tick: 5,
        }
    );

    assert_eq!(
        scheduler.interrupt_agent(
            a_pos,
            interrupt_coord,
            PatrolAnchorPolicy::CurrentWaypoint,
            6,
        ),
        Err(PatrolSchedulerError::AgentAlreadyInterrupted(a_pos))
    );

    let ev_resume_pos = must_ok(scheduler.resume_from_alert(a_pos, 10), "resume a_pos");
    assert!(matches!(
        ev_resume_pos,
        PatrolTransitionEvent::AlertClearedReturning {
            agent_id,
            tick: 10,
            ..
        } if agent_id == a_pos
    ));
    let _ = must_ok(scheduler.resume_from_alert(a_near, 10), "resume a_near");
    assert_eq!(
        scheduler.agent_state(a_pos).map(|s| s.phase),
        Some(PatrolPhase::ReturningToAnchor)
    );
    assert_eq!(scheduler.target_position(a_pos), Some(interrupt_coord));
    assert_eq!(
        scheduler.target_position(a_near),
        Some(Vec3::new(20.0, 0.0, 0.0))
    );

    let _ = must_ok(
        scheduler.interrupt_agent(
            a_near,
            Vec3::new(15.0, 0.0, 0.0),
            PatrolAnchorPolicy::NearestWaypoint,
            11,
        ),
        "re-interrupt during return",
    );
    assert_eq!(
        scheduler.agent_state(a_near).and_then(|s| s.return_anchor),
        Some(PatrolReturnAnchor {
            position: Vec3::new(10.0, 0.0, 0.0),
            arrival_radius: 0.5,
            resume_waypoint_index: 1,
        })
    );
    let _ = must_ok(scheduler.resume_from_alert(a_near, 12), "re-resume a_near");

    let mut positions = BTreeMap::new();
    positions.insert(a_pos, Vec3::new(6.2, 0.0, 2.0));
    positions.insert(a_near, Vec3::new(10.0, 0.0, 0.0));
    let ev_anchor = must_ok(scheduler.step(15, &positions), "reach anchors");
    assert_eq!(
        ev_anchor,
        vec![
            PatrolTransitionEvent::AnchorReached {
                agent_id: a_pos,
                route_id,
                resume_waypoint_index: 1,
                tick: 15,
            },
            PatrolTransitionEvent::AnchorReached {
                agent_id: a_near,
                route_id,
                resume_waypoint_index: 1,
                tick: 15,
            },
        ]
    );
    assert_eq!(
        scheduler
            .agent_state(a_pos)
            .map(|s| (s.phase, s.waypoint_index, s.return_anchor)),
        Some((PatrolPhase::MovingToWaypoint, 1, None))
    );
    assert_eq!(
        scheduler
            .agent_state(a_near)
            .map(|s| (s.phase, s.waypoint_index, s.return_anchor)),
        Some((PatrolPhase::MovingToWaypoint, 1, None))
    );
}

#[test]
fn edge_cases_single_empty_nan_and_tick_regression_zero_panic() {
    let mut scheduler = PatrolRouteScheduler::new();

    assert_eq!(
        scheduler.register_route(PatrolRouteId::new(1), PatrolLoopMode::Loop, Vec::new()),
        Err(PatrolSchedulerError::EmptyRoute(PatrolRouteId::new(1)))
    );
    assert_eq!(
        PatrolWaypoint::new(Vec3::new(f32::INFINITY, 0.0, 0.0), 1.0, 0, None),
        Err(PatrolSchedulerError::InvalidPosition)
    );
    assert_eq!(
        PatrolWaypoint::new(Vec3::ZERO, 0.0, 0, None),
        Err(PatrolSchedulerError::InvalidArrivalRadius)
    );
    assert_eq!(
        PatrolWaypoint::new(Vec3::ZERO, -2.0, 0, None),
        Err(PatrolSchedulerError::InvalidArrivalRadius)
    );

    let r_single_oneshot = PatrolRouteId::new(10);
    let r_single_pingpong = PatrolRouteId::new(11);
    let single_wp = vec![must_wp(Vec3::new(1.0, 0.0, 1.0), 0.5, 1, None)];
    must_ok(
        scheduler.register_route(r_single_oneshot, PatrolLoopMode::OneShot, single_wp.clone()),
        "reg single oneshot",
    );
    must_ok(
        scheduler.register_route(r_single_pingpong, PatrolLoopMode::PingPong, single_wp),
        "reg single pingpong",
    );
    assert_eq!(
        scheduler.register_route(
            r_single_oneshot,
            PatrolLoopMode::Loop,
            vec![must_wp(Vec3::ZERO, 1.0, 0, None)],
        ),
        Err(PatrolSchedulerError::DuplicateRoute(r_single_oneshot))
    );

    let a1 = PatrolAgentId::new(1);
    let a2 = PatrolAgentId::new(2);
    assert_eq!(
        scheduler.register_agent(a1, PatrolRouteId::new(999), 0, 5),
        Err(PatrolSchedulerError::RouteNotFound(PatrolRouteId::new(999)))
    );
    assert_eq!(
        scheduler.register_agent(a1, r_single_oneshot, 3, 5),
        Err(PatrolSchedulerError::InvalidWaypointIndex {
            route_id: r_single_oneshot,
            index: 3,
            len: 1,
        })
    );
    must_ok(
        scheduler.register_agent(a1, r_single_oneshot, 0, 5),
        "reg a1",
    );
    must_ok(
        scheduler.register_agent(a2, r_single_pingpong, 0, 5),
        "reg a2",
    );
    assert_eq!(
        scheduler.register_agent(a1, r_single_oneshot, 0, 5),
        Err(PatrolSchedulerError::DuplicateAgent(a1))
    );
    assert_eq!(
        scheduler.remove_route(r_single_oneshot),
        Err(PatrolSchedulerError::RouteInUse {
            route_id: r_single_oneshot,
            agent_count: 1,
        })
    );
    assert_eq!(
        scheduler.resume_from_alert(a1, 5),
        Err(PatrolSchedulerError::AgentNotInterrupted(a1))
    );
    assert_eq!(
        scheduler.resume_from_alert(PatrolAgentId::new(999), 5),
        Err(PatrolSchedulerError::AgentNotFound(PatrolAgentId::new(999)))
    );

    let hash_before_err = scheduler.state_hash();
    let mut bad_positions = BTreeMap::new();
    bad_positions.insert(a1, Vec3::new(1.0, 0.0, 1.0));
    bad_positions.insert(a2, Vec3::new(f32::NAN, 0.0, 0.0));
    assert_eq!(
        scheduler.step(6, &bad_positions),
        Err(PatrolSchedulerError::InvalidPosition)
    );
    assert_eq!(scheduler.state_hash(), hash_before_err);

    assert_eq!(
        scheduler.step(4, &BTreeMap::new()),
        Err(PatrolSchedulerError::TickRegression {
            previous_tick: 5,
            received_tick: 4,
        })
    );
    assert_eq!(
        scheduler.interrupt_agent(
            a1,
            Vec3::new(f32::NAN, 0.0, 0.0),
            PatrolAnchorPolicy::CurrentWaypoint,
            6,
        ),
        Err(PatrolSchedulerError::InvalidPosition)
    );

    let mut pos = BTreeMap::new();
    pos.insert(a1, Vec3::new(1.0, 0.0, 1.0));
    pos.insert(a2, Vec3::new(1.0, 0.0, 1.0));
    let _ = must_ok(scheduler.step(6, &pos), "single wp reach");
    let _ = must_ok(scheduler.step(7, &pos), "single wp finish dwell");
    assert_eq!(
        scheduler.agent_state(a1).map(|s| s.phase),
        Some(PatrolPhase::Completed)
    );
    assert_eq!(
        scheduler
            .agent_state(a2)
            .map(|s| (s.phase, s.waypoint_index, s.completed_cycles)),
        Some((PatrolPhase::MovingToWaypoint, 0, 1))
    );
}

#[test]
fn dual_run_state_hash_determinism_and_pie_zero_residue() {
    let run_scenario = |reverse_registration: bool| -> (PatrolRouteScheduler, [u8; 32]) {
        let mut sched = PatrolRouteScheduler::new();
        let r1 = PatrolRouteId::new(1);
        let r2 = PatrolRouteId::new(2);
        let wps1 = vec![
            must_wp(Vec3::new(0.0, 0.0, 0.0), 0.5, 2, Some(Vec3::X)),
            must_wp(Vec3::new(5.0, 0.0, 0.0), 0.5, 1, Some(Vec3::Z)),
            must_wp(Vec3::new(10.0, 0.0, 0.0), 0.5, 1, None),
        ];
        let wps2 = vec![
            must_wp(Vec3::new(0.0, 0.0, 5.0), 0.5, 1, None),
            must_wp(Vec3::new(0.0, 0.0, 15.0), 0.5, 0, None),
        ];
        if reverse_registration {
            must_ok(sched.register_route(r2, PatrolLoopMode::Loop, wps2), "r2");
            must_ok(
                sched.register_route(r1, PatrolLoopMode::PingPong, wps1),
                "r1",
            );
            must_ok(
                sched.register_agent(PatrolAgentId::new(20), r2, 0, 0),
                "a20",
            );
            must_ok(
                sched.register_agent(PatrolAgentId::new(10), r1, 0, 0),
                "a10",
            );
        } else {
            must_ok(
                sched.register_route(r1, PatrolLoopMode::PingPong, wps1),
                "r1",
            );
            must_ok(sched.register_route(r2, PatrolLoopMode::Loop, wps2), "r2");
            must_ok(
                sched.register_agent(PatrolAgentId::new(10), r1, 0, 0),
                "a10",
            );
            must_ok(
                sched.register_agent(PatrolAgentId::new(20), r2, 0, 0),
                "a20",
            );
        }

        let mut pos = BTreeMap::new();
        pos.insert(PatrolAgentId::new(10), Vec3::new(0.0, 0.0, 0.0));
        pos.insert(PatrolAgentId::new(20), Vec3::new(0.0, 0.0, 5.0));
        let _ = must_ok(sched.step(1, &pos), "step 1");
        let _ = must_ok(sched.step(3, &pos), "step 3");
        let _ = must_ok(
            sched.interrupt_agent(
                PatrolAgentId::new(10),
                Vec3::new(2.0, 0.0, 1.0),
                PatrolAnchorPolicy::InterruptPosition {
                    arrival_radius: 0.5,
                },
                4,
            ),
            "interrupt 10",
        );
        let _ = must_ok(
            sched.resume_from_alert(PatrolAgentId::new(10), 6),
            "resume 10",
        );

        let hash = sched.state_hash();
        (sched, hash)
    };

    let (mut sched_a, hash_a) = run_scenario(false);
    let (_sched_b, hash_b) = run_scenario(true);
    assert_eq!(hash_a, hash_b);
    assert_eq!(
        sched_a.participant_name(),
        "unbound_engine_nav::patrol_route_scheduler"
    );

    let baseline_hash = sched_a.state_hash();
    sched_a.capture_pie_snapshot();

    must_ok(
        sched_a.register_agent(PatrolAgentId::new(99), PatrolRouteId::new(2), 1, 7),
        "pie transient agent",
    );
    let mut pie_pos = BTreeMap::new();
    pie_pos.insert(PatrolAgentId::new(10), Vec3::new(2.0, 0.0, 1.0));
    pie_pos.insert(PatrolAgentId::new(99), Vec3::new(0.0, 0.0, 15.0));
    let _ = must_ok(sched_a.step(10, &pie_pos), "pie step");
    assert_ne!(sched_a.state_hash(), baseline_hash);
    assert_eq!(sched_a.agent_count(), 3);

    sched_a.reset_pie_state();
    assert_eq!(sched_a.agent_count(), 0);
    assert_eq!(sched_a.last_tick(), None);

    sched_a.restore_pie_snapshot();
    assert_eq!(sched_a.agent_count(), 2);
    assert!(sched_a.agent_state(PatrolAgentId::new(99)).is_none());
    assert_eq!(sched_a.last_tick(), Some(6));
    assert_eq!(sched_a.state_hash(), baseline_hash);
}
