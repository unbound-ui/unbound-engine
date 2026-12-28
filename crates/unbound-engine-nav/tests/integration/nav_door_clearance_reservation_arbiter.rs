use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    DoorClearanceConfig, DoorClearanceDecision, DoorClearanceError, DoorPassageRequest,
    DoorTraversalDirection, DoorwayId, NavAgentId, NavDoorClearanceReservationArbiter,
};

fn door_cfg(width_mm: u32, margin_mm: u32, max_agents: u32) -> DoorClearanceConfig {
    DoorClearanceConfig {
        door_clearance_width_mm: width_mm,
        lateral_margin_mm: margin_mm,
        max_concurrent_agents: max_agents,
        lease_ttl_ticks: 8,
        max_direction_batch_ticks: 4,
        starvation_boost_per_tick: 10,
        allow_emergency_preemption: true,
        max_queue_len: 0,
    }
}

fn req(
    agent: u64,
    direction: DoorTraversalDirection,
    width_mm: u32,
    priority: u32,
    emergency: bool,
    dist_mm: u64,
) -> DoorPassageRequest {
    DoorPassageRequest {
        agent_id: NavAgentId(agent),
        direction,
        agent_width_mm: width_mm,
        base_priority: priority,
        emergency,
        dist_to_door_mm: dist_mm,
    }
}

#[test]
fn single_direction_concurrent_clearance_width_and_release_promotion() {
    let mut arbiter = NavDoorClearanceReservationArbiter::new();
    let door = DoorwayId(101);
    let mut cfg = door_cfg(2_000, 200, 3);
    cfg.max_queue_len = 2;
    arbiter
        .register_doorway(door, cfg)
        .unwrap_or_else(|e| panic!("register doorway failed: {e}"));

    // Oversized agent (> 2000mm) is denied immediately without entering the queue.
    assert_eq!(
        arbiter.request_passage(
            door,
            req(99, DoorTraversalDirection::Inbound, 2_100, 50, false, 100),
        ),
        Ok(DoorClearanceDecision::DeniedInsufficientWidth {
            required_width_mm: 2_100,
            door_width_mm: 2_000,
        })
    );

    // Agent 1 (700mm) + margin (200mm) + Agent 2 (900mm) = 1800mm <= 2000mm -> both admitted.
    assert_eq!(
        arbiter.request_passage(
            door,
            req(1, DoorTraversalDirection::Inbound, 700, 10, false, 300),
        ),
        Ok(DoorClearanceDecision::Granted {
            lease_expires_tick: 8,
            preempted_count: 0,
        })
    );
    assert_eq!(
        arbiter.request_passage(
            door,
            req(2, DoorTraversalDirection::Inbound, 900, 10, false, 400),
        ),
        Ok(DoorClearanceDecision::Granted {
            lease_expires_tick: 8,
            preempted_count: 0,
        })
    );

    // Agent 3 (500mm) would need 1800 + 200 + 500 = 2500mm -> queued.
    assert_eq!(
        arbiter.request_passage(
            door,
            req(3, DoorTraversalDirection::Inbound, 500, 20, false, 200),
        ),
        Ok(DoorClearanceDecision::Queued {
            position: 0,
            yield_for_opposite: false,
        })
    );
    // Agent 4 (600mm, higher priority than 3) -> queued ahead of 3 at position 0.
    assert_eq!(
        arbiter.request_passage(
            door,
            req(4, DoorTraversalDirection::Inbound, 600, 30, false, 200),
        ),
        Ok(DoorClearanceDecision::Queued {
            position: 0,
            yield_for_opposite: false,
        })
    );
    // Queue cap is 2, so Agent 5 is rejected with DeniedQueueFull.
    assert_eq!(
        arbiter.request_passage(
            door,
            req(5, DoorTraversalDirection::Inbound, 400, 40, false, 100),
        ),
        Ok(DoorClearanceDecision::DeniedQueueFull { max_queue_len: 2 })
    );

    // Releasing Agent 2 (900mm) leaves Agent 1 (700mm). Remaining = 2000 - 700 = 1300mm.
    // Agent 4 (600mm, priority 30) fits: 700 + 200 + 600 = 1500mm <= 2000mm.
    // Agent 3 (500mm) would need 1500 + 200 + 500 = 2200mm > 2000mm, so stays queued.
    let promoted = arbiter
        .release_reservation(door, NavAgentId(2))
        .unwrap_or_else(|e| panic!("release failed: {e}"));
    assert_eq!(promoted, vec![NavAgentId(4)]);

    let status = arbiter
        .doorway_status(door)
        .unwrap_or_else(|| panic!("doorway status missing"));
    assert_eq!(
        status.active_direction,
        Some(DoorTraversalDirection::Inbound)
    );
    assert_eq!(status.used_width_mm, 1_500);
    assert_eq!(status.available_width_mm, 500);
    assert_eq!(status.active_count, 2);
    assert_eq!(status.queued_count, 1);

    // Releasing Agent 1 promotes Agent 3.
    let promoted_second = arbiter
        .release_reservation(door, NavAgentId(1))
        .unwrap_or_else(|e| panic!("release 1 failed: {e}"));
    assert_eq!(promoted_second, vec![NavAgentId(3)]);
}

#[test]
fn opposite_direction_head_on_deadlock_resolution_and_fair_turn_flip() {
    // Verify batch submission order never changes head-on deadlock winner.
    let run_head_on = |reverse_input: bool| {
        let mut arbiter = NavDoorClearanceReservationArbiter::new();
        let door = DoorwayId(202);
        arbiter
            .register_doorway(door, door_cfg(1_400, 200, 2))
            .unwrap_or_else(|e| panic!("register failed: {e}"));

        let mut batch = vec![
            req(10, DoorTraversalDirection::Inbound, 600, 15, false, 500),
            req(20, DoorTraversalDirection::Outbound, 600, 15, false, 300),
            req(11, DoorTraversalDirection::Inbound, 600, 15, false, 400),
        ];
        if reverse_input {
            batch.reverse();
        }
        let decisions = arbiter
            .request_passage_batch(door, &batch)
            .unwrap_or_else(|e| panic!("batch failed: {e}"));
        (decisions, arbiter)
    };

    let (dec_a, mut arbiter_a) = run_head_on(false);
    let (dec_b, arbiter_b) = run_head_on(true);
    assert_eq!(dec_a, dec_b);
    assert_eq!(arbiter_a.state_digest(), arbiter_b.state_digest());

    // Agent 20 (Outbound, closer at 300mm) wins the head-on tie; Inbound agents 10 & 11 wait.
    assert!(matches!(
        dec_a.get(&NavAgentId(20)),
        Some(DoorClearanceDecision::Granted { .. })
    ));
    assert!(matches!(
        dec_a.get(&NavAgentId(10)),
        Some(DoorClearanceDecision::Queued {
            yield_for_opposite: true,
            ..
        })
    ));
    assert!(matches!(
        dec_a.get(&NavAgentId(11)),
        Some(DoorClearanceDecision::Queued {
            yield_for_opposite: true,
            ..
        })
    ));

    // Advance past max_direction_batch_ticks (4): doorway yields to Inbound waiters so a new
    // Outbound agent cannot starve Inbound traffic, and renewal for Agent 20 is declined.
    let _ = arbiter_a.step_ticks(4);
    assert_eq!(
        arbiter_a
            .doorway_status(DoorwayId(202))
            .map(|s| s.yielding_for_opposite),
        Some(true)
    );
    assert_eq!(
        arbiter_a.renew_reservation(DoorwayId(202), NavAgentId(20)),
        Ok(None)
    );

    let late_outbound = arbiter_a
        .request_passage(
            DoorwayId(202),
            req(21, DoorTraversalDirection::Outbound, 600, 15, false, 100),
        )
        .unwrap_or_else(|e| panic!("late outbound failed: {e}"));
    assert!(matches!(
        late_outbound,
        DoorClearanceDecision::Queued {
            yield_for_opposite: true,
            ..
        }
    ));

    // Once Agent 20 releases, direction flips to Inbound and BOTH waiting Inbound agents
    // (600 + 200 + 600 = 1400mm) are promoted together!
    let promoted = arbiter_a
        .release_reservation(DoorwayId(202), NavAgentId(20))
        .unwrap_or_else(|e| panic!("release 20 failed: {e}"));
    assert_eq!(promoted, vec![NavAgentId(11), NavAgentId(10)]);
    assert_eq!(
        arbiter_a
            .doorway_status(DoorwayId(202))
            .and_then(|s| s.active_direction),
        Some(DoorTraversalDirection::Inbound)
    );
}

#[test]
fn emergency_preemption_evicts_non_emergency_and_preserves_fairness() {
    let mut arbiter = NavDoorClearanceReservationArbiter::new();
    let door = DoorwayId(303);
    arbiter
        .register_doorway(door, door_cfg(1_400, 200, 2))
        .unwrap_or_else(|e| panic!("register failed: {e}"));

    // Two Inbound non-emergency agents occupy the doorway at tick 0.
    assert!(matches!(
        arbiter.request_passage(
            door,
            req(1, DoorTraversalDirection::Inbound, 600, 10, false, 200),
        ),
        Ok(DoorClearanceDecision::Granted { .. })
    ));
    assert!(matches!(
        arbiter.request_passage(
            door,
            req(2, DoorTraversalDirection::Inbound, 600, 25, false, 200),
        ),
        Ok(DoorClearanceDecision::Granted { .. })
    ));

    let _ = arbiter.step_ticks(2);

    // Opposite-direction emergency agent arrives at tick 2 -> preempts both non-emergency agents.
    let em_dec = arbiter
        .request_passage(
            door,
            req(90, DoorTraversalDirection::Outbound, 700, 100, true, 150),
        )
        .unwrap_or_else(|e| panic!("emergency request failed: {e}"));
    assert_eq!(
        em_dec,
        DoorClearanceDecision::Granted {
            lease_expires_tick: 10,
            preempted_count: 2,
        }
    );
    assert_eq!(
        arbiter.last_preempted_agents(door),
        Some(vec![NavAgentId(1), NavAgentId(2)])
    );
    assert_eq!(arbiter.stats().total_preemptions, 2);

    // Evicted agents retain their original enqueued_tick (0) in the wait queue.
    let queue = arbiter
        .wait_queue(door)
        .unwrap_or_else(|| panic!("wait queue missing"));
    assert_eq!(queue.len(), 2);
    assert_eq!(queue[0].agent_id, NavAgentId(2));
    assert_eq!(queue[0].enqueued_tick, 0);
    assert_eq!(queue[1].agent_id, NavAgentId(1));
    assert_eq!(queue[1].enqueued_tick, 0);

    // A second opposite-direction emergency agent CANNOT preempt the active emergency agent.
    let em_conflict = arbiter
        .request_passage(
            door,
            req(91, DoorTraversalDirection::Inbound, 700, 200, true, 100),
        )
        .unwrap_or_else(|e| panic!("second emergency failed: {e}"));
    assert_eq!(
        em_conflict,
        DoorClearanceDecision::Queued {
            position: 0,
            yield_for_opposite: true,
        }
    );

    // When emergency agent 90 releases, emergency agent 91 is promoted ahead of normal waiters,
    // and agent 2 (600mm, 700+200+600 = 1500 > 1400) remains queued until 91 clears.
    let promoted = arbiter
        .release_reservation(door, NavAgentId(90))
        .unwrap_or_else(|e| panic!("release 90 failed: {e}"));
    assert_eq!(promoted, vec![NavAgentId(91)]);

    // Same-direction emergency preemption: fill doorway with non-emergency agents, then preempt
    // only the lowest-priority victim needed to make room.
    let _ = arbiter.release_reservation(door, NavAgentId(91));
    let same_em = arbiter
        .request_passage(
            door,
            req(92, DoorTraversalDirection::Inbound, 600, 50, true, 100),
        )
        .unwrap_or_else(|e| panic!("same-dir emergency failed: {e}"));
    assert_eq!(
        same_em,
        DoorClearanceDecision::Granted {
            lease_expires_tick: 10,
            preempted_count: 1,
        }
    );
    // Agent 1 (priority 10) was preempted, while Agent 2 (priority 25) stayed active!
    assert_eq!(
        arbiter.last_preempted_agents(door),
        Some(vec![NavAgentId(1)])
    );
    let active_ids: Vec<NavAgentId> = arbiter
        .active_reservations(door)
        .unwrap_or_default()
        .into_iter()
        .map(|r| r.agent_id)
        .collect();
    assert_eq!(active_ids, vec![NavAgentId(2), NavAgentId(92)]);
}

#[test]
fn lease_timeout_auto_reclamation_promotes_waiting_agents() {
    let mut arbiter = NavDoorClearanceReservationArbiter::new();
    let door = DoorwayId(404);
    let mut cfg = door_cfg(1_000, 100, 1);
    cfg.lease_ttl_ticks = 3;
    arbiter
        .register_doorway(door, cfg)
        .unwrap_or_else(|e| panic!("register failed: {e}"));

    assert_eq!(
        arbiter.request_passage(
            door,
            req(1, DoorTraversalDirection::Inbound, 600, 10, false, 100),
        ),
        Ok(DoorClearanceDecision::Granted {
            lease_expires_tick: 3,
            preempted_count: 0,
        })
    );
    assert_eq!(
        arbiter.request_passage(
            door,
            req(2, DoorTraversalDirection::Outbound, 600, 10, false, 100),
        ),
        Ok(DoorClearanceDecision::Queued {
            position: 0,
            yield_for_opposite: true,
        })
    );

    // Ticks 1 and 2: lease still valid.
    let r1 = arbiter.step_tick();
    let r2 = arbiter.step_tick();
    assert!(r1.expired_reservations.is_empty());
    assert!(r2.expired_reservations.is_empty());

    // Tick 3: Agent 1's lease expires automatically and Agent 2 is promoted immediately.
    let r3 = arbiter.step_tick();
    assert_eq!(r3.tick, 3);
    assert_eq!(r3.expired_reservations, vec![(door, NavAgentId(1))]);
    assert_eq!(r3.promoted_reservations, vec![(door, NavAgentId(2))]);
    assert_eq!(arbiter.stats().total_timeouts, 1);

    // Canceling Agent 2 clears the doorway cleanly; releasing again returns ReservationNotFound.
    assert_eq!(arbiter.cancel_request(door, NavAgentId(2)), Ok(true));
    assert_eq!(
        arbiter.release_reservation(door, NavAgentId(2)),
        Err(DoorClearanceError::ReservationNotFound {
            doorway_id: door,
            agent_id: NavAgentId(2),
        })
    );
}

#[test]
fn dual_run_determinism_produces_identical_blake3_digests_every_tick() {
    let simulate = || {
        let mut arbiter = NavDoorClearanceReservationArbiter::new();
        arbiter
            .register_doorway(DoorwayId(1), door_cfg(1_600, 200, 3))
            .unwrap_or_else(|e| panic!("reg 1 failed: {e}"));
        arbiter
            .register_doorway(DoorwayId(2), door_cfg(1_200, 150, 2))
            .unwrap_or_else(|e| panic!("reg 2 failed: {e}"));

        let mut digests = Vec::new();
        for tick in 0_u64..12 {
            if tick == 0 {
                let _ = arbiter.request_passage_batch(
                    DoorwayId(1),
                    &[
                        req(1, DoorTraversalDirection::Inbound, 600, 10, false, 400),
                        req(2, DoorTraversalDirection::Outbound, 600, 12, false, 300),
                        req(3, DoorTraversalDirection::Outbound, 500, 11, false, 500),
                    ],
                );
                let _ = arbiter.request_passage(
                    DoorwayId(2),
                    req(10, DoorTraversalDirection::Inbound, 550, 20, false, 200),
                );
            }
            if tick == 3 {
                let _ = arbiter.request_passage(
                    DoorwayId(1),
                    req(4, DoorTraversalDirection::Inbound, 700, 99, true, 100),
                );
            }
            if tick == 5 {
                let _ = arbiter.release_reservation(DoorwayId(1), NavAgentId(4));
            }
            let _ = arbiter.step_tick();
            let d = arbiter.state_digest();
            assert_eq!(d, arbiter.state_hash());
            digests.push(d);
        }
        digests
    };

    let run_a = simulate();
    let run_b = simulate();
    assert_eq!(run_a, run_b);
}

#[test]
fn pie_participant_snapshot_reset_rollback_and_panic_recovery_zero_residue() {
    let mut arbiter = NavDoorClearanceReservationArbiter::new();
    let door = DoorwayId(505);
    arbiter
        .register_doorway(door, door_cfg(1_500, 200, 2))
        .unwrap_or_else(|e| panic!("register failed: {e}"));
    let _ = arbiter.request_passage(
        door,
        req(1, DoorTraversalDirection::Inbound, 600, 15, false, 250),
    );
    let _ = arbiter.request_passage(
        door,
        req(2, DoorTraversalDirection::Outbound, 600, 15, false, 300),
    );
    let _ = arbiter.step_ticks(2);

    let baseline_digest = arbiter.state_digest();
    assert_eq!(baseline_digest, arbiter.state_hash());

    {
        let participant: &mut dyn PieParticipant = &mut arbiter;
        assert_eq!(
            participant.participant_name(),
            "unbound_engine_nav::nav_door_clearance_reservation_arbiter"
        );
        assert_eq!(participant.state_hash(), baseline_digest);
        participant.capture_pie_snapshot();
    }

    // Simulate a panicking PIE session that heavily mutates arbiter state before aborting.
    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        let _ = arbiter.request_passage(
            door,
            req(99, DoorTraversalDirection::Outbound, 700, 100, true, 50),
        );
        let _ = arbiter.step_ticks(6);
        panic!("simulated mid-PIE script panic");
    }));
    assert!(panic_result.is_err());
    assert_ne!(arbiter.state_digest(), baseline_digest);

    // Restore after panic must bring back the exact pre-PIE state and digest.
    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.state_digest(), baseline_digest);
    assert_eq!(arbiter.state_hash(), baseline_digest);
    assert_eq!(arbiter.current_tick(), 2);
    assert_eq!(arbiter.doorway_count(), 1);

    // Re-capture, test explicit reset_pie_state() zero residue, then restore again.
    arbiter.capture_pie_snapshot();
    arbiter.reset_pie_state();
    assert_eq!(arbiter.current_tick(), 0);
    assert_eq!(arbiter.doorway_count(), 0);
    assert_eq!(arbiter.stats().total_grants, 0);
    assert_ne!(arbiter.state_digest(), baseline_digest);

    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.state_digest(), baseline_digest);
    assert_eq!(arbiter.current_tick(), 2);

    // Restoring when no snapshot is held safely resets to a clean empty state.
    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.current_tick(), 0);
    assert_eq!(arbiter.doorway_count(), 0);
}
