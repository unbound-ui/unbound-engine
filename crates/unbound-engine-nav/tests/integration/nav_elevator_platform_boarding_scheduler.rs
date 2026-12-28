use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    BoardingAgentPhase, BoardingCallRequest, BoardingDecision, ElevatorBoardingError,
    ElevatorPlatformConfig, ElevatorPlatformId, NavAgentId, NavElevatorPlatformBoardingScheduler,
    PlatformDoorPhase, PlatformStopId, PlatformStopSpec, PlatformTravelDirection,
};

fn four_floor_config(
    initial_stop_id: u32,
    max_capacity_slots: u32,
    starvation_override_ticks: u64,
) -> ElevatorPlatformConfig {
    ElevatorPlatformConfig {
        stops: vec![
            PlatformStopSpec::new(PlatformStopId(1), 0, 2),
            PlatformStopSpec::new(PlatformStopId(2), 3_000, 2),
            PlatformStopSpec::new(PlatformStopId(3), 6_000, 2),
            PlatformStopSpec::new(PlatformStopId(4), 9_000, 2),
        ],
        initial_stop_id: PlatformStopId(initial_stop_id),
        max_capacity_slots,
        travel_speed_mm_per_tick: 1_500,
        door_opening_ticks: 2,
        door_closing_ticks: 2,
        boarding_window_ticks: 5,
        boarding_timeout_ticks: 3,
        starvation_age_weight_per_tick: 5,
        starvation_override_ticks,
        max_wait_queue_len: 0,
    }
}

#[test]
fn multi_platform_registration_capacity_overflow_queuing_and_alighting_promotion() {
    let mut sched = NavElevatorPlatformBoardingScheduler::new();
    let shaft_a = ElevatorPlatformId(1);
    let shaft_b = ElevatorPlatformId(2);

    let mut cfg_a = four_floor_config(1, 3, 20);
    cfg_a.max_wait_queue_len = 3;
    sched
        .register_platform(shaft_a, cfg_a)
        .unwrap_or_else(|e| panic!("register shaft_a failed: {e}"));
    sched
        .register_platform(shaft_b, four_floor_config(4, 2, 20))
        .unwrap_or_else(|e| panic!("register shaft_b failed: {e}"));
    assert_eq!(sched.platform_count(), 2);

    // Oversized heavy unit (4 slots > max 3) is denied immediately without entering queue.
    assert_eq!(
        sched.request_boarding(
            shaft_a,
            BoardingCallRequest::new(NavAgentId(99), PlatformStopId(1), PlatformStopId(3), 4, 50),
        ),
        Ok(BoardingDecision::DeniedExceedsCapacity {
            required_slots: 4,
            max_capacity_slots: 3,
        })
    );

    // Three agents queue at Stop 1: Agent 1 (2 slots, prio 30), Agent 2 (1 slot, prio 20),
    // Agent 3 (1 slot, prio 10). Total = 4 slots > capacity 3, so Agent 3 must overflow-queue.
    assert!(matches!(
        sched.request_boarding(
            shaft_a,
            BoardingCallRequest::new(NavAgentId(1), PlatformStopId(1), PlatformStopId(2), 2, 30),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));
    assert!(matches!(
        sched.request_boarding(
            shaft_a,
            BoardingCallRequest::new(NavAgentId(2), PlatformStopId(1), PlatformStopId(3), 1, 20),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));
    assert!(matches!(
        sched.request_boarding(
            shaft_a,
            BoardingCallRequest::new(NavAgentId(3), PlatformStopId(1), PlatformStopId(4), 1, 10),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));

    // Queue cap is 3, so a 4th queued agent is rejected with DeniedQueueFull before doors open.
    assert_eq!(
        sched.request_boarding(
            shaft_a,
            BoardingCallRequest::new(NavAgentId(4), PlatformStopId(2), PlatformStopId(4), 1, 100),
        ),
        Ok(BoardingDecision::DeniedQueueFull { max_queue_len: 3 })
    );

    // Shaft B operates independently at Stop 4.
    assert!(matches!(
        sched.request_boarding(
            shaft_b,
            BoardingCallRequest::new(NavAgentId(50), PlatformStopId(4), PlatformStopId(1), 1, 15),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));

    // Open doors after 2 ticks: Shaft A grants Agent 1 (2 slots) + Agent 2 (1 slot) = 3/3 slots.
    // Agent 3 stays Queued at Stop 1.
    let open_rep = sched.step_ticks(2);
    assert!(
        open_rep
            .granted_boardings
            .contains(&(shaft_a, NavAgentId(1)))
    );
    assert!(
        open_rep
            .granted_boardings
            .contains(&(shaft_a, NavAgentId(2)))
    );
    assert!(
        open_rep
            .granted_boardings
            .contains(&(shaft_b, NavAgentId(50)))
    );
    assert_eq!(
        sched.agent_status(NavAgentId(3)).map(|a| a.phase),
        Some(BoardingAgentPhase::Queued)
    );

    let status_a = sched
        .platform_status(shaft_a)
        .unwrap_or_else(|| panic!("shaft_a status missing"));
    assert_eq!(status_a.reserved_boarding_slots, 3);
    assert_eq!(status_a.available_slots, 0);
    assert_eq!(status_a.queued_agent_count, 1);

    // Confirm boarding for Agent 1 and Agent 2; now queue has only 1 agent (Agent 3), so Agent 4
    // can now queue at Stop 2 waiting for Stop 2 alighting.
    sched
        .confirm_boarded(NavAgentId(1))
        .unwrap_or_else(|e| panic!("confirm agent 1 failed: {e}"));
    sched
        .confirm_boarded(NavAgentId(2))
        .unwrap_or_else(|e| panic!("confirm agent 2 failed: {e}"));
    assert!(matches!(
        sched.request_boarding(
            shaft_a,
            BoardingCallRequest::new(NavAgentId(4), PlatformStopId(2), PlatformStopId(4), 2, 15),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));

    // Step until Shaft A arrives at Stop 2 and opens doors.
    let mut arrived_stop_2 = false;
    for _ in 0..20 {
        let rep = sched.step_tick();
        if rep.arrived_stops.contains(&(shaft_a, PlatformStopId(2))) {
            arrived_stop_2 = true;
            break;
        }
    }
    assert!(arrived_stop_2, "shaft_a must arrive at Stop 2 first");

    // Step 2 ticks to finish DoorOpening -> BoardingOpen at Stop 2.
    let _ = sched.step_ticks(2);
    assert!(
        sched
            .platform_status(shaft_a)
            .is_some_and(|s| s.door_phase.is_boarding_safe())
    );
    // Agent 4 needs 2 slots, currently 0 available because Agent 1 (2 slots) hasn't alighted yet.
    assert_eq!(
        sched.agent_status(NavAgentId(4)).map(|a| a.phase),
        Some(BoardingAgentPhase::Queued)
    );

    // Confirm Agent 1 alighted -> immediately frees 2 slots and promotes Agent 4!
    let promoted = sched
        .confirm_alighted(NavAgentId(1))
        .unwrap_or_else(|e| panic!("confirm alighted agent 1 failed: {e}"));
    assert_eq!(promoted, vec![NavAgentId(4)]);
    assert_eq!(sched.agent_status(NavAgentId(1)), None);
    assert!(matches!(
        sched.agent_status(NavAgentId(4)).map(|a| a.phase),
        Some(BoardingAgentPhase::BoardingReserved { .. })
    ));
}

#[test]
fn direction_priority_look_scan_and_anti_starvation_override() {
    let mut sched = NavElevatorPlatformBoardingScheduler::new();
    let pid = ElevatorPlatformId(10);
    // Start at Stop 2 (3000mm), starvation override = 16 ticks (longer than one hop to Stop 3).
    sched
        .register_platform(pid, four_floor_config(2, 4, 16))
        .unwrap_or_else(|e| panic!("register failed: {e}"));

    // Agent 1 at Stop 2 going UP to Stop 4 establishes Ascending direction.
    assert!(matches!(
        sched.request_boarding(
            pid,
            BoardingCallRequest::new(NavAgentId(1), PlatformStopId(2), PlatformStopId(4), 1, 20),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));
    // Agent 2 at Stop 3 going UP to Stop 4 (on the way in Ascending direction).
    assert!(matches!(
        sched.request_boarding(
            pid,
            BoardingCallRequest::new(NavAgentId(2), PlatformStopId(3), PlatformStopId(4), 1, 10),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));
    // Agent 3 at Stop 1 (opposite direction, Descending) with higher base priority,
    // should wait until Ascending LOOK scan finishes unless starvation triggers.
    assert!(matches!(
        sched.request_boarding(
            pid,
            BoardingCallRequest::new(NavAgentId(3), PlatformStopId(1), PlatformStopId(4), 1, 25),
        ),
        Ok(BoardingDecision::Queued { .. })
    ));

    // Open doors at Stop 2 and board Agent 1.
    let _ = sched.step_ticks(2);
    sched
        .confirm_boarded(NavAgentId(1))
        .unwrap_or_else(|e| panic!("confirm agent 1 failed: {e}"));

    // Advance until first stop arrival: direction-priority LOOK must visit Stop 3 (Ascending)
    // before reversing down to Stop 1.
    let mut visited_order = Vec::new();
    for _ in 0..40 {
        let rep = sched.step_tick();
        for &(p, stop) in &rep.arrived_stops {
            if p == pid {
                visited_order.push(stop);
            }
        }
        for &(p, agent) in &rep.granted_boardings {
            if p == pid {
                let _ = sched.confirm_boarded(agent);
            }
        }
        if visited_order.len() >= 3 {
            break;
        }
    }

    assert_eq!(
        visited_order[0],
        PlatformStopId(3),
        "ascending platform must serve on-the-way Stop 3 before reversing"
    );
    assert!(
        visited_order.contains(&PlatformStopId(1)),
        "anti-starvation must guarantee opposite-direction Stop 1 is served"
    );

    // Verify hard anti-starvation override directly:
    // Start a fresh elevator at Stop 2 with starvation_override_ticks = 3.
    let mut starve_sched = NavElevatorPlatformBoardingScheduler::new();
    let pid2 = ElevatorPlatformId(20);
    let mut cfg2 = four_floor_config(2, 4, 3);
    cfg2.starvation_age_weight_per_tick = 10;
    starve_sched
        .register_platform(pid2, cfg2)
        .unwrap_or_else(|e| panic!("register pid2 failed: {e}"));

    // Agent 10 waits at Stop 1 from tick 0; elevator starts moving down or we keep it busy at Stop 2.
    // To hold elevator at Stop 2 while Agent 10 ages, register an agent at Stop 2 first.
    let _ = starve_sched.request_boarding(
        pid2,
        BoardingCallRequest::new(NavAgentId(11), PlatformStopId(2), PlatformStopId(4), 1, 10),
    );
    let _ = starve_sched.request_boarding(
        pid2,
        BoardingCallRequest::new(NavAgentId(10), PlatformStopId(1), PlatformStopId(4), 1, 1),
    );
    // Step 4 ticks so Agent 10 has waited 4 ticks >= starvation_override_ticks (3).
    let _ = starve_sched.step_ticks(2); // Doors open at Stop 2, Agent 11 granted
    let _ = starve_sched.confirm_boarded(NavAgentId(11));
    let _ = starve_sched.step_ticks(2); // min dwell met -> doors closing

    // Add a fresh Ascending waiter at Stop 3 at tick 4 (wait_ticks = 0).
    let _ = starve_sched.request_boarding(
        pid2,
        BoardingCallRequest::new(NavAgentId(12), PlatformStopId(3), PlatformStopId(4), 1, 50),
    );

    // Finish door closing -> platform must pick starving Stop 1 over fresh Stop 3!
    let _ = starve_sched.step_ticks(2);
    let st = starve_sched
        .platform_status(pid2)
        .unwrap_or_else(|| panic!("pid2 status missing"));
    assert_eq!(st.target_stop_id, Some(PlatformStopId(1)));
    assert_eq!(st.direction, PlatformTravelDirection::Descending);
}

#[test]
fn door_safety_window_timeout_auto_release_and_cancellation_cleanup() {
    let mut sched = NavElevatorPlatformBoardingScheduler::new();
    let pid = ElevatorPlatformId(30);
    sched
        .register_platform(pid, four_floor_config(1, 2, 15))
        .unwrap_or_else(|e| panic!("register failed: {e}"));

    // Request 3 agents at Stop 1: A1 (1 slot), A2 (1 slot), A3 (1 slot).
    let _ = sched.request_boarding(
        pid,
        BoardingCallRequest::new(NavAgentId(1), PlatformStopId(1), PlatformStopId(3), 1, 30),
    );
    let _ = sched.request_boarding(
        pid,
        BoardingCallRequest::new(NavAgentId(2), PlatformStopId(1), PlatformStopId(3), 1, 20),
    );
    let _ = sched.request_boarding(
        pid,
        BoardingCallRequest::new(NavAgentId(3), PlatformStopId(1), PlatformStopId(3), 1, 10),
    );

    // Doors are in DoorOpening(2); confirm_boarded is rejected.
    assert!(matches!(
        sched.platform_status(pid).map(|s| s.door_phase),
        Some(PlatformDoorPhase::DoorOpening { remaining_ticks: 2 })
    ));

    // Tick 2: BoardingOpen starts; A1 and A2 are granted slots (timeout=3 -> deadline tick 5).
    let rep_open = sched.step_ticks(2);
    assert_eq!(
        rep_open.granted_boardings,
        vec![(pid, NavAgentId(1)), (pid, NavAgentId(2))]
    );

    // Cancel A2 while BoardingReserved -> frees 1 slot and immediately promotes A3!
    let (cancel_out, promoted) = sched
        .cancel_agent(NavAgentId(2))
        .unwrap_or_else(|e| panic!("cancel A2 failed: {e}"));
    assert_eq!(cancel_out.released_slots, 1);
    assert_eq!(promoted, vec![NavAgentId(3)]);
    assert_eq!(sched.agent_status(NavAgentId(2)), None);

    // Confirm A3 boarded, but intentionally let A1 time out.
    sched
        .confirm_boarded(NavAgentId(3))
        .unwrap_or_else(|e| panic!("confirm A3 failed: {e}"));

    // Advance 3 ticks to tick 5: A1 times out automatically and its slot is released.
    let rep_timeout = sched.step_ticks(3);
    assert_eq!(rep_timeout.timed_out_boardings, vec![(pid, NavAgentId(1))]);
    assert_eq!(sched.agent_status(NavAgentId(1)), None);
    assert_eq!(sched.stats().total_boarding_timeouts, 1);

    // Doors transition to DoorClosing; trying to confirm alighting while doors are closing fails.
    assert!(matches!(
        sched.confirm_alighted(NavAgentId(3)),
        Err(ElevatorBoardingError::BoardingWindowClosed { .. })
    ));

    // Cancel onboard A3 mid-trip -> cleans up onboard slots completely.
    let (onboard_cancel, _) = sched
        .cancel_agent(NavAgentId(3))
        .unwrap_or_else(|e| panic!("cancel onboard A3 failed: {e}"));
    assert_eq!(onboard_cancel.previous_phase, BoardingAgentPhase::Onboard);
    assert_eq!(onboard_cancel.released_slots, 1);
    assert_eq!(sched.tracked_agent_count(), 0);
    assert_eq!(sched.platform_status(pid).map(|s| s.onboard_slots), Some(0));

    // Platform is now empty and can be cleanly unregistered.
    assert!(sched.unregister_platform(pid).is_ok());
    assert_eq!(sched.platform_count(), 0);
}

#[test]
fn dual_run_and_reversed_batch_order_produce_identical_blake3_digests() {
    let simulate = |reverse_batch: bool| -> Vec<[u8; 32]> {
        let mut sched = NavElevatorPlatformBoardingScheduler::new();
        sched
            .register_platform(ElevatorPlatformId(1), four_floor_config(1, 2, 10))
            .unwrap_or_else(|e| panic!("reg 1 failed: {e}"));
        sched
            .register_platform(ElevatorPlatformId(2), four_floor_config(3, 3, 12))
            .unwrap_or_else(|e| panic!("reg 2 failed: {e}"));

        let mut batch = vec![
            BoardingCallRequest::new(NavAgentId(1), PlatformStopId(1), PlatformStopId(4), 1, 15),
            BoardingCallRequest::new(NavAgentId(2), PlatformStopId(1), PlatformStopId(3), 1, 25),
            BoardingCallRequest::new(NavAgentId(3), PlatformStopId(2), PlatformStopId(4), 2, 20),
            BoardingCallRequest::new(NavAgentId(4), PlatformStopId(4), PlatformStopId(1), 1, 10),
        ];
        if reverse_batch {
            batch.reverse();
        }
        let _ = sched
            .request_boarding_batch(ElevatorPlatformId(1), &batch)
            .unwrap_or_else(|e| panic!("batch 1 failed: {e}"));

        let mut digests = Vec::new();
        for tick in 0_u64..25 {
            if tick == 4 {
                let _ = sched.request_boarding(
                    ElevatorPlatformId(2),
                    BoardingCallRequest::new(
                        NavAgentId(20),
                        PlatformStopId(3),
                        PlatformStopId(1),
                        2,
                        30,
                    ),
                );
            }
            let rep = sched.step_tick();
            for &(_, agent_id) in &rep.granted_boardings {
                // Intentionally let agent 1 time out to test deterministic timeout path too.
                if agent_id != NavAgentId(1) {
                    let _ = sched.confirm_boarded(agent_id);
                }
            }
            let d = sched.state_digest();
            assert_eq!(d, sched.state_hash());
            digests.push(d);
        }
        digests
    };

    let run_a = simulate(false);
    let run_b = simulate(true);
    assert_eq!(run_a, run_b);
}

#[test]
fn pie_participant_snapshot_reset_rollback_and_panic_recovery_zero_residue() {
    let mut sched = NavElevatorPlatformBoardingScheduler::new();
    let pid = ElevatorPlatformId(77);
    sched
        .register_platform(pid, four_floor_config(1, 2, 10))
        .unwrap_or_else(|e| panic!("register failed: {e}"));
    let _ = sched.request_boarding(
        pid,
        BoardingCallRequest::new(NavAgentId(1), PlatformStopId(1), PlatformStopId(3), 1, 20),
    );
    let _ = sched.request_boarding(
        pid,
        BoardingCallRequest::new(NavAgentId(2), PlatformStopId(2), PlatformStopId(4), 1, 15),
    );
    let _ = sched.step_ticks(2);
    sched
        .confirm_boarded(NavAgentId(1))
        .unwrap_or_else(|e| panic!("confirm boarded failed: {e}"));

    let baseline_digest = sched.state_digest();
    assert_eq!(baseline_digest, sched.state_hash());

    {
        let participant: &mut dyn PieParticipant = &mut sched;
        assert_eq!(
            participant.participant_name(),
            "unbound_engine_nav::nav_elevator_platform_boarding_scheduler"
        );
        assert_eq!(participant.state_hash(), baseline_digest);
        participant.capture_pie_snapshot();
    }

    // Panic path: heavily mutate state inside a panicking PIE session and verify exact rollback.
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _ = sched.request_boarding(
            pid,
            BoardingCallRequest::new(NavAgentId(99), PlatformStopId(4), PlatformStopId(1), 2, 99),
        );
        let _ = sched.step_ticks(8);
        panic!("simulated mid-PIE script panic in elevator scheduler");
    }));
    assert!(panic_res.is_err());
    assert_ne!(sched.state_digest(), baseline_digest);

    sched.restore_pie_snapshot();
    assert_eq!(sched.state_digest(), baseline_digest);
    assert_eq!(sched.state_hash(), baseline_digest);
    assert_eq!(sched.current_tick(), 2);
    assert_eq!(sched.platform_count(), 1);
    assert_eq!(sched.tracked_agent_count(), 2);

    // Normal path: capture -> mutate -> explicit reset_pie_state() zero residue -> restore.
    sched.capture_pie_snapshot();
    let _ = sched.step_ticks(5);
    assert_ne!(sched.state_digest(), baseline_digest);

    sched.reset_pie_state();
    assert_eq!(sched.current_tick(), 0);
    assert_eq!(sched.platform_count(), 0);
    assert_eq!(sched.tracked_agent_count(), 0);
    assert_eq!(sched.stats().total_requests, 0);
    assert_ne!(sched.state_digest(), baseline_digest);

    sched.restore_pie_snapshot();
    assert_eq!(sched.state_digest(), baseline_digest);
    assert_eq!(sched.state_hash(), baseline_digest);
    assert_eq!(sched.current_tick(), 2);
    assert_eq!(
        sched.agent_status(NavAgentId(1)).map(|a| a.phase),
        Some(BoardingAgentPhase::Onboard)
    );

    // Restoring when no snapshot is held safely resets to clean empty state.
    sched.restore_pie_snapshot();
    assert_eq!(sched.current_tick(), 0);
    assert_eq!(sched.platform_count(), 0);
    assert_eq!(sched.tracked_agent_count(), 0);
}
