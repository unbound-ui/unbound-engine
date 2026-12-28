use unbound_engine_core::PieParticipant;
use unbound_engine_nav::nav_chokepoint_queue_arbiter::{
    ChokepointConfig, ChokepointDecision, ChokepointError, ChokepointId, NavAgentId,
    NavChokepointQueueArbiter, TransitRequest, TraversalDirection,
};

fn make_request(
    agent_id: u64,
    direction: TraversalDirection,
    base_priority: u32,
    dist_to_entry_mm: u64,
) -> TransitRequest {
    TransitRequest {
        agent_id: NavAgentId(agent_id),
        direction,
        base_priority,
        dist_to_entry_mm,
    }
}

#[test]
fn chokepoint_capacity_limit_and_same_direction_queue_ordering() {
    let mut arbiter = NavChokepointQueueArbiter::new();
    let cp = ChokepointId(1);
    let cfg = ChokepointConfig {
        max_concurrent_agents: 2,
        lease_ttl_ticks: 6,
        max_direction_batch_ticks: 10,
        starvation_boost_per_tick: 5,
    };
    assert_eq!(arbiter.register_chokepoint(cp, cfg), Ok(()));

    let d1 = arbiter.request_transit(cp, make_request(1, TraversalDirection::Forward, 10, 400));
    let d2 = arbiter.request_transit(cp, make_request(2, TraversalDirection::Forward, 20, 300));
    let d3 = arbiter.request_transit(cp, make_request(3, TraversalDirection::Forward, 5, 100));
    let d4 = arbiter.request_transit(cp, make_request(4, TraversalDirection::Forward, 15, 200));

    assert_eq!(
        d1,
        Ok(ChokepointDecision::Granted {
            lease_expires_tick: 6,
        })
    );
    assert_eq!(
        d2,
        Ok(ChokepointDecision::Granted {
            lease_expires_tick: 6,
        })
    );
    assert_eq!(
        d3,
        Ok(ChokepointDecision::Queued {
            position: 0,
            yield_for_opposite: false,
        })
    );
    assert_eq!(
        d4,
        Ok(ChokepointDecision::Granted {
            lease_expires_tick: 6,
        })
    );

    assert_eq!(
        arbiter.active_direction(cp),
        Some(TraversalDirection::Forward)
    );
    assert_eq!(arbiter.active_count(cp), 2);
    assert_eq!(
        arbiter.active_agents(cp),
        vec![NavAgentId(2), NavAgentId(4)]
    );
    assert_eq!(
        arbiter.queued_agents(cp),
        vec![NavAgentId(1), NavAgentId(3)]
    );
    assert_eq!(arbiter.queue_position(cp, NavAgentId(1)), Some(0));
    assert_eq!(arbiter.queue_position(cp, NavAgentId(3)), Some(1));

    let _ = arbiter.advance_tick(1);
    assert!(arbiter.complete_transit(cp, NavAgentId(2)));
    assert_eq!(
        arbiter.active_agents(cp),
        vec![NavAgentId(1), NavAgentId(4)]
    );
    assert_eq!(arbiter.queued_agents(cp), vec![NavAgentId(3)]);
}

#[test]
fn bidirectional_deadlock_prevention_and_batch_switching() {
    let mut arbiter = NavChokepointQueueArbiter::new();
    let cp = ChokepointId(42);
    let cfg = ChokepointConfig {
        max_concurrent_agents: 2,
        lease_ttl_ticks: 5,
        max_direction_batch_ticks: 4,
        starvation_boost_per_tick: 2,
    };
    assert_eq!(arbiter.register_chokepoint(cp, cfg), Ok(()));

    let f1 = arbiter.request_transit(cp, make_request(1, TraversalDirection::Forward, 10, 500));
    assert_eq!(
        f1,
        Ok(ChokepointDecision::Granted {
            lease_expires_tick: 5,
        })
    );

    let _ = arbiter.advance_tick(1);
    let b1 = arbiter.request_transit(cp, make_request(101, TraversalDirection::Backward, 90, 100));
    assert_eq!(
        b1,
        Ok(ChokepointDecision::Queued {
            position: 0,
            yield_for_opposite: true,
        })
    );
    assert_eq!(
        arbiter.active_direction(cp),
        Some(TraversalDirection::Forward)
    );

    let f2 = arbiter.request_transit(cp, make_request(2, TraversalDirection::Forward, 10, 500));
    assert_eq!(
        f2,
        Ok(ChokepointDecision::Granted {
            lease_expires_tick: 6,
        })
    );

    let _ = arbiter.advance_tick(3);
    assert!(arbiter.is_yielding_for_opposite(cp));

    assert!(arbiter.complete_transit(cp, NavAgentId(1)));
    assert_eq!(arbiter.active_count(cp), 1);

    let f3 = arbiter.request_transit(cp, make_request(3, TraversalDirection::Forward, 50, 50));
    assert_eq!(
        f3,
        Ok(ChokepointDecision::Queued {
            position: 1,
            yield_for_opposite: true,
        })
    );
    assert_eq!(arbiter.active_agents(cp), vec![NavAgentId(2)]);

    assert!(arbiter.complete_transit(cp, NavAgentId(2)));
    assert_eq!(
        arbiter.active_direction(cp),
        Some(TraversalDirection::Backward)
    );
    assert_eq!(arbiter.active_agents(cp), vec![NavAgentId(101)]);
    assert_eq!(arbiter.queued_agents(cp), vec![NavAgentId(3)]);

    assert!(arbiter.complete_transit(cp, NavAgentId(101)));
    assert_eq!(
        arbiter.active_direction(cp),
        Some(TraversalDirection::Forward)
    );
    assert_eq!(arbiter.active_agents(cp), vec![NavAgentId(3)]);
}

#[test]
fn anti_starvation_aging_promotes_long_waiting_low_priority_agent() {
    let mut arbiter = NavChokepointQueueArbiter::new();
    let cp = ChokepointId(9);
    let cfg = ChokepointConfig {
        max_concurrent_agents: 1,
        lease_ttl_ticks: 10,
        max_direction_batch_ticks: 50,
        starvation_boost_per_tick: 20,
    };
    assert_eq!(arbiter.register_chokepoint(cp, cfg), Ok(()));

    let _ = arbiter.request_transit(cp, make_request(1, TraversalDirection::Forward, 100, 100));
    let _ = arbiter.advance_tick(1);

    let _ = arbiter.request_transit(cp, make_request(2, TraversalDirection::Forward, 10, 900));
    let _ = arbiter.advance_tick(6);

    let _ = arbiter.request_transit(cp, make_request(3, TraversalDirection::Forward, 100, 50));

    assert_eq!(
        arbiter.queued_agents(cp),
        vec![NavAgentId(2), NavAgentId(3)]
    );
    assert!(arbiter.complete_transit(cp, NavAgentId(1)));
    assert_eq!(arbiter.active_agents(cp), vec![NavAgentId(2)]);
    assert_eq!(arbiter.queued_agents(cp), vec![NavAgentId(3)]);
}

#[test]
fn lease_expiration_and_multi_chokepoint_advance_tick_order() {
    let mut arbiter = NavChokepointQueueArbiter::new();
    let cfg = ChokepointConfig {
        max_concurrent_agents: 1,
        lease_ttl_ticks: 3,
        max_direction_batch_ticks: 2,
        starvation_boost_per_tick: 5,
    };
    assert_eq!(arbiter.register_chokepoint(ChokepointId(20), cfg), Ok(()));
    assert_eq!(arbiter.register_chokepoint(ChokepointId(5), cfg), Ok(()));

    let _ = arbiter.request_transit(
        ChokepointId(20),
        make_request(201, TraversalDirection::Forward, 10, 100),
    );
    let _ = arbiter.request_transit(
        ChokepointId(5),
        make_request(51, TraversalDirection::Forward, 10, 100),
    );

    let _ = arbiter.advance_tick(1);
    let _ = arbiter.request_transit(
        ChokepointId(20),
        make_request(202, TraversalDirection::Backward, 10, 100),
    );
    let _ = arbiter.request_transit(
        ChokepointId(5),
        make_request(52, TraversalDirection::Backward, 10, 100),
    );

    assert!(arbiter.advance_tick(0).is_empty());
    assert!(arbiter.advance_tick(1).is_empty());

    let promoted = arbiter.advance_tick(1);
    assert_eq!(
        promoted,
        vec![
            (ChokepointId(5), NavAgentId(52)),
            (ChokepointId(20), NavAgentId(202)),
        ]
    );
    assert_eq!(
        arbiter.active_direction(ChokepointId(5)),
        Some(TraversalDirection::Backward)
    );
    assert_eq!(
        arbiter.active_direction(ChokepointId(20)),
        Some(TraversalDirection::Backward)
    );
    assert_eq!(
        arbiter.active_lease_expires_tick(ChokepointId(5), NavAgentId(52)),
        Some(6)
    );
}

#[test]
fn cancel_request_unblocks_waiting_agents_and_handles_missing_entries() {
    let mut arbiter = NavChokepointQueueArbiter::new();
    let cp = ChokepointId(3);
    let cfg = ChokepointConfig {
        max_concurrent_agents: 1,
        lease_ttl_ticks: 5,
        max_direction_batch_ticks: 3,
        starvation_boost_per_tick: 4,
    };
    assert_eq!(arbiter.register_chokepoint(cp, cfg), Ok(()));
    assert!(!arbiter.cancel_request(ChokepointId(999), NavAgentId(1)));
    assert!(!arbiter.complete_transit(ChokepointId(999), NavAgentId(1)));

    let _ = arbiter.request_transit(cp, make_request(1, TraversalDirection::Forward, 10, 200));
    let _ = arbiter.advance_tick(1);
    let _ = arbiter.request_transit(cp, make_request(2, TraversalDirection::Backward, 10, 200));
    let _ = arbiter.request_transit(cp, make_request(3, TraversalDirection::Backward, 5, 200));

    assert!(arbiter.cancel_request(cp, NavAgentId(2)));
    assert!(!arbiter.cancel_request(cp, NavAgentId(2)));
    assert_eq!(arbiter.queued_agents(cp), vec![NavAgentId(3)]);

    assert!(arbiter.cancel_request(cp, NavAgentId(1)));
    assert_eq!(
        arbiter.active_direction(cp),
        Some(TraversalDirection::Backward)
    );
    assert_eq!(arbiter.active_agents(cp), vec![NavAgentId(3)]);
    assert_eq!(arbiter.queue_len(cp), 0);
}

#[test]
fn input_order_invariance_and_tie_breaking_across_permutations() {
    let base_requests = [
        make_request(5, TraversalDirection::Forward, 30, 500),
        make_request(2, TraversalDirection::Forward, 30, 500),
        make_request(9, TraversalDirection::Forward, 30, 200),
        make_request(4, TraversalDirection::Forward, 50, 900),
        make_request(7, TraversalDirection::Backward, 40, 100),
        make_request(1, TraversalDirection::Backward, 40, 100),
    ];

    let permutations: [[usize; 6]; 4] = [
        [0, 1, 2, 3, 4, 5],
        [5, 4, 3, 2, 1, 0],
        [2, 5, 0, 4, 1, 3],
        [4, 1, 5, 2, 3, 0],
    ];

    let cfg = ChokepointConfig {
        max_concurrent_agents: 2,
        lease_ttl_ticks: 4,
        max_direction_batch_ticks: 3,
        starvation_boost_per_tick: 10,
    };

    let mut reference_hash = None;
    let mut reference_active = None;
    let mut reference_queued = None;

    for perm in permutations {
        let mut arbiter = NavChokepointQueueArbiter::new();
        assert_eq!(arbiter.register_chokepoint(ChokepointId(1), cfg), Ok(()));
        for idx in perm {
            assert!(
                arbiter
                    .request_transit(ChokepointId(1), base_requests[idx])
                    .is_ok()
            );
        }

        let hash = arbiter.state_hash();
        let active = arbiter.active_agents(ChokepointId(1));
        let queued = arbiter.queued_agents(ChokepointId(1));

        assert_eq!(active, vec![NavAgentId(4), NavAgentId(9)]);
        assert_eq!(
            queued,
            vec![NavAgentId(1), NavAgentId(7), NavAgentId(2), NavAgentId(5)]
        );

        match reference_hash {
            None => {
                reference_hash = Some(hash);
                reference_active = Some(active);
                reference_queued = Some(queued);
            }
            Some(expected_hash) => {
                assert_eq!(hash, expected_hash);
                assert_eq!(Some(active), reference_active);
                assert_eq!(Some(queued), reference_queued);
            }
        }
    }
}

#[test]
fn dual_run_replay_determinism_and_domain_separated_state_hash() {
    let run_scenario = || -> Vec<[u8; 32]> {
        let mut arbiter = NavChokepointQueueArbiter::new();
        let cfg_a = ChokepointConfig {
            max_concurrent_agents: 2,
            lease_ttl_ticks: 4,
            max_direction_batch_ticks: 3,
            starvation_boost_per_tick: 8,
        };
        let cfg_b = ChokepointConfig {
            max_concurrent_agents: 1,
            lease_ttl_ticks: 3,
            max_direction_batch_ticks: 2,
            starvation_boost_per_tick: 15,
        };
        assert_eq!(arbiter.register_chokepoint(ChokepointId(1), cfg_a), Ok(()));
        assert_eq!(arbiter.register_chokepoint(ChokepointId(2), cfg_b), Ok(()));

        let mut trace = Vec::new();
        for tick in 0_u64..12 {
            let dir = if tick % 2 == 0 {
                TraversalDirection::Forward
            } else {
                TraversalDirection::Backward
            };
            let _ = arbiter.request_transit(
                ChokepointId(1),
                make_request(
                    100 + tick,
                    dir,
                    ((tick * 13) % 40) as u32,
                    (tick * 100) % 700,
                ),
            );
            let _ = arbiter.request_transit(
                ChokepointId(2),
                make_request(200 + tick, dir.opposite(), ((tick * 7) % 30) as u32, 300),
            );
            if tick == 4 {
                let _ = arbiter.cancel_request(ChokepointId(1), NavAgentId(102));
            }
            if tick == 6 {
                let _ = arbiter.complete_transit(ChokepointId(2), NavAgentId(200));
            }
            trace.push(arbiter.state_hash());
            let _ = arbiter.advance_tick(1);
            trace.push(arbiter.state_hash());
        }
        trace
    };

    let run_a = run_scenario();
    let run_b = run_scenario();
    assert_eq!(run_a, run_b);
    assert_ne!(run_a[0], run_a[run_a.len() - 1]);
}

#[test]
fn boundary_errors_zero_capacity_and_pie_zero_residue_roundtrip() {
    let mut arbiter = NavChokepointQueueArbiter::new();

    assert_eq!(
        arbiter.request_transit(
            ChokepointId(404),
            make_request(1, TraversalDirection::Forward, 1, 1),
        ),
        Err(ChokepointError::ChokepointNotFound(ChokepointId(404)))
    );

    let zero_cap_cfg = ChokepointConfig {
        max_concurrent_agents: 0,
        lease_ttl_ticks: 2,
        max_direction_batch_ticks: 2,
        starvation_boost_per_tick: 1,
    };
    assert_eq!(
        arbiter.register_chokepoint(ChokepointId(10), zero_cap_cfg),
        Ok(())
    );
    assert_eq!(
        arbiter.request_transit(
            ChokepointId(10),
            make_request(1, TraversalDirection::Forward, 50, 10),
        ),
        Ok(ChokepointDecision::DeniedCapacityZero)
    );

    let active_cfg = ChokepointConfig {
        max_concurrent_agents: 1,
        lease_ttl_ticks: 5,
        max_direction_batch_ticks: 3,
        starvation_boost_per_tick: 10,
    };
    assert_eq!(
        arbiter.register_chokepoint(ChokepointId(11), active_cfg),
        Ok(())
    );
    let _ = arbiter.request_transit(
        ChokepointId(11),
        make_request(1, TraversalDirection::Forward, 10, 100),
    );
    let _ = arbiter.advance_tick(2);
    let _ = arbiter.request_transit(
        ChokepointId(11),
        make_request(2, TraversalDirection::Backward, 10, 100),
    );

    let snapshot_hash = arbiter.state_hash();
    assert_eq!(
        arbiter.participant_name(),
        "unbound_engine_nav::nav_chokepoint_queue_arbiter"
    );
    arbiter.capture_pie_snapshot();

    let _ = arbiter.advance_tick(10);
    let _ = arbiter.request_transit(
        ChokepointId(11),
        make_request(3, TraversalDirection::Forward, 99, 0),
    );
    assert_ne!(arbiter.state_hash(), snapshot_hash);

    arbiter.reset_pie_state();
    let fresh = NavChokepointQueueArbiter::new();
    assert_eq!(arbiter.current_tick(), 0);
    assert_eq!(arbiter.chokepoint_count(), 0);
    assert_eq!(arbiter.state_hash(), fresh.state_hash());

    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.state_hash(), snapshot_hash);
    assert_eq!(arbiter.current_tick(), 2);
    assert_eq!(arbiter.chokepoint_count(), 2);

    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.state_hash(), fresh.state_hash());
}
