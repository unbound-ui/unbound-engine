use unbound_engine_core::PieParticipant;
use unbound_engine_nav::nav_dynamic_bridge_gate_arbiter::{
    BridgeArbiterDecision, BridgeGateConfig, BridgeGateError, BridgeGateId, BridgeGateState,
    BridgePassageRequest, NavAgentId, NavDynamicBridgeGateArbiter, RerouteReason,
};

fn default_config() -> BridgeGateConfig {
    BridgeGateConfig {
        initial_state: BridgeGateState::Open,
        max_concurrent_agents: 2,
        max_load_units: 100,
        close_transition_ticks: 10,
        open_transition_ticks: 6,
        closing_safety_margin_ticks: 3,
        max_queue_len: 4,
    }
}

fn make_request(
    agent_id: u64,
    priority: u32,
    arrival_tick: u64,
    load_cost: u32,
    crossing_ticks: u32,
) -> BridgePassageRequest {
    BridgePassageRequest {
        agent_id: NavAgentId(agent_id),
        priority,
        arrival_tick,
        load_cost,
        crossing_ticks,
    }
}

#[test]
fn dynamic_bridge_full_state_machine_lifecycle_open_closing_closed_opening() {
    let mut arbiter = NavDynamicBridgeGateArbiter::new();
    let gate = BridgeGateId(10);
    assert_eq!(arbiter.register_gate(gate, default_config()), Ok(()));
    assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Open));

    let g1 = arbiter.request_passage(gate, make_request(1, 10, 0, 50, 4));
    assert_eq!(
        g1,
        Ok(BridgeArbiterDecision::PermitGranted {
            expires_tick: 4,
            remaining_load_units: 50,
        })
    );

    let evicted = arbiter.begin_closing(gate);
    assert_eq!(evicted, Ok(Vec::new()));
    assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Closing));
    assert_eq!(arbiter.transition_remaining_ticks(gate), Some(10));

    // Agent 2 needs 5 + 3 = 8 <= 10 ticks -> granted while closing.
    let g2 = arbiter.request_passage(gate, make_request(2, 10, 0, 40, 5));
    assert_eq!(
        g2,
        Ok(BridgeArbiterDecision::PermitGranted {
            expires_tick: 5,
            remaining_load_units: 10,
        })
    );

    // Advance 6 ticks -> remaining = 4, permits expired.
    let r1 = arbiter.advance_tick(6);
    assert!(r1.promoted.is_empty());
    assert_eq!(arbiter.active_count(gate), 0);
    assert_eq!(arbiter.transition_remaining_ticks(gate), Some(4));

    // Agent 3 needs 2 + 3 = 5 > 4 -> rejected early.
    let r_early = arbiter.request_passage(gate, make_request(3, 99, 6, 10, 2));
    assert_eq!(
        r_early,
        Ok(BridgeArbiterDecision::RerouteRequired {
            reason: RerouteReason::InsufficientClosingMargin,
        })
    );

    // Advance 4 ticks -> gate transitions to Closed.
    let _ = arbiter.advance_tick(4);
    assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Closed));
    assert_eq!(arbiter.transition_remaining_ticks(gate), Some(0));

    let r_closed = arbiter.request_passage(gate, make_request(4, 99, 10, 10, 1));
    assert_eq!(
        r_closed,
        Ok(BridgeArbiterDecision::RerouteRequired {
            reason: RerouteReason::GateClosed,
        })
    );

    // Begin opening (6 ticks) -> agents queue during Opening, then promote on Open.
    assert_eq!(arbiter.begin_opening(gate), Ok(()));
    assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Opening));
    let q = arbiter.request_passage(gate, make_request(5, 30, 10, 40, 3));
    assert_eq!(
        q,
        Ok(BridgeArbiterDecision::Queued {
            position: 0,
            estimated_wait_ticks: 6,
        })
    );

    let r_open = arbiter.advance_tick(6);
    assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Open));
    assert_eq!(r_open.promoted, vec![(gate, NavAgentId(5))]);
    assert_eq!(arbiter.active_agents(gate), vec![NavAgentId(5)]);
}

#[test]
fn dynamic_bridge_same_tick_permutation_invariance_and_queue_overflow() {
    let requests = [
        make_request(11, 20, 0, 50, 4),
        make_request(12, 20, 0, 30, 4),
        make_request(13, 20, 0, 40, 4),
        make_request(14, 50, 0, 60, 4),
        make_request(15, 10, 0, 20, 4),
    ];

    let permutations: [[usize; 5]; 3] = [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0], [2, 4, 0, 3, 1]];

    let mut expected_hash = None;
    for perm in permutations {
        let mut arbiter = NavDynamicBridgeGateArbiter::new();
        let gate = BridgeGateId(1);
        assert_eq!(arbiter.register_gate(gate, default_config()), Ok(()));

        for idx in perm {
            assert!(arbiter.request_passage(gate, requests[idx]).is_ok());
        }

        // Highest priority is 14 (prio 50, load 60), next best is 12 (prio 20, load 30). Total 90 <= 100.
        assert_eq!(
            arbiter.active_agents(gate),
            vec![NavAgentId(12), NavAgentId(14)]
        );
        assert_eq!(
            arbiter.queued_agents(gate),
            vec![NavAgentId(13), NavAgentId(11), NavAgentId(15)]
        );

        let hash = arbiter.state_hash();
        match expected_hash {
            None => expected_hash = Some(hash),
            Some(ref_hash) => assert_eq!(hash, ref_hash),
        }
    }

    // Queue full check (max_queue_len = 1).
    let mut small_q = NavDynamicBridgeGateArbiter::new();
    let mut cfg = default_config();
    cfg.max_concurrent_agents = 1;
    cfg.max_queue_len = 1;
    assert_eq!(small_q.register_gate(BridgeGateId(2), cfg), Ok(()));
    assert!(matches!(
        small_q.request_passage(BridgeGateId(2), make_request(1, 10, 0, 50, 5)),
        Ok(BridgeArbiterDecision::PermitGranted { .. })
    ));
    assert!(matches!(
        small_q.request_passage(BridgeGateId(2), make_request(2, 5, 1, 50, 5)),
        Ok(BridgeArbiterDecision::Queued { position: 0, .. })
    ));
    assert_eq!(
        small_q.request_passage(BridgeGateId(2), make_request(3, 1, 2, 50, 5)),
        Ok(BridgeArbiterDecision::RerouteRequired {
            reason: RerouteReason::QueueFull,
        })
    );
}

#[test]
fn dynamic_bridge_cancel_emergency_reopen_and_pie_rollback_zero_residue() {
    let mut arbiter = NavDynamicBridgeGateArbiter::new();
    let gate = BridgeGateId(55);

    assert_eq!(
        arbiter.begin_closing(BridgeGateId(999)),
        Err(BridgeGateError::GateNotFound(BridgeGateId(999)))
    );
    assert_eq!(arbiter.register_gate(gate, default_config()), Ok(()));

    let _ = arbiter.request_passage(gate, make_request(1, 10, 0, 80, 5));
    let _ = arbiter.advance_tick(1);
    let _ = arbiter.request_passage(gate, make_request(2, 10, 1, 50, 5));
    let _ = arbiter.request_passage(gate, make_request(3, 5, 1, 30, 5));

    let snapshot_hash = arbiter.state_hash();
    arbiter.capture_pie_snapshot();

    // Mutate heavily during PIE session: cancel, close, emergency reopen, advance ticks.
    assert!(arbiter.cancel_request(gate, NavAgentId(2)));
    assert_eq!(arbiter.queued_agents(gate), vec![NavAgentId(3)]);
    let _ = arbiter.begin_closing(gate);
    let _ = arbiter.advance_tick(10);
    assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Closed));
    let _ = arbiter.emergency_reopen(gate);
    assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Open));
    assert_ne!(arbiter.state_hash(), snapshot_hash);

    // PIE reset must leave zero residue.
    arbiter.reset_pie_state();
    let fresh = NavDynamicBridgeGateArbiter::new();
    assert_eq!(arbiter.current_tick(), 0);
    assert_eq!(arbiter.gate_count(), 0);
    assert_eq!(arbiter.state_hash(), fresh.state_hash());

    // PIE restore must recover bit-exact pre-PIE state.
    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.state_hash(), snapshot_hash);
    assert_eq!(arbiter.current_tick(), 1);
    assert_eq!(arbiter.active_agents(gate), vec![NavAgentId(1)]);
    assert_eq!(
        arbiter.queued_agents(gate),
        vec![NavAgentId(2), NavAgentId(3)]
    );

    // Second restore with consumed snapshot cleanly resets to fresh state.
    arbiter.restore_pie_snapshot();
    assert_eq!(arbiter.state_hash(), fresh.state_hash());
}
