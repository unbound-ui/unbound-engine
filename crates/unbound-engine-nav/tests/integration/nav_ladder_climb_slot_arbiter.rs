use unbound_engine_core::PieParticipant;
use unbound_engine_nav::{
    LadderAgentStatus, LadderChannelConfig, LadderChannelId, LadderClimbDirection,
    LadderProgressOutcome, LadderSlotDecision, LadderSlotRequest, LadderYieldReason, NavAgentId,
    NavLadderClimbSlotArbiter,
};

fn slot_req(agent_id: u64, direction: LadderClimbDirection, priority: u32) -> LadderSlotRequest {
    LadderSlotRequest {
        agent_id: NavAgentId(agent_id),
        direction,
        priority,
    }
}

#[test]
fn ladder_arbiter_unidirectional_congestion_starvation_switch_and_spacing_lifecycle() {
    let mut arbiter = NavLadderClimbSlotArbiter::new();
    let ladder = LadderChannelId(101);
    let cfg = LadderChannelConfig {
        total_height_mm: 6_000,
        min_safety_spacing_mm: 1_500,
        single_direction_capacity: 2,
        bidirectional_capacity: 0,
        yield_timeout_ms: 1_500,
        max_queue_len: 8,
        max_consecutive_same_dir_grants: 2,
    };
    arbiter.register_channel(ladder, cfg).expect("register");

    // First Up climber enters at 0 mm and climbs to 2000 mm.
    assert_eq!(
        arbiter.request_slot(ladder, slot_req(1, LadderClimbDirection::Up, 10)),
        Ok(LadderSlotDecision::Granted {
            channel_id: ladder,
            direction: LadderClimbDirection::Up,
            initial_height_mm: 0,
        })
    );
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(1), 2_000),
        Ok(LadderProgressOutcome::Advanced { height_mm: 2_000 })
    );

    // Second Up climber enters immediately (clearance 2000 >= 1500), hitting max_consecutive_same_dir_grants = 2.
    assert_eq!(
        arbiter.request_slot(ladder, slot_req(2, LadderClimbDirection::Up, 10)),
        Ok(LadderSlotDecision::Granted {
            channel_id: ladder,
            direction: LadderClimbDirection::Up,
            initial_height_mm: 0,
        })
    );

    // Opposite-direction climbers queue; starvation protection immediately arms pending switch to Down.
    assert_eq!(
        arbiter.request_slot(ladder, slot_req(3, LadderClimbDirection::Down, 20)),
        Ok(LadderSlotDecision::Queued {
            channel_id: ladder,
            direction: LadderClimbDirection::Down,
            queue_position: 0,
        })
    );
    assert_eq!(
        arbiter.request_slot(ladder, slot_req(4, LadderClimbDirection::Down, 50)),
        Ok(LadderSlotDecision::Queued {
            channel_id: ladder,
            direction: LadderClimbDirection::Down,
            queue_position: 0,
        })
    );

    // Even if a high-priority Up agent arrives, it must queue while draining for Down.
    assert_eq!(
        arbiter.request_slot(ladder, slot_req(5, LadderClimbDirection::Up, 100)),
        Ok(LadderSlotDecision::Queued {
            channel_id: ladder,
            direction: LadderClimbDirection::Up,
            queue_position: 0,
        })
    );

    // Agent 2 tries to overtake Agent 1 -> clamped at 2000 - 1500 = 500 mm.
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(2), 1_200),
        Ok(LadderProgressOutcome::ClampedBySafetySpacing {
            applied_height_mm: 500,
            blocking_agent_id: NavAgentId(1),
        })
    );

    // Both Up climbers finish.
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(1), 6_000),
        Ok(LadderProgressOutcome::Completed {
            exit_height_mm: 6_000
        })
    );
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(2), 6_000),
        Ok(LadderProgressOutcome::Completed {
            exit_height_mm: 6_000
        })
    );

    // Next tick flips to Down and promotes higher-priority Agent 4 first.
    let tick1 = arbiter.advance_time_ms(100);
    assert_eq!(
        tick1.direction_switches,
        vec![(ladder, LadderClimbDirection::Down)]
    );
    assert_eq!(
        tick1.promoted,
        vec![(ladder, NavAgentId(4), LadderClimbDirection::Down)]
    );

    // Once Agent 4 descends by 2000 mm (to 4000 mm), Agent 3 can enter safely at 6000 mm.
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(4), 4_000),
        Ok(LadderProgressOutcome::Advanced { height_mm: 4_000 })
    );
    let tick2 = arbiter.advance_time_ms(100);
    assert_eq!(
        tick2.promoted,
        vec![(ladder, NavAgentId(3), LadderClimbDirection::Down)]
    );

    let snap = arbiter.channel_snapshot(ladder).expect("snapshot");
    assert_eq!(snap.active_direction, Some(LadderClimbDirection::Down));
    assert_eq!(snap.active_climbers.len(), 2);
    assert_eq!(snap.up_queue.len(), 1);
    assert_eq!(snap.down_queue.len(), 0);
    assert_eq!(snap.stats.total_direction_switches, 1);
    assert_eq!(snap.stats.total_safety_clamps, 1);
}

#[test]
fn ladder_arbiter_bidirectional_parallel_flow_and_stalled_yield_recovery() {
    let mut arbiter = NavLadderClimbSlotArbiter::new();
    let ladder = LadderChannelId(202);
    let cfg = LadderChannelConfig {
        total_height_mm: 5_000,
        min_safety_spacing_mm: 1_000,
        single_direction_capacity: 2,
        bidirectional_capacity: 3,
        yield_timeout_ms: 1_000,
        max_queue_len: 6,
        max_consecutive_same_dir_grants: 0,
    };
    arbiter.register_channel(ladder, cfg).expect("register");

    // Two Up climbers and one Down climber share the bidirectional ladder.
    assert!(matches!(
        arbiter.request_slot(ladder, slot_req(10, LadderClimbDirection::Up, 10)),
        Ok(LadderSlotDecision::Granted { .. })
    ));
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(10), 1_500),
        Ok(LadderProgressOutcome::Advanced { height_mm: 1_500 })
    );
    assert!(matches!(
        arbiter.request_slot(ladder, slot_req(11, LadderClimbDirection::Up, 10)),
        Ok(LadderSlotDecision::Granted { .. })
    ));
    assert!(matches!(
        arbiter.request_slot(ladder, slot_req(20, LadderClimbDirection::Down, 10)),
        Ok(LadderSlotDecision::Granted { .. })
    ));

    // Additional Down climber queues at full bidirectional capacity.
    assert!(matches!(
        arbiter.request_slot(ladder, slot_req(21, LadderClimbDirection::Down, 30)),
        Ok(LadderSlotDecision::Queued { .. })
    ));

    // Keep Agent 10 and 11 progressing while Agent 20 stalls for >= 1000 ms.
    let _ = arbiter.advance_time_ms(500);
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(10), 3_000),
        Ok(LadderProgressOutcome::Advanced { height_mm: 3_000 })
    );
    assert_eq!(
        arbiter.update_climber_height(ladder, NavAgentId(11), 1_000),
        Ok(LadderProgressOutcome::Advanced { height_mm: 1_000 })
    );

    let tick = arbiter.advance_time_ms(500);
    assert_eq!(
        tick.timed_out_yields,
        vec![(ladder, NavAgentId(20), LadderYieldReason::StalledTimeout)]
    );
    assert_eq!(
        tick.promoted,
        vec![(ladder, NavAgentId(21), LadderClimbDirection::Down)]
    );
    assert_eq!(
        arbiter.agent_status(NavAgentId(21)),
        Some(LadderAgentStatus::Climbing {
            channel_id: ladder,
            direction: LadderClimbDirection::Down,
            height_mm: 5_000,
        })
    );
}

#[test]
fn ladder_arbiter_pie_snapshot_rollback_and_zero_residue_reset() {
    let mut arbiter = NavLadderClimbSlotArbiter::new();
    assert_eq!(
        arbiter.participant_name(),
        "unbound_engine_nav::nav_ladder_climb_slot_arbiter"
    );
    let empty_hash = PieParticipant::state_hash(&arbiter);

    let ladder_a = LadderChannelId(301);
    let ladder_b = LadderChannelId(302);
    arbiter
        .register_channel(ladder_a, LadderChannelConfig::default())
        .expect("register a");
    arbiter
        .register_channel(
            ladder_b,
            LadderChannelConfig {
                bidirectional_capacity: 2,
                ..LadderChannelConfig::default()
            },
        )
        .expect("register b");

    let _ = arbiter.request_slot(ladder_a, slot_req(1, LadderClimbDirection::Up, 15));
    let _ = arbiter.request_slot(ladder_a, slot_req(2, LadderClimbDirection::Down, 25));
    let _ = arbiter.update_climber_height(ladder_a, NavAgentId(1), 2_000);
    let _ = arbiter.advance_time_ms(400);

    let pre_pie_hash = PieParticipant::state_hash(&arbiter);
    let pre_pie_hex = arbiter.state_hash_hex();
    assert_ne!(pre_pie_hash, empty_hash);

    // Enter PIE: capture snapshot, run mutations, verify divergence.
    arbiter.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&arbiter), pre_pie_hash);

    let _ = arbiter.request_slot(ladder_b, slot_req(3, LadderClimbDirection::Up, 10));
    let _ = arbiter.request_slot(ladder_b, slot_req(4, LadderClimbDirection::Down, 10));
    let _ = arbiter.advance_time_ms(3_500);
    assert_ne!(PieParticipant::state_hash(&arbiter), pre_pie_hash);

    // Exit PIE: restore snapshot and verify exact rollback.
    arbiter.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&arbiter), pre_pie_hash);
    assert_eq!(arbiter.state_hash_hex(), pre_pie_hex);
    assert_eq!(arbiter.agent_status(NavAgentId(3)), None);
    assert_eq!(arbiter.current_time_ms(), 400);

    // Reset PIE state: verify zero residual state compared to a fresh instance.
    arbiter.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&arbiter), empty_hash);
    assert_eq!(arbiter.channel_count(), 0);
    assert_eq!(arbiter.current_time_ms(), 0);
}

#[test]
fn ladder_arbiter_deterministic_replay_produces_identical_blake3_hashes() {
    fn run_scenario() -> ([u8; 32], String) {
        let mut arbiter = NavLadderClimbSlotArbiter::new();
        let ch1 = LadderChannelId(401);
        let ch2 = LadderChannelId(402);

        arbiter
            .register_channel(ch1, LadderChannelConfig::default())
            .expect("ch1");
        arbiter
            .register_channel(
                ch2,
                LadderChannelConfig {
                    total_height_mm: 8_000,
                    min_safety_spacing_mm: 2_000,
                    single_direction_capacity: 2,
                    bidirectional_capacity: 4,
                    yield_timeout_ms: 2_000,
                    max_queue_len: 10,
                    max_consecutive_same_dir_grants: 2,
                },
            )
            .expect("ch2");

        for i in 1..=4 {
            let dir = if i % 2 == 0 {
                LadderClimbDirection::Down
            } else {
                LadderClimbDirection::Up
            };
            let _ = arbiter.request_slot(ch1, slot_req(i, dir, (i as u32) * 10));
            let _ = arbiter.request_slot(ch2, slot_req(100 + i, dir, (5 - i as u32) * 10));
        }

        let _ = arbiter.update_climber_height(ch1, NavAgentId(1), 2_500);
        let _ = arbiter.advance_time_ms(1_000);
        let _ = arbiter.update_climber_height(ch1, NavAgentId(1), 6_000);
        let _ = arbiter.advance_time_ms(2_500);
        let _ = arbiter.update_climber_height(ch2, NavAgentId(101), 3_000);
        let _ = arbiter.update_climber_height(ch2, NavAgentId(102), 5_500);
        let _ = arbiter.advance_time_ms(500);

        (arbiter.state_hash(), arbiter.state_hash_hex())
    }

    let (hash_a, hex_a) = run_scenario();
    let (hash_b, hex_b) = run_scenario();
    assert_eq!(hash_a, hash_b);
    assert_eq!(hex_a, hex_b);
    assert_eq!(hex_a.len(), 64);
}
