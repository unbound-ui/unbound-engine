use unbound_engine_net::{
    ClientInterestObserver, ClientReplicationBudget, DeferredReason, EntityInterestState,
    InterestConfig, InterestError, InterestManager, InterestMode, NetEntityId,
    NetworkBandwidthConfig, NetworkBandwidthController, PacketPriority, PacketRequest,
    PlayerHandle, QuantizedPosition, ReplicationPriorityConfig, TokenBucketConfig,
    TokenBucketShaper,
};

#[test]
fn empty_and_filtered_out_sets_produce_clean_zero_cost_plans() {
    let mut mgr = InterestManager::new(InterestConfig {
        mode: InterestMode::GridAndDistance {
            cell_size: 100,
            cell_radius: 1,
            max_distance: 150,
        },
        ..InterestConfig::default()
    })
    .unwrap();

    // No clients yet
    assert!(mgr.evaluate_all_clients(0).is_empty());

    // Register observer with layer mask 0b0010
    mgr.upsert_client(ClientInterestObserver {
        client: PlayerHandle(0),
        position: QuantizedPosition::new(0, 0, 0),
        interest_mask: 0b0010,
        budget_override: None,
        mode_override: None,
    })
    .unwrap();

    // Entity in range but disjoint mask
    let mut masked_out = EntityInterestState::new(
        NetEntityId(1),
        QuantizedPosition::new(10, 0, 0),
        PacketPriority::Critical,
        64,
    );
    masked_out.relevance_mask = 0b0001;
    mgr.upsert_entity(masked_out).unwrap();

    // Entity matching mask but outside distance
    let mut out_of_range = EntityInterestState::new(
        NetEntityId(2),
        QuantizedPosition::new(500, 0, 0),
        PacketPriority::Critical,
        64,
    );
    out_of_range.relevance_mask = 0b0010;
    mgr.upsert_entity(out_of_range).unwrap();

    let plan = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
    assert!(plan.selected.is_empty());
    assert!(plan.deferred.is_empty());
    assert!(plan.entered_entities.is_empty());
    assert!(plan.exited_entities.is_empty());
    assert_eq!(plan.total_relevant_entities, 0);
    assert_eq!(plan.total_selected_bytes, 0);
}

#[test]
fn grid_and_distance_threshold_boundaries_handle_exact_edges_and_zero_radius() {
    // 1. GridAndDistance broad-phase vs narrow-phase boundary
    let cfg = InterestConfig {
        mode: InterestMode::GridAndDistance {
            cell_size: 100,
            cell_radius: 1,
            max_distance: 100,
        },
        ..InterestConfig::default()
    };
    let mut mgr = InterestManager::new(cfg).unwrap();
    mgr.upsert_client(ClientInterestObserver::new(
        PlayerHandle(0),
        QuantizedPosition::new(0, 0, 0),
    ))
    .unwrap();

    // Same cell (0,0,0), dist = 100 -> included
    mgr.upsert_entity(EntityInterestState::new(
        NetEntityId(1),
        QuantizedPosition::new(100, 0, 0),
        PacketPriority::StateDelta,
        16,
    ))
    .unwrap();
    // Neighbor cell (1,1,0), dist^2 = 101^2 + 101^2 > 100^2 -> excluded by narrow-phase
    mgr.upsert_entity(EntityInterestState::new(
        NetEntityId(2),
        QuantizedPosition::new(101, 101, 0),
        PacketPriority::StateDelta,
        16,
    ))
    .unwrap();
    // Zero-radius override for a second client: only exact origin matches Distance(0)
    mgr.upsert_client(ClientInterestObserver {
        client: PlayerHandle(1),
        position: QuantizedPosition::new(100, 0, 0),
        interest_mask: u64::MAX,
        budget_override: None,
        mode_override: Some(InterestMode::Distance { max_distance: 0 }),
    })
    .unwrap();

    let p0 = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
    assert_eq!(
        p0.selected.iter().map(|c| c.entity_id).collect::<Vec<_>>(),
        vec![NetEntityId(1)]
    );

    let p1 = mgr.evaluate_client(PlayerHandle(1), 1).unwrap();
    assert_eq!(
        p1.selected.iter().map(|c| c.entity_id).collect::<Vec<_>>(),
        vec![NetEntityId(1)]
    );
    // Zero-distance entity gets full proximity bonus
    assert_eq!(
        p1.selected[0].effective_score,
        cfg.priority_scoring
            .tier_weights
            .weight_for(PacketPriority::StateDelta)
            + cfg.priority_scoring.proximity_max_bonus
    );
}

#[test]
fn deterministic_sorting_stability_and_anti_starvation_staleness_aging() {
    let cfg = InterestConfig {
        mode: InterestMode::Distance { max_distance: 1000 },
        default_client_budget: ClientReplicationBudget {
            max_bytes_per_tick: 100,
            max_entities_per_tick: 1,
            per_entity_header_bytes: 0,
        },
        priority_scoring: ReplicationPriorityConfig {
            staleness_weight_per_tick: 50,
            max_staleness_bonus: 500,
            ..ReplicationPriorityConfig::default()
        },
        ..InterestConfig::default()
    };

    // Run two identical managers with opposite insertion orders
    let mut mgr_a = InterestManager::new(cfg).unwrap();
    let mut mgr_b = InterestManager::new(cfg).unwrap();

    let obs = ClientInterestObserver::new(PlayerHandle(0), QuantizedPosition::new(0, 0, 0));
    mgr_a.upsert_client(obs).unwrap();
    mgr_b.upsert_client(obs).unwrap();

    let high = EntityInterestState::new(
        NetEntityId(10),
        QuantizedPosition::new(100, 0, 0),
        PacketPriority::Reliable, // base 300
        50,
    );
    let low = EntityInterestState::new(
        NetEntityId(20),
        QuantizedPosition::new(100, 0, 0),
        PacketPriority::StateDelta, // base 200
        50,
    );

    mgr_a.upsert_entity(high).unwrap();
    mgr_a.upsert_entity(low).unwrap();

    mgr_b.upsert_entity(low).unwrap();
    mgr_b.upsert_entity(high).unwrap();

    // Tick 1: Reliable wins; StateDelta is deferred
    let a1 = mgr_a.evaluate_client(PlayerHandle(0), 1).unwrap();
    let b1 = mgr_b.evaluate_client(PlayerHandle(0), 1).unwrap();
    assert_eq!(a1, b1);
    assert_eq!(a1.selected[0].entity_id, NetEntityId(10));
    assert_eq!(a1.deferred[0].entity_id, NetEntityId(20));

    // Seed last_replicated_tick for low at tick 2 by giving enough budget for both once
    let a2 = mgr_a
        .evaluate_client_with_byte_budget(PlayerHandle(0), 2, 100)
        .unwrap();
    let b2 = mgr_b
        .evaluate_client_with_byte_budget(PlayerHandle(0), 2, 100)
        .unwrap();
    assert_eq!(a2, b2);
    assert_eq!(mgr_a.state_hash(), mgr_b.state_hash());

    // Now simulate multi-tick staleness where Entity 20 was last synced at tick 0 and Entity 10 at tick 10
    let mut mgr_starve = InterestManager::new(InterestConfig {
        mode: InterestMode::Distance { max_distance: 1000 },
        default_client_budget: ClientReplicationBudget {
            max_bytes_per_tick: 500,
            max_entities_per_tick: 10,
            per_entity_header_bytes: 0,
        },
        priority_scoring: ReplicationPriorityConfig {
            staleness_weight_per_tick: 50,
            max_staleness_bonus: 500,
            ..ReplicationPriorityConfig::default()
        },
        ..InterestConfig::default()
    })
    .unwrap();
    mgr_starve.upsert_client(obs).unwrap();
    mgr_starve.upsert_entity(high).unwrap();
    mgr_starve.upsert_entity(low).unwrap();

    // Tick 1: both synced (last_replicated_tick = 1 for both)
    let p_init = mgr_starve.evaluate_client(PlayerHandle(0), 1).unwrap();
    assert_eq!(p_init.selected.len(), 2);

    // Restrict budget to 1 entity per tick; keep both dirty
    mgr_starve
        .set_client_budget(
            PlayerHandle(0),
            Some(ClientReplicationBudget {
                max_bytes_per_tick: 100,
                max_entities_per_tick: 1,
                per_entity_header_bytes: 0,
            }),
        )
        .unwrap();

    // Tick 2: Reliable (10) picked (staleness 1*50 = 50 -> 300+50 > 200+50), StateDelta (20) deferred
    let t2 = mgr_starve.evaluate_client(PlayerHandle(0), 2).unwrap();
    assert_eq!(t2.selected[0].entity_id, NetEntityId(10));

    // Tick 3: Reliable staleness = 1*50 = 50; StateDelta staleness = 2*50 = 100 (diff = 50, still < 100 gap)
    let t3 = mgr_starve.evaluate_client(PlayerHandle(0), 3).unwrap();
    assert_eq!(t3.selected[0].entity_id, NetEntityId(10));

    // Tick 4: Reliable staleness = 1*50 = 50 (base 300+50=350); StateDelta staleness = 3*50 = 150 (base 200+150=350),
    // tie-broken by PacketPriority DESC -> Reliable still wins.
    let t4 = mgr_starve.evaluate_client(PlayerHandle(0), 4).unwrap();
    assert_eq!(t4.selected[0].entity_id, NetEntityId(10));

    // Tick 5: Reliable staleness = 1*50 = 50 (350); StateDelta staleness = 4*50 = 200 (400) -> StateDelta overtakes!
    let t5 = mgr_starve.evaluate_client(PlayerHandle(0), 5).unwrap();
    assert_eq!(t5.selected[0].entity_id, NetEntityId(20));
    assert_eq!(t5.selected[0].ticks_since_last_sync, 4);
}

#[test]
fn per_client_budget_pruning_integrates_with_bandwidth_shaper() {
    let mut shaper = TokenBucketShaper::new(TokenBucketConfig {
        rate_bytes_per_sec: 12_000,
        tick_rate_hz: 60,
        burst_cap_bytes: 1200,
        max_mtu_bytes: 1200,
        initial_tokens_bytes: 0,
    })
    .unwrap();
    // 1 tick at 12_000 B/s @ 60Hz grants exactly 200 bytes
    assert_eq!(shaper.refill_tick(), 200);
    let tick_budget = shaper.effective_mtu_budget();
    assert_eq!(tick_budget, 200);

    let mut bw = NetworkBandwidthController::new(NetworkBandwidthConfig::default()).unwrap();

    let mut mgr = InterestManager::new(InterestConfig {
        mode: InterestMode::Distance { max_distance: 1000 },
        default_client_budget: ClientReplicationBudget {
            max_bytes_per_tick: 1200,
            max_entities_per_tick: 16,
            per_entity_header_bytes: 8,
        },
        ..InterestConfig::default()
    })
    .unwrap();

    mgr.upsert_client(ClientInterestObserver::new(
        PlayerHandle(0),
        QuantizedPosition::new(0, 0, 0),
    ))
    .unwrap();

    // 4 entities: wire sizes = 98, 98, 98, 12
    for (id, prio, payload) in [
        (1, PacketPriority::Critical, 90),
        (2, PacketPriority::Reliable, 90),
        (3, PacketPriority::StateDelta, 90),
        (4, PacketPriority::Unreliable, 4),
    ] {
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(id),
            QuantizedPosition::new(50, 0, 0),
            prio,
            payload,
        ))
        .unwrap();
    }

    let plan = mgr
        .evaluate_client_with_byte_budget(PlayerHandle(0), 1, tick_budget)
        .unwrap();

    // 98 + 98 = 196 <= 200; 3rd entity (98) deferred; 4th entity (12) deferred (196 + 12 = 208 > 200)
    assert_eq!(
        plan.selected
            .iter()
            .map(|c| c.entity_id)
            .collect::<Vec<_>>(),
        vec![NetEntityId(1), NetEntityId(2)]
    );
    assert_eq!(plan.total_selected_bytes, 196);
    assert_eq!(plan.remaining_byte_budget, 4);
    assert_eq!(plan.deferred.len(), 2);
    assert!(
        plan.deferred
            .iter()
            .all(|d| d.reason == DeferredReason::ByteBudgetExceeded)
    );

    // Feed selected entities into NetworkBandwidthController seamlessly
    for cand in &plan.selected {
        bw.enqueue(
            1,
            PacketRequest::new(1, cand.priority, vec![0xAB; cand.wire_bytes]),
        )
        .unwrap();
    }
    let batch = bw.tick(1);
    assert_eq!(batch.total_packets, plan.selected.len());
}

#[test]
fn multi_client_isolation_covers_spatial_masks_ownership_budgets_and_enter_exit() {
    let mut mgr = InterestManager::new(InterestConfig {
        mode: InterestMode::GridAndDistance {
            cell_size: 100,
            cell_radius: 2,
            max_distance: 200,
        },
        ..InterestConfig::default()
    })
    .unwrap();

    // Client 0 at origin, tight byte budget (100 bytes), mask 0b01
    mgr.upsert_client(ClientInterestObserver {
        client: PlayerHandle(0),
        position: QuantizedPosition::new(0, 0, 0),
        interest_mask: 0b01,
        budget_override: Some(ClientReplicationBudget {
            max_bytes_per_tick: 100,
            max_entities_per_tick: 8,
            per_entity_header_bytes: 0,
        }),
        mode_override: None,
    })
    .unwrap();

    // Client 1 far away at (10_000, 0, 0), generous budget, mask 0b10
    mgr.upsert_client(ClientInterestObserver {
        client: PlayerHandle(1),
        position: QuantizedPosition::new(10_000, 0, 0),
        interest_mask: 0b10,
        budget_override: Some(ClientReplicationBudget {
            max_bytes_per_tick: 1000,
            max_entities_per_tick: 8,
            per_entity_header_bytes: 0,
        }),
        mode_override: None,
    })
    .unwrap();

    // Entity 1: near Client 0, mask 0b01, 60 bytes
    let mut e1 = EntityInterestState::new(
        NetEntityId(1),
        QuantizedPosition::new(50, 0, 0),
        PacketPriority::StateDelta,
        60,
    );
    e1.relevance_mask = 0b01;
    mgr.upsert_entity(e1).unwrap();

    // Entity 2: near Client 0, mask 0b01, 60 bytes (will be deferred for Client 0 due to 100B cap)
    let mut e2 = EntityInterestState::new(
        NetEntityId(2),
        QuantizedPosition::new(60, 0, 0),
        PacketPriority::Unreliable,
        60,
    );
    e2.relevance_mask = 0b01;
    mgr.upsert_entity(e2).unwrap();

    // Entity 3: far from Client 1, owned by Client 1, mask 0b10 -> always relevant to Client 1 only
    let mut e3 = EntityInterestState::new(
        NetEntityId(3),
        QuantizedPosition::new(-5_000, 0, 0),
        PacketPriority::Reliable,
        80,
    );
    e3.relevance_mask = 0b10;
    e3.owner = Some(PlayerHandle(1));
    mgr.upsert_entity(e3).unwrap();

    // Entity 4: always_relevant global entity, visible on all layers, 30 bytes
    let mut e4 = EntityInterestState::new(
        NetEntityId(4),
        QuantizedPosition::new(99_999, 0, 0),
        PacketPriority::Critical,
        30,
    );
    e4.always_relevant = true;
    mgr.upsert_entity(e4).unwrap();

    let plans = mgr.evaluate_all_clients(1);
    assert_eq!(plans.len(), 2);
    assert_eq!(plans[0].client, PlayerHandle(0));
    assert_eq!(plans[1].client, PlayerHandle(1));

    // Client 0 sees {1, 2, 4}; 4 (Critical+always_relevant, 30B) + 1 (60B) = 90B selected; 2 deferred
    assert_eq!(
        plans[0].entered_entities,
        vec![NetEntityId(1), NetEntityId(2), NetEntityId(4)]
    );
    assert_eq!(
        plans[0]
            .selected
            .iter()
            .map(|c| c.entity_id)
            .collect::<Vec<_>>(),
        vec![NetEntityId(4), NetEntityId(1)]
    );
    assert_eq!(plans[0].deferred.len(), 1);
    assert_eq!(plans[0].deferred[0].entity_id, NetEntityId(2));

    // Client 1 sees {3, 4} (completely isolated from Client 0's entities and budget)
    assert_eq!(
        plans[1].entered_entities,
        vec![NetEntityId(3), NetEntityId(4)]
    );
    assert_eq!(
        plans[1]
            .selected
            .iter()
            .map(|c| c.entity_id)
            .collect::<Vec<_>>(),
        vec![NetEntityId(4), NetEntityId(3)]
    );
    assert!(plans[1].deferred.is_empty());

    // Move Entity 1 out of Client 0's range and mark Entity 4 clean on tick 2
    e1.position = QuantizedPosition::new(5_000, 0, 0);
    mgr.upsert_entity(e1).unwrap();
    e4.dirty = false;
    mgr.upsert_entity(e4).unwrap();

    let p0_t2 = mgr.evaluate_client(PlayerHandle(0), 2).unwrap();
    assert_eq!(p0_t2.exited_entities, vec![NetEntityId(1)]);
    assert!(p0_t2.entered_entities.is_empty());
    // Entity 4 is clean and already known -> skipped; Entity 2 is dirty and now fits!
    assert_eq!(
        p0_t2
            .selected
            .iter()
            .map(|c| c.entity_id)
            .collect::<Vec<_>>(),
        vec![NetEntityId(2)]
    );

    // Client 1's relevant set is untouched by Client 0's evaluation
    assert_eq!(
        mgr.client_relevant_entities(PlayerHandle(1))
            .unwrap()
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        vec![NetEntityId(3), NetEntityId(4)]
    );

    // Removing Client 0 does not affect Client 1
    assert!(mgr.remove_client(PlayerHandle(0)));
    assert!(matches!(
        mgr.evaluate_client(PlayerHandle(0), 3),
        Err(InterestError::UnknownClient { .. })
    ));
    let p1_t3 = mgr.evaluate_client(PlayerHandle(1), 3).unwrap();
    assert_eq!(p1_t3.total_relevant_entities, 2);
}

#[test]
fn capacity_limits_and_entity_removal_are_enforced() {
    let mut mgr = InterestManager::new(InterestConfig {
        max_entities: 1,
        max_clients: 1,
        ..InterestConfig::default()
    })
    .unwrap();

    mgr.upsert_client(ClientInterestObserver::new(
        PlayerHandle(0),
        QuantizedPosition::default(),
    ))
    .unwrap();
    assert!(matches!(
        mgr.upsert_client(ClientInterestObserver::new(
            PlayerHandle(1),
            QuantizedPosition::default(),
        )),
        Err(InterestError::ClientLimitExceeded { capacity: 1 })
    ));

    mgr.upsert_entity(EntityInterestState::new(
        NetEntityId(1),
        QuantizedPosition::default(),
        PacketPriority::StateDelta,
        16,
    ))
    .unwrap();
    assert!(matches!(
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(2),
            QuantizedPosition::default(),
            PacketPriority::StateDelta,
            16,
        )),
        Err(InterestError::EntityLimitExceeded { capacity: 1 })
    ));

    let p1 = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
    assert_eq!(p1.entered_entities, vec![NetEntityId(1)]);

    assert!(mgr.remove_entity(NetEntityId(1)).is_some());
    let p2 = mgr.evaluate_client(PlayerHandle(0), 2).unwrap();
    assert_eq!(p2.exited_entities, vec![NetEntityId(1)]);
    assert_eq!(p2.total_relevant_entities, 0);
}
