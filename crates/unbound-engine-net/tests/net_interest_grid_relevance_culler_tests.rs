use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    CullReason, InterestGridCoord, InterestObserverId, InterestObserverSpec, NetEntityId,
    NetInterestGridRelevanceCuller, RelevanceCullerConfig, RelevanceDistanceMetric,
    ReplicableEntitySpec,
};

#[test]
fn multi_observer_budget_culling_and_starvation_recovery() {
    let config = RelevanceCullerConfig {
        distance_metric: RelevanceDistanceMetric::SquaredEuclidean,
        starvation_promote_ticks: 2,
        starvation_bonus_per_tick: 100,
        ..RelevanceCullerConfig::default()
    };
    let mut culler = NetInterestGridRelevanceCuller::new(config).expect("valid config");

    let obs_a = InterestObserverId::new(1);
    let obs_b = InterestObserverId::new(2);
    culler
        .register_observer(InterestObserverSpec::new(
            obs_a,
            InterestGridCoord::new(0, 0, 0),
            5,
            100,
        ))
        .expect("register obs_a");
    culler
        .register_observer(
            InterestObserverSpec::new(obs_b, InterestGridCoord::new(20, 0, 0), 5, 200)
                .with_max_entities_per_tick(1),
        )
        .expect("register obs_b");

    // Near obs_a: 3 entities, budget 100B fits only 1 per tick (60B each)
    for (id, prio) in [(101, 300), (102, 200), (103, 100)] {
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(id),
                InterestGridCoord::new(1, 0, 0),
                60,
                prio,
            ))
            .expect("register near obs_a");
    }

    // Near obs_b: 2 entities, budget is ample (200B) but entity cap is 1
    for (id, prio) in [(201, 150), (202, 120)] {
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(id),
                InterestGridCoord::new(21, 0, 0),
                40,
                prio,
            ))
            .expect("register near obs_b");
    }

    let mut seen_by_a = std::collections::BTreeSet::new();
    let mut seen_by_b = std::collections::BTreeSet::new();

    for tick in 1..=6 {
        let batch = culler.evaluate_tick(tick).expect("evaluate tick");
        let plan_a = &batch.plans[&obs_a];
        assert!(plan_a.used_bytes <= 100);
        assert_eq!(plan_a.selected.len(), 1);
        seen_by_a.insert(plan_a.selected[0].entity_id);

        let plan_b = &batch.plans[&obs_b];
        assert_eq!(plan_b.selected.len(), 1);
        assert_eq!(plan_b.entity_cap_culled_count, 1);
        seen_by_b.insert(plan_b.selected[0].entity_id);
    }

    // Starvation promotion guarantees every in-range entity gets replicated within 6 ticks.
    assert_eq!(seen_by_a.len(), 3);
    assert_eq!(seen_by_b.len(), 2);

    let diag_a = culler.observer_diagnostics(obs_a).expect("diag obs_a");
    assert_eq!(diag_a.ticks_evaluated, 6);
    assert_eq!(diag_a.total_selected_entities, 6);
    assert_eq!(diag_a.peak_used_bytes, 60);
}

#[test]
fn insertion_order_independence_and_identical_blake3_state_hash() {
    let config = RelevanceCullerConfig {
        distance_metric: RelevanceDistanceMetric::Chebyshev,
        ..RelevanceCullerConfig::default()
    };

    let mut forward = NetInterestGridRelevanceCuller::new(config).expect("forward");
    let mut reverse = NetInterestGridRelevanceCuller::new(config).expect("reverse");

    let observers = [
        InterestObserverSpec::new(
            InterestObserverId::new(1),
            InterestGridCoord::new(0, 0, 0),
            6,
            128,
        ),
        InterestObserverSpec::new(
            InterestObserverId::new(2),
            InterestGridCoord::new(4, -2, 1),
            6,
            96,
        ),
    ];
    let entities = [
        ReplicableEntitySpec::new(NetEntityId::new(1), InterestGridCoord::new(1, 0, 0), 48, 20),
        ReplicableEntitySpec::new(
            NetEntityId::new(2),
            InterestGridCoord::new(2, -1, 0),
            48,
            20,
        ),
        ReplicableEntitySpec::new(
            NetEntityId::new(3),
            InterestGridCoord::new(3, -2, 1),
            64,
            35,
        ),
        ReplicableEntitySpec::new(
            NetEntityId::new(4),
            InterestGridCoord::new(10, 10, 10),
            32,
            90,
        )
        .with_always_relevant(true),
    ];

    for obs in &observers {
        forward.register_observer(*obs).expect("fwd obs");
    }
    for ent in &entities {
        forward.register_entity(*ent).expect("fwd ent");
    }

    for obs in observers.iter().rev() {
        reverse.register_observer(*obs).expect("rev obs");
    }
    for ent in entities.iter().rev() {
        reverse.register_entity(*ent).expect("rev ent");
    }

    assert_eq!(forward.state_hash(), reverse.state_hash());

    for tick in 1..=5 {
        let fwd_batch = forward.evaluate_tick(tick).expect("fwd eval");
        let rev_batch = reverse.evaluate_tick(tick).expect("rev eval");
        assert_eq!(fwd_batch, rev_batch);
        assert_eq!(forward.state_hash(), reverse.state_hash());
    }
}

#[test]
fn dynamic_movement_updates_spatial_grid_and_cull_diagnostics() {
    let mut culler = NetInterestGridRelevanceCuller::with_defaults();
    let obs = InterestObserverId::new(10);
    let ent = NetEntityId::new(50);

    culler
        .register_observer(InterestObserverSpec::new(
            obs,
            InterestGridCoord::new(0, 0, 0),
            2,
            256,
        ))
        .expect("register obs");
    culler
        .register_entity(ReplicableEntitySpec::new(
            ent,
            InterestGridCoord::new(10, 0, 0),
            64,
            10,
        ))
        .expect("register ent");

    // Tick 1: out of range
    let b1 = culler.evaluate_tick(1).expect("t1");
    assert_eq!(b1.plans[&obs].out_of_range_count, 1);
    let d1 = culler.query_entity_relevance(obs, ent).expect("diag 1");
    assert!(!d1.within_radius);
    assert_eq!(d1.last_cull_reason, Some(CullReason::OutOfInterestRadius));

    // Move entity into range and verify spatial grid cell update
    culler
        .update_entity_coord(ent, InterestGridCoord::new(2, 0, 0))
        .expect("move ent");
    assert!(
        culler
            .entities_in_cell(InterestGridCoord::new(10, 0, 0))
            .is_empty()
    );
    assert_eq!(
        culler.entities_in_cell(InterestGridCoord::new(2, 0, 0)),
        vec![ent]
    );

    // Tick 2: now selected
    let b2 = culler.evaluate_tick(2).expect("t2");
    assert_eq!(b2.plans[&obs].selected.len(), 1);
    assert_eq!(b2.plans[&obs].selected[0].entity_id, ent);
    let d2 = culler.query_entity_relevance(obs, ent).expect("diag 2");
    assert!(d2.within_radius);
    assert_eq!(d2.last_replicated_tick, Some(2));
    assert_eq!(d2.last_cull_reason, None);
}

#[test]
fn pie_participant_rollback_restores_exact_state_and_future_cull_plans() {
    let config = RelevanceCullerConfig {
        distance_metric: RelevanceDistanceMetric::Manhattan,
        starvation_promote_ticks: 2,
        ..RelevanceCullerConfig::default()
    };
    let mut culler = NetInterestGridRelevanceCuller::new(config).expect("valid config");
    let obs = InterestObserverId::new(1);
    culler
        .register_observer(InterestObserverSpec::new(
            obs,
            InterestGridCoord::new(0, 0, 0),
            6,
            80,
        ))
        .expect("register obs");
    culler
        .register_entity(ReplicableEntitySpec::new(
            NetEntityId::new(1),
            InterestGridCoord::new(1, 0, 0),
            60,
            100,
        ))
        .expect("e1");
    culler
        .register_entity(ReplicableEntitySpec::new(
            NetEntityId::new(2),
            InterestGridCoord::new(1, 1, 0),
            60,
            50,
        ))
        .expect("e2");

    culler.evaluate_tick(1).expect("baseline tick 1");

    assert_eq!(
        culler.participant_name(),
        "net_interest_grid_relevance_culler"
    );
    let snapshot_hash = PieParticipant::state_hash(&culler);
    culler.capture_pie_snapshot();

    // Advance speculative PIE timeline and mutate state heavily
    let speculative_tick2 = culler.evaluate_tick(2).expect("speculative tick 2");
    let speculative_tick3 = culler.evaluate_tick(3).expect("speculative tick 3");
    culler
        .register_entity(ReplicableEntitySpec::new(
            NetEntityId::new(999),
            InterestGridCoord::new(0, 0, 0),
            32,
            999,
        ))
        .expect("extra entity");
    assert_ne!(PieParticipant::state_hash(&culler), snapshot_hash);

    // Reset PIE state, then restore captured snapshot
    culler.reset_pie_state();
    assert_eq!(culler.global_diagnostics().entity_count, 0);
    assert_ne!(PieParticipant::state_hash(&culler), snapshot_hash);

    culler.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&culler), snapshot_hash);
    assert!(culler.entity(NetEntityId::new(999)).is_none());

    // Replaying ticks 2 and 3 after rollback must produce byte-identical plans and hashes
    let replayed_tick2 = culler.evaluate_tick(2).expect("replayed tick 2");
    let replayed_tick3 = culler.evaluate_tick(3).expect("replayed tick 3");
    assert_eq!(replayed_tick2, speculative_tick2);
    assert_eq!(replayed_tick3, speculative_tick3);
}
