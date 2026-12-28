use std::collections::BTreeSet;

use unbound_engine_core::{
    CellCoord3, PieParticipant, SPATIAL_EVENT_BUS_HASH_DOMAIN, SpatialBusConfig,
    SpatialDistanceMetric, SpatialEventBus, SpatialEventBusError, SpatialSubscriberId,
    SpatialSubscription, SpatialTopicId, clamp_signed_radius,
};

fn topic_set(ids: &[u64]) -> BTreeSet<SpatialTopicId> {
    ids.iter().copied().map(SpatialTopicId::new).collect()
}

#[test]
fn chebyshev_and_manhattan_radius_filtering_exact_boundary() {
    let topic_combat = SpatialTopicId::new(1);
    let topic_audio = SpatialTopicId::new(2);

    // Chebyshev metric: distance((0,0,0), (3,3,2)) = max(3,3,2) = 3.
    let mut cheb_bus: SpatialEventBus<u32> = SpatialEventBus::new(SpatialBusConfig {
        max_dispatches_per_tick: 64,
        max_pending_events: 64,
        max_broadcast_radius: 10,
        distance_metric: SpatialDistanceMetric::Chebyshev,
        retain_deferred_dispatches: true,
    });

    assert_eq!(
        cheb_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(1),
            topic_set(&[1]),
            CellCoord3::new(3, 3, 2),
            1, // effective reach = 2 + 1 = 3 -> exact boundary hit
            0,
        )),
        Ok(())
    );
    assert_eq!(
        cheb_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(2),
            topic_set(&[1]),
            CellCoord3::new(4, 0, 0),
            1, // distance 4 > 3 -> miss
            0,
        )),
        Ok(())
    );
    assert_eq!(
        cheb_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(3),
            topic_set(&[2]),
            CellCoord3::new(0, 0, 0),
            5, // wrong topic -> miss
            0,
        )),
        Ok(())
    );

    assert_eq!(
        cheb_bus.publish(topic_combat, CellCoord3::origin(), 2, 10, 42),
        Ok(1)
    );
    assert_eq!(
        cheb_bus.publish(topic_audio, CellCoord3::origin(), 0, 10, 99),
        Ok(2)
    );

    let dispatches = cheb_bus.flush_tick(10);
    assert_eq!(dispatches.len(), 2);
    assert_eq!(dispatches[0].subscriber_id, SpatialSubscriberId::new(1));
    assert_eq!(dispatches[0].event_id, 1);
    assert_eq!(dispatches[0].distance, 3);
    assert_eq!(dispatches[0].payload, 42);
    assert_eq!(dispatches[1].subscriber_id, SpatialSubscriberId::new(3));
    assert_eq!(dispatches[1].event_id, 2);
    assert_eq!(dispatches[1].distance, 0);
    assert_eq!(dispatches[1].payload, 99);

    // Manhattan metric: distance((0,0,0), (2,2,1)) = 5, distance((0,0,0), (2,2,2)) = 6.
    let mut manh_bus: SpatialEventBus<u32> = SpatialEventBus::new(SpatialBusConfig {
        max_dispatches_per_tick: 64,
        max_pending_events: 64,
        max_broadcast_radius: 4, // clamps larger broadcast radius to 4
        distance_metric: SpatialDistanceMetric::Manhattan,
        retain_deferred_dispatches: true,
    });

    assert_eq!(
        manh_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(10),
            topic_set(&[1]),
            CellCoord3::new(2, 2, 1),
            1, // effective reach = min(100, 4) + 1 = 5 -> exact hit
            0,
        )),
        Ok(())
    );
    assert_eq!(
        manh_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(11),
            topic_set(&[1]),
            CellCoord3::new(2, 2, 2),
            1, // distance 6 > 5 -> miss because broadcast radius was clamped to 4
            0,
        )),
        Ok(())
    );

    assert_eq!(
        manh_bus.publish(topic_combat, CellCoord3::origin(), 100, 1, 777),
        Ok(1)
    );
    let manh_dispatches = manh_bus.flush_tick(1);
    assert_eq!(manh_dispatches.len(), 1);
    assert_eq!(
        manh_dispatches[0].subscriber_id,
        SpatialSubscriberId::new(10)
    );
    assert_eq!(manh_dispatches[0].distance, 5);
    assert_eq!(manh_dispatches[0].payload, 777);
}

#[test]
fn dispatch_order_is_strictly_priority_desc_subscriber_asc_event_asc() {
    let topic = SpatialTopicId::new(7);
    let mut bus: SpatialEventBus<u32> = SpatialEventBus::default();

    // Register in deliberately unsorted order.
    let subs = [
        (30_u64, 10_i32),
        (10_u64, 10_i32),
        (20_u64, 50_i32),
        (5_u64, -5_i32),
        (15_u64, 50_i32),
    ];
    for (id, prio) in subs {
        assert_eq!(
            bus.subscribe(SpatialSubscription::new(
                SpatialSubscriberId::new(id),
                topic_set(&[7]),
                CellCoord3::origin(),
                5,
                prio,
            )),
            Ok(())
        );
    }

    assert_eq!(bus.publish(topic, CellCoord3::origin(), 1, 1, 100), Ok(1));
    assert_eq!(bus.publish(topic, CellCoord3::origin(), 1, 1, 200), Ok(2));

    let records = bus.flush_tick(1);
    let order: Vec<(i32, u64, u64)> = records
        .iter()
        .map(|r| (r.subscriber_priority, r.subscriber_id.raw(), r.event_id))
        .collect();

    assert_eq!(
        order,
        vec![
            (50, 15, 1),
            (50, 15, 2),
            (50, 20, 1),
            (50, 20, 2),
            (10, 10, 1),
            (10, 10, 2),
            (10, 30, 1),
            (10, 30, 2),
            (-5, 5, 1),
            (-5, 5, 2),
        ]
    );
}

#[test]
fn backpressure_retains_or_drops_deterministically_and_respects_unsubscribe() {
    let topic = SpatialTopicId::new(1);

    // 1. Retain mode: max 2 dispatches per tick across 4 subscribers.
    let mut retain_bus: SpatialEventBus<u32> = SpatialEventBus::new(SpatialBusConfig {
        max_dispatches_per_tick: 2,
        max_pending_events: 4,
        max_broadcast_radius: 16,
        distance_metric: SpatialDistanceMetric::Chebyshev,
        retain_deferred_dispatches: true,
    });

    for (id, prio) in [(1, 100), (2, 80), (3, 60), (4, 40)] {
        assert_eq!(
            retain_bus.subscribe(SpatialSubscription::new(
                SpatialSubscriberId::new(id),
                topic_set(&[1]),
                CellCoord3::origin(),
                2,
                prio,
            )),
            Ok(())
        );
    }

    assert_eq!(
        retain_bus.publish(topic, CellCoord3::origin(), 1, 5, 900),
        Ok(1)
    );

    let tick5 = retain_bus.flush_tick_report(5);
    assert_eq!(tick5.drained_events, 1);
    assert_eq!(tick5.dispatches.len(), 2);
    assert_eq!(tick5.deferred_count, 2);
    assert_eq!(tick5.dropped_count, 0);
    assert_eq!(tick5.dispatches[0].subscriber_id.raw(), 1);
    assert_eq!(tick5.dispatches[1].subscriber_id.raw(), 2);
    assert_eq!(retain_bus.deferred_dispatch_count(), 2);
    assert_eq!(retain_bus.total_backpressure_deferred_count(), 2);

    // Unsubscribe subscriber 3 before tick 6: only subscriber 4 should remain deferred.
    assert!(retain_bus.unsubscribe(SpatialSubscriberId::new(3)).is_ok());
    assert_eq!(retain_bus.deferred_dispatch_count(), 1);

    let tick6 = retain_bus.flush_tick_report(6);
    assert_eq!(tick6.dispatches.len(), 1);
    assert_eq!(tick6.dispatches[0].subscriber_id.raw(), 4);
    assert_eq!(tick6.dispatches[0].emitted_tick, 5);
    assert_eq!(tick6.dispatches[0].dispatched_tick, 6);
    assert_eq!(retain_bus.deferred_dispatch_count(), 0);

    // 2. Drop mode: excess dispatches are counted as dropped and not retained.
    let mut drop_bus: SpatialEventBus<u32> = SpatialEventBus::new(SpatialBusConfig {
        max_dispatches_per_tick: 1,
        max_pending_events: 2,
        max_broadcast_radius: 16,
        distance_metric: SpatialDistanceMetric::Chebyshev,
        retain_deferred_dispatches: false,
    });
    for (id, prio) in [(1, 10), (2, 20), (3, 30)] {
        assert_eq!(
            drop_bus.subscribe(SpatialSubscription::new(
                SpatialSubscriberId::new(id),
                topic_set(&[1]),
                CellCoord3::origin(),
                2,
                prio,
            )),
            Ok(())
        );
    }

    assert_eq!(
        drop_bus.publish(topic, CellCoord3::origin(), 1, 1, 10),
        Ok(1)
    );
    assert_eq!(
        drop_bus.publish(topic, CellCoord3::origin(), 1, 1, 20),
        Ok(2)
    );
    // Queue is now full (max_pending_events = 2).
    assert_eq!(
        drop_bus.publish(topic, CellCoord3::origin(), 1, 1, 30),
        Err(SpatialEventBusError::QueueFull {
            max_pending_events: 2
        })
    );

    let report = drop_bus.flush_tick_report(1);
    assert_eq!(report.dispatches.len(), 1);
    assert_eq!(report.dispatches[0].subscriber_id.raw(), 3);
    assert_eq!(report.dispatches[0].event_id, 1);
    assert_eq!(report.deferred_count, 0);
    assert_eq!(report.dropped_count, 5);
    assert_eq!(drop_bus.total_backpressure_dropped_count(), 5);
    assert_eq!(drop_bus.deferred_dispatch_count(), 0);
}

#[test]
fn zero_panic_boundary_guards_and_overflow_safety() {
    // Zero config validation via try_new.
    assert_eq!(
        SpatialEventBus::<u32>::try_new(SpatialBusConfig {
            max_dispatches_per_tick: 0,
            ..SpatialBusConfig::default()
        }),
        Err(SpatialEventBusError::InvalidConfig {
            reason: "max_dispatches_per_tick must be greater than zero",
        })
    );
    assert_eq!(
        SpatialEventBus::<u32>::try_new(SpatialBusConfig {
            max_pending_events: 0,
            ..SpatialBusConfig::default()
        }),
        Err(SpatialEventBusError::InvalidConfig {
            reason: "max_pending_events must be greater than zero",
        })
    );

    // Direct new() with zero capacity/budget must still never panic.
    let mut zero_bus: SpatialEventBus<u32> = SpatialEventBus::new(SpatialBusConfig {
        max_dispatches_per_tick: 0,
        max_pending_events: 0,
        max_broadcast_radius: 0,
        distance_metric: SpatialDistanceMetric::Chebyshev,
        retain_deferred_dispatches: true,
    });
    assert_eq!(
        zero_bus.publish(SpatialTopicId::new(1), CellCoord3::origin(), 5, 0, 1),
        Err(SpatialEventBusError::QueueFull {
            max_pending_events: 0
        })
    );
    assert!(zero_bus.flush_tick(0).is_empty());

    // Extreme i32 coordinates and u32::MAX radii: zero overflow / panic.
    let min_cell = CellCoord3::new(i32::MIN, i32::MIN, i32::MIN);
    let max_cell = CellCoord3::new(i32::MAX, i32::MAX, i32::MAX);
    assert_eq!(min_cell.chebyshev_distance(max_cell), u32::MAX);
    assert_eq!(
        min_cell.manhattan_distance(max_cell),
        u64::from(u32::MAX) * 3
    );
    assert_eq!(min_cell.offset_saturating(-100, -100, -100), min_cell);
    assert_eq!(max_cell.offset_saturating(100, 100, 100), max_cell);
    assert_eq!(clamp_signed_radius(i32::MIN, 64), 0);
    assert_eq!(clamp_signed_radius(-1, 64), 0);
    assert_eq!(clamp_signed_radius(i32::MAX, 64), 64);

    let mut extreme_bus: SpatialEventBus<u32> = SpatialEventBus::new(SpatialBusConfig {
        max_dispatches_per_tick: 16,
        max_pending_events: 16,
        max_broadcast_radius: u32::MAX,
        distance_metric: SpatialDistanceMetric::Chebyshev,
        retain_deferred_dispatches: true,
    });

    // Empty topics rejected.
    assert_eq!(
        extreme_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(1),
            BTreeSet::new(),
            min_cell,
            u32::MAX,
            0,
        )),
        Err(SpatialEventBusError::EmptyTopics {
            subscriber_id: SpatialSubscriberId::new(1),
        })
    );

    // Valid subscription at i32::MIN with u32::MAX listen_radius.
    assert_eq!(
        extreme_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(1),
            topic_set(&[1]),
            min_cell,
            u32::MAX,
            10,
        )),
        Ok(())
    );
    // Duplicate subscriber rejected.
    assert_eq!(
        extreme_bus.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(1),
            topic_set(&[1]),
            min_cell,
            1,
            10,
        )),
        Err(SpatialEventBusError::DuplicateSubscriber {
            subscriber_id: SpatialSubscriberId::new(1),
        })
    );
    // Non-existent subscriber operations rejected cleanly.
    assert_eq!(
        extreme_bus.unsubscribe(SpatialSubscriberId::new(999)),
        Err(SpatialEventBusError::SubscriberNotFound {
            subscriber_id: SpatialSubscriberId::new(999),
        })
    );
    assert_eq!(
        extreme_bus.move_subscriber(SpatialSubscriberId::new(999), CellCoord3::origin()),
        Err(SpatialEventBusError::SubscriberNotFound {
            subscriber_id: SpatialSubscriberId::new(999),
        })
    );
    assert_eq!(
        extreme_bus.set_subscriber_priority(SpatialSubscriberId::new(999), 5),
        Err(SpatialEventBusError::SubscriberNotFound {
            subscriber_id: SpatialSubscriberId::new(999),
        })
    );

    // Event at i32::MAX with u32::MAX broadcast radius: saturating reach covers u32::MAX distance.
    assert_eq!(
        extreme_bus.publish(SpatialTopicId::new(1), max_cell, u32::MAX, 1, 55),
        Ok(1)
    );
    // Negative signed radius clamps safely to 0.
    assert_eq!(
        extreme_bus.publish_signed_radius(SpatialTopicId::new(1), min_cell, i32::MIN, 1, 66),
        Ok(2)
    );

    let dispatches = extreme_bus.flush_tick(1);
    assert_eq!(dispatches.len(), 2);
    assert_eq!(dispatches[0].distance, u64::from(u32::MAX));
    assert_eq!(dispatches[1].distance, 0);
}

#[test]
fn dual_run_state_hash_determinism_and_pie_zero_residue() {
    assert_eq!(
        SPATIAL_EVENT_BUS_HASH_DOMAIN,
        "unbound.core.spatial_event_bus.v1"
    );

    let cfg = SpatialBusConfig {
        max_dispatches_per_tick: 2,
        max_pending_events: 16,
        max_broadcast_radius: 32,
        distance_metric: SpatialDistanceMetric::Manhattan,
        retain_deferred_dispatches: true,
    };

    let build_and_run = |reverse_sub_order: bool| -> ([u8; 32], Vec<u64>, SpatialEventBus<u32>) {
        let mut bus: SpatialEventBus<u32> = SpatialEventBus::new(cfg);
        let mut subs = vec![
            SpatialSubscription::new(
                SpatialSubscriberId::new(1),
                topic_set(&[1, 2]),
                CellCoord3::new(0, 0, 0),
                2,
                10,
            ),
            SpatialSubscription::new(
                SpatialSubscriberId::new(2),
                topic_set(&[1]),
                CellCoord3::new(1, 1, 0),
                1,
                20,
            ),
            SpatialSubscription::new(
                SpatialSubscriberId::new(3),
                topic_set(&[1, 2]),
                CellCoord3::new(2, 0, 0),
                2,
                20,
            ),
        ];
        if reverse_sub_order {
            subs.reverse();
        }
        for sub in subs {
            assert_eq!(bus.subscribe(sub), Ok(()));
        }

        assert_eq!(
            bus.publish(SpatialTopicId::new(1), CellCoord3::new(0, 0, 0), 2, 1, 11),
            Ok(1)
        );
        assert_eq!(
            bus.publish(SpatialTopicId::new(2), CellCoord3::new(1, 0, 0), 2, 1, 22),
            Ok(2)
        );

        let d1 = bus.flush_tick(1);
        let ids: Vec<u64> = d1.iter().map(|r| r.subscriber_id.raw()).collect();
        (bus.state_hash(), ids, bus)
    };

    let (hash_a, ids_a, mut bus_a) = build_and_run(false);
    let (hash_b, ids_b, _bus_b) = build_and_run(true);
    assert_eq!(hash_a, hash_b);
    assert_eq!(ids_a, ids_b);
    assert_eq!(bus_a.participant_name(), "spatial_event_bus");

    // Capture PIE snapshot while bus has subscriptions + deferred dispatches + counters.
    let pre_pie_hash = bus_a.state_hash();
    bus_a.capture_pie_snapshot();
    assert_eq!(bus_a.state_hash(), pre_pie_hash);

    // Mutate heavily during PIE session.
    assert_eq!(
        bus_a.subscribe(SpatialSubscription::new(
            SpatialSubscriberId::new(99),
            topic_set(&[9]),
            CellCoord3::new(5, 5, 5),
            10,
            999,
        )),
        Ok(())
    );
    assert_eq!(
        bus_a.publish(SpatialTopicId::new(9), CellCoord3::new(5, 5, 5), 5, 2, 999),
        Ok(3)
    );
    let _ = bus_a.flush_tick(2);
    assert_ne!(bus_a.state_hash(), pre_pie_hash);

    // Reset PIE state: verify complete zero-residue wipe.
    bus_a.reset_pie_state();
    assert_eq!(bus_a.subscription_count(), 0);
    assert_eq!(bus_a.pending_event_count(), 0);
    assert_eq!(bus_a.deferred_dispatch_count(), 0);
    assert_eq!(bus_a.next_event_id(), 1);
    assert_eq!(bus_a.total_published_count(), 0);
    assert_eq!(bus_a.total_dispatched_count(), 0);
    assert_eq!(
        bus_a.state_hash(),
        SpatialEventBus::<u32>::new(cfg).state_hash()
    );

    // Restore PIE snapshot: bit-for-bit hash recovery.
    bus_a.restore_pie_snapshot();
    assert_eq!(bus_a.state_hash(), pre_pie_hash);
    assert_eq!(bus_a.subscription_count(), 3);
    assert!(
        bus_a
            .get_subscription(SpatialSubscriberId::new(99))
            .is_none()
    );

    // Restoring again without a snapshot resets cleanly with zero residue.
    bus_a.restore_pie_snapshot();
    assert_eq!(bus_a.subscription_count(), 0);
    assert_eq!(
        bus_a.state_hash(),
        SpatialEventBus::<u32>::new(cfg).state_hash()
    );
}
