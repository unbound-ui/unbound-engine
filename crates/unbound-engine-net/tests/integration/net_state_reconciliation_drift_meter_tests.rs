use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    DriftMeterConfig, DriftMeterError, EntityKinematicState, NetEntityId,
    NetStateReconciliationDriftMeter, QuantizedPosition, QuantizedVelocity, ReconciliationPolicy,
    ReconciliationSample,
};

fn state(x: i64, y: i64, z: i64, vx: i64, vy: i64, vz: i64) -> EntityKinematicState {
    EntityKinematicState::new(
        QuantizedPosition::new(x, y, z),
        QuantizedVelocity::new(vx, vy, vz),
    )
}

fn integration_config() -> DriftMeterConfig {
    DriftMeterConfig {
        window_size: 4,
        max_tracked_entities: 16,
        ignore_threshold_mm: 15,
        hard_snap_threshold_mm: 600,
        smooth_blend_permille: 250,
        min_smooth_step_mm: 5,
        max_smooth_step_mm: 120,
        velocity_weight_permille: 100,
        consecutive_correction_alert_threshold: 3,
    }
}

#[test]
fn end_to_end_multi_entity_reconciliation_and_sync_alerts() {
    let mut meter =
        NetStateReconciliationDriftMeter::new(integration_config()).expect("valid config");
    let hero = NetEntityId::new(101);
    let boss = NetEntityId::new(202);
    let projectile = NetEntityId::new(303);

    // Tick 1: hero within tolerance, boss needs smooth blend, projectile hard snaps
    let batch_t1 = vec![
        ReconciliationSample::new(
            hero,
            1,
            state(1_005, 2_000, 0, 0, 0, 0),
            state(1_000, 2_000, 0, 0, 0, 0),
        ),
        ReconciliationSample::new(
            boss,
            1,
            state(5_200, 0, 0, 0, 0, 0),
            state(5_000, 0, 0, 0, 0, 0),
        ),
        ReconciliationSample::new(
            projectile,
            1,
            state(9_000, 0, 0, 0, 0, 0),
            state(8_000, 0, 0, 0, 0, 0),
        ),
    ];
    let decisions_t1 = meter.reconcile_batch(&batch_t1).expect("batch tick 1");
    assert_eq!(decisions_t1.len(), 3);
    assert_eq!(decisions_t1[0].policy, ReconciliationPolicy::Ignore);
    assert_eq!(
        decisions_t1[1].policy,
        ReconciliationPolicy::SmoothBlend(50)
    );
    assert_eq!(decisions_t1[2].policy, ReconciliationPolicy::HardSnap);

    // Ticks 2 & 3: boss stays drifting and hits consecutive_correction_alert_threshold=3
    for tick in 2..=3 {
        let d = meter
            .reconcile_entity(ReconciliationSample::new(
                boss,
                tick,
                state(5_120, 0, 0, 0, 0, 0),
                state(5_000, 0, 0, 0, 0, 0),
            ))
            .expect("boss drift tick");
        assert_eq!(d.policy, ReconciliationPolicy::SmoothBlend(30));
    }

    assert_eq!(meter.alerting_entities(), vec![boss]);
    let boss_tel = meter.entity_telemetry(boss).expect("boss telemetry");
    assert_eq!(boss_tel.consecutive_corrections, 3);
    assert!(boss_tel.sync_alert_active);
    assert_eq!(boss_tel.window_cumulative_manhattan_mm, 200 + 120 + 120);
    assert_eq!(boss_tel.total_sync_alerts, 1);

    let global = meter.global_telemetry();
    assert_eq!(global.tracked_entity_count, 3);
    assert_eq!(global.active_sync_alert_entities, 1);
    assert_eq!(global.total_reconciliations, 5);
    assert_eq!(global.total_ignored, 1);
    assert_eq!(global.total_smooth_blends, 3);
    assert_eq!(global.total_hard_snaps, 1);
    assert_eq!(global.total_sync_alerts, 1);
}

#[test]
fn out_of_order_batch_replay_is_bit_identical() {
    let config = integration_config();
    let e1 = NetEntityId::new(1);
    let e2 = NetEntityId::new(2);
    let e3 = NetEntityId::new(3);

    let canonical_samples = vec![
        ReconciliationSample::new(e1, 1, state(50, 0, 0, 0, 0, 0), state(0, 0, 0, 0, 0, 0)),
        ReconciliationSample::new(e2, 1, state(700, 0, 0, 0, 0, 0), state(0, 0, 0, 0, 0, 0)),
        ReconciliationSample::new(e3, 1, state(5, 5, 5, 0, 0, 0), state(0, 0, 0, 0, 0, 0)),
        ReconciliationSample::new(e1, 2, state(120, 30, 0, 50, 0, 0), state(0, 0, 0, 0, 0, 0)),
        ReconciliationSample::new(e2, 2, state(80, 0, 0, 0, 0, 0), state(0, 0, 0, 0, 0, 0)),
        ReconciliationSample::new(e3, 2, state(900, 0, 0, 0, 0, 0), state(0, 0, 0, 0, 0, 0)),
        ReconciliationSample::new(e1, 3, state(620, 0, 0, 0, 0, 0), state(0, 0, 0, 0, 0, 0)),
        ReconciliationSample::new(e2, 3, state(2, 0, 0, 0, 0, 0), state(0, 0, 0, 0, 0, 0)),
    ];

    // Shuffled arrival order across both ticks and entity IDs
    let shuffled_samples = vec![
        canonical_samples[6],
        canonical_samples[2],
        canonical_samples[5],
        canonical_samples[0],
        canonical_samples[7],
        canonical_samples[3],
        canonical_samples[1],
        canonical_samples[4],
    ];

    let mut meter_a = NetStateReconciliationDriftMeter::new(config).expect("valid config");
    let mut meter_b = NetStateReconciliationDriftMeter::new(config).expect("valid config");

    let decisions_a = meter_a
        .reconcile_batch(&canonical_samples)
        .expect("canonical batch");
    let decisions_b = meter_b
        .reconcile_batch(&shuffled_samples)
        .expect("shuffled batch");

    assert_eq!(decisions_a, decisions_b);
    assert_eq!(meter_a.state_hash(), meter_b.state_hash());
    assert_eq!(meter_a.state_hash_hex(), meter_b.state_hash_hex());
    assert_eq!(meter_a.global_telemetry(), meter_b.global_telemetry());
}

#[test]
fn pie_snapshot_rollback_and_reset_leave_zero_residue() {
    let mut meter =
        NetStateReconciliationDriftMeter::new(integration_config()).expect("valid config");
    assert_eq!(
        meter.participant_name(),
        "net_state_reconciliation_drift_meter"
    );

    let fresh_hash = PieParticipant::state_hash(&meter);
    let e1 = NetEntityId::new(11);
    let e2 = NetEntityId::new(22);

    meter
        .reconcile_entity(ReconciliationSample::new(
            e1,
            1,
            state(100, 0, 0, 0, 0, 0),
            state(0, 0, 0, 0, 0, 0),
        ))
        .expect("pre-pie sample");
    let pre_pie_hash = PieParticipant::state_hash(&meter);
    assert_ne!(pre_pie_hash, fresh_hash);

    // Capture PIE snapshot, then simulate heavy drift and alerts inside PIE
    meter.capture_pie_snapshot();
    for tick in 2..=6 {
        meter
            .reconcile_entity(ReconciliationSample::new(
                e1,
                tick,
                state(800, 0, 0, 0, 0, 0),
                state(0, 0, 0, 0, 0, 0),
            ))
            .expect("pie e1 drift");
        meter
            .reconcile_entity(ReconciliationSample::new(
                e2,
                tick,
                state(700, 100, 0, 0, 0, 0),
                state(0, 0, 0, 0, 0, 0),
            ))
            .expect("pie e2 drift");
    }
    assert_ne!(PieParticipant::state_hash(&meter), pre_pie_hash);
    assert_eq!(meter.tracked_entity_count(), 2);
    assert_eq!(meter.alerting_entities(), vec![e1, e2]);

    // Rollback to pre-PIE snapshot
    meter.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&meter), pre_pie_hash);
    assert_eq!(meter.tracked_entity_count(), 1);
    assert!(meter.entity_telemetry(e2).is_none());
    assert!(meter.alerting_entities().is_empty());

    // Reset PIE state leaves zero residue
    meter.reset_pie_state();
    assert_eq!(PieParticipant::state_hash(&meter), fresh_hash);
    assert_eq!(meter.tracked_entity_count(), 0);
    assert_eq!(meter.global_telemetry().total_reconciliations, 0);
}

#[test]
fn capacity_limit_enforced_without_corrupting_existing_state() {
    let config = DriftMeterConfig {
        max_tracked_entities: 2,
        ..integration_config()
    };
    let mut meter = NetStateReconciliationDriftMeter::new(config).expect("valid config");

    meter
        .reconcile_entity(ReconciliationSample::new(
            NetEntityId::new(1),
            1,
            state(50, 0, 0, 0, 0, 0),
            state(0, 0, 0, 0, 0, 0),
        ))
        .expect("e1 ok");
    meter
        .reconcile_entity(ReconciliationSample::new(
            NetEntityId::new(2),
            1,
            state(50, 0, 0, 0, 0, 0),
            state(0, 0, 0, 0, 0, 0),
        ))
        .expect("e2 ok");

    let hash_before = meter.state_hash();
    let err = meter
        .reconcile_entity(ReconciliationSample::new(
            NetEntityId::new(3),
            1,
            state(50, 0, 0, 0, 0, 0),
            state(0, 0, 0, 0, 0, 0),
        ))
        .expect_err("e3 exceeds capacity");

    assert_eq!(
        err,
        DriftMeterError::EntityCapacityExceeded {
            entity_id: NetEntityId::new(3),
            max_tracked_entities: 2,
        }
    );
    assert_eq!(meter.state_hash(), hash_before);
}
