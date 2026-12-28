use unbound_engine_core::PieParticipant;
use unbound_engine_net::{
    EntityInterpolationBuffer, EntityInterpolationConfig, EntityInterpolationError,
    EntityPoseSnapshot, InterpolationMode, InterpolationSampleState,
    MAX_ALLOWED_EXTRAPOLATION_TICKS, MAX_ALLOWED_INTERP_DELAY_TICKS, MAX_INTERPOLATION_COORD_MM,
    MAX_INTERPOLATION_VELOCITY_MM_PER_TICK, MAX_YAW_RATE_MDEG_PER_TICK, NetEntityId, PPM_SCALE,
    QuantizedPosition, QuantizedVelocity, SnapshotIngestVerdict,
};

#[test]
fn double_run_and_permuted_entity_registration_produce_identical_blake3_hash() {
    let config = EntityInterpolationConfig {
        interp_delay_ticks: 2,
        snapshot_capacity_per_entity: 8,
        interpolation_mode: InterpolationMode::Hermite,
        snap_threshold_mm: 4_000,
        max_extrapolation_ticks: 4,
        error_decay_ppm_per_tick: 400_000,
        error_epsilon_mm: 2,
        ..EntityInterpolationConfig::default()
    };

    let entities_forward = [
        NetEntityId::new(10),
        NetEntityId::new(20),
        NetEntityId::new(30),
    ];
    let entities_reverse = [
        NetEntityId::new(30),
        NetEntityId::new(10),
        NetEntityId::new(20),
    ];

    let run_scenario = |order: [NetEntityId; 3]| {
        let mut buf = EntityInterpolationBuffer::new(config).expect("valid config");
        for &eid in &order {
            let base = (eid.raw() as i64) * 100;
            buf.push_snapshot(
                eid,
                EntityPoseSnapshot::new(
                    10,
                    QuantizedPosition::new(base, 0, -base),
                    QuantizedVelocity::new(50, 20, -10),
                    10_000,
                    5_000,
                ),
            )
            .expect("push 10");
            buf.push_snapshot(
                eid,
                EntityPoseSnapshot::new(
                    14,
                    QuantizedPosition::new(base + 240, 120, -base - 40),
                    QuantizedVelocity::new(70, 40, -10),
                    30_000,
                    5_000,
                ),
            )
            .expect("push 14");
        }

        let poses_t14 = buf.sample_all(14, 500_000).expect("sample 14.5");
        let poses_t20 = buf.sample_all(20, 0).expect("sample 20");

        for &eid in &order {
            let base = (eid.raw() as i64) * 100;
            buf.push_snapshot(
                eid,
                EntityPoseSnapshot::new(
                    19,
                    QuantizedPosition::new(base + 420, 200, -base - 80),
                    QuantizedVelocity::new(30, 10, 0),
                    40_000,
                    0,
                ),
            )
            .expect("push 19");
        }

        let poses_t21 = buf.sample_all(21, 0).expect("sample 21");
        let poses_t22 = buf.sample_all(22, 0).expect("sample 22");
        (
            buf.state_hash(),
            buf.telemetry(),
            poses_t14,
            poses_t20,
            poses_t21,
            poses_t22,
        )
    };

    let run_a = run_scenario(entities_forward);
    let run_b = run_scenario(entities_forward);
    let run_permuted = run_scenario(entities_reverse);

    assert_eq!(run_a, run_b);
    assert_eq!(run_a, run_permuted);
}

#[test]
fn extrapolation_cap_stale_freeze_and_smooth_error_convergence() {
    let config = EntityInterpolationConfig {
        interp_delay_ticks: 2,
        max_extrapolation_ticks: 3,
        error_decay_ppm_per_tick: 500_000,
        error_epsilon_mm: 2,
        snap_threshold_mm: 6_000,
        ..EntityInterpolationConfig::default()
    };
    let mut buf = EntityInterpolationBuffer::new(config).expect("config");
    let e = NetEntityId::new(7);

    buf.push_snapshot(
        e,
        EntityPoseSnapshot::new(
            10,
            QuantizedPosition::new(1_000, 0, 0),
            QuantizedVelocity::new(200, 0, 0),
            355_000,
            5_000,
        ),
    )
    .expect("s10");

    let p_ex = buf.sample_entity(e, 14, 0).expect("ex").expect("pose");
    assert_eq!(p_ex.state, InterpolationSampleState::Extrapolated);
    assert_eq!(p_ex.position_mm.x, 1_400);
    assert_eq!(p_ex.yaw_mdeg, 5_000);

    let p_stale_1 = buf.sample_entity(e, 18, 0).expect("stale 1").expect("pose");
    let p_stale_2 = buf.sample_entity(e, 25, 0).expect("stale 2").expect("pose");
    assert_eq!(p_stale_1.state, InterpolationSampleState::Stale);
    assert_eq!(p_stale_2.state, InterpolationSampleState::Stale);
    assert_eq!(p_stale_1.position_mm.x, 1_600);
    assert_eq!(p_stale_2.position_mm.x, 1_600);
    assert_eq!(p_stale_2.velocity_mm_per_tick, QuantizedVelocity::ZERO);

    buf.push_snapshot(
        e,
        EntityPoseSnapshot::new(
            24,
            QuantizedPosition::new(1_200, 0, 0),
            QuantizedVelocity::ZERO,
            0,
            0,
        ),
    )
    .expect("s24");
    buf.push_snapshot(
        e,
        EntityPoseSnapshot::new(
            40,
            QuantizedPosition::new(1_200, 0, 0),
            QuantizedVelocity::ZERO,
            0,
            0,
        ),
    )
    .expect("s40");

    let p_rec = buf.sample_entity(e, 26, 0).expect("rec").expect("pose");
    assert_eq!(p_rec.state, InterpolationSampleState::Interpolated);
    assert_eq!(p_rec.residual_error_mm.x, 200);
    assert_eq!(p_rec.position_mm.x, 1_400);

    let mut prev_err = p_rec.residual_error_mm.x.abs();
    for tick in 27..40 {
        let p = buf.sample_entity(e, tick, 0).expect("step").expect("pose");
        let err = p.residual_error_mm.x.abs();
        assert!(err <= prev_err);
        prev_err = err;
    }
    assert_eq!(prev_err, 0);

    let tel = buf.telemetry();
    assert_eq!(tel.stale_samples, 2);
    assert_eq!(tel.correction_triggered_count, 1);
    assert_eq!(tel.correction_converged_count, 1);
    assert_eq!(tel.active_correcting_entities, 0);
}

#[test]
fn reconciliation_exceeding_snap_threshold_teleports_cleanly() {
    let config = EntityInterpolationConfig {
        interp_delay_ticks: 0,
        max_extrapolation_ticks: 4,
        snap_threshold_mm: 500,
        ..EntityInterpolationConfig::default()
    };
    let mut buf = EntityInterpolationBuffer::new(config).expect("config");
    let e = NetEntityId::new(42);

    buf.push_snapshot(
        e,
        EntityPoseSnapshot::new(
            10,
            QuantizedPosition::new(0, 0, 0),
            QuantizedVelocity::new(200, 0, 0),
            0,
            0,
        ),
    )
    .expect("s10");
    let ex = buf.sample_entity(e, 14, 0).expect("ex").expect("pose");
    assert_eq!(ex.state, InterpolationSampleState::Extrapolated);
    assert_eq!(ex.position_mm.x, 800);

    buf.push_snapshot(
        e,
        EntityPoseSnapshot::new(
            15,
            QuantizedPosition::new(0, 0, 0),
            QuantizedVelocity::ZERO,
            0,
            0,
        ),
    )
    .expect("s15");
    let snapped = buf.sample_entity(e, 15, 0).expect("snap").expect("pose");
    assert_eq!(snapped.state, InterpolationSampleState::Snapped);
    assert_eq!(snapped.position_mm, QuantizedPosition::new(0, 0, 0));
    assert_eq!(snapped.residual_error_mm, QuantizedPosition::new(0, 0, 0));
    assert_eq!(buf.telemetry().snapped_samples, 1);
}

#[test]
fn config_and_input_validation_guards_never_panic() {
    assert!(matches!(
        EntityInterpolationBuffer::new(EntityInterpolationConfig {
            interp_delay_ticks: MAX_ALLOWED_INTERP_DELAY_TICKS + 1,
            ..EntityInterpolationConfig::default()
        }),
        Err(EntityInterpolationError::InvalidConfig {
            field: "interp_delay_ticks",
            ..
        })
    ));
    assert!(matches!(
        EntityInterpolationBuffer::new(EntityInterpolationConfig {
            max_extrapolation_ticks: MAX_ALLOWED_EXTRAPOLATION_TICKS + 1,
            ..EntityInterpolationConfig::default()
        }),
        Err(EntityInterpolationError::InvalidConfig {
            field: "max_extrapolation_ticks",
            ..
        })
    ));
    assert!(matches!(
        EntityInterpolationBuffer::new(EntityInterpolationConfig {
            error_decay_ppm_per_tick: 0,
            ..EntityInterpolationConfig::default()
        }),
        Err(EntityInterpolationError::InvalidConfig {
            field: "error_decay_ppm_per_tick",
            ..
        })
    ));

    let mut buf = EntityInterpolationBuffer::new(EntityInterpolationConfig {
        max_tracked_entities: 1,
        snapshot_capacity_per_entity: 2,
        ..EntityInterpolationConfig::default()
    })
    .expect("valid");

    let e1 = NetEntityId::new(1);
    let e2 = NetEntityId::new(2);

    assert!(matches!(
        buf.push_snapshot(
            e1,
            EntityPoseSnapshot::new(
                1,
                QuantizedPosition::new(-MAX_INTERPOLATION_COORD_MM - 1, 0, 0),
                QuantizedVelocity::ZERO,
                0,
                0
            )
        ),
        Err(EntityInterpolationError::InvalidSnapshot {
            field: "position_mm.x",
            ..
        })
    ));
    assert!(matches!(
        buf.push_snapshot(
            e1,
            EntityPoseSnapshot::new(
                1,
                QuantizedPosition::new(0, 0, 0),
                QuantizedVelocity::new(MAX_INTERPOLATION_VELOCITY_MM_PER_TICK + 1, 0, 0),
                0,
                0
            )
        ),
        Err(EntityInterpolationError::InvalidSnapshot {
            field: "velocity_mm_per_tick.vx",
            ..
        })
    ));
    assert!(matches!(
        buf.push_snapshot(
            e1,
            EntityPoseSnapshot::new(
                1,
                QuantizedPosition::new(0, 0, 0),
                QuantizedVelocity::ZERO,
                0,
                MAX_YAW_RATE_MDEG_PER_TICK + 1
            )
        ),
        Err(EntityInterpolationError::InvalidSnapshot {
            field: "yaw_rate_mdeg_per_tick",
            ..
        })
    ));

    assert_eq!(
        buf.push_snapshot(
            e1,
            EntityPoseSnapshot::new(
                10,
                QuantizedPosition::new(0, 0, 0),
                QuantizedVelocity::ZERO,
                0,
                0
            )
        )
        .expect("e1"),
        SnapshotIngestVerdict::Appended
    );
    assert!(matches!(
        buf.push_snapshot(
            e2,
            EntityPoseSnapshot::new(
                10,
                QuantizedPosition::new(0, 0, 0),
                QuantizedVelocity::ZERO,
                0,
                0
            )
        ),
        Err(EntityInterpolationError::EntityCapacityExceeded {
            entity_id,
            max_tracked_entities: 1
        }) if entity_id == e2
    ));
    assert!(matches!(
        buf.sample_all(10, PPM_SCALE + 1),
        Err(EntityInterpolationError::InvalidRenderTime {
            field: "subtick_ppm",
            ..
        })
    ));
}

#[test]
fn pie_lifecycle_leaves_zero_residue_across_capture_reset_and_restore() {
    let mut buf = EntityInterpolationBuffer::default();
    assert_eq!(buf.participant_name(), "net_entity_interpolation");

    let e1 = NetEntityId::new(11);
    let e2 = NetEntityId::new(22);

    buf.push_snapshot(
        e1,
        EntityPoseSnapshot::new(
            10,
            QuantizedPosition::new(500, 100, -200),
            QuantizedVelocity::new(25, 0, 0),
            15_000,
            500,
        ),
    )
    .expect("s10");
    let _ = buf.sample_entity(e1, 13, 0).expect("sample");

    let pre_pie_hash = PieParticipant::state_hash(&buf);
    let pre_pie_tel = buf.telemetry();

    buf.capture_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&buf), pre_pie_hash);

    buf.push_snapshot(
        e2,
        EntityPoseSnapshot::new(
            15,
            QuantizedPosition::new(2_000, 0, 0),
            QuantizedVelocity::new(100, 0, 0),
            90_000,
            0,
        ),
    )
    .expect("s15");
    let _ = buf.sample_entity(e1, 30, 0).expect("stale");
    let _ = buf.sample_entity(e2, 20, 0).expect("extrap");
    buf.push_snapshot(
        e2,
        EntityPoseSnapshot::new(
            21,
            QuantizedPosition::new(2_100, 0, 0),
            QuantizedVelocity::ZERO,
            90_000,
            0,
        ),
    )
    .expect("s21");
    let _ = buf.sample_entity(e2, 23, 0).expect("reconcile");
    assert_ne!(PieParticipant::state_hash(&buf), pre_pie_hash);

    buf.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&buf), pre_pie_hash);
    assert_eq!(buf.telemetry(), pre_pie_tel);
    assert_eq!(buf.tracked_entity_count(), 1);
    assert_eq!(buf.snapshot_count(e2), 0);

    buf.restore_pie_snapshot();
    assert_eq!(buf.tracked_entity_count(), 0);
    assert_eq!(buf.telemetry().total_buffered_snapshots, 0);
    assert_eq!(buf.telemetry().accepted_snapshots, 0);
    assert_eq!(buf.telemetry().correction_triggered_count, 0);
}
