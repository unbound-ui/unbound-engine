use unbound_engine_core::{
    DeterministicRng, HashLayer, LayeredWorldHash, PieParticipant, SCALE_ONE_PPM, TimeScaleGroup,
    TimeScaleHitstopRequest, TimeScaleRampCurve, TimeScaleRampRequest, TimeScaleScheduler,
    TimeScaleSchedulerConfig, TimeScaleSchedulerError, blake3_hash,
};

fn build_scheduler_in_order(order: &[TimeScaleGroup]) -> TimeScaleScheduler {
    let config =
        TimeScaleSchedulerConfig::new(16_000_000, 128_000_000, 4, true).expect("valid config");
    let mut scheduler = TimeScaleScheduler::new(config);
    for &group in order {
        let (parent, scale_ppm, inherit_parent) = match group {
            TimeScaleGroup::World => (None, SCALE_ONE_PPM, true),
            TimeScaleGroup::Gameplay => (Some(TimeScaleGroup::World), 800_000, true),
            TimeScaleGroup::Fx => (Some(TimeScaleGroup::Gameplay), 500_000, true),
            TimeScaleGroup::Ui => (None, SCALE_ONE_PPM, false),
            TimeScaleGroup::Custom(7) => (Some(TimeScaleGroup::Fx), 1_500_000, true),
            TimeScaleGroup::Custom(id) => (Some(TimeScaleGroup::World), 1_000_000 + id * 100, true),
        };
        scheduler
            .register_group(group, parent, scale_ppm, inherit_parent)
            .expect("register group");
    }
    scheduler.validate_hierarchy().expect("valid hierarchy");
    scheduler
}

fn run_500_tick_scenario(scheduler: &mut TimeScaleScheduler) -> (Vec<[u8; 32]>, LayeredWorldHash) {
    let mut rng = DeterministicRng::new(0x5EED_0689_2026_0001);
    let mut checkpoints = Vec::new();

    for tick in 0..500_u64 {
        match tick {
            25 => {
                scheduler
                    .start_ramp(
                        TimeScaleGroup::World,
                        TimeScaleRampRequest::new(250_000, 40, TimeScaleRampCurve::SmoothStep)
                            .expect("slow-mo ramp"),
                    )
                    .expect("start world ramp");
            }
            60 => {
                scheduler
                    .trigger_hitstop(
                        TimeScaleGroup::Gameplay,
                        TimeScaleHitstopRequest::new(12, 50_000, TimeScaleRampCurve::EaseOutQuad)
                            .expect("hitstop"),
                    )
                    .expect("trigger gameplay hitstop");
            }
            120 => {
                scheduler
                    .start_ramp(
                        TimeScaleGroup::World,
                        TimeScaleRampRequest::new(SCALE_ONE_PPM, 30, TimeScaleRampCurve::Linear)
                            .expect("recover ramp"),
                    )
                    .expect("recover world ramp");
            }
            210 => {
                scheduler
                    .trigger_hitstop(
                        TimeScaleGroup::World,
                        TimeScaleHitstopRequest::freeze(8).expect("freeze"),
                    )
                    .expect("trigger world freeze");
            }
            300 => {
                scheduler
                    .start_ramp(
                        TimeScaleGroup::Custom(7),
                        TimeScaleRampRequest::new(2_000_000, 50, TimeScaleRampCurve::EaseInQuad)
                            .expect("fx burst ramp"),
                    )
                    .expect("start custom ramp");
            }
            _ => {}
        }

        let dt_ns = if tick % 97 == 0 {
            160_000_000
        } else if tick % 11 == 0 {
            8_000_000
        } else {
            16_000_000
        };
        let report = scheduler.advance_frame(dt_ns);
        assert!(report.master_alpha >= 0.0 && report.master_alpha <= 1.0);
        for group_report in report.groups.values() {
            assert!(group_report.alpha >= 0.0 && group_report.alpha <= 1.0);
        }

        let _ = rng.next_u64();
        if (tick + 1) % 100 == 0 {
            checkpoints.push(scheduler.state_hash_with_rng(&rng));
        }
    }

    let base_world = LayeredWorldHash::from_layers(
        blake3_hash(b"ecs:e1"),
        blake3_hash(b"physics:e1"),
        blake3_hash(b"nav:e1"),
        blake3_hash(b"input:e1"),
        [0; 32],
        blake3_hash(b"animation:e1"),
    );
    let layered = scheduler.apply_to_layered_world_hash(base_world);
    assert!(layered.verify_world_hash());
    assert_eq!(
        layered.layer_hash(HashLayer::RngClock),
        scheduler.state_hash()
    );
    (checkpoints, layered)
}

#[test]
fn out_of_order_registration_and_dual_run_500_ticks_are_bit_identical() {
    let order_a = [
        TimeScaleGroup::World,
        TimeScaleGroup::Gameplay,
        TimeScaleGroup::Fx,
        TimeScaleGroup::Ui,
        TimeScaleGroup::Custom(7),
    ];
    let order_b = [
        TimeScaleGroup::Custom(7),
        TimeScaleGroup::Ui,
        TimeScaleGroup::Fx,
        TimeScaleGroup::Gameplay,
        TimeScaleGroup::World,
    ];

    let mut sched_a = build_scheduler_in_order(&order_a);
    let mut sched_b = build_scheduler_in_order(&order_b);
    assert_eq!(sched_a.state_hash(), sched_b.state_hash());
    assert_eq!(sched_a.layered_world_hash(), sched_b.layered_world_hash());

    let (checkpoints_a, layered_a) = run_500_tick_scenario(&mut sched_a);
    let (checkpoints_b, layered_b) = run_500_tick_scenario(&mut sched_b);

    assert_eq!(checkpoints_a.len(), 5);
    assert_eq!(checkpoints_a, checkpoints_b);
    assert_eq!(sched_a.state_hash(), sched_b.state_hash());
    assert_eq!(sched_a.state_hash_hex(), sched_b.state_hash_hex());
    assert_eq!(layered_a, layered_b);
    assert_eq!(sched_a, sched_b);

    let ui_snap = sched_a
        .group_snapshot(TimeScaleGroup::Ui)
        .expect("ui snapshot");
    let world_snap = sched_a
        .group_snapshot(TimeScaleGroup::World)
        .expect("world snapshot");
    assert!(ui_snap.step_count > world_snap.step_count);
}

#[test]
fn spiral_of_death_clamping_supports_discard_and_keep_remainder_modes() {
    let discard_cfg =
        TimeScaleSchedulerConfig::new(10_000_000, 200_000_000, 3, true).expect("discard cfg");
    let mut discard_sched = TimeScaleScheduler::with_builtin_hierarchy(discard_cfg);
    let discard_report = discard_sched.advance_frame(75_000_000);
    assert_eq!(discard_report.master_steps, 3);
    assert!(discard_report.master_clamped_by_max_substeps);
    assert_eq!(discard_report.master_discarded_ns, 45_000_000);
    assert_eq!(discard_sched.master_accumulator_ns(), 0);
    assert_eq!(discard_report.master_alpha_ppm, 0);

    let keep_cfg =
        TimeScaleSchedulerConfig::new(10_000_000, 200_000_000, 3, false).expect("keep cfg");
    let mut keep_sched = TimeScaleScheduler::with_builtin_hierarchy(keep_cfg);
    let keep_report = keep_sched.advance_frame(75_000_000);
    assert_eq!(keep_report.master_steps, 3);
    assert!(keep_report.master_clamped_by_max_substeps);
    assert_eq!(keep_report.master_discarded_ns, 40_000_000);
    assert_eq!(keep_sched.master_accumulator_ns(), 5_000_000);
    assert_eq!(keep_report.master_alpha_ppm, 500_000);
    assert!((keep_report.master_alpha - 0.5).abs() < 1e-6);
}

#[test]
fn pie_participant_rollback_restores_exact_pre_pie_hash_with_zero_residual() {
    let order = [
        TimeScaleGroup::World,
        TimeScaleGroup::Gameplay,
        TimeScaleGroup::Fx,
        TimeScaleGroup::Ui,
        TimeScaleGroup::Custom(7),
    ];
    let mut scheduler = build_scheduler_in_order(&order);
    let _ = scheduler.step_fixed_ticks(15);

    let baseline_hash = scheduler.state_hash();
    let baseline_layered = scheduler.layered_world_hash();
    let baseline_clone = scheduler.clone();

    {
        let participants: &mut [&mut dyn PieParticipant] = &mut [&mut scheduler];
        assert_eq!(participants[0].participant_name(), "time_scale_scheduler");
        participants[0].capture_pie_snapshot();
    }

    scheduler
        .register_group(
            TimeScaleGroup::Custom(99),
            Some(TimeScaleGroup::World),
            2_000_000,
            true,
        )
        .expect("register transient group");
    scheduler
        .start_ramp(
            TimeScaleGroup::World,
            TimeScaleRampRequest::new(100_000, 20, TimeScaleRampCurve::SmoothStep).expect("ramp"),
        )
        .expect("start ramp");
    scheduler
        .trigger_hitstop(
            TimeScaleGroup::Gameplay,
            TimeScaleHitstopRequest::freeze(10).expect("hitstop"),
        )
        .expect("trigger hitstop");
    let _ = scheduler.step_fixed_ticks(120);
    assert_ne!(scheduler.state_hash(), baseline_hash);
    assert!(scheduler.contains_group(TimeScaleGroup::Custom(99)));

    {
        let participants: &mut [&mut dyn PieParticipant] = &mut [&mut scheduler];
        participants[0].reset_pie_state();
        participants[0].restore_pie_snapshot();
    }

    assert_eq!(scheduler.state_hash(), baseline_hash);
    assert_eq!(scheduler.layered_world_hash(), baseline_layered);
    assert_eq!(scheduler, baseline_clone);
    assert!(!scheduler.contains_group(TimeScaleGroup::Custom(99)));
}

#[test]
fn unresolved_parent_and_unregistered_group_fail_explicitly() {
    let cfg = TimeScaleSchedulerConfig::new(16_000_000, 128_000_000, 4, true).expect("cfg");
    let mut sched = TimeScaleScheduler::new(cfg);
    sched
        .register_group(
            TimeScaleGroup::Fx,
            Some(TimeScaleGroup::Gameplay),
            SCALE_ONE_PPM,
            true,
        )
        .expect("out-of-order child");
    assert_eq!(
        sched.validate_hierarchy(),
        Err(TimeScaleSchedulerError::UnresolvedParent {
            group: TimeScaleGroup::Fx,
            parent: TimeScaleGroup::Gameplay,
        })
    );
    assert_eq!(
        sched.local_scale_ppm(TimeScaleGroup::Ui),
        Err(TimeScaleSchedulerError::GroupNotRegistered(
            TimeScaleGroup::Ui
        ))
    );
}
