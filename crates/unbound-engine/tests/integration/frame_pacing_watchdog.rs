use unbound_engine::core::PieParticipant;
use unbound_engine::{
    BreakerState, BudgetValidationError, FRAME_PACING_WATCHDOG_PARTICIPANT_NAME,
    FramePacingWatchdog, SubsystemBreaker, SubsystemFrameSample, SubsystemKey, WatchdogBudget,
    WatchdogDecision, WatchdogError,
};

fn key(name: &str) -> SubsystemKey {
    match SubsystemKey::new(name) {
        Ok(k) => k,
        Err(err) => panic!("expected valid subsystem key `{name}`: {err}"),
    }
}

fn budget(soft_us: u64, hard_us: u64, trip_after: u32, cooldown: u32) -> WatchdogBudget {
    match WatchdogBudget::try_new(soft_us, hard_us, trip_after, cooldown) {
        Ok(b) => b,
        Err(err) => panic!("expected valid watchdog budget: {err}"),
    }
}

#[test]
fn frame_pacing_watchdog_full_three_state_lifecycle_and_probe_relapse() {
    let mut watchdog = FramePacingWatchdog::new();
    let physics = key("physics");
    let nav = key("nav");

    assert_eq!(
        watchdog.register_subsystem(physics.clone(), budget(3_000, 6_000, 3, 2)),
        Ok(())
    );
    assert_eq!(
        watchdog.register_subsystem(nav.clone(), budget(2_000, 4_000, 2, 1)),
        Ok(())
    );
    assert_eq!(watchdog.subsystem_count(), 2);
    assert!(watchdog.is_clean());

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 1, 2_500)),
        Ok(WatchdogDecision::Normal)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 2, 4_500)),
        Ok(WatchdogDecision::Warn)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 3, 7_000)),
        Ok(WatchdogDecision::Warn)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 4, 8_000)),
        Ok(WatchdogDecision::Warn)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 5, 9_500)),
        Ok(WatchdogDecision::TripBreaker)
    );
    assert_eq!(watchdog.open_subsystems(), vec![physics.clone()]);

    let Some(breaker) = watchdog.breaker(&physics) else {
        panic!("physics breaker must exist");
    };
    assert_eq!(breaker.state(), BreakerState::Open);
    assert_eq!(breaker.total_trip_count(), 1);
    assert_eq!(breaker.consecutive_overruns(), 3);
    assert_eq!(breaker.peak_elapsed_us(), 9_500);
    assert_eq!(breaker.opened_at_frame(), Some(5));
    assert_eq!(breaker.cooldown_remaining(), 2);

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 6, 1_000)),
        Ok(WatchdogDecision::TripBreaker)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 7, 1_000)),
        Ok(WatchdogDecision::RecoverProbe)
    );
    assert_eq!(
        watchdog.breaker(&physics).map(SubsystemBreaker::state),
        Some(BreakerState::HalfOpen)
    );

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 8, 4_000)),
        Ok(WatchdogDecision::Warn)
    );
    assert_eq!(
        watchdog.breaker(&physics).map(SubsystemBreaker::state),
        Some(BreakerState::HalfOpen)
    );

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 9, 10_000)),
        Ok(WatchdogDecision::TripBreaker)
    );
    let Some(relapsed) = watchdog.breaker(&physics) else {
        panic!("physics breaker must exist");
    };
    assert_eq!(relapsed.state(), BreakerState::Open);
    assert_eq!(relapsed.total_trip_count(), 2);
    assert_eq!(relapsed.peak_elapsed_us(), 10_000);
    assert_eq!(relapsed.opened_at_frame(), Some(9));

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 10, 500)),
        Ok(WatchdogDecision::TripBreaker)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 11, 500)),
        Ok(WatchdogDecision::RecoverProbe)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 12, 2_000)),
        Ok(WatchdogDecision::Recovered)
    );

    let Some(recovered) = watchdog.breaker(&physics) else {
        panic!("physics breaker must exist");
    };
    assert_eq!(recovered.state(), BreakerState::Closed);
    assert_eq!(recovered.consecutive_overruns(), 0);
    assert_eq!(recovered.cooldown_remaining(), 0);
    assert_eq!(recovered.opened_at_frame(), None);
    assert!(watchdog.open_subsystems().is_empty());
}

#[test]
fn frame_pacing_watchdog_boundary_guards_zero_panic() {
    let mut watchdog = FramePacingWatchdog::new();
    let audio = key("audio");
    let render_sync = key("render_sync");

    let inverted = WatchdogBudget {
        soft_limit_us: 9_000,
        hard_limit_us: 3_000,
        trip_consecutive_overruns: 2,
        cooldown_frames: 2,
    };
    assert_eq!(
        watchdog.register_subsystem(audio.clone(), inverted),
        Err(WatchdogError::InvalidBudget {
            reason: BudgetValidationError::InvertedLimits {
                soft_limit_us: 9_000,
                hard_limit_us: 3_000,
            }
        })
    );

    let zero_all = WatchdogBudget {
        soft_limit_us: 0,
        hard_limit_us: 0,
        trip_consecutive_overruns: 0,
        cooldown_frames: 0,
    };
    assert_eq!(
        watchdog.register_subsystem(audio.clone(), zero_all),
        Err(WatchdogError::InvalidBudget {
            reason: BudgetValidationError::ZeroSoftLimit,
        })
    );

    let clamped = watchdog.register_subsystem_sanitized(audio.clone(), zero_all);
    assert_eq!(
        clamped,
        Ok(WatchdogBudget {
            soft_limit_us: 1,
            hard_limit_us: 1,
            trip_consecutive_overruns: 1,
            cooldown_frames: 1,
        })
    );

    assert_eq!(
        watchdog.register_subsystem(audio.clone(), budget(100, 200, 1, 1)),
        Err(WatchdogError::DuplicateSubsystem {
            subsystem: audio.clone()
        })
    );

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(render_sync.clone(), 1, 500)),
        Err(WatchdogError::UnregisteredSubsystem {
            subsystem: render_sync
        })
    );

    let hash_before_extreme = watchdog.state_hash();
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(audio.clone(), 10, u64::MAX)),
        Ok(WatchdogDecision::TripBreaker)
    );
    assert_ne!(watchdog.state_hash(), hash_before_extreme);
    assert_eq!(
        watchdog
            .breaker(&audio)
            .map(SubsystemBreaker::peak_elapsed_us),
        Some(u64::MAX)
    );

    let hash_after_frame_10 = watchdog.state_hash();
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(audio.clone(), 10, 1)),
        Err(WatchdogError::NonMonotonicFrameIndex {
            subsystem: audio.clone(),
            last_frame_index: 10,
            received_frame_index: 10,
        })
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(audio.clone(), 5, 1)),
        Err(WatchdogError::NonMonotonicFrameIndex {
            subsystem: audio.clone(),
            last_frame_index: 10,
            received_frame_index: 5,
        })
    );
    assert_eq!(watchdog.state_hash(), hash_after_frame_10);

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(
            audio.clone(),
            u64::MAX,
            u64::MAX
        )),
        Ok(WatchdogDecision::RecoverProbe)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(audio.clone(), u64::MAX, 1)),
        Err(WatchdogError::NonMonotonicFrameIndex {
            subsystem: audio,
            last_frame_index: u64::MAX,
            received_frame_index: u64::MAX,
        })
    );
}

#[test]
fn frame_pacing_watchdog_dual_run_determinism_and_registration_order_independence() {
    let run = |reverse_registration: bool| -> [u8; 32] {
        let mut watchdog = FramePacingWatchdog::new();
        let pairs = [
            (key("animation"), budget(2_000, 4_000, 2, 2)),
            (key("physics"), budget(3_000, 6_000, 2, 3)),
            (key("script"), budget(1_500, 3_500, 3, 2)),
        ];
        if reverse_registration {
            for (k, b) in pairs.iter().rev() {
                assert_eq!(watchdog.register_subsystem(k.clone(), *b), Ok(()));
            }
        } else {
            for (k, b) in &pairs {
                assert_eq!(watchdog.register_subsystem(k.clone(), *b), Ok(()));
            }
        }

        let trace = [
            ("physics", 1_u64, 7_200_u64),
            ("animation", 1, 2_500),
            ("script", 1, 1_000),
            ("physics", 2, 7_800),
            ("animation", 2, 4_200),
            ("script", 2, 4_000),
            ("physics", 3, 1_500),
            ("animation", 3, 4_500),
            ("script", 3, 4_100),
            ("physics", 4, 1_200),
            ("animation", 4, 1_000),
            ("script", 4, 4_200),
            ("physics", 5, 1_100),
            ("animation", 5, 1_000),
            ("script", 5, 900),
            ("physics", 6, 2_000),
            ("animation", 6, 1_500),
            ("script", 6, 900),
        ];
        let samples: Vec<SubsystemFrameSample> = trace
            .iter()
            .map(|(name, frame, us)| SubsystemFrameSample::new(key(name), *frame, *us))
            .collect();
        assert!(watchdog.record_batch(&samples).is_ok());
        watchdog.state_hash()
    };

    let hash_a = run(false);
    let hash_b = run(false);
    let hash_reordered = run(true);

    assert_ne!(hash_a, [0_u8; 32]);
    assert_eq!(hash_a, hash_b);
    assert_eq!(hash_a, hash_reordered);
}

#[test]
fn frame_pacing_watchdog_pie_participant_zero_residue_across_multiple_cycles() {
    let mut watchdog = FramePacingWatchdog::new();
    let physics = key("physics");
    let ai = key("ai");

    assert_eq!(
        watchdog.register_subsystem(physics.clone(), budget(2_500, 5_000, 2, 2)),
        Ok(())
    );
    assert_eq!(
        watchdog.register_subsystem(ai.clone(), budget(1_000, 3_000, 2, 1)),
        Ok(())
    );
    assert_eq!(
        watchdog.participant_name(),
        FRAME_PACING_WATCHDOG_PARTICIPANT_NAME
    );

    let baseline_clean_hash = PieParticipant::state_hash(&watchdog);
    assert!(watchdog.is_clean());

    for cycle in 0..3_u64 {
        watchdog.capture_pie_snapshot();

        let base_frame = cycle * 10 + 1;
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(
                physics.clone(),
                base_frame,
                6_500
            )),
            Ok(WatchdogDecision::Warn)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(
                physics.clone(),
                base_frame + 1,
                7_500
            )),
            Ok(WatchdogDecision::TripBreaker)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(ai.clone(), base_frame, u64::MAX)),
            Ok(WatchdogDecision::Warn)
        );
        assert!(!watchdog.is_clean());
        assert_ne!(PieParticipant::state_hash(&watchdog), baseline_clean_hash);

        watchdog.reset_pie_state();
        assert!(watchdog.is_clean());
        assert_eq!(PieParticipant::state_hash(&watchdog), baseline_clean_hash);

        watchdog.restore_pie_snapshot();
        assert!(watchdog.is_clean());
        assert_eq!(PieParticipant::state_hash(&watchdog), baseline_clean_hash);
    }

    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 1, 4_000)),
        Ok(WatchdogDecision::Warn)
    );
    let pre_pie_dirty_hash = PieParticipant::state_hash(&watchdog);
    assert_ne!(pre_pie_dirty_hash, baseline_clean_hash);

    watchdog.capture_pie_snapshot();
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 2, 9_000)),
        Ok(WatchdogDecision::Warn)
    );
    assert_eq!(
        watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 3, 9_500)),
        Ok(WatchdogDecision::TripBreaker)
    );
    assert_ne!(PieParticipant::state_hash(&watchdog), pre_pie_dirty_hash);

    watchdog.reset_pie_state();
    assert!(watchdog.is_clean());
    assert_eq!(PieParticipant::state_hash(&watchdog), baseline_clean_hash);

    watchdog.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&watchdog), pre_pie_dirty_hash);
    let Some(restored) = watchdog.breaker(&physics) else {
        panic!("physics breaker must exist");
    };
    assert_eq!(restored.state(), BreakerState::Closed);
    assert_eq!(restored.total_warn_count(), 1);
    assert_eq!(restored.total_trip_count(), 0);
    assert_eq!(restored.peak_elapsed_us(), 4_000);
}
