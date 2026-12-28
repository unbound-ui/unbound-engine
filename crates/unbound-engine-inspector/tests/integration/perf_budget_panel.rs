use unbound_engine_assets::ComponentRegistry;
use unbound_engine_core::EngineApp;
use unbound_engine_inspector::{
    InspectorComponentRegistry, PERF_BUDGET_PANEL_SCHEMA_VERSION, PerfAlertSeverity,
    PerfBudgetAlertKind, PerfBudgetConfig, PerfBudgetPanel, PerfBudgetReport, PerfBudgetThreshold,
    PerfDiffMetric, PerfFrameSample, PerfRegressionPolicy, PerfRegressionReport,
    PerfRegressionStatus, PerfSubsystem, PieParticipant, PieSession, PieStepOutcome,
    bps_to_whole_percent, compute_budget_share_bps, diff_perf_baselines,
};

fn build_synthetic_frames(
    count: u64,
    physics_bias_us: u64,
    nav_bias_us: u64,
) -> Vec<PerfFrameSample> {
    (0..count)
        .map(|frame| {
            PerfFrameSample::new(frame)
                .with_subsystem(PerfSubsystem::Ecs, 500 + (frame % 10) * 15)
                .with_subsystem(
                    PerfSubsystem::Physics,
                    1_400 + physics_bias_us + (frame % 12) * 30,
                )
                .with_subsystem(
                    PerfSubsystem::Navigation,
                    450 + nav_bias_us + (frame % 8) * 20,
                )
                .with_subsystem(PerfSubsystem::Animation, 700 + (frame % 9) * 25)
                .with_subsystem(PerfSubsystem::Audio, 220 + (frame % 6) * 10)
                .with_subsystem(PerfSubsystem::Scripting, 620 + (frame % 11) * 40)
                .with_subsystem(PerfSubsystem::Serialization, 180 + (frame % 5) * 12)
        })
        .collect()
}

#[test]
fn perf_budget_panel_bounded_window_percentiles_and_custom_thresholds() {
    let config = PerfBudgetConfig::new(50, 10_000)
        .with_subsystem_threshold(
            PerfSubsystem::Physics,
            PerfBudgetThreshold::new(1_500, 2_000, 1_800),
        )
        .with_subsystem_threshold(
            PerfSubsystem::Scripting,
            PerfBudgetThreshold::new(800, 1_500, 900),
        );

    let mut panel = PerfBudgetPanel::new(config);
    panel.push_samples(build_synthetic_frames(80, 600, 0));

    let report = panel.build_report("milestone-e4");
    assert_eq!(report.schema_version, PERF_BUDGET_PANEL_SCHEMA_VERSION);
    assert_eq!(report.captured_frames, 50);
    assert_eq!(report.frame_index_range, Some([30, 79]));
    assert_eq!(report.subsystems.len(), PerfSubsystem::built_in_all().len());
    assert!(report.verify_digest());

    let physics = &report.subsystems[&PerfSubsystem::Physics];
    assert_eq!(physics.percentiles.sample_count, 50);
    assert!(physics.percentiles.min_us <= physics.percentiles.p50_us);
    assert!(physics.percentiles.p50_us <= physics.percentiles.p95_us);
    assert!(physics.percentiles.p95_us <= physics.percentiles.p99_us);
    assert!(physics.percentiles.p99_us <= physics.percentiles.max_us);
    assert!(physics.over_budget);
    assert_eq!(
        physics.p95_budget_share_bps,
        compute_budget_share_bps(physics.percentiles.p95_us, 10_000)
    );
    assert!(bps_to_whole_percent(physics.p95_budget_share_bps) >= 20);

    // Critical alerts must sort strictly before warning alerts.
    let mut seen_warning = false;
    for alert in &report.alerts {
        if alert.severity == PerfAlertSeverity::Warning {
            seen_warning = true;
        } else if alert.severity == PerfAlertSeverity::Critical {
            assert!(!seen_warning, "critical alerts must precede warning alerts");
        }
    }
    assert!(report.alerts.iter().any(|a| {
        a.subsystem == Some(PerfSubsystem::Physics)
            && a.kind == PerfBudgetAlertKind::P95ExceedsCritical
    }));
}

#[test]
fn perf_budget_panel_unordered_ingestion_is_bit_identical() {
    let frames = build_synthetic_frames(140, 250, 100);
    let config = PerfBudgetConfig::new(60, 16_667);

    let mut ordered = PerfBudgetPanel::new(config.clone());
    ordered.push_samples(frames.clone());

    let mut reverse_odd_even = PerfBudgetPanel::new(config);
    let mut permuted = Vec::with_capacity(frames.len());
    for idx in (0..frames.len()).rev().step_by(2) {
        permuted.push(frames[idx].clone());
    }
    for idx in (0..frames.len()).step_by(2) {
        if idx % 2 != (frames.len() - 1) % 2 {
            permuted.push(frames[idx].clone());
        }
    }
    reverse_odd_even.push_samples(permuted);

    let r1 = ordered.build_report("determinism-check");
    let r2 = reverse_odd_even.build_report("determinism-check");

    assert_eq!(r1, r2);
    assert_eq!(r1.digest_hex, r2.digest_hex);
    assert_eq!(
        r1.to_json_pretty().expect("json"),
        r2.to_json_pretty().expect("json")
    );
    assert_eq!(
        r1.to_ron_pretty().expect("ron"),
        r2.to_ron_pretty().expect("ron")
    );
}

#[test]
fn diff_perf_baselines_identifies_regressions_improvements_and_ties() {
    let cfg = PerfBudgetConfig::new(20, 16_667);
    let mut base_panel = PerfBudgetPanel::new(cfg.clone());
    let mut cur_panel = PerfBudgetPanel::new(cfg);

    for i in 0..20 {
        base_panel.push_sample(
            PerfFrameSample::new(i)
                .with_subsystem(PerfSubsystem::Ecs, 1_000)
                .with_subsystem(PerfSubsystem::Physics, 2_000)
                .with_subsystem(PerfSubsystem::Navigation, 2_000)
                .with_subsystem(PerfSubsystem::Animation, 1_500)
                .with_subsystem(PerfSubsystem::Audio, 400)
                .with_subsystem(PerfSubsystem::Scripting, 1_200)
                .with_subsystem(PerfSubsystem::Serialization, 600),
        );
        cur_panel.push_sample(
            PerfFrameSample::new(i)
                .with_subsystem(PerfSubsystem::Ecs, 1_020) // stable (+20us < 50us)
                .with_subsystem(PerfSubsystem::Physics, 2_400) // regressed +400us (+2000 bps)
                .with_subsystem(PerfSubsystem::Navigation, 2_400) // tie with Physics -> Navigation first
                .with_subsystem(PerfSubsystem::Animation, 1_000) // improved -500us
                .with_subsystem(PerfSubsystem::Audio, 400) // stable
                .with_subsystem(PerfSubsystem::Scripting, 2_000) // regressed +800us -> top hotspot
                .with_subsystem(PerfSubsystem::Serialization, 300), // improved -300us
        );
    }

    let baseline = base_panel.build_report("release-1.0");
    let current = cur_panel.build_report("release-1.1");
    let policy = PerfRegressionPolicy {
        min_abs_delta_us: 50,
        regressed_threshold_bps: 500,
        improved_threshold_bps: 500,
        focus_metric: PerfDiffMetric::P95,
    };

    let diff = diff_perf_baselines(&baseline, &current, &policy);
    assert_eq!(diff.overall_status, PerfRegressionStatus::Regressed);
    assert_eq!(diff.regressed_count, 3);
    assert_eq!(diff.stable_count, 2);
    assert_eq!(diff.improved_count, 2);
    assert!(diff.verify_digest());

    let hotspots: Vec<&str> = diff
        .hotspots()
        .iter()
        .map(|entry| entry.subsystem.canonical_name())
        .collect();
    assert_eq!(hotspots, vec!["scripting", "navigation", "physics"]);

    // Verify JSON & RON round-trip and tamper detection.
    let json = diff.to_json_pretty().expect("serialize diff json");
    let from_json = PerfRegressionReport::from_json_str(&json).expect("deserialize diff json");
    assert_eq!(diff, from_json);
    assert!(from_json.verify_digest());

    let ron = diff.to_ron_pretty().expect("serialize diff ron");
    let from_ron = PerfRegressionReport::from_ron_str(&ron).expect("deserialize diff ron");
    assert_eq!(diff, from_ron);
    assert!(from_ron.verify_digest());

    let mut tampered = from_json;
    tampered.regressed_count += 1;
    assert!(!tampered.verify_digest());

    let mut tampered_report = baseline;
    tampered_report.frame_budget_us += 1;
    assert!(!tampered_report.verify_digest());
}

#[test]
fn perf_budget_panel_pie_session_isolation_zero_leak() {
    let mut editing_app = EngineApp::default();
    let inspector = InspectorComponentRegistry::new();
    let spawner = ComponentRegistry::new();
    let mut pie = PieSession::new();

    let mut panel = PerfBudgetPanel::new(PerfBudgetConfig::new(16, 16_667));
    panel.push_sample(
        PerfFrameSample::new(10)
            .with_subsystem(PerfSubsystem::Ecs, 420)
            .with_subsystem(PerfSubsystem::Physics, 1_150),
    );
    let pre_enter_hash = panel.state_hash();
    let pre_enter_report = panel.build_report("edit-mode");

    let mut play_app = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut panel];
        pie.enter(&editing_app, &inspector, &spawner, &mut participants, 0)
            .expect("enter PIE")
    };

    // Mutate panel heavily during PIE play steps (and even recover from a panic).
    panel.push_sample(
        PerfFrameSample::new(999)
            .with_subsystem(PerfSubsystem::Scripting, 9_999)
            .with_subsystem(PerfSubsystem::Serialization, 4_444),
    );
    panel.set_config(PerfBudgetConfig::new(2, 5_000));
    assert_ne!(panel.state_hash(), pre_enter_hash);

    let step_outcome = pie
        .step_play_guarded(&mut play_app, |_app| {
            panic!("simulated play-mode panic");
        })
        .expect("guarded step");
    assert!(matches!(step_outcome, PieStepOutcome::Panicked { .. }));

    let exit_report = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut panel];
        pie.exit(
            &mut editing_app,
            play_app,
            &inspector,
            &spawner,
            &mut participants,
            0,
        )
        .expect("exit PIE")
    };

    assert!(exit_report.recovered_from_panic);
    assert!(exit_report.is_zero_leak());
    assert!(exit_report.participants_clean);
    assert!(exit_report.leaked_participants.is_empty());
    assert_eq!(panel.state_hash(), pre_enter_hash);
    assert_eq!(panel.build_report("edit-mode"), pre_enter_report);

    // Ensure report JSON/RON round-trip still succeeds after PIE exit.
    let ron = panel
        .build_report("post-pie")
        .to_ron_pretty()
        .expect("post-pie ron");
    let decoded = PerfBudgetReport::from_ron_str(&ron).expect("decode post-pie ron");
    assert!(decoded.verify_digest());
}
