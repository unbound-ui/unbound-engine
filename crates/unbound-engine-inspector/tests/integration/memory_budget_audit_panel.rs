use unbound_engine_inspector::{
    AlertSeverity, AuditPanelConfig, AuditPanelError, MEMORY_BUDGET_AUDIT_STATE_HASH_DOMAIN,
    MemoryAuditSnapshot, MemoryBudgetAuditPanel, MemorySample, PieParticipant, SampleDisposition,
    SubsystemQuota,
};

#[test]
fn quota_breaches_soft_hard_and_entity_limits_with_deterministic_sorting() {
    let mut panel = MemoryBudgetAuditPanel::new(AuditPanelConfig::new(16, 5, 1_024));

    panel
        .register_quota(SubsystemQuota::try_new("core", 10_000, 20_000, 1_000).expect("core quota"))
        .expect("register core");
    panel
        .register_quota(
            SubsystemQuota::try_new("physics", 10_000, 20_000, 500).expect("physics quota"),
        )
        .expect("register physics");
    panel
        .register_quota(
            SubsystemQuota::try_new("assets", 10_000, 20_000, 200).expect("assets quota"),
        )
        .expect("register assets");
    panel
        .register_quota(SubsystemQuota::try_new("audio", 10_000, 20_000, 100).expect("audio quota"))
        .expect("register audio");

    // core: within soft & entity limits -> Ok
    assert_eq!(
        panel.record_sample(MemorySample::new(1, "core", 8_000, 400)),
        SampleDisposition::Accepted
    );
    // physics: above soft limit, below hard limit -> SoftWarning
    assert_eq!(
        panel.record_sample(MemorySample::new(1, "physics", 15_000, 400)),
        SampleDisposition::Accepted
    );
    // assets: above hard limit -> HardExceeded
    assert_eq!(
        panel.record_sample(MemorySample::new(1, "assets", 25_000, 150)),
        SampleDisposition::Accepted
    );
    // audio: below byte limits, above entity limit -> HardExceeded
    assert_eq!(
        panel.record_sample(MemorySample::new(1, "audio", 4_000, 150)),
        SampleDisposition::Accepted
    );

    let snap = panel.snapshot();
    assert!(snap.verify_digest());
    assert_eq!(snap.total_allocated_bytes, 52_000);
    assert_eq!(snap.total_peak_bytes, 52_000);
    assert_eq!(snap.total_live_entities, 1_100);
    assert_eq!(snap.total_peak_entities, 1_100);
    assert_eq!(snap.hard_exceeded_count, 2);
    assert_eq!(snap.soft_warning_count, 1);
    assert_eq!(snap.suspected_leak_count, 0);
    assert_eq!(snap.ok_count, 1);

    // Deterministic ordering: HardExceeded ("assets", "audio"), SoftWarning ("physics"), Ok ("core").
    let ordered: Vec<(&str, AlertSeverity)> = snap
        .rows
        .iter()
        .map(|row| (row.subsystem.as_str(), row.severity))
        .collect();
    assert_eq!(
        ordered,
        vec![
            ("assets", AlertSeverity::HardExceeded),
            ("audio", AlertSeverity::HardExceeded),
            ("physics", AlertSeverity::SoftWarning),
            ("core", AlertSeverity::Ok),
        ]
    );
    assert_eq!(snap.alert_rows.len(), 3);
    assert!(snap.rows[0].exceeds_hard_limit);
    assert_eq!(snap.rows[0].hard_utilization_bps, 12_500);
    assert!(snap.rows[1].exceeds_entity_limit);
    assert_eq!(snap.rows[1].entity_utilization_bps, 15_000);

    // Filtering by minimum severity & exact severity.
    let hard_only = panel.snapshot_filtered(AlertSeverity::HardExceeded);
    assert!(hard_only.verify_digest());
    assert_eq!(hard_only.rows.len(), 2);
    assert_eq!(hard_only.total_allocated_bytes, 29_000);

    let soft_only = panel.snapshot_by_severity(AlertSeverity::SoftWarning);
    assert!(soft_only.verify_digest());
    assert_eq!(soft_only.rows.len(), 1);
    assert_eq!(soft_only.rows[0].subsystem, "physics");
}

#[test]
fn stepwise_integer_slope_leak_detection_and_streak_reset() {
    let mut panel = MemoryBudgetAuditPanel::new(AuditPanelConfig::new(12, 4, 256));
    panel
        .register_quota(
            SubsystemQuota::try_new("mod_runtime", 50_000, 100_000, 10_000).expect("quota"),
        )
        .expect("register");

    // 3 increasing points (< 4 required): not yet SuspectedLeak.
    for tick in 1..=3u64 {
        panel.record_sample(MemorySample::new(tick, "mod_runtime", tick * 512, 10));
    }
    let before = panel.snapshot();
    assert_eq!(before.rows[0].severity, AlertSeverity::Ok);
    assert!(!before.rows[0].suspected_leak);
    assert_eq!(before.rows[0].monotonic_growth_points, 3);
    assert_eq!(before.rows[0].leak_slope_bytes_per_tick, 512);

    // 4th increasing point with slope 512 >= 256 -> SuspectedLeak!
    panel.record_sample(MemorySample::new(4, "mod_runtime", 4 * 512, 10));
    let leaking = panel.snapshot();
    assert_eq!(leaking.rows[0].severity, AlertSeverity::SuspectedLeak);
    assert!(leaking.rows[0].suspected_leak);
    assert_eq!(leaking.rows[0].monotonic_growth_points, 4);
    assert_eq!(leaking.rows[0].leak_slope_bytes_per_tick, 512);
    assert_eq!(leaking.suspected_leak_count, 1);

    // A flat or dropping sample resets the monotonic streak.
    panel.record_sample(MemorySample::new(5, "mod_runtime", 4 * 512, 10));
    let cooled = panel.snapshot();
    assert_eq!(cooled.rows[0].severity, AlertSeverity::Ok);
    assert!(!cooled.rows[0].suspected_leak);
    assert_eq!(cooled.rows[0].monotonic_growth_points, 1);

    // Slow growth below min_slope (100 bytes/tick < 256) should NOT flag SuspectedLeak.
    // Tick 10 matches tick 5's 2_048 bytes (flat), starting a fresh 5-point run over ticks 10..=14.
    for step in 0..=4u64 {
        panel.record_sample(MemorySample::new(
            10 + step,
            "mod_runtime",
            2_048 + step * 100,
            10,
        ));
    }
    let slow = panel.snapshot();
    assert_eq!(slow.rows[0].monotonic_growth_points, 5);
    assert_eq!(slow.rows[0].leak_slope_bytes_per_tick, 100);
    assert!(!slow.rows[0].suspected_leak);
    assert_eq!(slow.rows[0].severity, AlertSeverity::Ok);
}

#[test]
fn window_wraparound_zero_capacity_and_peak_clearing() {
    // window_capacity == 0 is safely clamped to 1 without panic.
    let mut clamped = MemoryBudgetAuditPanel::new(AuditPanelConfig::new(0, 0, 0));
    assert_eq!(clamped.config().window_capacity, 1);
    clamped.record_sample(MemorySample::new(1, "ui", 100, 1));
    clamped.record_sample(MemorySample::new(2, "ui", 200, 2));
    let clamped_snap = clamped.snapshot();
    assert_eq!(clamped_snap.rows[0].window_len, 1);
    assert_eq!(clamped_snap.rows[0].current_bytes, 200);
    assert_eq!(clamped_snap.rows[0].peak_bytes, 200);

    // Sliding window wraparound keeps exact capacity while preserving high-water peaks.
    let mut panel = MemoryBudgetAuditPanel::new(AuditPanelConfig::new(3, 3, 100));
    panel.record_sample(MemorySample::new(1, "ui", 5_000, 50));
    panel.record_sample(MemorySample::new(2, "ui", 1_000, 10));
    panel.record_sample(MemorySample::new(3, "ui", 1_200, 12));
    panel.record_sample(MemorySample::new(4, "ui", 1_400, 14));

    let snap = panel.snapshot();
    let row = &snap.rows[0];
    assert_eq!(row.window_len, 3);
    assert_eq!(row.current_bytes, 1_400);
    assert_eq!(row.peak_bytes, 5_000);
    assert_eq!(row.peak_entities, 50);
    assert_eq!(row.severity, AlertSeverity::SuspectedLeak);

    // Clear peaks resets peak to current sample.
    panel.clear_peaks();
    let after_clear = panel.snapshot();
    assert_eq!(after_clear.rows[0].peak_bytes, 1_400);
    assert_eq!(after_clear.rows[0].peak_entities, 14);
}

#[test]
fn boundary_defenses_out_of_order_ticks_soft_gt_hard_unregistered_and_u64_max() {
    let mut panel = MemoryBudgetAuditPanel::new(AuditPanelConfig::new(8, 3, 1));

    // Invalid quota: empty name and soft > hard.
    assert_eq!(
        panel.register_quota(SubsystemQuota {
            subsystem: "   ".to_owned(),
            soft_limit_bytes: 10,
            hard_limit_bytes: 20,
            max_entity_count: 5,
        }),
        Err(AuditPanelError::EmptySubsystemName)
    );
    assert_eq!(
        panel.register_quota(SubsystemQuota {
            subsystem: "physics".to_owned(),
            soft_limit_bytes: 500,
            hard_limit_bytes: 100,
            max_entity_count: 5,
        }),
        Err(AuditPanelError::InvalidQuotaLimits {
            subsystem: "physics".to_owned(),
            soft_limit_bytes: 500,
            hard_limit_bytes: 100,
        })
    );

    // Normalized registration clamps hard_limit_bytes >= soft_limit_bytes.
    panel
        .register_quota_normalized(SubsystemQuota {
            subsystem: "physics".to_owned(),
            soft_limit_bytes: 500,
            hard_limit_bytes: 100,
            max_entity_count: 5,
        })
        .expect("normalized quota");
    assert_eq!(panel.quotas()["physics"].hard_limit_bytes, 500);

    // Empty subsystem sample safely ignored.
    assert_eq!(
        panel.record_sample(MemorySample::new(1, "", 100, 1)),
        SampleDisposition::IgnoredEmptySubsystem
    );

    // Out-of-order and duplicate tick handling.
    assert_eq!(
        panel.record_sample(MemorySample::new(10, "physics", 200, 2)),
        SampleDisposition::Accepted
    );
    assert_eq!(
        panel.record_sample(MemorySample::new(9, "physics", 999, 99)),
        SampleDisposition::IgnoredOutOfOrder
    );
    assert_eq!(
        panel.record_sample(MemorySample::new(10, "physics", 250, 3)),
        SampleDisposition::UpdatedSameTick
    );

    // Unregistered subsystem + u64::MAX saturation arithmetic without panic.
    assert_eq!(
        panel.record_sample(MemorySample::new(1, "unregistered_a", u64::MAX, u64::MAX)),
        SampleDisposition::Accepted
    );
    assert_eq!(
        panel.record_sample(MemorySample::new(1, "unregistered_b", u64::MAX, u64::MAX)),
        SampleDisposition::Accepted
    );

    let snap = panel.snapshot();
    assert!(snap.verify_digest());
    assert_eq!(snap.total_allocated_bytes, u64::MAX);
    assert_eq!(snap.total_peak_bytes, u64::MAX);
    assert_eq!(snap.total_live_entities, u64::MAX);
    assert_eq!(snap.total_peak_entities, u64::MAX);

    let physics = snap
        .rows
        .iter()
        .find(|r| r.subsystem == "physics")
        .expect("physics row");
    assert_eq!(physics.current_bytes, 250);
    assert_eq!(physics.out_of_order_samples, 1);

    let unreg = snap
        .rows
        .iter()
        .find(|r| r.subsystem == "unregistered_a")
        .expect("unregistered row");
    assert!(!unreg.has_quota);
    assert_eq!(unreg.hard_utilization_bps, 0);
}

#[test]
fn state_hash_determinism_summary_table_and_serialization_round_trip() {
    assert_eq!(
        MEMORY_BUDGET_AUDIT_STATE_HASH_DOMAIN,
        b"unbound.inspector.memory_budget_audit_panel.v1"
    );

    let build_panel = || {
        let mut p = MemoryBudgetAuditPanel::new(AuditPanelConfig::new(8, 3, 500));
        p.register_quota(SubsystemQuota::new("core", 4_000, 8_000, 100))
            .expect("core");
        p.register_quota(SubsystemQuota::new("audio", 2_000, 4_000, 50))
            .expect("audio");
        p.record_samples([
            MemorySample::new(1, "core", 1_000, 10),
            MemorySample::new(2, "core", 2_000, 12),
            MemorySample::new(3, "core", 3_000, 14),
            MemorySample::new(1, "audio", 2_500, 20),
        ]);
        p
    };

    let p1 = build_panel();
    let p2 = build_panel();
    assert_eq!(p1.state_hash(), p2.state_hash());

    let s1 = p1.snapshot();
    let s2 = p2.snapshot();
    assert_eq!(s1, s2);
    assert_eq!(s1.digest_hex, s2.digest_hex);
    assert_eq!(p1.format_summary_table(), p2.format_summary_table());
    assert!(!p1.format_summary_table().contains('\r'));

    let json = s1.to_json_pretty().expect("json");
    let from_json = MemoryAuditSnapshot::from_json_str(&json).expect("from json");
    assert_eq!(s1, from_json);
    assert!(from_json.verify_digest());

    let ron = s1.to_ron_pretty().expect("ron");
    assert!(!ron.contains('\r'));
    let from_ron = MemoryAuditSnapshot::from_ron_str(&ron).expect("from ron");
    assert_eq!(s1, from_ron);
    assert!(from_ron.verify_digest());
}

#[test]
fn pie_participant_zero_leak_reset_and_restore() {
    let mut panel = MemoryBudgetAuditPanel::new(AuditPanelConfig::new(8, 3, 100));
    panel
        .register_quota(SubsystemQuota::new("physics", 1_000, 2_000, 50))
        .expect("quota");

    let initial_empty_hash = panel.state_hash();
    assert_eq!(panel.participant_name(), "memory_budget_audit_panel");

    // 1. Direct PIE reset clears runtime samples/peaks/alerts back to initial empty state_hash.
    panel.record_sample(MemorySample::new(1, "physics", 2_500, 60));
    assert_ne!(panel.state_hash(), initial_empty_hash);
    panel.reset_pie_state();
    assert_eq!(panel.tracked_subsystem_count(), 0);
    assert_eq!(panel.state_hash(), initial_empty_hash);

    // 2. Full PIE capture -> play mutations -> reset -> restore round-trip.
    panel.record_sample(MemorySample::new(1, "physics", 500, 10));
    let pre_pie_hash = panel.state_hash();
    let pre_pie_snapshot = panel.snapshot();

    panel.capture_pie_snapshot();
    panel.set_config(AuditPanelConfig::new(2, 2, 10));
    panel
        .register_quota(SubsystemQuota::new("mod_temp", 100, 200, 5))
        .expect("temp quota");
    panel.record_sample(MemorySample::new(2, "physics", 5_000, 100));
    panel.record_sample(MemorySample::new(2, "mod_temp", 300, 10));
    assert_ne!(panel.state_hash(), pre_pie_hash);

    panel.reset_pie_state();
    panel.restore_pie_snapshot();

    assert_eq!(panel.state_hash(), pre_pie_hash);
    assert_eq!(panel.snapshot(), pre_pie_snapshot);
}
