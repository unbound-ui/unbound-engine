use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE, I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION,
    I18nVariantHistoryAlertKind, I18nVariantHistoryDiffKind, I18nVariantHistoryEntryInput,
    I18nVariantHistoryFilter, I18nVariantHistoryHealthStatus, I18nVariantHistoryPanel,
    I18nVariantHistoryPanelInput, I18nVariantHistoryPanelSnapshot,
    I18nVariantHistoryQuarantineInput, I18nVariantHistoryRecoveryInput,
    I18nVariantHistoryRecoverySource, I18nVariantHistoryRollbackReadiness,
    I18nVariantHistorySeverity, I18nVariantHistorySnapshotInput, I18nVariantHistorySortOrder,
    classify_history_alert_severity, classify_recovery_source_severity,
};

fn make_entry(
    logical_path: &str,
    locale_tag: &str,
    variant_path: &str,
    digest: &str,
    byte_len: u64,
) -> I18nVariantHistoryEntryInput {
    I18nVariantHistoryEntryInput {
        logical_path: String::from(logical_path),
        locale_tag: String::from(locale_tag),
        variant_path: String::from(variant_path),
        asset_kind: String::from("texture"),
        layer_tier: String::from("base"),
        mount_id: String::from("core"),
        content_blake3_hex: String::from(digest),
        byte_len,
    }
}

fn make_registered_assets() -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            String::from("textures/ui/logo.png"),
            String::from("texture"),
        ),
        (
            String::from("textures/ui/banner.png"),
            String::from("texture"),
        ),
    ])
}

fn make_snapshot_v1() -> I18nVariantHistorySnapshotInput {
    I18nVariantHistorySnapshotInput {
        snapshot_seq: 1,
        default_locale: String::from("en-US"),
        registered_assets: make_registered_assets(),
        entries: vec![
            make_entry(
                "textures/ui/logo.png",
                "en-US",
                "textures/ui/en-US/logo.png",
                "aaaa1111",
                1024,
            ),
            make_entry(
                "textures/ui/banner.png",
                "en-US",
                "textures/ui/en-US/banner.png",
                "aaaa2222",
                2048,
            ),
            make_entry(
                "textures/ui/logo.png",
                "zh-CN",
                "textures/ui/zh-CN/logo.png",
                "bbbb1111",
                1100,
            ),
        ],
        tags: BTreeSet::from([String::from("baseline"), String::from("release-1")]),
        metadata: BTreeMap::from([(String::from("author"), String::from("ci"))]),
        catalog_blake3_hex: String::from("cat_v1"),
        content_blake3_hex: String::from("doc_v1"),
        digest_verified: true,
    }
}

fn make_snapshot_v2() -> I18nVariantHistorySnapshotInput {
    I18nVariantHistorySnapshotInput {
        snapshot_seq: 2,
        default_locale: String::from("en-US"),
        registered_assets: make_registered_assets(),
        entries: vec![
            make_entry(
                "textures/ui/logo.png",
                "en-US",
                "textures/ui/en-US/logo.png",
                "aaaa1111",
                1024,
            ),
            make_entry(
                "textures/ui/banner.png",
                "en-US",
                "textures/ui/en-US/banner_v2.png",
                "aaaa2223",
                2560,
            ),
            make_entry(
                "textures/ui/logo.png",
                "zh-CN",
                "textures/ui/zh-CN/logo.png",
                "bbbb1111",
                1100,
            ),
            make_entry(
                "textures/ui/banner.png",
                "zh-CN",
                "textures/ui/zh-CN/banner.png",
                "bbbb2222",
                2200,
            ),
            make_entry(
                "textures/ui/logo.png",
                "ja-JP",
                "textures/ui/ja-JP/logo.png",
                "cccc1111",
                1200,
            ),
        ],
        tags: BTreeSet::from([String::from("release-2")]),
        metadata: BTreeMap::from([(String::from("author"), String::from("loc-team"))]),
        catalog_blake3_hex: String::from("cat_v2"),
        content_blake3_hex: String::from("doc_v2"),
        digest_verified: true,
    }
}

fn make_snapshot_v4_corrupted_digest() -> I18nVariantHistorySnapshotInput {
    I18nVariantHistorySnapshotInput {
        snapshot_seq: 4,
        default_locale: String::from("zh-CN"),
        registered_assets: make_registered_assets(),
        entries: vec![make_entry(
            "textures/ui/logo.png",
            "zh-CN",
            "textures/ui/zh-CN/logo.png",
            "bbbb1111",
            1100,
        )],
        tags: BTreeSet::from([String::from("corrupt-candidate")]),
        metadata: BTreeMap::new(),
        catalog_blake3_hex: String::from("cat_v4"),
        content_blake3_hex: String::from("doc_v4_tampered"),
        digest_verified: false,
    }
}

#[test]
fn i18n_variant_history_panel_full_projection_diff_and_healthy_summary() {
    let input = I18nVariantHistoryPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![make_snapshot_v1(), make_snapshot_v2()])
        .with_max_history_limit(16);

    let snapshot = I18nVariantHistoryPanel::project(&input).expect("project healthy history");
    assert_eq!(
        snapshot.schema_version,
        I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION
    );
    assert_eq!(snapshot.active_seq, Some(2));
    assert_eq!(
        snapshot.active_recovery_source,
        I18nVariantHistoryRecoverySource::PrimaryIntact
    );
    assert!(snapshot.verify_state_hash());

    assert_eq!(snapshot.snapshots.len(), 2);
    assert_eq!(snapshot.snapshots[0].snapshot_seq, 2);
    assert!(snapshot.snapshots[0].is_active);
    assert!(!snapshot.snapshots[0].rollback_eligible);
    assert_eq!(snapshot.snapshots[1].snapshot_seq, 1);
    assert!(!snapshot.snapshots[1].is_active);
    assert!(snapshot.snapshots[1].rollback_eligible);
    assert_eq!(snapshot.snapshots[1].min_coverage_bps, 5_000);
    assert_eq!(
        snapshot.snapshots[0].min_coverage_bps, 5_000,
        "ja-JP covers 1 of 2 assets"
    );

    assert_eq!(snapshot.summary.total_snapshot_count, 2);
    assert_eq!(snapshot.summary.valid_snapshot_count, 2);
    assert_eq!(snapshot.summary.invalid_digest_snapshot_count, 0);
    assert_eq!(snapshot.summary.rollback_eligible_count, 1);
    assert_eq!(snapshot.summary.oldest_seq, Some(1));
    assert_eq!(snapshot.summary.latest_seq, Some(2));
    assert_eq!(snapshot.summary.history_utilization_bps, Some(1_250));
    assert_eq!(
        snapshot.summary.health_status,
        I18nVariantHistoryHealthStatus::Healthy
    );
    assert_eq!(snapshot.summary.health_score_permille, 1000);

    let diff = snapshot
        .version_diff
        .as_ref()
        .expect("auto-diff seq 1 -> seq 2");
    assert_eq!(diff.from_seq, 1);
    assert_eq!(diff.to_seq, 2);
    assert!(!diff.default_locale_changed);
    assert_eq!(diff.added_count, 2);
    assert_eq!(diff.removed_count, 0);
    assert_eq!(diff.modified_count, 1);
    assert_eq!(diff.unchanged_count, 2);
    assert_eq!(diff.net_byte_delta, 512 + 2200 + 1200);
    assert!(!diff.is_empty());

    let zh_cov = diff
        .locale_coverage_diffs
        .iter()
        .find(|c| c.locale_tag == "zh-CN")
        .expect("zh-CN coverage diff");
    assert_eq!(zh_cov.before_coverage_bps, 5_000);
    assert_eq!(
        zh_cov.after_coverage_bps,
        I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE
    );
    assert_eq!(zh_cov.coverage_bps_delta, 5_000);

    let preflight = snapshot
        .rollback_preflight
        .as_ref()
        .expect("auto preflight to seq 1");
    assert_eq!(preflight.target_seq, 1);
    assert_eq!(
        preflight.readiness,
        I18nVariantHistoryRollbackReadiness::ReadyWithWarnings
    );
    assert!(preflight.readiness.is_executable());
    assert!(preflight.blocking_reasons.is_empty());
    assert!(preflight.regressed_locales.contains(&String::from("zh-CN")));
    assert!(preflight.regressed_locales.contains(&String::from("ja-JP")));
    assert_eq!(preflight.removed_entry_count, 2);
    assert_eq!(preflight.modified_entry_count, 1);
}

#[test]
fn i18n_variant_history_panel_alerts_quarantine_and_severity_classification() {
    assert_eq!(
        classify_history_alert_severity(I18nVariantHistoryAlertKind::SequenceGapDetected),
        I18nVariantHistorySeverity::Info
    );
    assert_eq!(
        classify_history_alert_severity(I18nVariantHistoryAlertKind::CoverageRegression),
        I18nVariantHistorySeverity::Warning
    );
    assert_eq!(
        classify_history_alert_severity(I18nVariantHistoryAlertKind::QuarantinedCorruptedFile),
        I18nVariantHistorySeverity::Error
    );
    assert_eq!(
        classify_history_alert_severity(I18nVariantHistoryAlertKind::SnapshotDigestMismatch),
        I18nVariantHistorySeverity::Critical
    );
    assert_eq!(
        classify_recovery_source_severity(I18nVariantHistoryRecoverySource::PrimaryIntact),
        I18nVariantHistorySeverity::Info
    );
    assert_eq!(
        classify_recovery_source_severity(I18nVariantHistoryRecoverySource::BackupFile),
        I18nVariantHistorySeverity::Warning
    );
    assert_eq!(
        classify_recovery_source_severity(I18nVariantHistoryRecoverySource::DegradedToEmpty),
        I18nVariantHistorySeverity::Critical
    );

    let q_rec = I18nVariantHistoryQuarantineInput {
        original_path: String::from("history/00000003.variant.ron"),
        quarantined_path: String::from("quarantine/00000003.deadbeef.quarantine"),
        raw_blake3_hex: String::from("deadbeef"),
        error_code: String::from("E_DIGEST_MISMATCH"),
        reason: String::from("content_blake3_hex verification failed"),
    };

    let recovery = I18nVariantHistoryRecoveryInput {
        active_recovery_source: I18nVariantHistoryRecoverySource::LatestValidHistory,
        active_seq: Some(2),
        removed_temp_files: vec![String::from("active_variant_snapshot.ron.tmp")],
        cleaned_backups: vec![String::from("active_variant_snapshot.ron.bak")],
        restored_history_sequences: vec![2],
        quarantined_files: vec![q_rec.clone()],
        pruned_quarantine_files: Vec::new(),
    };

    let input = I18nVariantHistoryPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![
            make_snapshot_v1(),
            make_snapshot_v2(),
            make_snapshot_v2(),
            make_snapshot_v4_corrupted_digest(),
        ])
        .with_quarantined_files(vec![q_rec])
        .with_recovery(recovery)
        .with_compare_pair(2, 4)
        .with_rollback_target(4);

    let snapshot = I18nVariantHistoryPanel::project(&input).expect("project degraded history");
    assert_eq!(snapshot.quarantined_files.len(), 1, "deduplicated");
    assert_eq!(
        snapshot.summary.health_status,
        I18nVariantHistoryHealthStatus::Unhealthy
    );
    assert_eq!(
        snapshot.summary.highest_severity,
        Some(I18nVariantHistorySeverity::Critical)
    );

    let alert_kinds: BTreeSet<I18nVariantHistoryAlertKind> =
        snapshot.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::SnapshotDigestMismatch));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::DuplicateSnapshotSequence));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::SequenceGapDetected));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::ActiveRecoveredFromHistory));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::QuarantinedCorruptedFile));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::DefaultLocaleChanged));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::CoverageRegression));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::RollbackBlocked));
    assert!(alert_kinds.contains(&I18nVariantHistoryAlertKind::TempFilesCleaned));

    let preflight = snapshot
        .rollback_preflight
        .as_ref()
        .expect("preflight for seq 4");
    assert_eq!(
        preflight.readiness,
        I18nVariantHistoryRollbackReadiness::Blocked
    );
    assert!(!preflight.readiness.is_executable());
    assert!(!preflight.blocking_reasons.is_empty());

    for pair in snapshot.alerts.windows(2) {
        assert!(pair[0].severity >= pair[1].severity);
    }
}

#[test]
fn i18n_variant_history_panel_filtering_sorting_and_stateful_controls() {
    let input = I18nVariantHistoryPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![
            make_snapshot_v1(),
            make_snapshot_v2(),
            make_snapshot_v4_corrupted_digest(),
        ])
        .with_compare_pair(1, 2);

    let mut panel = I18nVariantHistoryPanel::from_input(&input).expect("init panel");

    let asc = panel.apply_filter(
        I18nVariantHistoryFilter::new().with_sort_order(I18nVariantHistorySortOrder::SequenceAsc),
    );
    let seqs_asc: Vec<u64> = asc.snapshots.iter().map(|r| r.snapshot_seq).collect();
    assert_eq!(seqs_asc, vec![1, 2, 4]);

    let by_bytes = panel.apply_filter(
        I18nVariantHistoryFilter::new()
            .with_sort_order(I18nVariantHistorySortOrder::TotalBytesDesc),
    );
    assert_eq!(by_bytes.snapshots[0].snapshot_seq, 2);

    let only_eligible = panel.apply_filter(
        I18nVariantHistoryFilter::new()
            .with_only_rollback_eligible(true)
            .with_tag_filter("baseline"),
    );
    assert_eq!(only_eligible.snapshots.len(), 1);
    assert_eq!(only_eligible.snapshots[0].snapshot_seq, 1);

    let only_invalid = panel.apply_filter(
        I18nVariantHistoryFilter::new()
            .with_only_digest_invalid(true)
            .with_min_alert_severity(I18nVariantHistorySeverity::Critical),
    );
    assert_eq!(only_invalid.snapshots.len(), 1);
    assert_eq!(only_invalid.snapshots[0].snapshot_seq, 4);
    assert!(
        only_invalid
            .alerts
            .iter()
            .all(|a| a.severity == I18nVariantHistorySeverity::Critical)
    );

    let diff_filtered = panel.apply_filter(
        I18nVariantHistoryFilter::new()
            .with_diff_kind_filter(I18nVariantHistoryDiffKind::Added)
            .with_diff_locale_filter("ja-jp"),
    );
    let filtered_diff = diff_filtered.version_diff.as_ref().expect("filtered diff");
    assert_eq!(filtered_diff.entry_diffs.len(), 1);
    assert_eq!(filtered_diff.entry_diffs[0].locale_tag, "ja-JP");

    let noop = panel.preflight_rollback(2);
    assert_eq!(
        noop.readiness,
        I18nVariantHistoryRollbackReadiness::NoOpAlreadyActive
    );

    let missing = panel.preflight_rollback(999);
    assert_eq!(
        missing.readiness,
        I18nVariantHistoryRollbackReadiness::Blocked
    );

    let zero = panel.preflight_rollback(0);
    assert_eq!(zero.readiness, I18nVariantHistoryRollbackReadiness::Blocked);

    let _ = panel.reset_filter();
    assert!(panel.filter().is_empty());
    let _ = panel.set_compare_pair(2, 1).expect("reverse compare");
    assert_eq!(
        panel.snapshot().version_diff.as_ref().map(|d| d.from_seq),
        Some(2)
    );
    let _ = panel.set_rollback_target(1);
    assert_eq!(
        panel
            .snapshot()
            .rollback_preflight
            .as_ref()
            .map(|p| p.target_seq),
        Some(1)
    );
}

#[test]
fn i18n_variant_history_panel_input_order_determinism_roundtrip_and_into_consistency() {
    let mut v2_reversed = make_snapshot_v2();
    v2_reversed.entries.reverse();

    let q_a = I18nVariantHistoryQuarantineInput {
        original_path: String::from("history/00000009.variant.ron"),
        quarantined_path: String::from("quarantine/a.quarantine"),
        raw_blake3_hex: String::from("1111"),
        error_code: String::from("E_CORRUPT"),
        reason: String::from("truncated"),
    };
    let q_b = I18nVariantHistoryQuarantineInput {
        original_path: String::from("history/00000008.variant.ron"),
        quarantined_path: String::from("quarantine/b.quarantine"),
        raw_blake3_hex: String::from("2222"),
        error_code: String::from("E_TAMPERED"),
        reason: String::from("hash mismatch"),
    };

    let input_a = I18nVariantHistoryPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![make_snapshot_v1(), make_snapshot_v2()])
        .with_quarantined_files(vec![q_a.clone(), q_b.clone()])
        .with_max_history_limit(16);

    let input_b = I18nVariantHistoryPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![v2_reversed, make_snapshot_v1()])
        .with_quarantined_files(vec![q_b, q_a])
        .with_max_history_limit(16);

    let snap_a = I18nVariantHistoryPanel::project(&input_a).expect("project a");
    let snap_b = I18nVariantHistoryPanel::project(&input_b).expect("project b");
    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);

    let ron_a = snap_a.to_canonical_ron().expect("ron a");
    let ron_b = snap_b.to_canonical_ron().expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));
    let parsed_ron = I18nVariantHistoryPanelSnapshot::from_ron_str(&ron_a).expect("from ron");
    assert_eq!(parsed_ron, snap_a);

    let json_a = snap_a.to_canonical_json().expect("json a");
    let json_b = snap_b.to_canonical_json().expect("json b");
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));
    let parsed_json = I18nVariantHistoryPanelSnapshot::from_json_str(&json_a).expect("from json");
    assert_eq!(parsed_json, snap_a);

    let mut ron_buf = String::from("dirty-prefix-that-must-be-cleared");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_a.as_bytes());

    let mut json_pretty_buf = String::from("dirty-json");
    snap_a
        .to_canonical_json_into(&mut json_pretty_buf)
        .expect("json pretty into");
    assert_eq!(json_pretty_buf.as_bytes(), json_a.as_bytes());

    let json_compact = snap_a.to_deterministic_json(false).expect("json compact");
    let mut json_compact_buf = String::from("dirty-compact");
    snap_a
        .to_deterministic_json_into(&mut json_compact_buf, false)
        .expect("json compact into");
    assert_eq!(json_compact_buf.as_bytes(), json_compact.as_bytes());

    let summary_str = snap_a.one_click_diagnostic_summary();
    let mut summary_buf = String::from("dirty-summary");
    snap_a.one_click_diagnostic_summary_into(&mut summary_buf);
    assert_eq!(summary_buf.as_bytes(), summary_str.as_bytes());

    let mut scratch = vec![0xFF_u8; 128];
    let hash_into = snap_a.compute_state_hash_into(&mut scratch);
    assert_eq!(hash_into, snap_a.compute_state_hash());

    let tampered_json = json_a.replace(&snap_a.state_hash_blake3, "0000000000000000");
    assert!(I18nVariantHistoryPanelSnapshot::from_json_str(&tampered_json).is_err());

    let bad_schema_ron = ron_a.replacen("schema_version: 1", "schema_version: 99", 1);
    assert!(I18nVariantHistoryPanelSnapshot::from_ron_str(&bad_schema_ron).is_err());
}
