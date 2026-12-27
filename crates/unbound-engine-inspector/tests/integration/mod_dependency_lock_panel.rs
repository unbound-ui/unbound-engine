use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION, ModDependencyLockAlertKind,
    ModDependencyLockBaselineEntryInput, ModDependencyLockDiffKindView, ModDependencyLockFilter,
    ModDependencyLockHealthStatus, ModDependencyLockOpSortOrder, ModDependencyLockPanel,
    ModDependencyLockPanelInput, ModDependencyLockPanelSnapshot, ModDependencyLockPatchOpInput,
    ModDependencyLockQuarantineInput, ModDependencyLockRecoveryInput,
    ModDependencyLockRecoverySourceView, ModDependencyLockRiskTransitionKind,
    ModDependencyLockSeverity, ModDependencyLockSnapshotInput, ModDependencyLockSortOrder,
    ModDependencyPatchOpKindView, ModDependencyRiskLevelView, ModDependencyUpgradeAuditInput,
    ModDependencyUpgradeVerdictView, diff_mod_dependency_lock_snapshots,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn baseline_entry(
    mod_id: &str,
    version: &str,
    digest_ch: char,
    pinned: bool,
    required_by: &[&str],
) -> ModDependencyLockBaselineEntryInput {
    ModDependencyLockBaselineEntryInput {
        mod_id: mod_id.to_owned(),
        version: version.to_owned(),
        artifact_blake3_hex: hex64(digest_ch),
        pinned,
        required_by: required_by.iter().map(|s| (*s).to_owned()).collect(),
    }
}

#[allow(clippy::too_many_arguments)]
fn patch_op(
    mod_id: &str,
    op_kind: ModDependencyPatchOpKindView,
    from_version: Option<&str>,
    to_version: Option<&str>,
    from_ch: Option<char>,
    to_ch: Option<char>,
    risk_level: ModDependencyRiskLevelView,
    rationale: &str,
) -> ModDependencyLockPatchOpInput {
    ModDependencyLockPatchOpInput {
        mod_id: mod_id.to_owned(),
        op_kind,
        from_version: from_version.map(str::to_owned),
        to_version: to_version.map(str::to_owned),
        from_artifact_blake3_hex: from_ch.map(hex64),
        to_artifact_blake3_hex: to_ch.map(hex64),
        risk_level,
        rationale: rationale.to_owned(),
    }
}

fn make_audit(
    ops: &[ModDependencyLockPatchOpInput],
    epoch: u64,
    findings: &[&str],
) -> ModDependencyUpgradeAuditInput {
    let mut compatible_count = 0_u32;
    let mut minor_upgrade_count = 0_u32;
    let mut breaking_risk_count = 0_u32;
    let mut blocked_count = 0_u32;
    let mut overall_risk = ModDependencyRiskLevelView::Compatible;

    for op in ops {
        match op.risk_level {
            ModDependencyRiskLevelView::Compatible => compatible_count += 1,
            ModDependencyRiskLevelView::MinorUpgrade => minor_upgrade_count += 1,
            ModDependencyRiskLevelView::BreakingRisk => breaking_risk_count += 1,
            ModDependencyRiskLevelView::Blocked => blocked_count += 1,
        }
        if op.risk_level.rank() > overall_risk.rank() {
            overall_risk = op.risk_level;
        }
    }

    let verdict = match overall_risk {
        ModDependencyRiskLevelView::Compatible => ModDependencyUpgradeVerdictView::Approve,
        ModDependencyRiskLevelView::MinorUpgrade => {
            ModDependencyUpgradeVerdictView::ApproveWithWarnings
        }
        ModDependencyRiskLevelView::BreakingRisk => {
            ModDependencyUpgradeVerdictView::RequireManualReview
        }
        ModDependencyRiskLevelView::Blocked => ModDependencyUpgradeVerdictView::Reject,
    };

    ModDependencyUpgradeAuditInput {
        auditor_id: "engine-mod-audit-ci".to_owned(),
        audit_epoch: epoch,
        overall_risk,
        verdict,
        compatible_count,
        minor_upgrade_count,
        breaking_risk_count,
        blocked_count,
        findings: findings.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn sample_healthy_snapshot(seq: u64) -> ModDependencyLockSnapshotInput {
    let ops = vec![
        patch_op(
            "core.math",
            ModDependencyPatchOpKindView::Upgrade,
            Some("1.0.0"),
            Some("1.0.3"),
            Some('a'),
            Some('b'),
            ModDependencyRiskLevelView::Compatible,
            "patch bugfix",
        ),
        patch_op(
            "ui.widgets",
            ModDependencyPatchOpKindView::Add,
            None,
            Some("0.2.0"),
            None,
            Some('c'),
            ModDependencyRiskLevelView::Compatible,
            "new optional ui kit",
        ),
    ];
    let audit = make_audit(&ops, seq * 10, &["all checks passed"]);
    ModDependencyLockSnapshotInput {
        snapshot_seq: seq,
        patch_id: format!("patch-safe-v{seq}"),
        baseline_lock_version: "1.0.0".to_owned(),
        baseline_lock_blake3_hex: hex64('1'),
        baseline_entries: vec![
            baseline_entry("core.math", "1.0.0", 'a', false, &["gameplay.combat"]),
            baseline_entry("gameplay.combat", "2.1.0", 'd', true, &[]),
        ],
        operations: ops,
        upgrade_audit: audit,
        tags: BTreeSet::from(["release".to_owned(), "verified".to_owned()]),
        metadata: BTreeMap::from([("channel".to_owned(), "stable".to_owned())]),
        payload_blake3_hex: hex64('e'),
        content_blake3_hex: hex64('f'),
        payload_digest_verified: true,
        content_digest_verified: true,
    }
}

#[test]
fn integration_mod_dependency_lock_panel_healthy_projection_and_summary() {
    let input = ModDependencyLockPanelInput::new()
        .with_active_seq(Some(1))
        .with_snapshots(vec![sample_healthy_snapshot(1)])
        .with_max_history_limit(8);

    let panel = ModDependencyLockPanel::from_input(&input).expect("build healthy panel");
    let snap = panel.snapshot();
    assert_eq!(
        snap.schema_version,
        MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION
    );
    assert!(snap.verify_state_hash());
    assert_eq!(
        snap.summary.health_status,
        ModDependencyLockHealthStatus::Healthy
    );
    assert_eq!(snap.summary.health_score_permille, 1000);
    assert_eq!(snap.summary.total_snapshot_count, 1);
    assert_eq!(snap.summary.verified_snapshot_count, 1);
    assert_eq!(snap.summary.tampered_snapshot_count, 0);
    assert_eq!(snap.summary.total_operation_count, 2);
    assert_eq!(snap.summary.total_breaking_count, 0);
    assert_eq!(snap.summary.total_blocked_count, 0);
    assert_eq!(snap.summary.history_utilization_bps, Some(1250));
    assert!(snap.alerts.is_empty());

    let one_click = panel.one_click_diagnostic_summary();
    assert!(one_click.contains("Mod Dependency Lock & Safe Upgrade Audit Summary (healthy)"));
    assert!(one_click.contains("patch-safe-v1"));
    assert!(!one_click.contains('\r'));
}

#[test]
fn integration_mod_dependency_lock_panel_audit_risks_pinned_tamper_quarantine_and_recovery() {
    let ops_v2 = vec![
        patch_op(
            "core.physics",
            ModDependencyPatchOpKindView::Upgrade,
            Some("1.4.0"),
            Some("2.0.0"),
            Some('a'),
            Some('b'),
            ModDependencyRiskLevelView::BreakingRisk,
            "major solver API break",
        ),
        patch_op(
            "core.net",
            ModDependencyPatchOpKindView::Remove,
            Some("1.0.0"),
            None,
            Some('c'),
            None,
            ModDependencyRiskLevelView::Blocked,
            "removed while still depended on",
        ),
        patch_op(
            "audio.dsp",
            ModDependencyPatchOpKindView::Downgrade,
            Some("1.2.0"),
            Some("1.1.0"),
            Some('d'),
            Some('e'),
            ModDependencyRiskLevelView::MinorUpgrade,
            "rollback dsp regression",
        ),
    ];

    // Deliberately make audit verdict inconsistent (Approve despite Blocked/Breaking)
    let mut bad_audit = make_audit(&ops_v2, 20, &["policy mismatch test"]);
    bad_audit.verdict = ModDependencyUpgradeVerdictView::Approve;

    let snap_v2 = ModDependencyLockSnapshotInput {
        snapshot_seq: 2,
        patch_id: "patch-risky-v2".to_owned(),
        baseline_lock_version: "1.1.0".to_owned(),
        baseline_lock_blake3_hex: hex64('2'),
        baseline_entries: vec![
            baseline_entry(
                "core.physics",
                "1.4.0",
                'a',
                true,
                &["gameplay.combat", "gameplay.vehicles"],
            ),
            baseline_entry("core.net", "1.0.0", 'c', false, &["multiplayer.lobby"]),
            baseline_entry("audio.dsp", "1.2.0", 'd', false, &[]),
        ],
        operations: ops_v2,
        upgrade_audit: bad_audit,
        tags: BTreeSet::from(["canary".to_owned()]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('3'),
        content_blake3_hex: hex64('4'),
        payload_digest_verified: false,
        content_digest_verified: true,
    };

    let quarantine = ModDependencyLockQuarantineInput {
        original_path: "history/seq_000003.ron".to_owned(),
        quarantined_path: "quarantine/seq_000003.corrupt.ron".to_owned(),
        raw_blake3_hex: hex64('9'),
        error_code: "E_DIGEST_MISMATCH".to_owned(),
        reason: "corrupted envelope".to_owned(),
    };
    let recovery = ModDependencyLockRecoveryInput {
        active_recovery_source: ModDependencyLockRecoverySourceView::LatestValidHistory,
        active_seq: Some(2),
        removed_temp_files: vec!["active.ron.tmp".to_owned()],
        cleaned_backups: vec!["active.ron.bak".to_owned()],
        restored_history_sequences: vec![2],
        quarantined_files: vec![quarantine.clone()],
        pruned_quarantine_files: Vec::new(),
    };

    let input = ModDependencyLockPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![sample_healthy_snapshot(1), snap_v2])
        .with_quarantined_files(vec![quarantine])
        .with_recovery(recovery)
        .with_max_history_limit(2);

    let panel = ModDependencyLockPanel::from_input(&input).expect("build risky panel");
    let snap = panel.snapshot();
    assert_eq!(
        snap.summary.health_status,
        ModDependencyLockHealthStatus::Unhealthy
    );
    assert_eq!(snap.summary.tampered_snapshot_count, 1);
    assert_eq!(snap.summary.quarantined_file_count, 1);
    assert_eq!(snap.summary.total_breaking_count, 1);
    assert_eq!(snap.summary.total_blocked_count, 1);
    assert_eq!(snap.summary.total_pinned_impacted_count, 1);
    assert_eq!(snap.summary.history_utilization_bps, Some(10_000));

    let alert_kinds: BTreeSet<ModDependencyLockAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::PayloadDigestMismatch));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::BlockedOperationDetected));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::BreakingUpgradeRisk));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::PinnedModModified));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::DependentModImpacted));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::AuditPolicyViolation));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::MinorUpgradeWarning));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::QuarantinedCorruptedFile));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::ActiveRecoveredFromHistory));
    assert!(alert_kinds.contains(&ModDependencyLockAlertKind::TempFilesCleaned));
}

#[test]
fn integration_mod_dependency_lock_panel_filtering_sorting_and_version_diff() {
    let ops_v1 = vec![patch_op(
        "core.math",
        ModDependencyPatchOpKindView::Upgrade,
        Some("1.0.0"),
        Some("1.1.0"),
        Some('1'),
        Some('2'),
        ModDependencyRiskLevelView::MinorUpgrade,
        "minor api addition",
    )];
    let snap_v1 = ModDependencyLockSnapshotInput {
        snapshot_seq: 1,
        patch_id: "patch-alpha".to_owned(),
        baseline_lock_version: "1.0.0".to_owned(),
        baseline_lock_blake3_hex: hex64('a'),
        baseline_entries: vec![baseline_entry("core.math", "1.0.0", '1', false, &[])],
        operations: ops_v1.clone(),
        upgrade_audit: make_audit(&ops_v1, 10, &[]),
        tags: BTreeSet::from(["alpha".to_owned()]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('b'),
        content_blake3_hex: hex64('c'),
        payload_digest_verified: true,
        content_digest_verified: true,
    };

    let ops_v2 = vec![
        patch_op(
            "core.math",
            ModDependencyPatchOpKindView::Upgrade,
            Some("1.0.0"),
            Some("2.0.0"),
            Some('1'),
            Some('3'),
            ModDependencyRiskLevelView::BreakingRisk,
            "escalated to breaking",
        ),
        patch_op(
            "render.skin",
            ModDependencyPatchOpKindView::Add,
            None,
            Some("1.0.0"),
            None,
            Some('4'),
            ModDependencyRiskLevelView::Compatible,
            "added skinning mod",
        ),
    ];
    let snap_v2 = ModDependencyLockSnapshotInput {
        snapshot_seq: 2,
        patch_id: "patch-beta".to_owned(),
        baseline_lock_version: "1.0.0".to_owned(),
        baseline_lock_blake3_hex: hex64('a'),
        baseline_entries: vec![
            baseline_entry("core.math", "1.0.0", '1', true, &[]),
            baseline_entry("ui.hud", "0.5.0", '5', false, &[]),
        ],
        operations: ops_v2.clone(),
        upgrade_audit: make_audit(&ops_v2, 20, &["breaking change"]),
        tags: BTreeSet::from(["beta".to_owned()]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('d'),
        content_blake3_hex: hex64('e'),
        payload_digest_verified: true,
        content_digest_verified: true,
    };

    let input = ModDependencyLockPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![snap_v1.clone(), snap_v2.clone()])
        .with_compare_pair(1, 2);

    let mut panel = ModDependencyLockPanel::from_input(&input).expect("panel");
    let diff = panel
        .snapshot()
        .version_diff
        .as_ref()
        .expect("version diff present");
    assert!(!diff.is_empty());
    assert_eq!(diff.from_seq, 1);
    assert_eq!(diff.to_seq, 2);
    assert_eq!(diff.from_patch_id, "patch-alpha");
    assert_eq!(diff.to_patch_id, "patch-beta");
    assert!(diff.risk_changed);
    assert!(diff.verdict_changed);
    assert_eq!(diff.added_op_count, 1);
    assert_eq!(diff.modified_op_count, 1);
    assert_eq!(diff.escalated_risk_count, 1);
    assert!(diff.operation_diffs.iter().any(|row| {
        row.mod_id == "core.math"
            && row.kind == ModDependencyLockDiffKindView::Modified
            && row.risk_escalated
    }));
    assert!(
        diff.baseline_diffs.iter().any(|row| {
            row.mod_id == "ui.hud" && row.kind == ModDependencyLockDiffKindView::Added
        })
    );
    assert!(diff.risk_transitions.iter().any(|row| {
        row.subject == "core.math"
            && row.transition == ModDependencyLockRiskTransitionKind::Escalated
    }));

    // Standalone diff helper and compare_patch_ids must match identically
    let direct_diff = diff_mod_dependency_lock_snapshots(&snap_v1, &snap_v2);
    let by_patch_diff = panel
        .compare_patch_ids("patch-alpha", "patch-beta")
        .expect("compare patch ids");
    assert_eq!(direct_diff, *diff);
    assert_eq!(by_patch_diff, *diff);

    // Apply multidimensional filter
    let filter = ModDependencyLockFilter::new()
        .with_mod_id_filter("core.math")
        .with_only_breaking_or_blocked(true)
        .with_sort_order(ModDependencyLockSortOrder::RiskDesc)
        .with_op_sort_order(ModDependencyLockOpSortOrder::RiskDesc);
    let filtered = panel.apply_filter(filter);
    assert_eq!(filtered.snapshots.len(), 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(filtered.snapshots[0].operation_rows.len(), 1);
    assert_eq!(filtered.snapshots[0].operation_rows[0].mod_id, "core.math");

    let reset = panel.reset_filter();
    assert_eq!(reset.snapshots.len(), 2);
}

#[test]
fn integration_mod_dependency_lock_panel_determinism_roundtrip_and_tamper_rejection() {
    let mut s1 = sample_healthy_snapshot(1);
    let mut s2 = sample_healthy_snapshot(2);
    s2.patch_id = "patch-second".to_owned();

    let input_a = ModDependencyLockPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![s1.clone(), s2.clone()])
        .with_compare_pair(1, 2);

    // Reverse snapshot, baseline_entries, and operations orders
    s1.baseline_entries.reverse();
    s1.operations.reverse();
    s2.baseline_entries.reverse();
    s2.operations.reverse();
    let input_b = ModDependencyLockPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![s2, s1])
        .with_compare_pair(1, 2);

    let snap_a = ModDependencyLockPanel::project(&input_a).expect("project a");
    let snap_b = ModDependencyLockPanel::project(&input_b).expect("project b");
    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);

    // RON & JSON roundtrip + *_into buffer reuse
    let ron_a = snap_a.to_canonical_ron().expect("ron a");
    let mut ron_buf = String::from("dirty-prefix");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_a, ron_buf);
    assert!(!ron_a.contains('\r'));
    let parsed_ron = ModDependencyLockPanelSnapshot::from_ron_str(&ron_a).expect("from ron");
    assert_eq!(parsed_ron, snap_a);

    let json_a = snap_a.to_canonical_json().expect("json a");
    let mut json_buf = String::from("dirty-prefix");
    snap_a
        .to_canonical_json_into(&mut json_buf)
        .expect("json into");
    assert_eq!(json_a, json_buf);
    let parsed_json = ModDependencyLockPanelSnapshot::from_json_str(&json_a).expect("from json");
    assert_eq!(parsed_json, snap_a);

    // Tampered state_hash_blake3 must fail deserialization
    let tampered_json = json_a.replace(&snap_a.state_hash_blake3, &hex64('0'));
    assert!(ModDependencyLockPanelSnapshot::from_json_str(&tampered_json).is_err());

    // Wrong schema_version must fail deserialization
    let mut bad_schema = snap_a.clone();
    bad_schema.schema_version = MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION + 99;
    let bad_json = serde_json::to_string(&bad_schema).expect("serialize bad schema");
    assert!(ModDependencyLockPanelSnapshot::from_json_str(&bad_json).is_err());

    // Severity filter check
    let high_only = snap_a.filtered(
        &ModDependencyLockFilter::new().with_min_alert_severity(ModDependencyLockSeverity::Warning),
    );
    assert!(high_only.verify_state_hash());
}

#[cfg(feature = "debug-overlay")]
#[test]
fn integration_mod_dependency_lock_panel_binds_persist_store_readonly() {
    use std::path::PathBuf;
    use unbound_engine_persist::{
        ModDependencyLockEntry, ModDependencyLockPatchSnapshot, ModDependencyLockPatchStore,
        ModDependencyLockPatchStoreConfig, ModDependencyPatchOpKind, ModDependencyPatchOperation,
        ModDependencyRiskLevel, ModDependencyUpgradeAudit, ModDependencyUpgradeVerdict,
    };

    let unique_dir: PathBuf = std::env::temp_dir().join(format!(
        "unbound_mod_dep_lock_panel_it_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&unique_dir);
    let cfg = ModDependencyLockPatchStoreConfig {
        max_history: 8,
        max_quarantine_files: 4,
    };
    let store =
        ModDependencyLockPatchStore::with_config(&unique_dir, cfg).expect("open persist store");

    let snap1 = ModDependencyLockPatchSnapshot::new(
        1,
        "patch-persist-1",
        "1.0.0",
        hex64('a'),
        vec![ModDependencyLockEntry {
            mod_id: "core.math".to_owned(),
            version: "1.0.0".to_owned(),
            artifact_blake3_hex: hex64('b'),
            pinned: false,
            required_by: BTreeSet::new(),
        }],
        vec![ModDependencyPatchOperation {
            mod_id: "core.math".to_owned(),
            op_kind: ModDependencyPatchOpKind::Upgrade,
            from_version: Some("1.0.0".to_owned()),
            to_version: Some("1.0.1".to_owned()),
            from_artifact_blake3_hex: Some(hex64('b')),
            to_artifact_blake3_hex: Some(hex64('c')),
            risk_level: ModDependencyRiskLevel::Compatible,
            rationale: "bugfix".to_owned(),
        }],
        ModDependencyUpgradeAudit {
            auditor_id: "ci-audit".to_owned(),
            audit_epoch: 100,
            overall_risk: ModDependencyRiskLevel::Compatible,
            verdict: ModDependencyUpgradeVerdict::Approve,
            compatible_count: 1,
            minor_upgrade_count: 0,
            breaking_risk_count: 0,
            blocked_count: 0,
            findings: vec!["clean".to_owned()],
        },
    )
    .expect("build snap1");
    store.save_snapshot(&snap1).expect("save snap1");

    let snap2 = ModDependencyLockPatchSnapshot::new(
        2,
        "patch-persist-2",
        "1.0.1",
        hex64('d'),
        vec![ModDependencyLockEntry {
            mod_id: "core.math".to_owned(),
            version: "1.0.1".to_owned(),
            artifact_blake3_hex: hex64('c'),
            pinned: true,
            required_by: BTreeSet::from(["gameplay.ai".to_owned()]),
        }],
        vec![ModDependencyPatchOperation {
            mod_id: "core.math".to_owned(),
            op_kind: ModDependencyPatchOpKind::Upgrade,
            from_version: Some("1.0.1".to_owned()),
            to_version: Some("2.0.0".to_owned()),
            from_artifact_blake3_hex: Some(hex64('c')),
            to_artifact_blake3_hex: Some(hex64('e')),
            risk_level: ModDependencyRiskLevel::BreakingRisk,
            rationale: "major upgrade".to_owned(),
        }],
        ModDependencyUpgradeAudit {
            auditor_id: "ci-audit".to_owned(),
            audit_epoch: 200,
            overall_risk: ModDependencyRiskLevel::BreakingRisk,
            verdict: ModDependencyUpgradeVerdict::RequireManualReview,
            compatible_count: 0,
            minor_upgrade_count: 0,
            breaking_risk_count: 1,
            blocked_count: 0,
            findings: vec!["breaking change on pinned mod".to_owned()],
        },
    )
    .expect("build snap2");
    store.save_snapshot(&snap2).expect("save snap2");

    let panel = ModDependencyLockPanel::from_persist_store_readonly(&store)
        .expect("bind persist store readonly");
    let view = panel.snapshot();
    assert!(view.verify_state_hash());
    assert_eq!(view.active_seq, Some(2));
    assert_eq!(view.summary.total_snapshot_count, 2);
    assert_eq!(view.summary.verified_snapshot_count, 2);
    assert_eq!(view.summary.tampered_snapshot_count, 0);
    assert_eq!(view.summary.max_history_limit, Some(8));
    assert!(view.version_diff.is_some());
    assert!(
        view.alerts
            .iter()
            .any(|a| a.kind == ModDependencyLockAlertKind::PinnedModModified)
    );

    let _ = std::fs::remove_dir_all(&unique_dir);
}
