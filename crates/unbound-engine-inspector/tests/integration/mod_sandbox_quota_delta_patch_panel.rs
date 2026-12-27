//! Spec #293 Inspector 轨道集成测试：Mod 沙箱资源配额增量补丁审计无头检视面板。

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::mod_sandbox_quota::ModSandboxQuotaPolicy;
use unbound_engine_assets::mod_sandbox_quota_delta_patch::{
    diagnose_mod_sandbox_quota_delta, plan_mod_sandbox_quota_delta,
};
use unbound_engine_inspector::{
    MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE,
    MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_MEMORY_BYTES, ModSandboxQuotaAuditFindingInput,
    ModSandboxQuotaDeltaApprovalStatusView, ModSandboxQuotaDeltaAuditStatusView,
    ModSandboxQuotaDeltaEntrySortOrder, ModSandboxQuotaDeltaOpKindView,
    ModSandboxQuotaDeltaPatchAlertKind, ModSandboxQuotaDeltaPatchDiffKindView,
    ModSandboxQuotaDeltaPatchFilter, ModSandboxQuotaDeltaPatchHealthStatus,
    ModSandboxQuotaDeltaPatchPanel, ModSandboxQuotaDeltaPatchPanelInput,
    ModSandboxQuotaDeltaPatchPanelSnapshot, ModSandboxQuotaDeltaPatchQuarantineInput,
    ModSandboxQuotaDeltaPatchRecoveryInput, ModSandboxQuotaDeltaPatchRecoverySourceView,
    ModSandboxQuotaDeltaPatchSeverity, ModSandboxQuotaDeltaPatchSnapshotInput,
    ModSandboxQuotaDeltaPatchSortOrder, ModSandboxQuotaEntryDeltaInput, ModSandboxQuotaEntryInput,
    ModSandboxQuotaLimitsInput, ModSandboxQuotaLockPolicyView, ModSandboxQuotaPreflightAuditInput,
    ModSandboxQuotaRiskTransitionKind, ModSandboxQuotaTierView,
    classify_sandbox_quota_alert_severity, classify_sandbox_quota_approval_severity,
    classify_sandbox_quota_audit_severity, classify_sandbox_quota_recovery_severity,
    diff_mod_sandbox_quota_delta_patch_snapshots,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn entry(
    mod_id: &str,
    tier: ModSandboxQuotaTierView,
    limits: ModSandboxQuotaLimitsInput,
    lock_policy: ModSandboxQuotaLockPolicyView,
    domains: &[&str],
    denied_exts: &[&str],
) -> ModSandboxQuotaEntryInput {
    ModSandboxQuotaEntryInput {
        mod_id: mod_id.to_owned(),
        tier,
        limits,
        lock_policy,
        allowed_mount_domains: domains.iter().map(|s| (*s).to_owned()).collect(),
        denied_extensions: denied_exts.iter().map(|s| (*s).to_owned()).collect(),
        notes: String::new(),
    }
}

fn build_multi_version_input() -> ModSandboxQuotaDeltaPatchPanelInput {
    let strict = ModSandboxQuotaLimitsInput::strict_preset();
    let standard = ModSandboxQuotaLimitsInput::standard_preset();

    let mut tightened = standard;
    tightened.max_memory_bytes = 128 * 1024 * 1024;
    tightened.max_cpu_budget_us = 40_000;

    let snap_v1 = ModSandboxQuotaDeltaPatchSnapshotInput {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 1,
        logical_patch_version: 10,
        patch_id: String::from("quota-prod-v1"),
        base_profile_id: String::from("prod_strict"),
        target_profile_id: String::from("prod_strict"),
        base_catalog_blake3_hex: hex64('1'),
        target_catalog_blake3_hex: hex64('2'),
        expected_base_catalog_blake3_hex: Some(hex64('1')),
        quota_deltas: vec![
            ModSandboxQuotaEntryDeltaInput {
                mod_id: String::from("mod.hud"),
                op: ModSandboxQuotaDeltaOpKindView::Add,
                base_entry: None,
                target_entry: Some(entry(
                    "mod.hud",
                    ModSandboxQuotaTierView::Strict,
                    strict,
                    ModSandboxQuotaLockPolicyView::Unlocked,
                    &["mod"],
                    &["exe", "dll"],
                )),
            },
            ModSandboxQuotaEntryDeltaInput {
                mod_id: String::from("mod.audio"),
                op: ModSandboxQuotaDeltaOpKindView::Modify,
                base_entry: Some(entry(
                    "mod.audio",
                    ModSandboxQuotaTierView::Standard,
                    standard,
                    ModSandboxQuotaLockPolicyView::Unlocked,
                    &["mod"],
                    &["exe", "dll"],
                )),
                target_entry: Some(entry(
                    "mod.audio",
                    ModSandboxQuotaTierView::Standard,
                    tightened,
                    ModSandboxQuotaLockPolicyView::Unlocked,
                    &["mod"],
                    &["exe", "dll"],
                )),
            },
        ],
        preflight_audit: ModSandboxQuotaPreflightAuditInput::default(),
        tags: BTreeSet::from([String::from("milestone")]),
        metadata: BTreeMap::from([(String::from("branch"), String::from("main"))]),
        payload_blake3_hex: hex64('a'),
        content_blake3_hex: hex64('b'),
        expected_payload_blake3_hex: Some(hex64('a')),
        expected_content_blake3_hex: Some(hex64('b')),
    };

    let mut ceiling_exceeded = standard;
    ceiling_exceeded.max_memory_bytes = MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_MEMORY_BYTES + 4096;
    ceiling_exceeded.require_content_digest = false;

    let snap_v2 = ModSandboxQuotaDeltaPatchSnapshotInput {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 2,
        logical_patch_version: 11,
        patch_id: String::from("quota-prod-v2-risky"),
        base_profile_id: String::from("prod_strict"),
        target_profile_id: String::from("prod_strict"),
        base_catalog_blake3_hex: hex64('9'),
        target_catalog_blake3_hex: hex64('3'),
        expected_base_catalog_blake3_hex: None,
        quota_deltas: vec![
            ModSandboxQuotaEntryDeltaInput {
                mod_id: String::from("core.kernel_guard"),
                op: ModSandboxQuotaDeltaOpKindView::Modify,
                base_entry: Some(entry(
                    "core.kernel_guard",
                    ModSandboxQuotaTierView::Strict,
                    strict,
                    ModSandboxQuotaLockPolicyView::Immutable,
                    &["mod"],
                    &["exe", "dll", "sh"],
                )),
                target_entry: Some(entry(
                    "core.kernel_guard",
                    ModSandboxQuotaTierView::Elevated,
                    ceiling_exceeded,
                    ModSandboxQuotaLockPolicyView::Unlocked,
                    &["mod", "host_ext"],
                    &["exe"],
                )),
            },
            ModSandboxQuotaEntryDeltaInput {
                mod_id: String::from("mod.legacy_plugin"),
                op: ModSandboxQuotaDeltaOpKindView::Remove,
                base_entry: Some(entry(
                    "mod.legacy_plugin",
                    ModSandboxQuotaTierView::Strict,
                    strict,
                    ModSandboxQuotaLockPolicyView::LockCeiling,
                    &["mod"],
                    &["exe"],
                )),
                target_entry: None,
            },
        ],
        preflight_audit: ModSandboxQuotaPreflightAuditInput {
            status: ModSandboxQuotaDeltaAuditStatusView::Blocked,
            approval_status: ModSandboxQuotaDeltaApprovalStatusView::PendingReview,
            approved_escalation_mods: BTreeSet::new(),
            approved_locked_mods: BTreeSet::new(),
            findings: vec![ModSandboxQuotaAuditFindingInput {
                code: String::from("hard_ceiling_exceeded"),
                severity: ModSandboxQuotaDeltaAuditStatusView::Blocked,
                target_mod_id: String::from("core.kernel_guard"),
                detail: String::from("max_memory_bytes exceeds 4 GiB hard ceiling"),
            }],
        },
        tags: BTreeSet::from([String::from("hotfix")]),
        metadata: BTreeMap::from([(String::from("branch"), String::from("hotfix"))]),
        payload_blake3_hex: hex64('c'),
        content_blake3_hex: hex64('d'),
        expected_payload_blake3_hex: Some(hex64('c')),
        expected_content_blake3_hex: Some(hex64('e')),
    };

    let snap_v3 = ModSandboxQuotaDeltaPatchSnapshotInput {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 3,
        logical_patch_version: 12,
        patch_id: String::from("quota-staging-v3"),
        base_profile_id: String::from("staging_std"),
        target_profile_id: String::from("staging_std"),
        base_catalog_blake3_hex: hex64('4'),
        target_catalog_blake3_hex: hex64('5'),
        expected_base_catalog_blake3_hex: Some(hex64('4')),
        quota_deltas: vec![ModSandboxQuotaEntryDeltaInput {
            mod_id: String::from("mod.hud"),
            op: ModSandboxQuotaDeltaOpKindView::Add,
            base_entry: None,
            target_entry: Some(entry(
                "mod.hud",
                ModSandboxQuotaTierView::Standard,
                standard,
                ModSandboxQuotaLockPolicyView::Unlocked,
                &["mod"],
                &["exe", "dll"],
            )),
        }],
        preflight_audit: ModSandboxQuotaPreflightAuditInput::default(),
        tags: BTreeSet::from([String::from("staging")]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('6'),
        content_blake3_hex: hex64('7'),
        expected_payload_blake3_hex: Some(hex64('6')),
        expected_content_blake3_hex: Some(hex64('7')),
    };

    ModSandboxQuotaDeltaPatchPanelInput {
        active_snapshot_seq: Some(3),
        snapshots: vec![snap_v1, snap_v2, snap_v3],
        protected_mods: BTreeSet::from([String::from("core.kernel_guard")]),
        recovery: Some(ModSandboxQuotaDeltaPatchRecoveryInput {
            source: ModSandboxQuotaDeltaPatchRecoverySourceView::BackupRestored,
            recovered_seq: Some(3),
            recovered_patch_id: Some(String::from("quota-staging-v3")),
            cleaned_temp_files: vec![String::from("store/active.tmp")],
            quarantined_files: vec![ModSandboxQuotaDeltaPatchQuarantineInput {
                original_path: String::from("store\\active.mod_sandbox_quota_patch.ron"),
                quarantine_path: String::from("store\\quarantine\\active.quarantine"),
                reason: String::from("half-write truncated payload"),
            }],
            pruned_quarantine_files: Vec::new(),
        }),
        max_history_retention: Some(16),
        max_quarantine_retention: Some(32),
        compare_before_seq: Some(1),
        compare_after_seq: Some(2),
    }
}

#[test]
fn end_to_end_health_bps_alerts_filtering_sorting_and_diff_transitions() {
    let input = build_multi_version_input();
    let mut panel = ModSandboxQuotaDeltaPatchPanel::from_input(&input);
    let snap = panel.snapshot();

    assert_eq!(
        snap.schema_version,
        MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        snap.summary.health,
        ModSandboxQuotaDeltaPatchHealthStatus::Blocking
    );
    assert_eq!(snap.summary.total_snapshot_count, 3);
    assert_eq!(snap.summary.visible_snapshot_count, 3);
    assert_eq!(snap.summary.active_snapshot_seq, Some(3));
    assert_eq!(
        snap.summary.active_patch_id.as_deref(),
        Some("quota-staging-v3")
    );
    assert_eq!(snap.summary.distinct_profile_count, 2);
    assert_eq!(snap.summary.distinct_mod_count, 4);
    assert_eq!(snap.summary.total_delta_entry_count, 5);
    assert_eq!(snap.summary.tampered_or_drifted_snapshot_count, 1);
    assert_eq!(snap.summary.blocking_snapshot_count, 1);
    assert_eq!(snap.summary.quarantined_file_count, 1);
    assert!(snap.summary.high_risk_exposure_bps > 0);
    assert!(snap.summary.ceiling_compliance_bps < MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE);
    assert_eq!(
        snap.quarantined_files[0].original_path,
        "store/active.mod_sandbox_quota_patch.ron"
    );

    let alert_kinds: BTreeSet<ModSandboxQuotaDeltaPatchAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::BaselineDigestDrift));
    assert!(alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::ContentDigestTampered));
    assert!(alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::HardCeilingExceeded));
    assert!(
        alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::UnapprovedPrivilegeEscalation)
    );
    assert!(
        alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::LockedQuotaUnauthorizedMutation)
    );
    assert!(alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::DigestRequirementRelaxed));
    assert!(alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::DenylistRemoved));
    assert!(alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::SafeRecoverFallback));
    assert!(alert_kinds.contains(&ModSandboxQuotaDeltaPatchAlertKind::QuarantinedCorruptArtifact));

    let diff_1_2 = snap.version_diff.as_ref().expect("auto version diff 1->2");
    assert_eq!(
        diff_1_2.risk_transition.transition,
        ModSandboxQuotaRiskTransitionKind::NewBlocking
    );
    assert!(diff_1_2.has_risk_regression());
    assert!(diff_1_2.verify_digest());
    assert!(diff_1_2.entry_diffs.iter().any(|d| {
        d.mod_id == "core.kernel_guard"
            && d.diff_kind == ModSandboxQuotaDeltaPatchDiffKindView::Added
    }));

    let diff_2_3 = panel
        .compare_sequences(2, 3)
        .expect("explicit compare 2->3");
    assert_eq!(
        diff_2_3.risk_transition.transition,
        ModSandboxQuotaRiskTransitionKind::BlockingCleared
    );
    assert!(!diff_2_3.has_risk_regression());
    assert!(diff_2_3.profile_changed);

    let diff_1_3 =
        diff_mod_sandbox_quota_delta_patch_snapshots(&snap.snapshots[0], &snap.snapshots[2]);
    assert_eq!(
        diff_1_3.risk_transition.transition,
        ModSandboxQuotaRiskTransitionKind::Unchanged
    );

    panel.set_filter(ModSandboxQuotaDeltaPatchFilter {
        profile_query: Some(String::from("prod_strict")),
        blocking_only: true,
        snapshot_sort: ModSandboxQuotaDeltaPatchSortOrder::SeverityDesc,
        entry_sort: ModSandboxQuotaDeltaEntrySortOrder::LockPolicyDesc,
        ..ModSandboxQuotaDeltaPatchFilter::new()
    });
    let filtered = panel.snapshot();
    assert_eq!(filtered.summary.visible_snapshot_count, 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(filtered.snapshots[0].entries[0].mod_id, "core.kernel_guard");
    assert!(filtered.verify_state_hash());

    panel.reset_filter();
    assert!(panel.filter().is_unfiltered());
    assert_eq!(panel.snapshot().summary.visible_snapshot_count, 3);

    assert_eq!(
        classify_sandbox_quota_audit_severity(ModSandboxQuotaDeltaAuditStatusView::Blocked),
        ModSandboxQuotaDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_sandbox_quota_approval_severity(ModSandboxQuotaDeltaApprovalStatusView::Approved),
        ModSandboxQuotaDeltaPatchSeverity::Info
    );
    assert_eq!(
        classify_sandbox_quota_recovery_severity(
            ModSandboxQuotaDeltaPatchRecoverySourceView::DegradedToEmpty
        ),
        ModSandboxQuotaDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_sandbox_quota_alert_severity(
            ModSandboxQuotaDeltaPatchAlertKind::PayloadDigestTampered
        ),
        ModSandboxQuotaDeltaPatchSeverity::Blocking
    );
}

#[test]
fn permutation_invariance_buffer_reuse_and_tamper_rejection() {
    let input_a = build_multi_version_input();
    let mut input_b = input_a.clone();
    input_b.snapshots.reverse();
    for snap in &mut input_b.snapshots {
        snap.quota_deltas.reverse();
    }

    let snap_a = ModSandboxQuotaDeltaPatchPanel::from_input(&input_a).snapshot();
    let snap_b = ModSandboxQuotaDeltaPatchPanel::from_input(&input_b).snapshot();
    assert_eq!(snap_a.state_hash_blake3_hex, snap_b.state_hash_blake3_hex);
    assert_eq!(snap_a, snap_b);

    let mut ron_buf = String::from("stale");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(
        ModSandboxQuotaDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron roundtrip"),
        snap_a
    );
    let tampered_ron = ron_buf.replace("quota-staging-v3", "quota-staging-tampered");
    assert!(ModSandboxQuotaDeltaPatchPanelSnapshot::from_ron_str(&tampered_ron).is_err());

    let mut json_buf = String::from("stale");
    snap_a
        .to_canonical_json_into(&mut json_buf)
        .expect("compact json into");
    assert_eq!(
        ModSandboxQuotaDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("json roundtrip"),
        snap_a
    );
    let tampered_json = json_buf.replace("quota-staging-v3", "quota-staging-tampered");
    assert!(ModSandboxQuotaDeltaPatchPanelSnapshot::from_json_str(&tampered_json).is_err());

    let mut diag_buf = String::from("stale");
    snap_a.one_click_diagnostic_summary_into(&mut diag_buf);
    assert!(diag_buf.contains("ModSandboxQuotaDeltaPatchPanel"));
    assert!(diag_buf.contains(&snap_a.state_hash_blake3_hex));
}

#[test]
fn assets_delta_patch_end_to_end_projection_and_relaxation_detection() {
    let base = ModSandboxQuotaPolicy::strict();
    let mut target = base.clone();
    target.max_total_bytes = 512 * 1024 * 1024;
    target.require_content_digest = false;
    target.denied_extensions.remove("sh");

    let patch =
        plan_mod_sandbox_quota_delta(&base, &target, "strict_default", 1).expect("plan patch");
    let diag = diagnose_mod_sandbox_quota_delta(&base, &patch);
    let panel = ModSandboxQuotaDeltaPatchPanel::from_assets_patch(
        1,
        "assets-quota-relax-v1",
        &patch,
        Some(&diag),
        ModSandboxQuotaDeltaApprovalStatusView::PendingReview,
    );
    let projected = panel.snapshot();
    assert_eq!(
        projected.summary.health,
        ModSandboxQuotaDeltaPatchHealthStatus::Blocking
    );
    assert!(
        projected.alerts.iter().any(|a| {
            a.kind == ModSandboxQuotaDeltaPatchAlertKind::UnapprovedPrivilegeEscalation
        })
    );
    assert!(
        projected
            .alerts
            .iter()
            .any(|a| { a.kind == ModSandboxQuotaDeltaPatchAlertKind::DigestRequirementRelaxed })
    );
    assert!(
        projected
            .alerts
            .iter()
            .any(|a| { a.kind == ModSandboxQuotaDeltaPatchAlertKind::DenylistRemoved })
    );
    assert!(projected.verify_state_hash());
}
