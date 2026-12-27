//! Spec #293 Inspector 轨道集成测试：Mod 隔离区增量补丁检查面板。

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::mod_manifest::ModId;
use unbound_engine_assets::mod_quarantine_delta_patch::{
    ModBlocklistEnforcement, ModBlocklistEntry, ModBlocklistScope,
    ModQuarantineDeltaPreflightOptions, ModQuarantineEntry, ModQuarantineReasonKind,
    ModQuarantineSeverity, ModQuarantineSnapshot, ModQuarantineStatus,
    apply_mod_quarantine_delta_cloned_with_options, diagnose_mod_quarantine_delta_with_options,
    plan_mod_quarantine_delta, plan_mod_quarantine_delta_with_rollback,
};
use unbound_engine_inspector::{
    MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE, MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    ModBlocklistEnforcementView, ModBlocklistEntryDeltaInput, ModBlocklistEntryInput,
    ModBlocklistScopeView, ModQuarantineAuditFindingInput, ModQuarantineDeltaApprovalStatusView,
    ModQuarantineDeltaAuditStatusView, ModQuarantineDeltaEntrySortOrder,
    ModQuarantineDeltaOpKindView, ModQuarantineDeltaPatchAlertKind,
    ModQuarantineDeltaPatchDiffKindView, ModQuarantineDeltaPatchFilter,
    ModQuarantineDeltaPatchHealthStatus, ModQuarantineDeltaPatchPanel,
    ModQuarantineDeltaPatchPanelInput, ModQuarantineDeltaPatchPanelSnapshot,
    ModQuarantineDeltaPatchQuarantineInput, ModQuarantineDeltaPatchRecoveryInput,
    ModQuarantineDeltaPatchRecoverySourceView, ModQuarantineDeltaPatchSeverity,
    ModQuarantineDeltaPatchSnapshotInput, ModQuarantineDeltaPatchSortOrder,
    ModQuarantineDeltaRiskTransitionKind, ModQuarantineDeltaRollbackReadiness,
    ModQuarantineDeltaValidationReport, ModQuarantineEntryDeltaInput, ModQuarantineEntryInput,
    ModQuarantinePreflightAuditInput, ModQuarantineProtectedRuleDeltaInput,
    ModQuarantineProtectedRuleOpKindView, ModQuarantineReasonKindView, ModQuarantineSeverityView,
    ModQuarantineStatusView, classify_mod_quarantine_delta_alert_severity,
    classify_mod_quarantine_delta_approval_severity, classify_mod_quarantine_delta_audit_severity,
    classify_mod_quarantine_delta_recovery_severity,
    classify_mod_quarantine_delta_rollback_severity, diff_mod_quarantine_delta_patch_snapshots,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn q_entry(
    entry_id: &str,
    mod_id: &str,
    status: ModQuarantineStatusView,
    severity: ModQuarantineSeverityView,
    reason_kind: ModQuarantineReasonKindView,
    locked: bool,
) -> ModQuarantineEntryInput {
    ModQuarantineEntryInput {
        entry_id: entry_id.to_owned(),
        mod_id: mod_id.to_owned(),
        affected_versions: BTreeSet::from([String::from("1.2.0")]),
        status,
        severity,
        reason_kind,
        reason_detail: format!("audit detail for {entry_id}"),
        reported_by: String::from("sec-guard"),
        locked,
        tags: BTreeSet::from([String::from("quarantine")]),
        metadata: BTreeMap::new(),
    }
}

fn bl_entry(
    rule_id: &str,
    scope: ModBlocklistScopeView,
    target_value: &str,
    enforcement: ModBlocklistEnforcementView,
    permanent: bool,
) -> ModBlocklistEntryInput {
    ModBlocklistEntryInput {
        rule_id: rule_id.to_owned(),
        scope,
        target_value: target_value.to_owned(),
        enforcement,
        reason: format!("blocklist rule {rule_id}"),
        issued_by: String::from("sec-admin"),
        permanent,
        tags: BTreeSet::from([String::from("policy")]),
        metadata: BTreeMap::new(),
    }
}

fn build_multi_version_input() -> ModQuarantineDeltaPatchPanelInput {
    let snap_v1 = ModQuarantineDeltaPatchSnapshotInput {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 1,
        workspace_id: String::from("prod-global"),
        patch_id: String::from("qpatch-prod-v1"),
        base_revision: 10,
        target_revision: 11,
        base_policy_epoch: 3,
        target_policy_epoch: 3,
        base_snapshot_blake3_hex: hex64('1'),
        target_snapshot_blake3_hex: hex64('2'),
        expected_base_snapshot_blake3_hex: Some(hex64('1')),
        previous_snapshot_blake3_hex: None,
        author: String::from("sec-ops"),
        reason: String::from("quarantine rogue telemetry plugin"),
        quarantine_deltas: vec![
            ModQuarantineEntryDeltaInput {
                entry_id: String::from("q-001"),
                op: ModQuarantineDeltaOpKindView::Add,
                before: None,
                after: Some(q_entry(
                    "q-001",
                    "mod.rogue_telemetry",
                    ModQuarantineStatusView::Active,
                    ModQuarantineSeverityView::High,
                    ModQuarantineReasonKindView::CapabilityAbuse,
                    false,
                )),
            },
            ModQuarantineEntryDeltaInput {
                entry_id: String::from("q-002"),
                op: ModQuarantineDeltaOpKindView::Add,
                before: None,
                after: Some(q_entry(
                    "q-002",
                    "mod.crashy_hud",
                    ModQuarantineStatusView::UnderReview,
                    ModQuarantineSeverityView::Medium,
                    ModQuarantineReasonKindView::CrashLoop,
                    false,
                )),
            },
        ],
        blocklist_deltas: vec![ModBlocklistEntryDeltaInput {
            rule_id: String::from("bl-001"),
            op: ModQuarantineDeltaOpKindView::Add,
            before: None,
            after: Some(bl_entry(
                "bl-001",
                ModBlocklistScopeView::ModId,
                "mod.malware_loader",
                ModBlocklistEnforcementView::HardRevoke,
                true,
            )),
        }],
        protected_rule_deltas: vec![ModQuarantineProtectedRuleDeltaInput {
            rule_id: String::from("bl-001"),
            op: ModQuarantineProtectedRuleOpKindView::Add,
        }],
        preflight_audit: ModQuarantinePreflightAuditInput::default(),
        approval_notes: BTreeMap::from([(String::from("ticket"), String::from("SEC-101"))]),
        tags: BTreeSet::from([String::from("routine")]),
        metadata: BTreeMap::from([(String::from("env"), String::from("prod"))]),
        payload_blake3_hex: hex64('a'),
        content_blake3_hex: hex64('b'),
        expected_payload_blake3_hex: Some(hex64('a')),
        expected_content_blake3_hex: Some(hex64('b')),
    };

    // v2: 触发多项安全基线门禁告警（基线漂移、摘要篡改、纪元回退、未授权解除锁定隔离、非法状态回退、核心 Mod 误隔离、永久规则放宽、受保护规则移除）
    let snap_v2 = ModQuarantineDeltaPatchSnapshotInput {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 2,
        workspace_id: String::from("prod-global"),
        patch_id: String::from("qpatch-prod-v2-unsafe"),
        base_revision: 11,
        target_revision: 10,
        base_policy_epoch: 3,
        target_policy_epoch: 2,
        base_snapshot_blake3_hex: hex64('9'),
        target_snapshot_blake3_hex: hex64('3'),
        expected_base_snapshot_blake3_hex: None,
        previous_snapshot_blake3_hex: Some(hex64('b')),
        author: String::from("unverified-actor"),
        reason: String::from("unsafe emergency override"),
        quarantine_deltas: vec![
            ModQuarantineEntryDeltaInput {
                entry_id: String::from("q-locked-1"),
                op: ModQuarantineDeltaOpKindView::Update,
                before: Some(q_entry(
                    "q-locked-1",
                    "mod.exploit_kit",
                    ModQuarantineStatusView::EscalatedToBlocklist,
                    ModQuarantineSeverityView::Critical,
                    ModQuarantineReasonKindView::IntegrityMismatch,
                    true,
                )),
                after: Some(q_entry(
                    "q-locked-1",
                    "mod.exploit_kit",
                    ModQuarantineStatusView::Released,
                    ModQuarantineSeverityView::Low,
                    ModQuarantineReasonKindView::ManualHold,
                    false,
                )),
            },
            ModQuarantineEntryDeltaInput {
                entry_id: String::from("q-core-err"),
                op: ModQuarantineDeltaOpKindView::Add,
                before: None,
                after: Some(q_entry(
                    "q-core-err",
                    "core.engine_runtime",
                    ModQuarantineStatusView::Active,
                    ModQuarantineSeverityView::Critical,
                    ModQuarantineReasonKindView::DependencyConflict,
                    false,
                )),
            },
        ],
        blocklist_deltas: vec![ModBlocklistEntryDeltaInput {
            rule_id: String::from("bl-001"),
            op: ModQuarantineDeltaOpKindView::Update,
            before: Some(bl_entry(
                "bl-001",
                ModBlocklistScopeView::ModId,
                "mod.malware_loader",
                ModBlocklistEnforcementView::HardRevoke,
                true,
            )),
            after: Some(bl_entry(
                "bl-001",
                ModBlocklistScopeView::ModId,
                "mod.malware_loader",
                ModBlocklistEnforcementView::WarnOnly,
                false,
            )),
        }],
        protected_rule_deltas: vec![ModQuarantineProtectedRuleDeltaInput {
            rule_id: String::from("bl-001"),
            op: ModQuarantineProtectedRuleOpKindView::Remove,
        }],
        preflight_audit: ModQuarantinePreflightAuditInput {
            status: ModQuarantineDeltaAuditStatusView::Blocked,
            approval_status: ModQuarantineDeltaApprovalStatusView::PendingReview,
            approved_locked_entry_ids: BTreeSet::new(),
            approved_permanent_rule_ids: BTreeSet::new(),
            approved_protected_rule_ids: BTreeSet::new(),
            approved_core_mod_ids: BTreeSet::new(),
            rollback_readiness: ModQuarantineDeltaRollbackReadiness::Unavailable,
            rollback_digest_blake3_hex: None,
            findings: vec![ModQuarantineAuditFindingInput {
                code: String::from("LockedQuarantineMutationDenied"),
                severity: ModQuarantineDeltaAuditStatusView::Blocked,
                target_key: String::from("q-locked-1"),
                detail: String::from("locked quarantine entry release denied"),
            }],
        },
        approval_notes: BTreeMap::new(),
        tags: BTreeSet::from([String::from("hotfix")]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('c'),
        content_blake3_hex: hex64('d'),
        expected_payload_blake3_hex: Some(hex64('e')),
        expected_content_blake3_hex: Some(hex64('f')),
    };

    let snap_v3 = ModQuarantineDeltaPatchSnapshotInput {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 3,
        workspace_id: String::from("staging-eu"),
        patch_id: String::from("qpatch-staging-v3"),
        base_revision: 1,
        target_revision: 2,
        base_policy_epoch: 1,
        target_policy_epoch: 1,
        base_snapshot_blake3_hex: hex64('4'),
        target_snapshot_blake3_hex: hex64('5'),
        expected_base_snapshot_blake3_hex: Some(hex64('4')),
        previous_snapshot_blake3_hex: None,
        author: String::from("sec-ops"),
        reason: String::from("clean staging patch"),
        quarantine_deltas: vec![ModQuarantineEntryDeltaInput {
            entry_id: String::from("q-003"),
            op: ModQuarantineDeltaOpKindView::Add,
            before: None,
            after: Some(q_entry(
                "q-003",
                "mod.beta_ui",
                ModQuarantineStatusView::UnderReview,
                ModQuarantineSeverityView::Low,
                ModQuarantineReasonKindView::ManualHold,
                false,
            )),
        }],
        blocklist_deltas: Vec::new(),
        protected_rule_deltas: Vec::new(),
        preflight_audit: ModQuarantinePreflightAuditInput::default(),
        approval_notes: BTreeMap::new(),
        tags: BTreeSet::from([String::from("staging")]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('6'),
        content_blake3_hex: hex64('7'),
        expected_payload_blake3_hex: Some(hex64('6')),
        expected_content_blake3_hex: Some(hex64('7')),
    };

    ModQuarantineDeltaPatchPanelInput {
        active_snapshot_seq: Some(3),
        snapshots: vec![snap_v1, snap_v2, snap_v3],
        protected_core_mods: BTreeSet::from([String::from("core.engine_runtime")]),
        protected_rule_ids: BTreeSet::from([String::from("bl-001")]),
        recovery: Some(ModQuarantineDeltaPatchRecoveryInput {
            source: ModQuarantineDeltaPatchRecoverySourceView::BackupRestored,
            recovered_seq: Some(3),
            recovered_patch_id: Some(String::from("qpatch-staging-v3")),
            cleaned_temp_files: vec![String::from("store/active.tmp")],
            cleaned_backups: vec![String::from("store/active.bak")],
            quarantined_files: vec![ModQuarantineDeltaPatchQuarantineInput {
                original_path: String::from("store\\active.mod_quarantine_patch.ron"),
                quarantine_path: String::from("store\\quarantine\\active.corrupt"),
                reason: String::from("truncated ron payload"),
            }],
            pruned_quarantine_files: Vec::new(),
        }),
        max_history_retention: Some(32),
        max_quarantine_retention: Some(32),
        compare_before_seq: Some(1),
        compare_after_seq: Some(2),
    }
}

#[test]
fn end_to_end_security_gates_filtering_sorting_and_diff_transitions() {
    let input = build_multi_version_input();
    let mut panel = ModQuarantineDeltaPatchPanel::from_input(&input);
    let snap = panel.snapshot();

    assert_eq!(
        snap.schema_version,
        MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        snap.summary.health,
        ModQuarantineDeltaPatchHealthStatus::Blocking
    );
    assert_eq!(snap.summary.total_snapshot_count, 3);
    assert_eq!(snap.summary.visible_snapshot_count, 3);
    assert_eq!(snap.summary.active_snapshot_seq, Some(3));
    assert_eq!(
        snap.summary.active_patch_id.as_deref(),
        Some("qpatch-staging-v3")
    );
    assert_eq!(snap.summary.distinct_workspace_count, 2);
    assert_eq!(snap.summary.tampered_or_drifted_snapshot_count, 1);
    assert_eq!(snap.summary.blocking_snapshot_count, 1);
    assert_eq!(snap.summary.quarantined_file_count, 1);
    assert!(snap.summary.security_gate_compliance_bps < MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE);
    assert!(snap.summary.high_risk_exposure_bps > 0);
    assert_eq!(
        snap.quarantined_files[0].original_path,
        "store/active.mod_quarantine_patch.ron"
    );

    let alert_kinds: BTreeSet<ModQuarantineDeltaPatchAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::BaselineDigestDrift));
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::PayloadDigestTampered));
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::ContentDigestTampered));
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::RevisionRegression));
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::PolicyEpochRegression));
    assert!(
        alert_kinds
            .contains(&ModQuarantineDeltaPatchAlertKind::UnauthorizedLockedQuarantineRelease)
    );
    assert!(
        alert_kinds
            .contains(&ModQuarantineDeltaPatchAlertKind::UnauthorizedPermanentBlocklistRelaxation)
    );
    assert!(
        alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::UnauthorizedProtectedRuleMutation)
    );
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::CoreModAccidentalQuarantine));
    assert!(
        alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::IllegalQuarantineStatusRegression)
    );
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::SafeRecoverFallback));
    assert!(alert_kinds.contains(&ModQuarantineDeltaPatchAlertKind::QuarantinedCorruptArtifact));

    let diff_1_2 = snap.version_diff.as_ref().expect("auto version diff 1->2");
    assert_eq!(
        diff_1_2.risk_transition.transition,
        ModQuarantineDeltaRiskTransitionKind::NewBlocking
    );
    assert!(diff_1_2.has_risk_regression());
    assert!(diff_1_2.verify_digest());
    assert!(diff_1_2.quarantine_entry_diffs.iter().any(|d| {
        d.entry_id == "q-core-err" && d.diff_kind == ModQuarantineDeltaPatchDiffKindView::Added
    }));
    assert!(diff_1_2.blocklist_entry_diffs.iter().any(|d| {
        d.rule_id == "bl-001" && d.diff_kind == ModQuarantineDeltaPatchDiffKindView::Modified
    }));

    let diff_2_3 = panel
        .compare_sequences(2, 3)
        .expect("explicit compare 2->3");
    assert_eq!(
        diff_2_3.risk_transition.transition,
        ModQuarantineDeltaRiskTransitionKind::BlockingCleared
    );
    assert!(!diff_2_3.has_risk_regression());
    assert!(diff_2_3.workspace_changed);

    let diff_1_3 =
        diff_mod_quarantine_delta_patch_snapshots(&snap.snapshots[0], &snap.snapshots[2]);
    assert_eq!(
        diff_1_3.risk_transition.transition,
        ModQuarantineDeltaRiskTransitionKind::Unchanged
    );

    panel.set_filter(ModQuarantineDeltaPatchFilter {
        workspace_id_query: Some(String::from("prod-global")),
        blocking_only: true,
        security_violation_only: true,
        snapshot_sort: ModQuarantineDeltaPatchSortOrder::SeverityDesc,
        entry_sort: ModQuarantineDeltaEntrySortOrder::ModIdAsc,
        ..ModQuarantineDeltaPatchFilter::new()
    });
    let filtered = panel.snapshot();
    assert_eq!(filtered.summary.visible_snapshot_count, 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(
        filtered.snapshots[0].quarantine_entries[0].mod_id,
        "core.engine_runtime"
    );
    assert!(filtered.verify_state_hash());

    panel.reset_filter();
    assert!(panel.filter().is_unfiltered());
    assert_eq!(panel.snapshot().summary.visible_snapshot_count, 3);

    assert_eq!(
        classify_mod_quarantine_delta_audit_severity(ModQuarantineDeltaAuditStatusView::Blocked),
        ModQuarantineDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_mod_quarantine_delta_approval_severity(
            ModQuarantineDeltaApprovalStatusView::Approved
        ),
        ModQuarantineDeltaPatchSeverity::Info
    );
    assert_eq!(
        classify_mod_quarantine_delta_recovery_severity(
            ModQuarantineDeltaPatchRecoverySourceView::DegradedToEmpty
        ),
        ModQuarantineDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_mod_quarantine_delta_rollback_severity(
            ModQuarantineDeltaRollbackReadiness::Degraded
        ),
        ModQuarantineDeltaPatchSeverity::Warning
    );
    assert_eq!(
        classify_mod_quarantine_delta_alert_severity(
            ModQuarantineDeltaPatchAlertKind::CoreModAccidentalQuarantine
        ),
        ModQuarantineDeltaPatchSeverity::Blocking
    );
}

#[test]
fn permutation_invariance_buffer_reuse_and_tamper_rejection() {
    let input_a = build_multi_version_input();
    let mut input_b = input_a.clone();
    input_b.snapshots.reverse();
    for snap in &mut input_b.snapshots {
        snap.quarantine_deltas.reverse();
        snap.blocklist_deltas.reverse();
        snap.protected_rule_deltas.reverse();
    }

    let snap_a = ModQuarantineDeltaPatchPanel::from_input(&input_a).snapshot();
    let snap_b = ModQuarantineDeltaPatchPanel::from_input(&input_b).snapshot();
    assert_eq!(snap_a.state_hash_blake3_hex, snap_b.state_hash_blake3_hex);
    assert_eq!(snap_a, snap_b);

    let mut ron_buf = String::from("stale");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert!(!ron_buf.contains("\r\n"));
    assert_eq!(
        ModQuarantineDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron roundtrip"),
        snap_a
    );
    let tampered_ron = ron_buf.replace("qpatch-staging-v3", "qpatch-staging-tampered");
    assert!(ModQuarantineDeltaPatchPanelSnapshot::from_ron_str(&tampered_ron).is_err());

    let mut json_buf = String::from("stale");
    snap_a
        .to_canonical_json_into(&mut json_buf)
        .expect("compact json into");
    assert_eq!(
        ModQuarantineDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("json roundtrip"),
        snap_a
    );
    let tampered_json = json_buf.replace("qpatch-staging-v3", "qpatch-staging-tampered");
    assert!(ModQuarantineDeltaPatchPanelSnapshot::from_json_str(&tampered_json).is_err());

    let report = snap_a.export_validation_report();
    assert!(!report.passed);
    assert!(report.verify_digest());
    let report_json = report.to_deterministic_json().expect("report json");
    assert_eq!(
        ModQuarantineDeltaValidationReport::from_json_str(&report_json)
            .expect("report json roundtrip"),
        report
    );

    let mut diag_buf = String::from("stale");
    snap_a.one_click_diagnostic_summary_into(&mut diag_buf);
    assert!(diag_buf.contains("ModQuarantineDeltaPatchPanel"));
    assert!(diag_buf.contains(&snap_a.state_hash_blake3_hex));
}

#[test]
fn assets_delta_patch_bridge_security_gate_and_dry_run_simulation() {
    let locked_entry = ModQuarantineEntry::new(
        "q-lock-01",
        ModId::parse("mod.bad_actor").expect("mod id"),
        ModQuarantineSeverity::Critical,
        ModQuarantineReasonKind::IntegrityMismatch,
        "signature invalid",
        "sec-daemon",
    )
    .with_status(ModQuarantineStatus::Active)
    .with_locked(true);
    let perm_rule = ModBlocklistEntry::new(
        "bl-perm-01",
        ModBlocklistScope::ModId,
        "mod.bad_actor",
        ModBlocklistEnforcement::HardRevoke,
        "known malware",
        "sec-daemon",
    )
    .with_permanent(true);
    let base = ModQuarantineSnapshot::builder("ws-prod", 1)
        .quarantine_entry(locked_entry)
        .blocklist_entry(perm_rule)
        .protected_rule_id("bl-perm-01")
        .build()
        .expect("base snapshot");

    // 尝试在未授权情况下释放锁定条目并降级永久规则
    let released_entry = ModQuarantineEntry::new(
        "q-lock-01",
        ModId::parse("mod.bad_actor").expect("mod id"),
        ModQuarantineSeverity::Low,
        ModQuarantineReasonKind::ManualHold,
        "attempted bypass",
        "attacker",
    )
    .with_status(ModQuarantineStatus::Released)
    .with_locked(false);
    let weakened_rule = ModBlocklistEntry::new(
        "bl-perm-01",
        ModBlocklistScope::ModId,
        "mod.bad_actor",
        ModBlocklistEnforcement::WarnOnly,
        "attempted downgrade",
        "attacker",
    )
    .with_permanent(false);
    let target = ModQuarantineSnapshot::builder("ws-prod", 2)
        .quarantine_entry(released_entry)
        .blocklist_entry(weakened_rule)
        .protected_rule_id("bl-perm-01")
        .build()
        .expect("target snapshot");

    let patch = plan_mod_quarantine_delta(&base, &target).expect("plan patch");
    let strict_opts = ModQuarantineDeltaPreflightOptions::default();

    // 默认策略下模拟预演必须拦截且不污染基线
    let denied_sim =
        ModQuarantineDeltaPatchPanel::simulate_apply_and_rollback(&base, &patch, &strict_opts);
    assert!(!denied_sim.apply_succeeded);
    assert!(!denied_sim.rollback_succeeded);
    assert!(denied_sim.diagnostic_error_count >= 2);
    assert!(base.quarantine_entries.contains_key("q-lock-01"));

    // 投影到面板后应准确上报安全基线阻塞告警
    let diag = diagnose_mod_quarantine_delta_with_options(&base, &patch, &strict_opts);
    let panel = ModQuarantineDeltaPatchPanel::from_assets_patch(
        1,
        "assets-unsafe-release",
        &patch,
        Some(&diag),
        None,
        ModQuarantineDeltaApprovalStatusView::PendingReview,
        BTreeSet::new(),
    );
    let projected = panel.snapshot();
    assert_eq!(
        projected.summary.health,
        ModQuarantineDeltaPatchHealthStatus::Blocking
    );
    assert!(projected.alerts.iter().any(|a| {
        a.kind == ModQuarantineDeltaPatchAlertKind::UnauthorizedLockedQuarantineRelease
    }));
    assert!(projected.alerts.iter().any(|a| {
        a.kind == ModQuarantineDeltaPatchAlertKind::UnauthorizedPermanentBlocklistRelaxation
    }));
    assert!(projected.verify_state_hash());

    // 合法审批选项下模拟预演通过且回滚闭环一致
    let approved_opts = ModQuarantineDeltaPreflightOptions {
        allow_locked_quarantine_mutation: true,
        allow_permanent_blocklist_relaxation: true,
        ..ModQuarantineDeltaPreflightOptions::default()
    };
    let approved_sim =
        ModQuarantineDeltaPatchPanel::simulate_apply_and_rollback(&base, &patch, &approved_opts);
    assert!(approved_sim.apply_succeeded);
    assert!(approved_sim.rollback_succeeded);
    assert!(approved_sim.rollback_roundtrip_matched);
    assert_eq!(approved_sim.diagnostic_error_count, 0);

    // 验证 from_assets_apply_outcome 正常路径
    let outcome = apply_mod_quarantine_delta_cloned_with_options(&base, &patch, &approved_opts)
        .expect("approved apply");
    let (_, rollback) =
        plan_mod_quarantine_delta_with_rollback(&base, &target).expect("plan rollback");
    assert_eq!(
        outcome.rollback_plan.rollback_digest_hex(),
        rollback.rollback_digest_hex()
    );
    let outcome_panel = ModQuarantineDeltaPatchPanel::from_assets_apply_outcome(
        2,
        "assets-approved-apply",
        &patch,
        None,
        &outcome,
        ModQuarantineDeltaApprovalStatusView::Approved,
        BTreeSet::new(),
    );
    let outcome_snap = outcome_panel.snapshot();
    assert_eq!(
        outcome_snap.snapshots[0].rollback_readiness,
        ModQuarantineDeltaRollbackReadiness::Ready
    );
    assert!(outcome_snap.verify_state_hash());
}

#[cfg(feature = "debug-overlay")]
#[test]
fn persist_store_history_sequence_diff_and_recovery_bridge() {
    use unbound_engine_persist::mod_quarantine_delta_patch_store::{
        ModQuarantineDeltaEntryChange, ModQuarantineDeltaEntryRecord, ModQuarantineDeltaOpKind,
        ModQuarantineDeltaPatchBuildParams, ModQuarantineDeltaPatchQuarantineRecord,
        ModQuarantineDeltaPatchRecoveryReport, ModQuarantineDeltaPatchRecoverySource,
        ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStore,
        ModQuarantineDeltaReasonKind, ModQuarantineDeltaSeverity,
    };

    let unique_dir = std::env::temp_dir().join(format!(
        "unbound_inspector_mod_quarantine_it_store_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&unique_dir);
    let store = ModQuarantineDeltaPatchStore::open(&unique_dir).expect("open store");

    let rec1 = ModQuarantineDeltaEntryRecord::new(
        "q-hist-1",
        "mod.plugin_a",
        ModQuarantineDeltaSeverity::Medium,
        ModQuarantineDeltaReasonKind::CrashLoop,
        "crash loop detected",
        "watchdog",
    )
    .expect("rec1");
    let mut deltas1 = BTreeMap::new();
    deltas1.insert(
        String::from("q-hist-1"),
        ModQuarantineDeltaEntryChange {
            entry_id: String::from("q-hist-1"),
            kind: ModQuarantineDeltaOpKind::Add,
            before: None,
            after: Some(rec1),
        },
    );
    let snap1 = ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
        patch_id: String::from("hist-patch-001"),
        sequence: 1,
        workspace_id: String::from("ws-store"),
        base_revision: 1,
        target_revision: 2,
        base_policy_epoch: 1,
        target_policy_epoch: 1,
        base_snapshot_blake3_hex: hex64('1'),
        target_snapshot_blake3_hex: hex64('2'),
        previous_snapshot_blake3_hex: None,
        author: String::from("ops"),
        reason: String::from("seq1"),
        quarantine_deltas: deltas1,
        blocklist_deltas: BTreeMap::new(),
        protected_rule_deltas: BTreeMap::new(),
        approval_notes: BTreeMap::new(),
    })
    .expect("snap1");
    store.save_snapshot(&snap1).expect("save snap1");

    let rec2 = ModQuarantineDeltaEntryRecord::new(
        "q-hist-2",
        "core.protected_mod",
        ModQuarantineDeltaSeverity::Critical,
        ModQuarantineDeltaReasonKind::SandboxViolation,
        "false positive on core mod",
        "watchdog",
    )
    .expect("rec2");
    let mut deltas2 = BTreeMap::new();
    deltas2.insert(
        String::from("q-hist-2"),
        ModQuarantineDeltaEntryChange {
            entry_id: String::from("q-hist-2"),
            kind: ModQuarantineDeltaOpKind::Add,
            before: None,
            after: Some(rec2),
        },
    );
    let snap2 = ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
        patch_id: String::from("hist-patch-002"),
        sequence: 2,
        workspace_id: String::from("ws-store"),
        base_revision: 2,
        target_revision: 3,
        base_policy_epoch: 1,
        target_policy_epoch: 1,
        base_snapshot_blake3_hex: hex64('2'),
        target_snapshot_blake3_hex: hex64('3'),
        previous_snapshot_blake3_hex: Some(snap1.content_blake3_hex.clone()),
        author: String::from("ops"),
        reason: String::from("seq2"),
        quarantine_deltas: deltas2,
        blocklist_deltas: BTreeMap::new(),
        protected_rule_deltas: BTreeMap::new(),
        approval_notes: BTreeMap::new(),
    })
    .expect("snap2");
    store.save_snapshot(&snap2).expect("save snap2");

    let recovery = ModQuarantineDeltaPatchRecoveryReport {
        removed_temp_files: vec![String::from("active.tmp")],
        cleaned_backups: Vec::new(),
        quarantined_files: vec![ModQuarantineDeltaPatchQuarantineRecord {
            original_path: String::from("store\\active.ron"),
            quarantined_path: String::from("store\\quarantine\\active.corrupt"),
            reason: String::from("checksum mismatch"),
        }],
        pruned_quarantine_files: Vec::new(),
        restored_from: Some(ModQuarantineDeltaPatchRecoverySource::Backup),
        active_sequence: Some(2),
    };

    let panel = ModQuarantineDeltaPatchPanel::from_persist_store_with_recovery_readonly(
        &store,
        Some(&recovery),
        BTreeSet::from([String::from("core.protected_mod")]),
        BTreeSet::new(),
    )
    .expect("bridge store with recovery");
    let projected = panel.snapshot();
    assert_eq!(projected.summary.total_snapshot_count, 2);
    assert_eq!(projected.summary.active_snapshot_seq, Some(2));
    assert_eq!(
        projected.summary.health,
        ModQuarantineDeltaPatchHealthStatus::Blocking
    );
    assert!(
        projected
            .alerts
            .iter()
            .any(|a| { a.kind == ModQuarantineDeltaPatchAlertKind::CoreModAccidentalQuarantine })
    );
    assert!(
        projected
            .alerts
            .iter()
            .any(|a| { a.kind == ModQuarantineDeltaPatchAlertKind::SafeRecoverFallback })
    );
    let diff = projected
        .version_diff
        .as_ref()
        .expect("auto diff between seq 1 and seq 2");
    assert_eq!(diff.before_seq, 1);
    assert_eq!(diff.after_seq, 2);
    assert!(diff.has_risk_regression());
    assert!(projected.verify_state_hash());

    let _ = std::fs::remove_dir_all(&unique_dir);
}
