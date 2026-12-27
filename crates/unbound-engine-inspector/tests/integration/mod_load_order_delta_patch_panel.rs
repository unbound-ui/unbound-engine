//! Spec #293 Inspector 轨道集成测试：Mod 加载顺序增量补丁审计无头检视面板。

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE, MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    ModLoadOrderApprovalStatusView, ModLoadOrderBaselineEntryInput,
    ModLoadOrderConflictFindingInput, ModLoadOrderConflictKindView, ModLoadOrderDeltaActionView,
    ModLoadOrderDeltaOpInput, ModLoadOrderDeltaOpSortOrder, ModLoadOrderDeltaPatchAlertKind,
    ModLoadOrderDeltaPatchDiffKindView, ModLoadOrderDeltaPatchFilter,
    ModLoadOrderDeltaPatchHealthStatus, ModLoadOrderDeltaPatchPanel,
    ModLoadOrderDeltaPatchPanelInput, ModLoadOrderDeltaPatchPanelSnapshot,
    ModLoadOrderDeltaPatchQuarantineInput, ModLoadOrderDeltaPatchRecoveryInput,
    ModLoadOrderDeltaPatchRecoverySourceView, ModLoadOrderDeltaPatchSeverity,
    ModLoadOrderDeltaPatchSnapshotInput, ModLoadOrderDeltaPatchSortOrder,
    ModLoadOrderLockPolicyView, ModLoadOrderPreflightAuditInput, ModLoadOrderPriorityTierView,
    ModLoadOrderRiskLevelView, ModLoadOrderRiskTransitionKind, classify_load_order_alert_severity,
    classify_load_order_approval_severity, classify_load_order_recovery_severity,
    classify_load_order_risk_severity, diff_mod_load_order_delta_patch_snapshots,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn baseline_entry(
    mod_id: &str,
    slot: u32,
    enabled: bool,
    lock_policy: ModLoadOrderLockPolicyView,
    load_after: &[&str],
    load_before: &[&str],
    conflict_groups: &[&str],
) -> ModLoadOrderBaselineEntryInput {
    ModLoadOrderBaselineEntryInput {
        mod_id: mod_id.to_owned(),
        priority_slot: slot,
        enabled,
        lock_policy,
        load_after: load_after.iter().map(|s| (*s).to_owned()).collect(),
        load_before: load_before.iter().map(|s| (*s).to_owned()).collect(),
        conflict_groups: conflict_groups.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn simple_op(
    mod_id: &str,
    action: ModLoadOrderDeltaActionView,
    slots: (Option<u32>, Option<u32>),
    enabled: (Option<bool>, Option<bool>),
    lock_policies: (
        Option<ModLoadOrderLockPolicyView>,
        Option<ModLoadOrderLockPolicyView>,
    ),
    rationale: &str,
) -> ModLoadOrderDeltaOpInput {
    ModLoadOrderDeltaOpInput {
        mod_id: mod_id.to_owned(),
        action,
        previous_priority_slot: slots.0,
        next_priority_slot: slots.1,
        previous_enabled: enabled.0,
        next_enabled: enabled.1,
        previous_lock_policy: lock_policies.0,
        next_lock_policy: lock_policies.1,
        added_load_after: BTreeSet::new(),
        removed_load_after: BTreeSet::new(),
        added_load_before: BTreeSet::new(),
        removed_load_before: BTreeSet::new(),
        added_conflict_groups: BTreeSet::new(),
        removed_conflict_groups: BTreeSet::new(),
        conflict_resolution_domain: None,
        rationale: rationale.to_owned(),
    }
}

fn make_snapshot_v1() -> ModLoadOrderDeltaPatchSnapshotInput {
    let mut baseline = BTreeMap::new();
    baseline.insert(
        "core.engine".to_owned(),
        baseline_entry(
            "core.engine",
            10,
            true,
            ModLoadOrderLockPolicyView::CoreBaseLocked,
            &[],
            &["fw.ui"],
            &[],
        ),
    );
    baseline.insert(
        "fw.ui".to_owned(),
        baseline_entry(
            "fw.ui",
            200,
            true,
            ModLoadOrderLockPolicyView::PinnedOrder,
            &["core.engine"],
            &[],
            &[],
        ),
    );
    baseline.insert(
        "content.weapons".to_owned(),
        baseline_entry(
            "content.weapons",
            1_500,
            true,
            ModLoadOrderLockPolicyView::Unpinned,
            &["fw.ui"],
            &[],
            &["weapon_balance"],
        ),
    );
    baseline.insert(
        "override.hud".to_owned(),
        baseline_entry(
            "override.hud",
            12_000,
            false,
            ModLoadOrderLockPolicyView::Unpinned,
            &["fw.ui"],
            &[],
            &[],
        ),
    );

    let payload = hex64('a');
    let content = hex64('b');
    ModLoadOrderDeltaPatchSnapshotInput {
        schema_version: 1,
        snapshot_seq: 1,
        logical_patch_version: 1,
        patch_id: "load-order-v1".to_owned(),
        base_order_blake3_hex: hex64('1'),
        target_order_blake3_hex: hex64('2'),
        baseline_entries: baseline,
        operations: vec![
            simple_op(
                "content.weapons",
                ModLoadOrderDeltaActionView::Move,
                (Some(1_500), Some(1_600)),
                (Some(true), Some(true)),
                (
                    Some(ModLoadOrderLockPolicyView::Unpinned),
                    Some(ModLoadOrderLockPolicyView::Unpinned),
                ),
                "shift weapons pack slightly later",
            ),
            simple_op(
                "override.hud",
                ModLoadOrderDeltaActionView::Enable,
                (Some(12_000), Some(12_000)),
                (Some(false), Some(true)),
                (
                    Some(ModLoadOrderLockPolicyView::Unpinned),
                    Some(ModLoadOrderLockPolicyView::Unpinned),
                ),
                "enable hud override",
            ),
        ],
        preflight_audit: ModLoadOrderPreflightAuditInput {
            auditor_id: "release-gate".to_owned(),
            audit_logical_epoch: 1001,
            risk_level: ModLoadOrderRiskLevelView::Clean,
            approval_status: ModLoadOrderApprovalStatusView::Approved,
            approved_conflict_domains: BTreeSet::new(),
            approved_protected_mods: BTreeSet::new(),
            findings: Vec::new(),
            warnings: Vec::new(),
        },
        tags: BTreeSet::from(["stable".to_owned()]),
        metadata: BTreeMap::from([("channel".to_owned(), "main".to_owned())]),
        payload_blake3_hex: payload.clone(),
        content_blake3_hex: content.clone(),
        expected_payload_blake3_hex: Some(payload),
        expected_content_blake3_hex: Some(content),
    }
}

#[test]
fn healthy_overview_bps_grouping_and_empty_state() {
    let empty_panel =
        ModLoadOrderDeltaPatchPanel::from_input(&ModLoadOrderDeltaPatchPanelInput::default());
    let empty_snap = empty_panel.snapshot();
    assert_eq!(
        empty_snap.schema_version,
        MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        empty_snap.summary.health,
        ModLoadOrderDeltaPatchHealthStatus::Empty
    );
    assert_eq!(empty_snap.summary.total_snapshot_count, 0);
    assert!(empty_snap.verify_state_hash());

    let v1 = make_snapshot_v1();
    let panel = ModLoadOrderDeltaPatchPanel::from_input(&ModLoadOrderDeltaPatchPanelInput {
        active_snapshot_seq: Some(1),
        snapshots: vec![v1],
        ..ModLoadOrderDeltaPatchPanelInput::default()
    });
    let snap = panel.snapshot();
    assert_eq!(
        snap.summary.health,
        ModLoadOrderDeltaPatchHealthStatus::Healthy
    );
    assert_eq!(snap.summary.total_snapshot_count, 1);
    assert_eq!(snap.summary.visible_snapshot_count, 1);
    assert_eq!(snap.summary.total_baseline_entry_count, 4);
    assert_eq!(snap.summary.total_operation_count, 2);
    assert_eq!(snap.summary.distinct_mod_count, 4);
    assert_eq!(
        snap.summary.dependency_constraint_coverage_bps,
        MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(
        snap.summary.approval_pass_rate_bps,
        MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(snap.summary.high_risk_reorder_exposure_bps, 0);
    assert_eq!(
        snap.summary.digest_verified_bps,
        MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(
        snap.summary
            .action_counts
            .get(&ModLoadOrderDeltaActionView::Move),
        Some(&1)
    );
    assert_eq!(
        snap.summary
            .action_counts
            .get(&ModLoadOrderDeltaActionView::Enable),
        Some(&1)
    );
    assert_eq!(
        snap.summary
            .risk_level_counts
            .get(&ModLoadOrderRiskLevelView::Clean),
        Some(&1)
    );
    assert_eq!(
        snap.summary
            .approval_status_counts
            .get(&ModLoadOrderApprovalStatusView::Approved),
        Some(&1)
    );

    let diag = snap.one_click_diagnostic_summary();
    assert!(diag.contains("[ModLoadOrderDeltaPatchPanel] health=healthy"));
    assert!(diag.contains("state_hash="));
}

#[test]
fn audit_alerts_cover_cycle_inversion_locked_conflict_drift_tamper_and_safe_recover() {
    let v1 = make_snapshot_v1();

    let mut v2 = make_snapshot_v1();
    v2.snapshot_seq = 2;
    v2.logical_patch_version = 2;
    v2.patch_id = "load-order-v2-risky".to_owned();
    // 故意制造基线摘要漂移（v1 target 为 '2'，此处给 '9'）。
    v2.base_order_blake3_hex = hex64('9');
    v2.target_order_blake3_hex = hex64('3');
    // 注入循环依赖与冲突组同时启用。
    v2.baseline_entries.insert(
        "content.weapons_alt".to_owned(),
        baseline_entry(
            "content.weapons_alt",
            1_400,
            true,
            ModLoadOrderLockPolicyView::Unpinned,
            &["content.weapons"],
            &[],
            &["weapon_balance"],
        ),
    );
    if let Some(weapons) = v2.baseline_entries.get_mut("content.weapons") {
        weapons.load_after.insert("content.weapons_alt".to_owned());
    }
    // 注入未审批核心 Mod 禁用 + 置底操作。
    v2.operations = vec![
        simple_op(
            "core.engine",
            ModLoadOrderDeltaActionView::Disable,
            (Some(10), Some(10)),
            (Some(true), Some(false)),
            (
                Some(ModLoadOrderLockPolicyView::CoreBaseLocked),
                Some(ModLoadOrderLockPolicyView::CoreBaseLocked),
            ),
            "attempt disable core",
        ),
        simple_op(
            "fw.ui",
            ModLoadOrderDeltaActionView::PinBottom,
            (Some(200), Some(20_000)),
            (Some(true), Some(true)),
            (
                Some(ModLoadOrderLockPolicyView::PinnedOrder),
                Some(ModLoadOrderLockPolicyView::PinnedOrder),
            ),
            "attempt pin bottom framework",
        ),
    ];
    v2.preflight_audit.risk_level = ModLoadOrderRiskLevelView::Blocked;
    v2.preflight_audit.approval_status = ModLoadOrderApprovalStatusView::PendingReview;
    v2.preflight_audit
        .findings
        .push(ModLoadOrderConflictFindingInput {
            kind: ModLoadOrderConflictKindView::OverrideDomainConflict,
            code: "E_CONFLICT_WEAPON_BALANCE".to_owned(),
            mod_id: "content.weapons".to_owned(),
            related_mod_id: Some("content.weapons_alt".to_owned()),
            domain: Some("weapon_balance".to_owned()),
            detail: "two weapon balance mods enabled simultaneously".to_owned(),
            blocking: true,
        });
    v2.preflight_audit
        .warnings
        .push("slot gap exceeded recommended range".to_owned());
    // 注入双层 BLAKE3 摘要篡改。
    v2.expected_payload_blake3_hex = Some(hex64('e'));
    v2.expected_content_blake3_hex = Some(hex64('f'));

    let recovery = ModLoadOrderDeltaPatchRecoveryInput {
        active_recovery_source: ModLoadOrderDeltaPatchRecoverySourceView::LatestValidHistory,
        active_seq: Some(1),
        removed_temp_files: vec!["mod_load_order\\active.tmp".to_owned()],
        cleaned_backups: vec!["mod_load_order\\active.bak".to_owned()],
        restored_history_sequences: vec![1],
        quarantined_files: vec![ModLoadOrderDeltaPatchQuarantineInput {
            original_path: "mod_load_order\\active.load_order_patch.ron".to_owned(),
            quarantined_path: "mod_load_order\\quarantine\\bad.quarantine".to_owned(),
            raw_blake3_hex: hex64('7'),
            error_code: "CONTENT_DIGEST_MISMATCH".to_owned(),
            reason: "corrupted envelope digest".to_owned(),
        }],
        pruned_quarantine_files: Vec::new(),
    };

    let panel = ModLoadOrderDeltaPatchPanel::from_input(&ModLoadOrderDeltaPatchPanelInput {
        active_snapshot_seq: Some(2),
        snapshots: vec![v2, v1],
        recovery: Some(recovery),
        max_history_retention: Some(2),
        max_quarantine_retention: Some(1),
        compare_before_seq: Some(1),
        compare_after_seq: Some(2),
    });

    let snap = panel.snapshot();
    assert_eq!(
        snap.summary.health,
        ModLoadOrderDeltaPatchHealthStatus::Blocked
    );
    assert_eq!(snap.summary.quarantined_file_count, 1);
    assert_eq!(
        snap.quarantined_files[0].original_path,
        "mod_load_order/active.load_order_patch.ron"
    );

    let alert_kinds: BTreeSet<ModLoadOrderDeltaPatchAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::CircularDependency));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::LockedModUnauthorizedMutation));
    assert!(
        alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::ConflictGroupSimultaneousEnable)
    );
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::BaselineDigestDrift));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::UnapprovedHighRiskChange));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::PayloadDigestTampered));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::ContentDigestTampered));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::SafeRecoverTriggered));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::QuarantineFileDetected));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::PreflightBlockingFinding));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::PreflightWarning));
    assert!(alert_kinds.contains(&ModLoadOrderDeltaPatchAlertKind::RetentionNearLimit));

    // 校验跨版本对比与风险跃迁检测（v1 -> v2 新增阻断）。
    let diff = snap.version_diff.as_ref().expect("version diff present");
    assert_eq!(diff.before_seq, 1);
    assert_eq!(diff.after_seq, 2);
    assert_eq!(
        diff.risk_transition.transition,
        ModLoadOrderRiskTransitionKind::NewBlocking
    );
    assert!(diff.has_risk_regression());
    assert!(
        diff.baseline_diffs
            .iter()
            .any(|d| d.mod_id == "content.weapons_alt"
                && d.diff_kind == ModLoadOrderDeltaPatchDiffKindView::Added)
    );
    assert!(
        diff.op_diffs.iter().any(|d| d.mod_id == "core.engine"
            && d.diff_kind == ModLoadOrderDeltaPatchDiffKindView::Added)
    );
    assert_eq!(diff.diff_digest_blake3_hex, diff.compute_digest());

    // 反向对比 v2 -> v1 应为阻断清除。
    let reverse_diff = panel.compare_sequences(2, 1).expect("reverse diff");
    assert_eq!(
        reverse_diff.risk_transition.transition,
        ModLoadOrderRiskTransitionKind::BlockingCleared
    );
    assert!(!reverse_diff.has_risk_regression());
}

#[test]
fn multi_dimensional_filter_stable_sort_and_canonical_serialization_roundtrip() {
    let v1 = make_snapshot_v1();
    let mut v2 = make_snapshot_v1();
    v2.snapshot_seq = 2;
    v2.logical_patch_version = 2;
    v2.patch_id = "load-order-v2-pin".to_owned();
    v2.base_order_blake3_hex = hex64('2');
    v2.target_order_blake3_hex = hex64('3');
    v2.operations = vec![
        simple_op(
            "core.engine",
            ModLoadOrderDeltaActionView::Unlock,
            (Some(10), Some(10)),
            (Some(true), Some(true)),
            (
                Some(ModLoadOrderLockPolicyView::CoreBaseLocked),
                Some(ModLoadOrderLockPolicyView::Unpinned),
            ),
            "unlock core for hotfix",
        ),
        simple_op(
            "override.hud",
            ModLoadOrderDeltaActionView::PinTop,
            (Some(12_000), Some(50)),
            (Some(true), Some(true)),
            (
                Some(ModLoadOrderLockPolicyView::Unpinned),
                Some(ModLoadOrderLockPolicyView::PinnedOrder),
            ),
            "pin hud to core tier",
        ),
    ];
    v2.preflight_audit.risk_level = ModLoadOrderRiskLevelView::Advisory;
    v2.preflight_audit.approval_status = ModLoadOrderApprovalStatusView::PendingReview;

    let mut panel = ModLoadOrderDeltaPatchPanel::from_input(&ModLoadOrderDeltaPatchPanelInput {
        active_snapshot_seq: Some(2),
        snapshots: vec![v1, v2],
        ..ModLoadOrderDeltaPatchPanelInput::default()
    });

    // 多维筛选：仅看 Core 层级 + CoreBaseLocked 策略 + 阻断开关。
    let mut filter = ModLoadOrderDeltaPatchFilter::new();
    filter
        .priority_tiers
        .insert(ModLoadOrderPriorityTierView::Core);
    filter
        .lock_policies
        .insert(ModLoadOrderLockPolicyView::CoreBaseLocked);
    filter.blocking_only = true;
    filter.snapshot_sort = ModLoadOrderDeltaPatchSortOrder::BlockingCountDesc;
    filter.op_sort = ModLoadOrderDeltaOpSortOrder::SeverityDesc;
    panel.set_filter(filter);

    let filtered = panel.snapshot();
    assert_eq!(filtered.summary.visible_snapshot_count, 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(filtered.snapshots[0].operations.len(), 1);
    assert_eq!(filtered.snapshots[0].operations[0].mod_id, "core.engine");
    assert!(filtered.verify_state_hash());

    // 规范化 RON / JSON 缓冲复用与防篡改校验。
    let mut ron_buf = String::with_capacity(1024);
    panel.export_ron_into(&mut ron_buf).expect("export ron");
    assert!(!ron_buf.contains('\r'));
    assert_eq!(
        ModLoadOrderDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("from ron"),
        filtered
    );

    let mut json_buf = String::with_capacity(1024);
    panel.export_json_into(&mut json_buf).expect("export json");
    assert!(!json_buf.contains('\r'));
    assert_eq!(
        ModLoadOrderDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("from json"),
        filtered
    );

    // 篡改内容后 RON 与 JSON 反序列化必须拒绝。
    let tampered_ron = ron_buf.replace("core.engine", "core.hacked");
    assert!(ModLoadOrderDeltaPatchPanelSnapshot::from_ron_str(&tampered_ron).is_err());
    let tampered_json = json_buf.replace("load-order-v2-pin", "load-order-v9-pin");
    assert!(ModLoadOrderDeltaPatchPanelSnapshot::from_json_str(&tampered_json).is_err());

    // 分类辅助函数确定性验证。
    assert_eq!(
        classify_load_order_risk_severity(ModLoadOrderRiskLevelView::Blocked),
        ModLoadOrderDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_load_order_approval_severity(ModLoadOrderApprovalStatusView::PendingReview),
        ModLoadOrderDeltaPatchSeverity::Warning
    );
    assert_eq!(
        classify_load_order_recovery_severity(
            ModLoadOrderDeltaPatchRecoverySourceView::DegradedToEmpty
        ),
        ModLoadOrderDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_load_order_alert_severity(ModLoadOrderDeltaPatchAlertKind::RetentionNearLimit),
        ModLoadOrderDeltaPatchSeverity::Info
    );

    // 直接调用公开差异函数验证。
    panel.reset_filter();
    let full = panel.snapshot();
    assert_eq!(full.snapshots.len(), 2);
    let direct_diff =
        diff_mod_load_order_delta_patch_snapshots(&full.snapshots[1], &full.snapshots[0]);
    assert_eq!(direct_diff.before_seq, 1);
    assert_eq!(direct_diff.after_seq, 2);
    assert!(direct_diff.has_risk_regression());
}
