use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    MOD_CAPABILITY_POLICY_PANEL_BPS_SCALE, MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION,
    ModCapabilityApprovalStatusView, ModCapabilityBaselineEntryInput,
    ModCapabilityBlockingFindingInput, ModCapabilityBudgetDeltaInput,
    ModCapabilityDomainDeltaInput, ModCapabilityHostApiDeltaInput, ModCapabilityHostApiView,
    ModCapabilityPatchOpKindView, ModCapabilityPolicyAlertKind, ModCapabilityPolicyDiffKindView,
    ModCapabilityPolicyFilter, ModCapabilityPolicyHealthStatus, ModCapabilityPolicyOpSortOrder,
    ModCapabilityPolicyPanel, ModCapabilityPolicyPanelInput, ModCapabilityPolicyPanelSnapshot,
    ModCapabilityPolicyPatchOpInput, ModCapabilityPolicyQuarantineInput,
    ModCapabilityPolicyRecoveryInput, ModCapabilityPolicyRecoverySourceView,
    ModCapabilityPolicyRiskTransitionKind, ModCapabilityPolicySeverity,
    ModCapabilityPolicySnapshotInput, ModCapabilityPolicySortOrder,
    ModCapabilityPreflightAuditInput, ModCapabilityRiskLevelView, ModCapabilityScopeDeltaInput,
    ModCapabilityScriptBudgetInput, ModCapabilitySetOpKindView,
    classify_capability_approval_severity, classify_capability_policy_alert_severity,
    classify_capability_recovery_severity, classify_capability_risk_severity,
    diff_mod_capability_policy_snapshots,
};

fn baseline_entry(
    mod_id: &str,
    read_scopes: &[&str],
    write_scopes: &[&str],
    domains: &[&str],
    caps: &[ModCapabilityHostApiView],
) -> ModCapabilityBaselineEntryInput {
    ModCapabilityBaselineEntryInput {
        mod_id: mod_id.to_owned(),
        fs_read_scopes: read_scopes.iter().map(|s| (*s).to_owned()).collect(),
        fs_write_scopes: write_scopes.iter().map(|s| (*s).to_owned()).collect(),
        network_domain_allowlist: domains.iter().map(|s| (*s).to_owned()).collect(),
        script_budget: ModCapabilityScriptBudgetInput::default(),
        host_capabilities: caps.iter().copied().collect(),
    }
}

fn clean_snapshot(seq: u64, patch_id: &str, auditor: &str) -> ModCapabilityPolicySnapshotInput {
    let mut baseline = BTreeMap::new();
    baseline.insert(
        "mod.combat".to_owned(),
        baseline_entry(
            "mod.combat",
            &["assets/combat/"],
            &[],
            &[],
            &[ModCapabilityHostApiView::ReadVfsAssets],
        ),
    );
    ModCapabilityPolicySnapshotInput {
        schema_version: 1,
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: patch_id.to_owned(),
        base_manifest_blake3_hex: format!("{seq:064x}"),
        target_manifest_blake3_hex: format!("{:064x}", seq + 100),
        baseline_entries: baseline,
        operations: vec![ModCapabilityPolicyPatchOpInput {
            mod_id: "mod.combat".to_owned(),
            op_kind: ModCapabilityPatchOpKindView::Modify,
            added_entry: None,
            removed_entry: None,
            fs_read_deltas: vec![ModCapabilityScopeDeltaInput {
                op: ModCapabilitySetOpKindView::Grant,
                scope: "assets/combat/tables/".to_owned(),
            }],
            fs_write_deltas: Vec::new(),
            network_domain_deltas: Vec::new(),
            script_budget_delta: None,
            host_capability_deltas: vec![ModCapabilityHostApiDeltaInput {
                op: ModCapabilitySetOpKindView::Grant,
                capability: ModCapabilityHostApiView::EmitGameplayEvents,
            }],
            rationale: "grant combat event emission".to_owned(),
        }],
        preflight_audit: ModCapabilityPreflightAuditInput {
            auditor_id: auditor.to_owned(),
            audit_epoch: seq * 100,
            overall_risk: ModCapabilityRiskLevelView::Low,
            approval_status: ModCapabilityApprovalStatusView::Approved,
            approved_dangerous_grants: BTreeMap::new(),
            blocking_findings: Vec::new(),
            warnings: Vec::new(),
            mods_added: 0,
            mods_removed: 0,
            mods_modified: 1,
            dangerous_grant_count: 0,
            blocking_count: 0,
        },
        tags: BTreeSet::from(["baseline".to_owned(), format!("seq-{seq}")]),
        metadata: BTreeMap::from([("channel".to_owned(), "stable".to_owned())]),
        payload_blake3_hex: format!("{:064x}", seq + 1000),
        content_blake3_hex: format!("{:064x}", seq + 2000),
        expected_payload_blake3_hex: Some(format!("{:064x}", seq + 1000)),
        expected_content_blake3_hex: Some(format!("{:064x}", seq + 2000)),
    }
}

#[test]
fn mod_capability_policy_panel_projects_health_escalation_blocking_tamper_and_recovery_alerts() {
    assert_eq!(
        classify_capability_risk_severity(ModCapabilityRiskLevelView::Blocked),
        ModCapabilityPolicySeverity::Critical
    );
    assert_eq!(
        classify_capability_approval_severity(ModCapabilityApprovalStatusView::Rejected),
        ModCapabilityPolicySeverity::Error
    );
    assert_eq!(
        classify_capability_recovery_severity(
            ModCapabilityPolicyRecoverySourceView::DegradedToEmpty
        ),
        ModCapabilityPolicySeverity::Critical
    );
    assert_eq!(
        classify_capability_policy_alert_severity(
            ModCapabilityPolicyAlertKind::UnapprovedDangerousGrant
        ),
        ModCapabilityPolicySeverity::Critical
    );

    let v1 = clean_snapshot(1, "cap-patch-v1", "auditor.alpha");

    // v3 intentionally leaves a sequence gap (2 missing), carries unapproved dangerous grant,
    // blocking violation, audit count mismatch, budget expansion, write/network expansion,
    // and payload/content digest tampering.
    let mut v3 = clean_snapshot(3, "cap-patch-v3-hotfix", "auditor.beta");
    v3.tags.insert("hotfix".to_owned());
    v3.operations.push(ModCapabilityPolicyPatchOpInput {
        mod_id: "mod.net_telemetry".to_owned(),
        op_kind: ModCapabilityPatchOpKindView::Add,
        added_entry: Some(baseline_entry(
            "mod.net_telemetry",
            &["assets/telemetry/"],
            &["workspace/telemetry/"],
            &["metrics.example.invalid"],
            &[
                ModCapabilityHostApiView::OutboundNetworkHttp,
                ModCapabilityHostApiView::InspectEngineTelemetry,
            ],
        )),
        removed_entry: None,
        fs_read_deltas: Vec::new(),
        fs_write_deltas: Vec::new(),
        network_domain_deltas: Vec::new(),
        script_budget_delta: Some(ModCapabilityBudgetDeltaInput {
            previous: ModCapabilityScriptBudgetInput::default(),
            next: ModCapabilityScriptBudgetInput {
                max_heap_bytes: 32 * 1024 * 1024,
                ..ModCapabilityScriptBudgetInput::default()
            },
        }),
        host_capability_deltas: Vec::new(),
        rationale: "add telemetry exporter".to_owned(),
    });
    v3.preflight_audit.overall_risk = ModCapabilityRiskLevelView::Blocked;
    v3.preflight_audit.approval_status = ModCapabilityApprovalStatusView::Rejected;
    // Approve only InspectEngineTelemetry; OutboundNetworkHttp remains unapproved!
    v3.preflight_audit.approved_dangerous_grants.insert(
        "mod.net_telemetry".to_owned(),
        BTreeSet::from([ModCapabilityHostApiView::InspectEngineTelemetry]),
    );
    v3.preflight_audit
        .blocking_findings
        .push(ModCapabilityBlockingFindingInput {
            code: "E_CAP_UNAPPROVED_HTTP".to_owned(),
            mod_id: Some("mod.net_telemetry".to_owned()),
            field: "host_capabilities".to_owned(),
            detail: "outbound_network_http lacks explicit approval".to_owned(),
        });
    // Deliberately leave reported dangerous_grant_count = 0 to trigger AuditPolicyInconsistency.
    v3.preflight_audit.mods_added = 1;
    v3.preflight_audit.blocking_count = 1;
    v3.expected_payload_blake3_hex = Some("ee".repeat(32));
    v3.expected_content_blake3_hex = Some("ff".repeat(32));

    let recovery = ModCapabilityPolicyRecoveryInput {
        active_recovery_source: ModCapabilityPolicyRecoverySourceView::BackupFile,
        active_seq: Some(3),
        removed_temp_files: vec!["active.tmp".to_owned()],
        cleaned_backups: vec!["active.bak.old".to_owned()],
        restored_history_sequences: vec![1, 3],
        quarantined_files: vec![ModCapabilityPolicyQuarantineInput {
            original_path: "history/seq_000002.ron".to_owned(),
            quarantined_path: "quarantine/seq_000002.corrupt".to_owned(),
            raw_blake3_hex: "99".repeat(32),
            error_code: "E_DIGEST_MISMATCH".to_owned(),
            reason: "corrupted history snapshot".to_owned(),
        }],
        pruned_quarantine_files: Vec::new(),
    };

    let input = ModCapabilityPolicyPanelInput::new()
        .with_snapshots([v1, v3])
        .with_active_snapshot_seq(3)
        .with_recovery(recovery)
        .with_retention_limits(32, 16);

    let panel = ModCapabilityPolicyPanel::from_input(&input);
    let snap = panel.snapshot();

    assert_eq!(
        snap.schema_version,
        MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        snap.summary.health,
        ModCapabilityPolicyHealthStatus::Unhealthy
    );
    assert_eq!(snap.summary.total_snapshot_count, 2);
    assert_eq!(snap.summary.visible_snapshot_count, 2);
    assert_eq!(snap.summary.active_snapshot_seq, Some(3));
    assert_eq!(snap.summary.total_dangerous_grant_count, 2);
    assert_eq!(snap.summary.total_unapproved_dangerous_grant_count, 1);
    assert_eq!(snap.summary.total_blocking_finding_count, 1);
    assert_eq!(snap.summary.digest_mismatch_snapshot_count, 1);
    assert_eq!(snap.summary.approved_snapshot_bps, 5_000);
    assert_eq!(snap.summary.digest_verified_bps, 5_000);
    assert_eq!(snap.summary.quarantined_file_count, 1);
    assert_eq!(
        snap.summary.recovery_source,
        Some(ModCapabilityPolicyRecoverySourceView::BackupFile)
    );
    assert!(snap.verify_state_hash());

    let alert_kinds: BTreeSet<ModCapabilityPolicyAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    for expected in [
        ModCapabilityPolicyAlertKind::UnapprovedDangerousGrant,
        ModCapabilityPolicyAlertKind::BlockingPolicyViolation,
        ModCapabilityPolicyAlertKind::AuditPolicyInconsistency,
        ModCapabilityPolicyAlertKind::RejectedPolicyPatch,
        ModCapabilityPolicyAlertKind::ScriptBudgetExpanded,
        ModCapabilityPolicyAlertKind::WriteOrNetworkSurfaceExpanded,
        ModCapabilityPolicyAlertKind::PayloadDigestMismatch,
        ModCapabilityPolicyAlertKind::ContentDigestMismatch,
        ModCapabilityPolicyAlertKind::QuarantinedCorruptedFile,
        ModCapabilityPolicyAlertKind::ActiveRecoveredFromBackup,
        ModCapabilityPolicyAlertKind::TempFilesCleaned,
        ModCapabilityPolicyAlertKind::HistorySequenceGap,
        ModCapabilityPolicyAlertKind::RiskEscalatedInDiff,
        ModCapabilityPolicyAlertKind::ApprovalStatusRegressedInDiff,
    ] {
        assert!(
            alert_kinds.contains(&expected),
            "expected alert kind {expected:?} in {alert_kinds:?}"
        );
    }

    let summary_text = panel.one_click_diagnostic_summary();
    assert!(summary_text.contains("[ModCapabilityPolicyPanel] health=unhealthy"));
    assert!(summary_text.contains("regression=true"));
    assert!(summary_text.contains(&snap.state_hash_blake3_hex));
}

#[test]
fn mod_capability_policy_panel_multidim_filter_sort_and_version_diff() {
    let v1 = clean_snapshot(1, "cap-alpha-v1", "auditor.one");
    let mut v2 = clean_snapshot(2, "cap-beta-v2", "auditor.two");
    v2.tags.insert("dangerous-approved".to_owned());
    v2.baseline_entries.insert(
        "mod.wasm".to_owned(),
        baseline_entry(
            "mod.wasm",
            &["assets/wasm/"],
            &[],
            &[],
            &[
                ModCapabilityHostApiView::ReadVfsAssets,
                ModCapabilityHostApiView::LoadWasmModule,
            ],
        ),
    );
    v2.operations.push(ModCapabilityPolicyPatchOpInput {
        mod_id: "mod.wasm".to_owned(),
        op_kind: ModCapabilityPatchOpKindView::Modify,
        added_entry: None,
        removed_entry: None,
        fs_read_deltas: Vec::new(),
        fs_write_deltas: Vec::new(),
        network_domain_deltas: vec![ModCapabilityDomainDeltaInput {
            op: ModCapabilitySetOpKindView::Grant,
            domain: "cdn.example.invalid".to_owned(),
        }],
        script_budget_delta: None,
        host_capability_deltas: vec![ModCapabilityHostApiDeltaInput {
            op: ModCapabilitySetOpKindView::Grant,
            capability: ModCapabilityHostApiView::LoadWasmModule,
        }],
        rationale: "approved wasm runtime".to_owned(),
    });
    v2.preflight_audit.overall_risk = ModCapabilityRiskLevelView::High;
    v2.preflight_audit.approval_status =
        ModCapabilityApprovalStatusView::ApprovedWithDangerousGrant;
    v2.preflight_audit.approved_dangerous_grants.insert(
        "mod.wasm".to_owned(),
        BTreeSet::from([ModCapabilityHostApiView::LoadWasmModule]),
    );
    v2.preflight_audit.mods_modified = 2;
    v2.preflight_audit.dangerous_grant_count = 1;

    let mut v3 = clean_snapshot(3, "cap-gamma-v3", "auditor.one");
    v3.preflight_audit.overall_risk = ModCapabilityRiskLevelView::Elevated;
    v3.preflight_audit.approval_status = ModCapabilityApprovalStatusView::PendingReview;

    let input = ModCapabilityPolicyPanelInput::new()
        .with_snapshots([v1, v2, v3])
        .with_active_snapshot_seq(3);
    let mut panel = ModCapabilityPolicyPanel::from_input(&input);

    // Filter by dangerous grants + host capability + RiskDesc + DangerousGrantDesc op sort.
    let filter = ModCapabilityPolicyFilter::new()
        .with_host_capability(ModCapabilityHostApiView::LoadWasmModule)
        .with_dangerous_grants_only(true)
        .with_snapshot_sort(ModCapabilityPolicySortOrder::RiskDesc)
        .with_op_sort(ModCapabilityPolicyOpSortOrder::DangerousGrantDesc)
        .with_min_alert_severity(ModCapabilityPolicySeverity::Warning);

    let filtered = panel.apply_filter(filter);
    assert_eq!(filtered.summary.visible_snapshot_count, 1);
    assert_eq!(filtered.snapshots[0].patch_id, "cap-beta-v2");
    assert_eq!(filtered.snapshots[0].operations.len(), 1);
    assert_eq!(filtered.snapshots[0].operations[0].mod_id, "mod.wasm");
    assert!(filtered.verify_state_hash());

    // Reset filter and compare v1 -> v2 via both sequence and patch_id.
    let full = panel.reset_filter();
    assert_eq!(full.summary.visible_snapshot_count, 3);
    assert_eq!(
        full.summary.digest_verified_bps,
        MOD_CAPABILITY_POLICY_PANEL_BPS_SCALE
    );

    let diff_by_seq = panel.compare_versions(1, 2).expect("diff by seq");
    let diff_by_id = panel
        .compare_patch_ids("cap-alpha-v1", "cap-beta-v2")
        .expect("diff by patch id");
    assert_eq!(diff_by_seq, diff_by_id);
    assert_eq!(
        diff_by_seq.risk_transition.risk_transition,
        ModCapabilityPolicyRiskTransitionKind::Escalated
    );
    assert!(diff_by_seq.has_security_regression());
    assert!(
        diff_by_seq.baseline_diffs.iter().any(
            |d| d.mod_id == "mod.wasm" && d.diff_kind == ModCapabilityPolicyDiffKindView::Added
        )
    );
    assert!(
        diff_by_seq
            .operation_diffs
            .iter()
            .any(|d| d.mod_id == "mod.wasm" && d.after_dangerous_grant_count == 1)
    );

    // Standalone diff helper produces byte-identical digest.
    let row_v1 = panel
        .unfiltered_snapshot()
        .snapshots
        .iter()
        .find(|s| s.snapshot_seq == 1)
        .expect("v1 row");
    let row_v2 = panel
        .unfiltered_snapshot()
        .snapshots
        .iter()
        .find(|s| s.snapshot_seq == 2)
        .expect("v2 row");
    let standalone_diff = diff_mod_capability_policy_snapshots(row_v1, row_v2);
    assert_eq!(standalone_diff, diff_by_seq);

    // Binding compare pair updates panel snapshot & hash cleanly.
    let bound = panel.set_compare_pair(1, 2).expect("set compare pair");
    assert_eq!(
        bound.diff_digest_blake3_hex,
        diff_by_seq.diff_digest_blake3_hex
    );
    assert!(panel.snapshot().verify_state_hash());
}

#[test]
fn mod_capability_policy_panel_is_order_independent_and_roundtrips_ron_json() {
    let mut s1 = clean_snapshot(1, "cap-order-1", "auditor.a");
    let mut s2 = clean_snapshot(2, "cap-order-2", "auditor.b");
    s2.operations.push(ModCapabilityPolicyPatchOpInput {
        mod_id: "mod.audio".to_owned(),
        op_kind: ModCapabilityPatchOpKindView::Add,
        added_entry: Some(baseline_entry(
            "mod.audio",
            &["assets/audio/"],
            &[],
            &[],
            &[ModCapabilityHostApiView::DispatchAudioCue],
        )),
        removed_entry: None,
        fs_read_deltas: Vec::new(),
        fs_write_deltas: Vec::new(),
        network_domain_deltas: Vec::new(),
        script_budget_delta: None,
        host_capability_deltas: Vec::new(),
        rationale: "audio cues".to_owned(),
    });
    s2.preflight_audit.mods_added = 1;

    // Permuted version with reversed operations and reversed snapshot list.
    let mut s2_perm = s2.clone();
    s2_perm.operations.reverse();
    s1.preflight_audit.warnings = vec!["w-b".to_owned(), "w-a".to_owned()];
    let mut s1_perm = s1.clone();
    s1_perm.preflight_audit.warnings.reverse();

    let input_a = ModCapabilityPolicyPanelInput::new()
        .with_snapshots([s1, s2])
        .with_active_snapshot_seq(2)
        .with_compare_pair(1, 2);
    let input_b = ModCapabilityPolicyPanelInput::new()
        .with_snapshots([s2_perm, s1_perm])
        .with_active_snapshot_seq(2)
        .with_compare_pair(1, 2);

    let snap_a = ModCapabilityPolicyPanel::project(&input_a, &ModCapabilityPolicyFilter::default());
    let snap_b = ModCapabilityPolicyPanel::project(&input_b, &ModCapabilityPolicyFilter::default());

    assert_eq!(snap_a.state_hash_blake3_hex, snap_b.state_hash_blake3_hex);
    assert_eq!(snap_a, snap_b);

    let ron_a = snap_a.to_canonical_ron().expect("ron a");
    let ron_b = snap_b.to_canonical_ron().expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyPanelSnapshot::from_ron_str(&ron_a).expect("parse ron"),
        snap_a
    );

    let json_a = snap_a.to_canonical_json().expect("json a");
    let json_b = snap_b.to_canonical_json().expect("json b");
    assert_eq!(json_a, json_b);
    assert_eq!(
        ModCapabilityPolicyPanelSnapshot::from_json_str(&json_a).expect("parse json"),
        snap_a
    );
}

#[cfg(feature = "debug-overlay")]
#[test]
fn mod_capability_policy_panel_debug_overlay_readonly_persist_bridge_end_to_end() {
    use unbound_engine_persist::{
        ModCapabilityApprovalStatus, ModCapabilityHostApi, ModCapabilityPolicyBaselineEntry,
        ModCapabilityPolicyPatchOp, ModCapabilityPolicyPatchSnapshot,
        ModCapabilityPolicyPatchStore, ModCapabilityPolicyPatchStoreConfig,
        ModCapabilityPreflightAudit, ModCapabilityScriptBudget,
    };

    let temp_dir = std::env::temp_dir().join(format!(
        "unbound_mod_cap_policy_panel_it_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_dir);

    let store = ModCapabilityPolicyPatchStore::with_config(
        &temp_dir,
        ModCapabilityPolicyPatchStoreConfig {
            max_history: 10,
            max_quarantine_files: 5,
        },
    )
    .expect("init store");

    let entry_v1 = ModCapabilityPolicyBaselineEntry {
        mod_id: "mod.quest".to_owned(),
        fs_read_scopes: BTreeSet::from(["assets/quest".to_owned()]),
        fs_write_scopes: BTreeSet::new(),
        network_domain_allowlist: BTreeSet::new(),
        script_budget: ModCapabilityScriptBudget::default(),
        host_capabilities: BTreeSet::from([ModCapabilityHostApi::ReadVfsAssets]),
    };
    let op_v1 = ModCapabilityPolicyPatchOp::add(entry_v1.clone(), "register quest mod");
    let audit_v1 = ModCapabilityPreflightAudit::from_operations(
        "release-bot",
        10,
        std::slice::from_ref(&op_v1),
        BTreeMap::new(),
        Vec::new(),
        Vec::new(),
        ModCapabilityApprovalStatus::Approved,
    )
    .expect("build audit v1");
    let snap_v1 = ModCapabilityPolicyPatchSnapshot::with_metadata(
        1,
        1,
        "persist-cap-v1",
        "10".repeat(32),
        "20".repeat(32),
        BTreeMap::new(),
        vec![op_v1],
        audit_v1,
        BTreeSet::from(["v1".to_owned()]),
        BTreeMap::new(),
    )
    .expect("build snapshot v1");
    store.save_snapshot(&snap_v1).expect("save v1");

    let entry_v2 = ModCapabilityPolicyBaselineEntry {
        mod_id: "mod.sync".to_owned(),
        fs_read_scopes: BTreeSet::from(["assets/sync".to_owned()]),
        fs_write_scopes: BTreeSet::from(["workspace/sync".to_owned()]),
        network_domain_allowlist: BTreeSet::from(["sync.example.invalid".to_owned()]),
        script_budget: ModCapabilityScriptBudget::default(),
        host_capabilities: BTreeSet::from([
            ModCapabilityHostApi::ReadVfsAssets,
            ModCapabilityHostApi::OutboundNetworkHttp,
        ]),
    };
    let op_v2 = ModCapabilityPolicyPatchOp::add(entry_v2, "enable cloud sync mod");
    let mut approved = BTreeMap::new();
    approved.insert(
        "mod.sync".to_owned(),
        BTreeSet::from([ModCapabilityHostApi::OutboundNetworkHttp]),
    );
    let audit_v2 = ModCapabilityPreflightAudit::from_operations(
        "security-lead",
        20,
        std::slice::from_ref(&op_v2),
        approved,
        Vec::new(),
        Vec::new(),
        ModCapabilityApprovalStatus::ApprovedWithDangerousGrant,
    )
    .expect("build audit v2");
    let mut baseline_v2 = BTreeMap::new();
    baseline_v2.insert("mod.quest".to_owned(), entry_v1);
    let snap_v2 = ModCapabilityPolicyPatchSnapshot::with_metadata(
        2,
        2,
        "persist-cap-v2",
        "20".repeat(32),
        "30".repeat(32),
        baseline_v2,
        vec![op_v2],
        audit_v2,
        BTreeSet::from(["v2".to_owned()]),
        BTreeMap::new(),
    )
    .expect("build snapshot v2");
    store.save_snapshot(&snap_v2).expect("save v2");

    let panel =
        ModCapabilityPolicyPanel::from_persist_store_readonly(&store).expect("readonly bridge");
    let snap = panel.snapshot();
    assert_eq!(snap.summary.total_snapshot_count, 2);
    assert_eq!(snap.summary.active_snapshot_seq, Some(2));
    assert_eq!(
        snap.summary.active_patch_id.as_deref(),
        Some("persist-cap-v2")
    );
    assert_eq!(snap.summary.max_history_retention, Some(10));
    assert_eq!(snap.summary.max_quarantine_retention, Some(5));
    assert_eq!(snap.summary.digest_mismatch_snapshot_count, 0);
    assert_eq!(snap.summary.total_dangerous_grant_count, 1);
    assert_eq!(snap.summary.total_unapproved_dangerous_grant_count, 0);
    assert!(snap.version_diff.is_some());
    assert!(snap.verify_state_hash());

    let _ = std::fs::remove_dir_all(&temp_dir);
}
