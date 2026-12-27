use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION, ModCapabilityApprovalStatus,
    ModCapabilityBlockingFinding, ModCapabilityBudgetDelta, ModCapabilityDomainDelta,
    ModCapabilityHostApi, ModCapabilityHostApiDelta, ModCapabilityPatchOpKind,
    ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyPatchDiffKind,
    ModCapabilityPolicyPatchFaultInjection, ModCapabilityPolicyPatchOp,
    ModCapabilityPolicyPatchRecoverySource, ModCapabilityPolicyPatchSnapshot,
    ModCapabilityPolicyPatchStore, ModCapabilityPolicyPatchStoreConfig,
    ModCapabilityPolicyPatchStoreError, ModCapabilityPreflightAudit, ModCapabilityRiskLevel,
    ModCapabilityScopeDelta, ModCapabilityScriptBudget, ModCapabilitySetOpKind,
    diff_mod_capability_policy_patch_snapshots,
    parse_mod_capability_policy_patch_snapshot_json_bytes,
    parse_mod_capability_policy_patch_snapshot_json_str,
    parse_mod_capability_policy_patch_snapshot_ron_bytes,
    parse_mod_capability_policy_patch_snapshot_ron_str,
    to_canonical_mod_capability_policy_patch_snapshot_json_into,
    to_canonical_mod_capability_policy_patch_snapshot_ron_into, validate_capability_fs_scope,
    validate_capability_network_domain, validate_capability_policy_patch_id,
};

fn digest_hex(seed: &[u8]) -> String {
    blake3::hash(seed).to_hex().to_string()
}

fn sample_baseline_entry(mod_id: &str) -> ModCapabilityPolicyBaselineEntry {
    let mut entry =
        ModCapabilityPolicyBaselineEntry::new(mod_id, ModCapabilityScriptBudget::default());
    entry
        .fs_read_scopes
        .insert(String::from("mods/shared/assets"));
    entry
        .fs_write_scopes
        .insert(String::from("saves/mod_state"));
    entry
        .network_domain_allowlist
        .insert(String::from("assets.example.org"));
    entry
        .host_capabilities
        .insert(ModCapabilityHostApi::ReadVfsAssets);
    entry
        .host_capabilities
        .insert(ModCapabilityHostApi::EmitGameplayEvents);
    entry
}

fn build_snapshot(
    seq: u64,
    include_dangerous: bool,
    blocked: bool,
) -> ModCapabilityPolicyPatchSnapshot {
    let mut baseline = BTreeMap::new();
    let alpha = sample_baseline_entry("mod.alpha");
    let beta = sample_baseline_entry("mod.beta");
    baseline.insert(alpha.mod_id.clone(), alpha.clone());
    baseline.insert(beta.mod_id.clone(), beta.clone());

    let mut host_deltas = vec![ModCapabilityHostApiDelta {
        op: ModCapabilitySetOpKind::Grant,
        capability: ModCapabilityHostApi::PersistModSaveData,
    }];
    if include_dangerous {
        host_deltas.push(ModCapabilityHostApiDelta {
            op: ModCapabilitySetOpKind::Grant,
            capability: ModCapabilityHostApi::OutboundNetworkHttp,
        });
    }
    host_deltas.sort_by_key(|d| d.capability);

    let modify_alpha = ModCapabilityPolicyPatchOp {
        mod_id: String::from("mod.alpha"),
        op_kind: ModCapabilityPatchOpKind::Modify,
        added_entry: None,
        removed_entry: None,
        fs_read_deltas: vec![ModCapabilityScopeDelta {
            op: ModCapabilitySetOpKind::Grant,
            scope: String::from("mods/alpha/data"),
        }],
        fs_write_deltas: Vec::new(),
        network_domain_deltas: vec![ModCapabilityDomainDelta {
            op: ModCapabilitySetOpKind::Grant,
            domain: String::from("cdn.example.org"),
        }],
        script_budget_delta: Some(ModCapabilityBudgetDelta {
            previous: ModCapabilityScriptBudget::default(),
            next: ModCapabilityScriptBudget {
                max_ops_per_tick: 120_000,
                max_heap_bytes: 20 * 1024 * 1024,
                max_frame_budget_us: 4_500,
                max_call_depth: 64,
            },
        }),
        host_capability_deltas: host_deltas,
        rationale: format!("policy revision seq {seq}"),
    };

    let remove_beta = ModCapabilityPolicyPatchOp::remove(beta, "deprecate beta mod policy");

    let mut gamma =
        ModCapabilityPolicyBaselineEntry::new("mod.gamma", ModCapabilityScriptBudget::default());
    gamma
        .fs_read_scopes
        .insert(String::from("mods/gamma/locale"));
    gamma
        .host_capabilities
        .insert(ModCapabilityHostApi::ReadVfsAssets);
    let add_gamma = ModCapabilityPolicyPatchOp::add(gamma, "introduce gamma sandbox policy");

    let operations = vec![modify_alpha, remove_beta, add_gamma];

    let mut approved_dangerous = BTreeMap::new();
    if include_dangerous && !blocked {
        let mut caps = BTreeSet::new();
        caps.insert(ModCapabilityHostApi::OutboundNetworkHttp);
        approved_dangerous.insert(String::from("mod.alpha"), caps);
    }

    let blocking_findings = if blocked {
        vec![ModCapabilityBlockingFinding {
            code: String::from("UnapprovedDangerousCapabilityElevation"),
            mod_id: Some(String::from("mod.alpha")),
            field: String::from("host_capabilities"),
            detail: String::from("OutboundNetworkHttp elevation lacks explicit approval"),
        }]
    } else {
        Vec::new()
    };

    let approval_status = if blocked {
        ModCapabilityApprovalStatus::Rejected
    } else if include_dangerous {
        ModCapabilityApprovalStatus::ApprovedWithDangerousGrant
    } else {
        ModCapabilityApprovalStatus::Approved
    };

    let audit = ModCapabilityPreflightAudit::from_operations(
        "security-policy-gate",
        seq * 10,
        &operations,
        approved_dangerous,
        blocking_findings,
        vec![String::from("review network allowlist expansion")],
        approval_status,
    )
    .expect("valid preflight audit");

    let mut tags = BTreeSet::new();
    tags.insert(String::from("sandbox"));
    tags.insert(format!("rev-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("ticket"), format!("sec-{seq}"));

    ModCapabilityPolicyPatchSnapshot::with_metadata(
        seq,
        seq + 100,
        format!("cap-patch-v{seq}"),
        digest_hex(format!("base-{seq}").as_bytes()),
        digest_hex(format!("target-{seq}").as_bytes()),
        baseline,
        operations,
        audit,
        tags,
        metadata,
    )
    .expect("valid capability policy patch snapshot")
}

#[test]
fn atomic_save_load_duplicate_patch_id_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModCapabilityPolicyPatchStore::new(temp.path());

    assert!(store.load_active().expect("load empty").is_none());

    let snap1 = build_snapshot(1, false, false);
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.logical_patch_version, 101);
    assert_eq!(report1.previous_active_seq, None);
    assert_eq!(report1.retained_history_count, 1);
    assert_eq!(
        store.load_active().expect("load seq 1"),
        Some(snap1.clone())
    );

    let non_monotonic = build_snapshot(1, false, false);
    assert!(matches!(
        store.save_snapshot(&non_monotonic),
        Err(ModCapabilityPolicyPatchStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1,
        })
    ));

    let mut dup_patch_id = build_snapshot(2, false, false);
    dup_patch_id.patch_id = snap1.patch_id.clone();
    dup_patch_id.payload_blake3_hex = dup_patch_id.compute_payload_blake3_hex();
    dup_patch_id.content_blake3_hex = dup_patch_id.compute_content_blake3_hex();
    assert!(matches!(
        store.save_snapshot(&dup_patch_id),
        Err(ModCapabilityPolicyPatchStoreError::DuplicatePatchId { .. })
    ));

    let snap2 = build_snapshot(2, true, false);
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModCapabilityPolicyPatchFaultInjection::FailBeforeReplace
        ),
        Err(ModCapabilityPolicyPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active intact after FailBeforeReplace"),
        Some(snap1.clone())
    );
    assert!(!store.history_snapshot_path(2).exists());

    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModCapabilityPolicyPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModCapabilityPolicyPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active intact after FailDuringReplaceRollback"),
        Some(snap1.clone())
    );
    assert!(!store.history_snapshot_path(2).exists());

    let report2 = store.save_snapshot(&snap2).expect("save seq 2 cleanly");
    assert_eq!(report2.previous_active_seq, Some(1));
    assert_eq!(report2.saved_seq, 2);
    assert_eq!(store.load_active().expect("load seq 2"), Some(snap2));
}

#[test]
fn preflight_audit_validation_scope_domain_guards_and_preview_resulting_policy() {
    assert!(validate_capability_policy_patch_id("cap-patch_1.0").is_ok());
    assert!(validate_capability_policy_patch_id("BadPatch").is_err());
    assert!(validate_capability_fs_scope("mods/alpha/data").is_ok());
    assert!(validate_capability_fs_scope("mods/*/data").is_err());
    assert!(validate_capability_fs_scope("../escape").is_err());
    assert!(validate_capability_fs_scope("engine/internal/secrets").is_err());
    assert!(validate_capability_network_domain("api.example.org").is_ok());
    assert!(validate_capability_network_domain("*.example.org").is_err());
    assert!(validate_capability_network_domain("127.0.0.1").is_err());
    assert!(validate_capability_network_domain("service.internal").is_err());
    assert!(validate_capability_network_domain("API.Example.org").is_err());

    let snap = build_snapshot(1, true, false);
    let resulting = snap
        .preview_resulting_policy()
        .expect("preview resulting policy");
    assert!(resulting.contains_key("mod.alpha"));
    assert!(!resulting.contains_key("mod.beta"));
    assert!(resulting.contains_key("mod.gamma"));

    let alpha = resulting.get("mod.alpha").expect("mod.alpha present");
    assert!(alpha.fs_read_scopes.contains("mods/alpha/data"));
    assert!(alpha.network_domain_allowlist.contains("cdn.example.org"));
    assert!(
        alpha
            .host_capabilities
            .contains(&ModCapabilityHostApi::OutboundNetworkHttp)
    );
    assert_eq!(alpha.script_budget.max_ops_per_tick, 120_000);

    let blocked_snap = build_snapshot(2, true, true);
    assert_eq!(
        blocked_snap.preflight_audit.overall_risk,
        ModCapabilityRiskLevel::Blocked
    );
    assert_eq!(
        blocked_snap.preflight_audit.approval_status,
        ModCapabilityApprovalStatus::Rejected
    );
    assert_eq!(blocked_snap.preflight_audit.blocking_count, 1);

    let mut invalid_approved_dangerous = snap.clone();
    invalid_approved_dangerous.preflight_audit.approval_status =
        ModCapabilityApprovalStatus::Approved;
    invalid_approved_dangerous.payload_blake3_hex =
        invalid_approved_dangerous.compute_payload_blake3_hex();
    invalid_approved_dangerous.content_blake3_hex =
        invalid_approved_dangerous.compute_content_blake3_hex();
    assert!(matches!(
        invalid_approved_dangerous.validate(),
        Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit { .. })
    ));

    let mut tampered_payload = snap.clone();
    tampered_payload.operations[0].rationale = String::from("tampered without recomputing digest");
    assert!(matches!(
        tampered_payload.validate(),
        Err(ModCapabilityPolicyPatchStoreError::IntegrityMismatch { .. })
    ));

    let mut bad_schema = snap;
    bad_schema.schema_version = MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION + 99;
    assert!(matches!(
        bad_schema.validate(),
        Err(ModCapabilityPolicyPatchStoreError::UnsupportedSchemaVersion { .. })
    ));
}

#[test]
fn bounded_history_pruning_inspect_rollback_by_seq_and_patch_id_and_diff() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModCapabilityPolicyPatchStore::with_config(
        temp.path(),
        ModCapabilityPolicyPatchStoreConfig {
            max_history: 3,
            max_quarantine_files: 4,
        },
    )
    .expect("valid config");

    for seq in 1..=5 {
        let snap = build_snapshot(seq, seq % 2 == 0, false);
        let report = store.save_snapshot(&snap).expect("save seq");
        if seq <= 3 {
            assert!(report.pruned_sequences.is_empty());
        } else {
            assert_eq!(report.pruned_sequences, vec![seq - 3]);
        }
        assert_eq!(report.retained_history_count, (seq as usize).min(3));
    }

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.snapshot_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    let by_patch = store
        .load_history_by_patch_id("cap-patch-v4")
        .expect("inspect by patch_id");
    assert_eq!(by_patch.snapshot_seq, 4);
    assert_eq!(by_patch.logical_patch_version, 104);

    let diff = store.diff_sequences(3, 4).expect("diff seq 3 -> 4");
    assert!(!diff.is_empty());
    assert!(diff.approval_status_changed);
    assert!(diff.overall_risk_changed);
    assert_eq!(diff.dangerous_grant_delta, 1);
    assert_eq!(diff.operation_diffs.len(), 1);
    assert_eq!(diff.operation_diffs[0].mod_id, "mod.alpha");
    assert_eq!(
        diff.operation_diffs[0].kind,
        ModCapabilityPolicyPatchDiffKind::Modified
    );
    assert!(diff.added_tags.contains("rev-4"));
    assert!(diff.removed_tags.contains("rev-3"));

    let diff_repeat = diff_mod_capability_policy_patch_snapshots(
        &store.load_history_sequence(3).expect("load 3"),
        &store.load_history_sequence(4).expect("load 4"),
    )
    .expect("repeat diff");
    assert_eq!(diff, diff_repeat);

    let rb_seq = store.rollback_to_sequence(3).expect("rollback to seq 3");
    assert_eq!(rb_seq.previous_active_seq, Some(5));
    assert_eq!(rb_seq.restored_seq, 3);
    assert_eq!(
        store
            .load_active()
            .expect("active seq 3")
            .map(|s| s.snapshot_seq),
        Some(3)
    );

    let rb_patch = store
        .rollback_to_patch_id("cap-patch-v4")
        .expect("rollback to patch_id");
    assert_eq!(rb_patch.previous_active_seq, Some(3));
    assert_eq!(rb_patch.restored_seq, 4);
    assert_eq!(rb_patch.restored_patch_id, "cap-patch-v4");
    assert_eq!(
        store
            .load_active()
            .expect("active seq 4")
            .map(|s| s.snapshot_seq),
        Some(4)
    );
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModCapabilityPolicyPatchStore::with_config(
        temp.path(),
        ModCapabilityPolicyPatchStoreConfig {
            max_history: 4,
            max_quarantine_files: 2,
        },
    )
    .expect("valid config");

    let snap1 = build_snapshot(1, false, false);
    let snap2 = build_snapshot(2, true, false);
    store.save_snapshot(&snap1).expect("save 1");

    // 1. 模拟半写崩溃（保留 .bak 和 .tmp，损坏 active），自愈从 .bak 恢复 seq 1
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModCapabilityPolicyPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModCapabilityPolicyPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    let safe_outcome = store.load_active_safe().expect("safe load after crash");
    let rec_report = safe_outcome
        .recovery_report
        .expect("recovery report present");
    assert!(rec_report.had_recovery_actions());
    assert_eq!(
        rec_report.active_recovery_source,
        ModCapabilityPolicyPatchRecoverySource::BackupFile
    );
    assert_eq!(rec_report.active_seq, Some(1));
    assert!(!rec_report.removed_temp_files.is_empty());
    assert_eq!(rec_report.quarantined_files.len(), 1);
    assert_eq!(safe_outcome.snapshot, Some(snap1.clone()));

    // 2. 损坏 active（无 .bak）时从最新有效历史快照降级恢复（seq 2 已先落盘到 history）
    fs::write(store.active_snapshot_path(), b"corrupted ron payload {{{").expect("corrupt active");
    let outcome_hist = store
        .load_active_safe()
        .expect("safe load fallback to history");
    let report_hist = outcome_hist
        .recovery_report
        .expect("history recovery report");
    assert_eq!(
        report_hist.active_recovery_source,
        ModCapabilityPolicyPatchRecoverySource::LatestValidHistory
    );
    assert_eq!(report_hist.active_seq, Some(2));
    assert_eq!(outcome_hist.snapshot, Some(snap2));

    // 3. 全部历史与 active 均损坏时安全降级为空状态，且隔离区受 max_quarantine_files 限制
    fs::write(
        store.active_snapshot_path(),
        b"(schema_version: 999, snapshot_seq: 1)",
    )
    .expect("corrupt active schema");
    for seq in [1_u64, 2_u64] {
        fs::write(store.history_snapshot_path(seq), b"broken history").expect("corrupt history");
    }
    let outcome_empty = store
        .load_active_safe()
        .expect("safe load degraded to empty");
    let report_empty = outcome_empty
        .recovery_report
        .expect("empty recovery report");
    assert_eq!(
        report_empty.active_recovery_source,
        ModCapabilityPolicyPatchRecoverySource::DegradedToEmpty
    );
    assert_eq!(report_empty.active_seq, None);
    assert!(outcome_empty.snapshot.is_none());

    let quarantined = store.list_quarantined_files().expect("list quarantine");
    assert!(quarantined.len() <= 2);
}

#[test]
fn canonical_ron_json_roundtrip_crlf_lf_and_into_buffer_reuse() {
    let snap = build_snapshot(7, true, false);

    let mut ron_buf = String::from("dirty prefix to be cleared");
    to_canonical_mod_capability_policy_patch_snapshot_ron_into(&snap, &mut ron_buf)
        .expect("encode ron into");
    assert!(ron_buf.ends_with('\n'));
    assert!(!ron_buf.contains('\r'));
    assert_eq!(ron_buf, snap.to_canonical_ron().expect("encode ron"));

    let ron_crlf = ron_buf.replace('\n', "\r\n");
    let parsed_ron =
        parse_mod_capability_policy_patch_snapshot_ron_str(&ron_crlf).expect("parse ron crlf");
    assert_eq!(parsed_ron, snap);
    let parsed_ron_bytes =
        parse_mod_capability_policy_patch_snapshot_ron_bytes(ron_buf.as_bytes(), "roundtrip.ron")
            .expect("parse ron bytes");
    assert_eq!(parsed_ron_bytes, snap);

    let mut json_buf = String::from("dirty prefix to be cleared");
    to_canonical_mod_capability_policy_patch_snapshot_json_into(&snap, &mut json_buf)
        .expect("encode json into");
    assert!(json_buf.ends_with('\n'));
    assert!(!json_buf.contains('\r'));
    assert_eq!(json_buf, snap.to_canonical_json().expect("encode json"));

    let json_crlf = json_buf.replace('\n', "\r\n");
    let parsed_json =
        parse_mod_capability_policy_patch_snapshot_json_str(&json_crlf).expect("parse json crlf");
    assert_eq!(parsed_json, snap);
    let parsed_json_bytes = parse_mod_capability_policy_patch_snapshot_json_bytes(
        json_buf.as_bytes(),
        "roundtrip.json",
    )
    .expect("parse json bytes");
    assert_eq!(parsed_json_bytes, snap);

    // 未知字段必须被严格拒绝（RON 与 JSON 双端）
    let bad_json = json_buf.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"unexpected_field\": true,",
        1,
    );
    assert!(matches!(
        parse_mod_capability_policy_patch_snapshot_json_str(&bad_json),
        Err(ModCapabilityPolicyPatchStoreError::JsonCodec { .. })
    ));

    let bad_ron = ron_buf.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    unexpected_field: true,",
        1,
    );
    assert!(matches!(
        parse_mod_capability_policy_patch_snapshot_ron_str(&bad_ron),
        Err(ModCapabilityPolicyPatchStoreError::RonCodec { .. })
    ));
}
