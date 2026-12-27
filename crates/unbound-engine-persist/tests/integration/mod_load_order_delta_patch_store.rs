use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION, ModLoadOrderApprovalVerdict,
    ModLoadOrderConflictFinding, ModLoadOrderConflictKind, ModLoadOrderDeltaOp,
    ModLoadOrderDeltaOpKind, ModLoadOrderDeltaPatchDiffKind, ModLoadOrderDeltaPatchFaultInjection,
    ModLoadOrderDeltaPatchRecoverySource, ModLoadOrderDeltaPatchSnapshot,
    ModLoadOrderDeltaPatchStore, ModLoadOrderDeltaPatchStoreConfig,
    ModLoadOrderDeltaPatchStoreError, ModLoadOrderEntry, ModLoadOrderPreflightAudit,
    ModLoadOrderRiskLevel, audit_load_order_conflicts, diff_mod_load_order_delta_patch_snapshots,
    parse_mod_load_order_delta_patch_snapshot_json_bytes,
    parse_mod_load_order_delta_patch_snapshot_json_str,
    parse_mod_load_order_delta_patch_snapshot_ron_bytes,
    parse_mod_load_order_delta_patch_snapshot_ron_str,
    to_canonical_mod_load_order_delta_patch_snapshot_json_into,
    to_canonical_mod_load_order_delta_patch_snapshot_ron_into, validate_load_order_override_domain,
    validate_load_order_patch_id,
};

fn digest_hex(seed: &[u8]) -> String {
    blake3::hash(seed).to_hex().to_string()
}

fn sample_baseline() -> BTreeMap<String, ModLoadOrderEntry> {
    let mut baseline = BTreeMap::new();

    let mut core = ModLoadOrderEntry::new("mod.core", 10, true, true);
    core.override_domains.insert(String::from("engine/rules"));

    let mut alpha = ModLoadOrderEntry::new("mod.alpha", 20, true, false);
    alpha.load_after.insert(String::from("mod.core"));
    alpha
        .override_domains
        .insert(String::from("assets/textures"));

    let mut beta = ModLoadOrderEntry::new("mod.beta", 30, true, false);
    beta.load_after.insert(String::from("mod.core"));
    beta.override_domains
        .insert(String::from("gameplay/balance"));

    let mut legacy = ModLoadOrderEntry::new("mod.legacy", 40, true, false);
    legacy.override_domains.insert(String::from("ui/hud"));

    baseline.insert(core.mod_id.clone(), core);
    baseline.insert(alpha.mod_id.clone(), alpha);
    baseline.insert(beta.mod_id.clone(), beta);
    baseline.insert(legacy.mod_id.clone(), legacy);
    baseline
}

fn build_snapshot(
    seq: u64,
    include_conflict_override: bool,
    blocked: bool,
) -> ModLoadOrderDeltaPatchSnapshot {
    let baseline = sample_baseline();
    let legacy_entry = baseline.get("mod.legacy").expect("mod.legacy").clone();

    let mut reorder_alpha =
        ModLoadOrderDeltaOp::reorder("mod.alpha", 20, 18, format!("tune alpha slot seq {seq}"));
    reorder_alpha
        .added_load_before
        .insert(String::from("mod.beta"));

    let disable_beta = ModLoadOrderDeltaOp::disable("mod.beta", "disable beta during balance pass");
    let remove_legacy = ModLoadOrderDeltaOp::remove(legacy_entry, "remove obsolete legacy mod");

    let mut gamma = ModLoadOrderEntry::new("mod.gamma", 25, true, false);
    gamma.load_after.insert(String::from("mod.core"));
    gamma.override_domains.insert(String::from("audio/sfx"));
    let insert_gamma = ModLoadOrderDeltaOp::insert(gamma, "insert gamma audio pack");

    let mut operations = vec![reorder_alpha, disable_beta, remove_legacy, insert_gamma];

    let mut approved_domains = BTreeSet::new();
    if include_conflict_override {
        let mut override_core = ModLoadOrderDeltaOp::conflict_override(
            "mod.core",
            "assets/textures",
            "arbitrate texture override conflict in favor of core",
        );
        override_core
            .added_override_domains
            .insert(String::from("assets/textures"));
        operations.push(override_core);
        if !blocked {
            approved_domains.insert(String::from("assets/textures"));
        }
    }

    let findings = if blocked {
        vec![ModLoadOrderConflictFinding {
            kind: ModLoadOrderConflictKind::LockedSlotTampered,
            code: String::from("LOAD_ORDER_LOCKED_SLOT_TAMPERED"),
            mod_id: String::from("mod.core"),
            related_mod_id: None,
            domain: Some(String::from("assets/textures")),
            detail: String::from("locked core mod override lacks approval"),
            blocking: true,
        }]
    } else {
        Vec::new()
    };

    let approval_verdict = if blocked {
        ModLoadOrderApprovalVerdict::Rejected
    } else if include_conflict_override {
        ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride
    } else {
        ModLoadOrderApprovalVerdict::Approved
    };

    let audit = ModLoadOrderPreflightAudit::from_operations(
        "load-order-policy-gate",
        seq * 10,
        &operations,
        approved_domains,
        findings,
        vec![String::from("verify texture override precedence")],
        approval_verdict,
    )
    .expect("valid preflight audit");

    let mut tags = BTreeSet::new();
    tags.insert(String::from("load-order"));
    tags.insert(format!("rev-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("ticket"), format!("lo-{seq}"));

    ModLoadOrderDeltaPatchSnapshot::with_metadata(
        seq,
        seq + 100,
        format!("lo-patch-v{seq}"),
        digest_hex(format!("base-{seq}").as_bytes()),
        digest_hex(format!("target-{seq}").as_bytes()),
        baseline,
        operations,
        audit,
        tags,
        metadata,
    )
    .expect("valid load order delta patch snapshot")
}

#[test]
fn atomic_save_load_duplicate_patch_id_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModLoadOrderDeltaPatchStore::new(temp.path());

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
        Err(ModLoadOrderDeltaPatchStoreError::NonMonotonicSequence {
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
        Err(ModLoadOrderDeltaPatchStoreError::DuplicatePatchId { .. })
    ));

    let snap2 = build_snapshot(2, true, false);
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModLoadOrderDeltaPatchFaultInjection::FailBeforeReplace
        ),
        Err(ModLoadOrderDeltaPatchStoreError::RolledBack { .. })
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
            ModLoadOrderDeltaPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModLoadOrderDeltaPatchStoreError::RolledBack { .. })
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
fn preflight_audit_conflict_detection_locked_slot_guard_and_preview() {
    assert!(validate_load_order_patch_id("lo-patch_1.0").is_ok());
    assert!(validate_load_order_patch_id("BadPatch").is_err());
    assert!(validate_load_order_override_domain("assets/textures").is_ok());
    assert!(validate_load_order_override_domain("assets/*/textures").is_err());
    assert!(validate_load_order_override_domain("../escape").is_err());
    assert!(validate_load_order_override_domain("engine/internal/hooks").is_err());

    let snap = build_snapshot(1, true, false);
    let resulting = snap
        .preview_resulting_load_order()
        .expect("preview resulting load order");
    assert_eq!(resulting.get("mod.alpha").expect("alpha").priority_slot, 18);
    assert!(
        resulting
            .get("mod.alpha")
            .expect("alpha")
            .load_before
            .contains("mod.beta")
    );
    assert!(!resulting.get("mod.beta").expect("beta").enabled);
    assert!(!resulting.contains_key("mod.legacy"));
    assert!(resulting.contains_key("mod.gamma"));
    assert!(
        resulting
            .get("mod.core")
            .expect("core")
            .override_domains
            .contains("assets/textures")
    );

    // 审计目标加载顺序应检测到 mod.alpha 与 mod.core 在 assets/textures 上的覆盖域冲突
    let conflicts = audit_load_order_conflicts(&resulting);
    assert!(conflicts.iter().any(|f| {
        f.kind == ModLoadOrderConflictKind::OverrideDomainConflict
            && f.domain.as_deref() == Some("assets/textures")
    }));

    // 尝试对 locked 条目直接执行 Reorder 必须在 preview 阶段被拒绝
    let baseline = sample_baseline();
    let bad_reorder = ModLoadOrderDeltaOp::reorder("mod.core", 10, 5, "illegal locked reorder");
    let bad_audit = ModLoadOrderPreflightAudit::from_operations(
        "auditor",
        1,
        std::slice::from_ref(&bad_reorder),
        BTreeSet::new(),
        Vec::new(),
        Vec::new(),
        ModLoadOrderApprovalVerdict::Approved,
    )
    .expect("audit");
    let locked_tamper_snap = ModLoadOrderDeltaPatchSnapshot::new(
        1,
        1,
        "lo-locked-tamper",
        digest_hex(b"base"),
        digest_hex(b"target"),
        baseline,
        vec![bad_reorder],
        bad_audit,
    )
    .expect("snapshot builds");
    assert!(matches!(
        locked_tamper_snap.preview_resulting_load_order(),
        Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation { .. })
    ));

    // 含阻断发现的快照必须为 Blocked 且拒绝常规 Approved
    let blocked_snap = build_snapshot(2, true, true);
    assert_eq!(
        blocked_snap.preflight_audit.risk_level,
        ModLoadOrderRiskLevel::Blocked
    );
    assert_eq!(
        blocked_snap.preflight_audit.approval_verdict,
        ModLoadOrderApprovalVerdict::Rejected
    );
    assert_eq!(blocked_snap.preflight_audit.blocking_count, 1);

    // 含 ConflictOverride 但未用 ApprovedWithConflictOverride 必须被校验拒绝
    let mut invalid_override_verdict = snap.clone();
    invalid_override_verdict.preflight_audit.approval_verdict =
        ModLoadOrderApprovalVerdict::Approved;
    invalid_override_verdict.payload_blake3_hex =
        invalid_override_verdict.compute_payload_blake3_hex();
    invalid_override_verdict.content_blake3_hex =
        invalid_override_verdict.compute_content_blake3_hex();
    assert!(matches!(
        invalid_override_verdict.validate(),
        Err(ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit { .. })
    ));

    // 双层 BLAKE3 篡改检测与不兼容 Schema 版本检测
    let mut tampered_payload = snap.clone();
    tampered_payload.operations[0].rationale = String::from("tampered without digest recompute");
    assert!(matches!(
        tampered_payload.validate(),
        Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    let mut bad_schema = snap;
    bad_schema.schema_version = MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION + 99;
    assert!(matches!(
        bad_schema.validate(),
        Err(ModLoadOrderDeltaPatchStoreError::UnsupportedSchemaVersion { .. })
    ));
}

#[test]
fn bounded_history_pruning_inspect_rollback_by_seq_and_patch_id_and_diff() {
    let temp = TempDir::new().expect("temp dir");
    let store = ModLoadOrderDeltaPatchStore::with_config(
        temp.path(),
        ModLoadOrderDeltaPatchStoreConfig {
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
        .load_history_by_patch_id("lo-patch-v4")
        .expect("inspect by patch_id");
    assert_eq!(by_patch.snapshot_seq, 4);
    assert_eq!(by_patch.logical_patch_version, 104);

    let diff = store.diff_sequences(3, 4).expect("diff seq 3 -> 4");
    assert!(!diff.is_empty());
    assert!(diff.approval_verdict_changed);
    assert!(diff.risk_level_changed);
    assert_eq!(diff.conflict_override_delta, 1);
    assert!(diff.operation_diffs.iter().any(|d| {
        d.mod_id == "mod.core"
            && d.kind == ModLoadOrderDeltaPatchDiffKind::Added
            && d.after_op == Some(ModLoadOrderDeltaOpKind::ConflictOverride)
    }));
    assert!(diff.added_tags.contains("rev-4"));
    assert!(diff.removed_tags.contains("rev-3"));
    assert!(diff.changed_metadata_keys.contains("ticket"));

    let diff_repeat = diff_mod_load_order_delta_patch_snapshots(
        &store.load_history_sequence(3).expect("load 3"),
        &store.load_history_sequence(4).expect("load 4"),
    )
    .expect("repeat diff");
    assert_eq!(diff, diff_repeat);
    assert_eq!(diff.diff_blake3_hex, diff_repeat.diff_blake3_hex);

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
        .rollback_to_patch_id("lo-patch-v4")
        .expect("rollback to patch_id");
    assert_eq!(rb_patch.previous_active_seq, Some(3));
    assert_eq!(rb_patch.restored_seq, 4);
    assert_eq!(rb_patch.restored_patch_id, "lo-patch-v4");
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
    let store = ModLoadOrderDeltaPatchStore::with_config(
        temp.path(),
        ModLoadOrderDeltaPatchStoreConfig {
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
            ModLoadOrderDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModLoadOrderDeltaPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    let safe_outcome = store.load_active_safe().expect("safe load after crash");
    let rec_report = safe_outcome
        .recovery_report
        .expect("recovery report present");
    assert!(rec_report.had_recovery_actions());
    assert_eq!(
        rec_report.active_recovery_source,
        ModLoadOrderDeltaPatchRecoverySource::BackupFile
    );
    assert_eq!(rec_report.active_seq, Some(1));
    assert!(!rec_report.removed_temp_files.is_empty());
    assert_eq!(rec_report.quarantined_files.len(), 1);
    assert_eq!(safe_outcome.snapshot, Some(snap1));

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
        ModLoadOrderDeltaPatchRecoverySource::LatestValidHistory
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
        ModLoadOrderDeltaPatchRecoverySource::DegradedToEmpty
    );
    assert_eq!(report_empty.active_seq, None);
    assert!(outcome_empty.snapshot.is_none());

    let quarantined = store.list_quarantined_files().expect("list quarantine");
    assert!(quarantined.len() <= 2);
}

#[test]
fn cross_input_order_determinism_and_ron_json_roundtrip_into_buffer_reuse() {
    // 反向插入操作、标签与基线条目，验证双层摘要与 RON/JSON 逐字节一致
    let baseline_a = sample_baseline();
    let mut baseline_b = BTreeMap::new();
    for (k, v) in baseline_a.iter().rev() {
        baseline_b.insert(k.clone(), v.clone());
    }

    let op_alpha = ModLoadOrderDeltaOp::pin_top("mod.alpha", 20, 5, false, true, "pin alpha top");
    let op_beta = ModLoadOrderDeltaOp::disable("mod.beta", "disable beta");
    let ops_a = vec![op_alpha.clone(), op_beta.clone()];
    let ops_b = vec![op_beta, op_alpha];

    let audit_a = ModLoadOrderPreflightAudit::from_operations(
        "determinism-check",
        77,
        &ops_a,
        BTreeSet::new(),
        Vec::new(),
        Vec::new(),
        ModLoadOrderApprovalVerdict::Approved,
    )
    .expect("audit a");
    let audit_b = ModLoadOrderPreflightAudit::from_operations(
        "determinism-check",
        77,
        &ops_b,
        BTreeSet::new(),
        Vec::new(),
        Vec::new(),
        ModLoadOrderApprovalVerdict::Approved,
    )
    .expect("audit b");

    let mut tags_a = BTreeSet::new();
    tags_a.insert(String::from("alpha"));
    tags_a.insert(String::from("zeta"));
    let mut tags_b = BTreeSet::new();
    tags_b.insert(String::from("zeta"));
    tags_b.insert(String::from("alpha"));

    let snap_a = ModLoadOrderDeltaPatchSnapshot::with_metadata(
        7,
        107,
        "lo-det-v7",
        digest_hex(b"base-det"),
        digest_hex(b"target-det"),
        baseline_a,
        ops_a,
        audit_a,
        tags_a,
        BTreeMap::new(),
    )
    .expect("snap a");
    let snap_b = ModLoadOrderDeltaPatchSnapshot::with_metadata(
        7,
        107,
        "lo-det-v7",
        digest_hex(b"base-det"),
        digest_hex(b"target-det"),
        baseline_b,
        ops_b,
        audit_b,
        tags_b,
        BTreeMap::new(),
    )
    .expect("snap b");

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.payload_blake3_hex, snap_b.payload_blake3_hex);
    assert_eq!(snap_a.content_blake3_hex, snap_b.content_blake3_hex);

    let mut ron_buf = String::from("dirty prefix to be cleared");
    to_canonical_mod_load_order_delta_patch_snapshot_ron_into(&snap_a, &mut ron_buf)
        .expect("encode ron into");
    assert!(ron_buf.ends_with('\n'));
    assert!(!ron_buf.contains('\r'));
    assert_eq!(ron_buf, snap_b.to_canonical_ron().expect("encode ron b"));

    let ron_crlf = ron_buf.replace('\n', "\r\n");
    let parsed_ron =
        parse_mod_load_order_delta_patch_snapshot_ron_str(&ron_crlf).expect("parse ron crlf");
    assert_eq!(parsed_ron, snap_a);
    let parsed_ron_bytes =
        parse_mod_load_order_delta_patch_snapshot_ron_bytes(ron_buf.as_bytes(), "roundtrip.ron")
            .expect("parse ron bytes");
    assert_eq!(parsed_ron_bytes, snap_a);

    let mut json_buf = String::from("dirty prefix to be cleared");
    to_canonical_mod_load_order_delta_patch_snapshot_json_into(&snap_a, &mut json_buf)
        .expect("encode json into");
    assert!(json_buf.ends_with('\n'));
    assert!(!json_buf.contains('\r'));
    assert_eq!(json_buf, snap_b.to_canonical_json().expect("encode json b"));

    let json_crlf = json_buf.replace('\n', "\r\n");
    let parsed_json =
        parse_mod_load_order_delta_patch_snapshot_json_str(&json_crlf).expect("parse json crlf");
    assert_eq!(parsed_json, snap_a);
    let parsed_json_bytes =
        parse_mod_load_order_delta_patch_snapshot_json_bytes(json_buf.as_bytes(), "roundtrip.json")
            .expect("parse json bytes");
    assert_eq!(parsed_json_bytes, snap_a);

    // 未知字段必须被严格拒绝（RON 与 JSON 双端）
    let bad_json = json_buf.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"unexpected_field\": true,",
        1,
    );
    assert!(matches!(
        parse_mod_load_order_delta_patch_snapshot_json_str(&bad_json),
        Err(ModLoadOrderDeltaPatchStoreError::JsonCodec { .. })
    ));

    let bad_ron = ron_buf.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    unexpected_field: true,",
        1,
    );
    assert!(matches!(
        parse_mod_load_order_delta_patch_snapshot_ron_str(&bad_ron),
        Err(ModLoadOrderDeltaPatchStoreError::RonCodec { .. })
    ));
}
