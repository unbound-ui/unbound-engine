use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION, ModDependencyLockEntry,
    ModDependencyLockPatchDiffKind, ModDependencyLockPatchFaultInjection,
    ModDependencyLockPatchRecoverySource, ModDependencyLockPatchSnapshot,
    ModDependencyLockPatchStore, ModDependencyLockPatchStoreConfig,
    ModDependencyLockPatchStoreError, ModDependencyPatchOpKind, ModDependencyPatchOperation,
    ModDependencyRiskLevel, ModDependencyUpgradeAudit, ModDependencyUpgradeVerdict,
    diff_mod_dependency_lock_patch_snapshots, parse_mod_dependency_lock_patch_snapshot_json_bytes,
    parse_mod_dependency_lock_patch_snapshot_json_str,
    parse_mod_dependency_lock_patch_snapshot_ron_bytes,
    parse_mod_dependency_lock_patch_snapshot_ron_str,
    to_canonical_mod_dependency_lock_patch_snapshot_json,
    to_canonical_mod_dependency_lock_patch_snapshot_json_into,
    to_canonical_mod_dependency_lock_patch_snapshot_ron,
    to_canonical_mod_dependency_lock_patch_snapshot_ron_into,
};

fn digest_hex(seed: &[u8]) -> String {
    blake3::hash(seed).to_hex().to_string()
}

fn sample_entry(
    mod_id: &str,
    version: &str,
    pinned: bool,
    required_by: &[&str],
) -> ModDependencyLockEntry {
    let req: BTreeSet<String> = required_by.iter().map(|s| (*s).to_owned()).collect();
    ModDependencyLockEntry::new(
        mod_id,
        version,
        digest_hex(format!("{mod_id}@{version}").as_bytes()),
        pinned,
        req,
    )
    .expect("valid baseline entry")
}

fn build_snapshot(seq: u64, include_breaking: bool) -> ModDependencyLockPatchSnapshot {
    let base_alpha = sample_entry("alpha.core", "1.0.0", false, &[]);
    let base_beta = sample_entry("beta.ui", "2.1.0", false, &["alpha.core"]);
    let base_legacy = sample_entry("legacy.helper", "0.9.0", true, &[]);

    let op_upgrade = ModDependencyPatchOperation::new(
        "alpha.core",
        ModDependencyPatchOpKind::Upgrade,
        Some(String::from("1.0.0")),
        Some(format!("1.{seq}.0")),
        Some(base_alpha.artifact_blake3_hex.clone()),
        Some(digest_hex(format!("alpha.core@1.{seq}.0").as_bytes())),
        ModDependencyRiskLevel::MinorUpgrade,
        format!("minor upgrade for seq {seq}"),
    )
    .expect("upgrade op");

    let op_pin = ModDependencyPatchOperation::new(
        "beta.ui",
        ModDependencyPatchOpKind::Pin,
        Some(String::from("2.1.0")),
        Some(String::from("2.1.0")),
        Some(base_beta.artifact_blake3_hex.clone()),
        Some(base_beta.artifact_blake3_hex.clone()),
        ModDependencyRiskLevel::Compatible,
        "pin verified ui dependency",
    )
    .expect("pin op");

    let mut ops = vec![op_upgrade, op_pin];
    if include_breaking {
        ops.push(
            ModDependencyPatchOperation::new(
                "legacy.helper",
                ModDependencyPatchOpKind::Remove,
                Some(String::from("0.9.0")),
                None,
                Some(base_legacy.artifact_blake3_hex.clone()),
                None,
                ModDependencyRiskLevel::BreakingRisk,
                "remove deprecated helper mod",
            )
            .expect("remove op"),
        );
        ops.push(
            ModDependencyPatchOperation::new(
                "delta.audio",
                ModDependencyPatchOpKind::Add,
                None,
                Some(String::from("1.0.0")),
                None,
                Some(digest_hex(b"delta.audio@1.0.0")),
                ModDependencyRiskLevel::Compatible,
                "add replacement audio dependency",
            )
            .expect("add op"),
        );
    }

    let verdict = if include_breaking {
        ModDependencyUpgradeVerdict::RequireManualReview
    } else {
        ModDependencyUpgradeVerdict::ApproveWithWarnings
    };

    let audit = ModDependencyUpgradeAudit::from_operations(
        "security.auditor.v1",
        100 + seq * 10,
        verdict,
        &ops,
        vec![format!("audit pass for patch seq {seq}")],
    )
    .expect("valid upgrade audit");

    let mut tags = BTreeSet::new();
    tags.insert(String::from("spec-293"));
    tags.insert(format!("seq-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("lane"), String::from("persist"));
    metadata.insert(String::from("patch_seq"), format!("v{seq}"));

    ModDependencyLockPatchSnapshot::with_metadata(
        seq,
        format!("patch-seq-{seq:03}"),
        "1.0.0",
        digest_hex(b"baseline-lock-v1"),
        vec![base_alpha, base_beta, base_legacy],
        ops,
        audit,
        tags,
        metadata,
    )
    .expect("valid snapshot")
}

#[test]
fn atomic_save_load_duplicate_patch_id_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("tempdir");
    let store = ModDependencyLockPatchStore::new(temp.path());

    assert_eq!(store.load_active().expect("empty active"), None);
    assert!(store.list_history().expect("empty history").is_empty());

    let snap1 = build_snapshot(1, false);
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.patch_id, "patch-seq-001");
    assert_eq!(report1.previous_active_seq, None);
    assert_eq!(report1.payload_blake3_hex, snap1.payload_blake3_hex);
    assert_eq!(report1.content_blake3_hex, snap1.content_blake3_hex);
    assert!(report1.pruned_sequences.is_empty());
    assert_eq!(report1.retained_history_count, 1);

    let loaded1 = store
        .load_active()
        .expect("load active 1")
        .expect("active present");
    assert_eq!(loaded1, snap1);
    assert!(!store.active_backup_path().exists());

    // 非递增逻辑序号被拒绝
    let dup_seq = build_snapshot(1, true);
    assert!(matches!(
        store.save_snapshot(&dup_seq),
        Err(ModDependencyLockPatchStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));

    // 重复 patch_id 被拒绝
    let mut dup_patch_id = build_snapshot(2, false);
    dup_patch_id.patch_id = String::from("patch-seq-001");
    dup_patch_id.payload_blake3_hex = dup_patch_id.compute_payload_blake3_hex();
    dup_patch_id.content_blake3_hex = dup_patch_id.compute_content_blake3_hex();
    assert!(matches!(
        store.save_snapshot(&dup_patch_id),
        Err(ModDependencyLockPatchStoreError::DuplicatePatchId { .. })
    ));

    let snap2 = build_snapshot(2, true);

    // 故障注入：替换前中止 -> 回滚且不残留历史
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModDependencyLockPatchFaultInjection::FailBeforeReplace
        ),
        Err(ModDependencyLockPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.load_active().expect("still seq 1").expect("active"),
        snap1
    );
    assert!(!store.history_snapshot_path(2).exists());

    // 故障注入：替换期间失败 -> 从 .bak 自动回滚
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModDependencyLockPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModDependencyLockPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("still seq 1 after rollback")
            .expect("active"),
        snap1
    );
    assert!(!store.active_backup_path().exists());

    let report2 = store.save_snapshot(&snap2).expect("save seq 2");
    assert_eq!(report2.saved_seq, 2);
    assert_eq!(report2.previous_active_seq, Some(1));
    assert_eq!(report2.retained_history_count, 2);
    assert_eq!(
        store.load_active().expect("load active 2").expect("active"),
        snap2
    );
}

#[test]
fn upgrade_audit_validation_all_ops_and_preview_resulting_lock() {
    let base_a = sample_entry("alpha.mod", "2.0.0", false, &[]);
    let base_b = sample_entry("beta.mod", "1.0.0", false, &[]);
    let base_c = sample_entry("gamma.mod", "1.0.0", true, &[]);

    let op_downgrade = ModDependencyPatchOperation::new(
        "alpha.mod",
        ModDependencyPatchOpKind::Downgrade,
        Some(String::from("2.0.0")),
        Some(String::from("1.9.0")),
        Some(base_a.artifact_blake3_hex.clone()),
        Some(digest_hex(b"alpha.mod@1.9.0")),
        ModDependencyRiskLevel::BreakingRisk,
        "rollback regression in 2.0.0",
    )
    .expect("downgrade");

    let op_pin = ModDependencyPatchOperation::new(
        "beta.mod",
        ModDependencyPatchOpKind::Pin,
        Some(String::from("1.0.0")),
        Some(String::from("1.0.0")),
        Some(base_b.artifact_blake3_hex.clone()),
        Some(base_b.artifact_blake3_hex.clone()),
        ModDependencyRiskLevel::Compatible,
        "pin stable version",
    )
    .expect("pin");

    let op_remove = ModDependencyPatchOperation::new(
        "gamma.mod",
        ModDependencyPatchOpKind::Remove,
        Some(String::from("1.0.0")),
        None,
        Some(base_c.artifact_blake3_hex.clone()),
        None,
        ModDependencyRiskLevel::BreakingRisk,
        "remove unmaintained mod",
    )
    .expect("remove");

    let op_add = ModDependencyPatchOperation::new(
        "delta.mod",
        ModDependencyPatchOpKind::Add,
        None,
        Some(String::from("0.3.0")),
        None,
        Some(digest_hex(b"delta.mod@0.3.0")),
        ModDependencyRiskLevel::Compatible,
        "add new utility mod",
    )
    .expect("add");

    let ops = vec![op_downgrade, op_pin, op_remove, op_add];

    // BreakingRisk 禁止直接 Approve
    assert!(matches!(
        ModDependencyUpgradeAudit::from_operations(
            "audit.bot",
            50,
            ModDependencyUpgradeVerdict::Approve,
            &ops,
            vec![String::from("should fail")],
        ),
        Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit { .. })
    ));

    let audit = ModDependencyUpgradeAudit::from_operations(
        "audit.bot",
        50,
        ModDependencyUpgradeVerdict::RequireManualReview,
        &ops,
        vec![String::from(
            "breaking downgrade and removal require sign-off",
        )],
    )
    .expect("valid manual review audit");
    assert_eq!(audit.overall_risk, ModDependencyRiskLevel::BreakingRisk);
    assert_eq!(audit.compatible_count, 2);
    assert_eq!(audit.breaking_risk_count, 2);

    let snap = ModDependencyLockPatchSnapshot::new(
        1,
        "patch-full-ops",
        "1.0.0",
        digest_hex(b"lock-full"),
        vec![base_a, base_b, base_c],
        ops,
        audit,
    )
    .expect("valid full ops snapshot");

    assert!(snap.find_operation("alpha.mod").is_some());
    assert!(snap.find_operation("missing.mod").is_none());

    let resulting = snap.preview_resulting_lock_entries().expect("preview");
    assert_eq!(resulting.len(), 3);
    assert_eq!(resulting["alpha.mod"].version, "1.9.0");
    assert!(resulting["beta.mod"].pinned);
    assert!(!resulting.contains_key("gamma.mod"));
    assert_eq!(resulting["delta.mod"].version, "0.3.0");
}

#[test]
fn bounded_history_pruning_inspect_and_rollback_by_seq_and_patch_id_and_diff() {
    let temp = TempDir::new().expect("tempdir");
    let config = ModDependencyLockPatchStoreConfig {
        max_history: 3,
        max_quarantine_files: 8,
    };
    let store = ModDependencyLockPatchStore::with_config(temp.path(), config).expect("store");

    let mut saved_snaps = Vec::new();
    for seq in 1..=5_u64 {
        let snap = build_snapshot(seq, seq >= 4);
        let report = store.save_snapshot(&snap).expect("save snapshot");
        if seq <= 3 {
            assert!(report.pruned_sequences.is_empty());
        } else {
            assert_eq!(report.pruned_sequences, vec![seq - 3]);
        }
        assert_eq!(
            report.retained_history_count,
            usize::try_from(seq.min(3)).expect("usize")
        );
        saved_snaps.push(snap);
    }

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.snapshot_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    assert!(matches!(
        store.load_history_sequence(1),
        Err(ModDependencyLockPatchStoreError::SnapshotNotFound { sequence: 1 })
    ));
    assert!(matches!(
        store.load_history_by_patch_id("patch-seq-002"),
        Err(ModDependencyLockPatchStoreError::PatchIdNotFound { .. })
    ));

    // 按 patch_id 检视历史快照
    let inspected = store
        .load_history_by_patch_id("patch-seq-004")
        .expect("inspect by patch_id");
    assert_eq!(inspected, saved_snaps[3]);

    // 差异审计：seq 3 -> seq 4
    let diff_store = store.diff_sequences(3, 4).expect("diff 3->4");
    let diff_direct =
        diff_mod_dependency_lock_patch_snapshots(&saved_snaps[2], &saved_snaps[3]).expect("direct");
    assert_eq!(diff_store, diff_direct);
    assert!(!diff_store.is_empty());
    assert_eq!(diff_store.from_seq, 3);
    assert_eq!(diff_store.to_seq, 4);
    assert_eq!(diff_store.from_patch_id, "patch-seq-003");
    assert_eq!(diff_store.to_patch_id, "patch-seq-004");
    assert_eq!(diff_store.added_operation_count, 2);
    assert_eq!(diff_store.modified_operation_count, 1);
    assert_eq!(diff_store.unchanged_operation_count, 1);
    assert!(
        diff_store
            .operation_diffs
            .iter()
            .any(|d| d.mod_id == "delta.audio" && d.kind == ModDependencyLockPatchDiffKind::Added)
    );

    let diff_same = store.diff_sequences(4, 4).expect("diff 4->4");
    assert!(diff_same.is_empty());

    // 故障注入回滚失败不破坏当前 seq 5
    assert!(matches!(
        store.rollback_to_patch_id_with_fault(
            "patch-seq-003",
            ModDependencyLockPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModDependencyLockPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("seq 5")
            .snapshot_seq,
        5
    );

    // 按 patch_id 确定性回滚至 seq 3
    let rb_patch = store
        .rollback_to_patch_id("patch-seq-003")
        .expect("rollback by patch_id");
    assert_eq!(rb_patch.previous_active_seq, Some(5));
    assert_eq!(rb_patch.restored_seq, 3);
    assert_eq!(rb_patch.restored_patch_id, "patch-seq-003");
    assert_eq!(
        store.load_active().expect("active").expect("present"),
        saved_snaps[2]
    );

    // 按序号回滚至 seq 4
    let rb_seq = store.rollback_to_sequence(4).expect("rollback to seq 4");
    assert_eq!(rb_seq.previous_active_seq, Some(3));
    assert_eq!(rb_seq.restored_seq, 4);
    assert_eq!(rb_seq.restored_patch_id, "patch-seq-004");
    assert_eq!(
        store.load_active().expect("active").expect("present"),
        saved_snaps[3]
    );
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    // 场景 A：半写崩溃 -> 清理 .tmp + 隔离坏主档 + 从 .bak 无损恢复
    let temp_a = TempDir::new().expect("tempdir a");
    let store_a = ModDependencyLockPatchStore::new(temp_a.path());
    let snap1 = build_snapshot(1, false);
    let snap2 = build_snapshot(2, true);
    store_a.save_snapshot(&snap1).expect("save 1");

    assert!(matches!(
        store_a.save_snapshot_with_fault(
            &snap2,
            ModDependencyLockPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModDependencyLockPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store_a.load_active().is_err());

    let safe_a = store_a.load_active_safe().expect("safe load recovers");
    assert_eq!(safe_a.snapshot, Some(snap1.clone()));
    let rep_a = safe_a.recovery_report.expect("recovery report present");
    assert_eq!(
        rep_a.active_recovery_source,
        ModDependencyLockPatchRecoverySource::BackupFile
    );
    assert_eq!(rep_a.active_seq, Some(1));
    assert!(!rep_a.removed_temp_files.is_empty());
    assert_eq!(rep_a.quarantined_files.len(), 1);
    assert_eq!(store_a.list_quarantined_files().expect("q").len(), 1);

    let rep_a2 = store_a.recover().expect("idempotent recover");
    assert!(!rep_a2.had_recovery_actions());
    assert_eq!(
        rep_a2.active_recovery_source,
        ModDependencyLockPatchRecoverySource::PrimaryIntact
    );

    // 场景 B：主激活文件字段篡改 + 最新历史 schema 篡改 -> 隔离两份坏档并降级至最新有效历史 seq 1
    let temp_b = TempDir::new().expect("tempdir b");
    let store_b = ModDependencyLockPatchStore::new(temp_b.path());
    store_b.save_snapshot(&snap1).expect("save 1");
    store_b.save_snapshot(&snap2).expect("save 2");

    let active_ron = fs::read_to_string(store_b.active_snapshot_path()).expect("read active");
    let tampered_active = active_ron.replace("audit_epoch: 120,", "audit_epoch: 121,");
    fs::write(store_b.active_snapshot_path(), tampered_active).expect("write tampered active");

    let bad_schema_hist =
        fs::read_to_string(store_b.history_snapshot_path(2)).expect("read hist 2");
    let tampered_schema = bad_schema_hist.replace(
        &format!("schema_version: {MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION}"),
        "schema_version: 99",
    );
    fs::write(store_b.history_snapshot_path(2), tampered_schema).expect("write bad schema hist");

    assert!(matches!(
        store_b.load_active(),
        Err(ModDependencyLockPatchStoreError::IntegrityMismatch { .. })
    ));

    let safe_b = store_b.load_active_safe().expect("safe load fallback");
    assert_eq!(safe_b.snapshot, Some(snap1.clone()));
    let rep_b = safe_b.recovery_report.expect("report b");
    assert_eq!(
        rep_b.active_recovery_source,
        ModDependencyLockPatchRecoverySource::LatestValidHistory
    );
    assert_eq!(rep_b.active_seq, Some(1));
    assert_eq!(rep_b.quarantined_files.len(), 2);
    assert_eq!(store_b.list_quarantined_files().expect("q b").len(), 2);

    // 场景 C：主文件与所有历史均损坏 -> 隔离并安全降级为空状态
    let temp_c = TempDir::new().expect("tempdir c");
    let store_c = ModDependencyLockPatchStore::new(temp_c.path());
    store_c.save_snapshot(&snap1).expect("save 1");
    fs::write(store_c.active_snapshot_path(), b"\xff\xfe\xfd").expect("corrupt active");
    fs::write(store_c.history_snapshot_path(1), b"not-valid-ron(((").expect("corrupt hist");

    let safe_c = store_c.load_active_safe().expect("degrade to empty");
    assert_eq!(safe_c.snapshot, None);
    let rep_c = safe_c.recovery_report.expect("report c");
    assert_eq!(
        rep_c.active_recovery_source,
        ModDependencyLockPatchRecoverySource::DegradedToEmpty
    );
    assert_eq!(rep_c.quarantined_files.len(), 2);
    assert!(!store_c.active_snapshot_path().exists());
}

#[test]
fn canonical_ron_json_roundtrip_crlf_lf_and_into_buffer_reuse() {
    let snap = build_snapshot(7, true);

    let ron_1 = to_canonical_mod_dependency_lock_patch_snapshot_ron(&snap).expect("ron 1");
    let ron_2 = snap.to_canonical_ron().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(ron_1.ends_with('\n'));
    assert!(!ron_1.contains('\r'));

    let mut ron_buf = String::from("dirty-stale-ron-buffer\r\n");
    to_canonical_mod_dependency_lock_patch_snapshot_ron_into(&snap, &mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());
    snap.to_canonical_ron_into(&mut ron_buf)
        .expect("ron into 2");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());

    let ron_crlf = ron_1.replace('\n', "\r\n");
    let parsed_ron_lf =
        parse_mod_dependency_lock_patch_snapshot_ron_str(&ron_1).expect("parse ron lf");
    let parsed_ron_crlf =
        parse_mod_dependency_lock_patch_snapshot_ron_str(&ron_crlf).expect("parse ron crlf");
    let parsed_ron_bytes =
        parse_mod_dependency_lock_patch_snapshot_ron_bytes(ron_crlf.as_bytes(), "t.ron")
            .expect("parse ron bytes");
    assert_eq!(parsed_ron_lf, snap);
    assert_eq!(parsed_ron_crlf, snap);
    assert_eq!(parsed_ron_bytes, snap);
    assert_eq!(parsed_ron_crlf.to_canonical_ron().expect("re-ron"), ron_1);

    let json_1 = to_canonical_mod_dependency_lock_patch_snapshot_json(&snap).expect("json 1");
    let json_2 = snap.to_canonical_json().expect("json 2");
    assert_eq!(json_1, json_2);
    assert!(json_1.ends_with('\n'));
    assert!(!json_1.contains('\r'));

    let mut json_buf = String::from("{\"stale\": true}\r\n");
    to_canonical_mod_dependency_lock_patch_snapshot_json_into(&snap, &mut json_buf)
        .expect("json into");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());
    snap.to_canonical_json_into(&mut json_buf)
        .expect("json into 2");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());

    let json_crlf = json_1.replace('\n', "\r\n");
    let parsed_json_lf =
        parse_mod_dependency_lock_patch_snapshot_json_str(&json_1).expect("parse json lf");
    let parsed_json_crlf =
        parse_mod_dependency_lock_patch_snapshot_json_str(&json_crlf).expect("parse json crlf");
    let parsed_json_bytes =
        parse_mod_dependency_lock_patch_snapshot_json_bytes(json_crlf.as_bytes(), "t.json")
            .expect("parse json bytes");
    assert_eq!(parsed_json_lf, snap);
    assert_eq!(parsed_json_crlf, snap);
    assert_eq!(parsed_json_bytes, snap);
    assert_eq!(
        parsed_json_crlf.to_canonical_json().expect("re-json"),
        json_1
    );

    let bad_json = json_1.replace(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unknown_extra\": 42,",
    );
    assert!(matches!(
        parse_mod_dependency_lock_patch_snapshot_json_str(&bad_json),
        Err(ModDependencyLockPatchStoreError::JsonCodec { .. })
    ));

    let bad_ron = ron_1.replace(
        "schema_version: 1,",
        "schema_version: 1,\n    unknown_extra: 42,",
    );
    assert!(matches!(
        parse_mod_dependency_lock_patch_snapshot_ron_str(&bad_ron),
        Err(ModDependencyLockPatchStoreError::RonCodec { .. })
    ));
}
