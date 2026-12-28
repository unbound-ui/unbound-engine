use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_SANDBOX_AUDIT_SCHEMA_VERSION, ModSandboxAuditDiffKind, ModSandboxAuditFaultInjection,
    ModSandboxAuditLedgerEntry, ModSandboxAuditRecoverySource, ModSandboxAuditSnapshot,
    ModSandboxAuditStore, ModSandboxAuditStoreConfig, ModSandboxAuditStoreError,
    ModSandboxPackageKind, ModSandboxPolicyPreset, ModSandboxPolicyRecord, ModSandboxQuotaMetrics,
    ModSandboxVerdict, diff_mod_sandbox_audit_snapshots,
    parse_mod_sandbox_audit_snapshot_json_bytes, parse_mod_sandbox_audit_snapshot_json_str,
    parse_mod_sandbox_audit_snapshot_ron_bytes, parse_mod_sandbox_audit_snapshot_ron_str,
    to_canonical_mod_sandbox_audit_snapshot_json,
    to_canonical_mod_sandbox_audit_snapshot_json_into, to_canonical_mod_sandbox_audit_snapshot_ron,
    to_canonical_mod_sandbox_audit_snapshot_ron_into,
};

fn digest_hex(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

#[expect(clippy::too_many_arguments)]
fn sample_entry(
    policy: &ModSandboxPolicyRecord,
    mod_id: &str,
    package_kind: ModSandboxPackageKind,
    verdict: ModSandboxVerdict,
    file_count: u64,
    total_bytes: u64,
    largest_file_bytes: u64,
    max_depth: u32,
    override_count: u64,
    warning_count: u64,
    block_count: u64,
    violations: &[(&str, u64)],
    seed: &[u8],
) -> ModSandboxAuditLedgerEntry {
    let utilization = ModSandboxQuotaMetrics::from_counts(
        policy,
        file_count,
        total_bytes,
        largest_file_bytes,
        max_depth,
        override_count,
    );
    let mut violation_counts = BTreeMap::new();
    for &(kind, count) in violations {
        violation_counts.insert(String::from(kind), count);
    }
    ModSandboxAuditLedgerEntry::new(
        mod_id,
        package_kind,
        verdict,
        utilization,
        warning_count,
        block_count,
        violation_counts,
        digest_hex(seed),
    )
    .expect("valid ledger entry")
}

fn build_snapshot(seq: u64, strict_policy: bool, include_gamma: bool) -> ModSandboxAuditSnapshot {
    let policy = if strict_policy {
        ModSandboxPolicyRecord::strict()
    } else {
        ModSandboxPolicyRecord::standard()
    };

    let mut entries = vec![
        sample_entry(
            &policy,
            "alpha.textures",
            ModSandboxPackageKind::FullBundle,
            ModSandboxVerdict::Pass,
            100,
            10 * 1024 * 1024,
            2 * 1024 * 1024,
            4,
            10,
            0,
            0,
            &[],
            format!("alpha-{seq}").as_bytes(),
        ),
        sample_entry(
            &policy,
            "beta.overhaul",
            ModSandboxPackageKind::DeltaPatch,
            if strict_policy {
                ModSandboxVerdict::Block
            } else {
                ModSandboxVerdict::Warn
            },
            450,
            58 * 1024 * 1024,
            6 * 1024 * 1024,
            5,
            100,
            1,
            u64::from(strict_policy),
            if strict_policy {
                &[
                    ("QuotaWarningThresholdReached", 1),
                    ("DisallowedExtension", 1),
                ]
            } else {
                &[("QuotaWarningThresholdReached", 1)]
            },
            format!("beta-{seq}").as_bytes(),
        ),
    ];

    if include_gamma {
        entries.push(sample_entry(
            &policy,
            "gamma.scripts",
            ModSandboxPackageKind::FullBundle,
            ModSandboxVerdict::Block,
            600,
            72 * 1024 * 1024,
            10 * 1024 * 1024,
            8,
            300,
            0,
            2,
            &[
                ("FileCountQuotaExceeded", 1),
                ("TotalBytesQuotaExceeded", 1),
            ],
            format!("gamma-{seq}").as_bytes(),
        ));
    }

    let mut tags = BTreeSet::new();
    tags.insert(String::from("spec-293"));
    tags.insert(format!("seq-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("channel"), String::from("release"));
    metadata.insert(String::from("seq_label"), format!("v{seq}"));

    ModSandboxAuditSnapshot::with_metadata(seq, policy, entries, tags, metadata)
        .expect("valid snapshot")
}

#[test]
fn atomic_save_load_roundtrip_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("tempdir");
    let store = ModSandboxAuditStore::new(temp.path());

    assert_eq!(store.load_active().expect("empty active"), None);
    assert!(store.list_history().expect("empty history").is_empty());

    let snap1 = build_snapshot(1, false, false);
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.previous_active_seq, None);
    assert_eq!(report1.policy_blake3_hex, snap1.policy_blake3_hex);
    assert_eq!(report1.ledger_blake3_hex, snap1.ledger_blake3_hex);
    assert_eq!(report1.content_blake3_hex, snap1.content_blake3_hex);
    assert!(report1.pruned_sequences.is_empty());
    assert_eq!(report1.retained_history_count, 1);

    let loaded1 = store
        .load_active()
        .expect("load active 1")
        .expect("active present");
    assert_eq!(loaded1, snap1);
    assert!(!store.active_backup_path().exists());

    let dup_seq = build_snapshot(1, true, false);
    assert!(matches!(
        store.save_snapshot(&dup_seq),
        Err(ModSandboxAuditStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));

    let snap2 = build_snapshot(2, true, true);
    assert!(matches!(
        store.save_snapshot_with_fault(&snap2, ModSandboxAuditFaultInjection::FailBeforeReplace),
        Err(ModSandboxAuditStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store.load_active().expect("still seq 1").expect("active"),
        snap1
    );
    assert!(!store.history_snapshot_path(2).exists());

    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModSandboxAuditFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModSandboxAuditStoreError::RolledBack { .. })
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
fn bounded_history_eviction_and_sequence_rollback_work_deterministically() {
    let temp = TempDir::new().expect("tempdir");
    let config = ModSandboxAuditStoreConfig {
        max_history: 3,
        max_quarantine_files: 8,
    };
    let store = ModSandboxAuditStore::with_config(temp.path(), config).expect("store");

    let mut saved_snaps = Vec::new();
    for seq in 1..=5_u64 {
        let snap = build_snapshot(seq, seq % 2 == 0, seq >= 3);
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
        Err(ModSandboxAuditStoreError::SnapshotNotFound { sequence: 1 })
    ));
    assert!(matches!(
        store.load_history_sequence(2),
        Err(ModSandboxAuditStoreError::SnapshotNotFound { sequence: 2 })
    ));

    assert!(matches!(
        store.rollback_to_sequence_with_fault(
            3,
            ModSandboxAuditFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModSandboxAuditStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("seq 5")
            .snapshot_seq,
        5
    );

    let rb = store.rollback_to_sequence(3).expect("rollback to 3");
    assert_eq!(rb.previous_active_seq, Some(5));
    assert_eq!(rb.restored_seq, 3);
    assert_eq!(rb.ledger_blake3_hex, saved_snaps[2].ledger_blake3_hex);
    assert_eq!(rb.content_blake3_hex, saved_snaps[2].content_blake3_hex);

    let active_after_rb = store.load_active().expect("active").expect("present");
    assert_eq!(active_after_rb, saved_snaps[2]);
}

#[test]
fn diff_snapshots_reports_policy_blocked_warned_sets_and_integer_quota_deltas() {
    let temp = TempDir::new().expect("tempdir");
    let store = ModSandboxAuditStore::new(temp.path());

    let policy_v1 = ModSandboxPolicyRecord::standard();
    let mut policy_v2 = ModSandboxPolicyRecord::strict();
    policy_v2.allowed_extensions.insert(String::from("toml"));

    let entries_v1 = vec![
        sample_entry(
            &policy_v1,
            "alpha.core",
            ModSandboxPackageKind::FullBundle,
            ModSandboxVerdict::Pass,
            200,
            16 * 1024 * 1024,
            4 * 1024 * 1024,
            4,
            20,
            0,
            0,
            &[],
            b"alpha-v1",
        ),
        sample_entry(
            &policy_v1,
            "beta.heavy",
            ModSandboxPackageKind::FullBundle,
            ModSandboxVerdict::Warn,
            3500,
            220 * 1024 * 1024,
            24 * 1024 * 1024,
            6,
            1000,
            2,
            0,
            &[("QuotaWarningThresholdReached", 2)],
            b"beta-v1",
        ),
        sample_entry(
            &policy_v1,
            "legacy.bad",
            ModSandboxPackageKind::DeltaPatch,
            ModSandboxVerdict::Block,
            10,
            1024,
            512,
            2,
            0,
            0,
            1,
            &[("DisallowedExtension", 1)],
            b"legacy-v1",
        ),
    ];

    let entries_v2 = vec![
        sample_entry(
            &policy_v2,
            "alpha.core",
            ModSandboxPackageKind::FullBundle,
            ModSandboxVerdict::Warn,
            420,
            54 * 1024 * 1024,
            6 * 1024 * 1024,
            4,
            80,
            1,
            0,
            &[("QuotaWarningThresholdReached", 1)],
            b"alpha-v2",
        ),
        sample_entry(
            &policy_v2,
            "beta.heavy",
            ModSandboxPackageKind::FullBundle,
            ModSandboxVerdict::Block,
            600,
            80 * 1024 * 1024,
            10 * 1024 * 1024,
            6,
            200,
            0,
            2,
            &[
                ("FileCountQuotaExceeded", 1),
                ("TotalBytesQuotaExceeded", 1),
            ],
            b"beta-v2",
        ),
        sample_entry(
            &policy_v2,
            "delta.new",
            ModSandboxPackageKind::DeltaPatch,
            ModSandboxVerdict::Pass,
            20,
            2 * 1024 * 1024,
            512 * 1024,
            3,
            2,
            0,
            0,
            &[],
            b"delta-v2",
        ),
    ];

    let snap1 = ModSandboxAuditSnapshot::new(1, policy_v1, entries_v1).expect("snap1");
    let snap2 = ModSandboxAuditSnapshot::new(2, policy_v2, entries_v2).expect("snap2");

    store.save_snapshot(&snap1).expect("save 1");
    store.save_snapshot(&snap2).expect("save 2");

    let diff_direct = diff_mod_sandbox_audit_snapshots(&snap1, &snap2).expect("direct diff");
    let diff_store = store.diff_sequences(1, 2).expect("store diff");
    assert_eq!(diff_direct, diff_store);
    assert!(!diff_direct.is_empty());

    assert_eq!(diff_direct.from_seq, 1);
    assert_eq!(diff_direct.to_seq, 2);
    assert!(diff_direct.policy_changed);
    assert_eq!(
        diff_direct.policy_diff.preset_before,
        ModSandboxPolicyPreset::Standard
    );
    assert_eq!(
        diff_direct.policy_diff.preset_after,
        ModSandboxPolicyPreset::Strict
    );
    assert_eq!(
        diff_direct.policy_diff.max_file_count_delta,
        512_i64 - 4_096_i64
    );
    assert_eq!(
        diff_direct.policy_diff.max_override_ratio_bps_delta,
        2_500 - 5_000
    );
    assert!(!diff_direct.policy_diff.require_content_digest_before);
    assert!(diff_direct.policy_diff.require_content_digest_after);
    assert!(
        diff_direct
            .policy_diff
            .allowed_extensions
            .added
            .contains("toml")
    );
    assert!(
        diff_direct
            .policy_diff
            .allowed_extensions
            .removed
            .contains("cha")
    );

    assert_eq!(
        diff_direct.newly_blocked_mods,
        BTreeSet::from([String::from("beta.heavy")])
    );
    assert_eq!(
        diff_direct.unblocked_mods,
        BTreeSet::from([String::from("legacy.bad")])
    );
    assert_eq!(
        diff_direct.newly_warned_mods,
        BTreeSet::from([String::from("alpha.core")])
    );
    assert_eq!(
        diff_direct.resolved_warned_mods,
        BTreeSet::from([String::from("beta.heavy")])
    );

    assert_eq!(diff_direct.added_count, 1);
    assert_eq!(diff_direct.removed_count, 1);
    assert_eq!(diff_direct.modified_count, 2);
    assert_eq!(diff_direct.unchanged_count, 0);
    assert_eq!(diff_direct.entry_diffs.len(), 4);

    assert_eq!(diff_direct.entry_diffs[0].mod_id, "alpha.core");
    assert_eq!(
        diff_direct.entry_diffs[0].kind,
        ModSandboxAuditDiffKind::Modified
    );
    assert_eq!(
        diff_direct.entry_diffs[0]
            .utilization_delta
            .file_count_delta,
        220
    );

    assert_eq!(diff_direct.entry_diffs[1].mod_id, "beta.heavy");
    assert_eq!(
        diff_direct.entry_diffs[1].kind,
        ModSandboxAuditDiffKind::Modified
    );

    assert_eq!(diff_direct.entry_diffs[2].mod_id, "delta.new");
    assert_eq!(
        diff_direct.entry_diffs[2].kind,
        ModSandboxAuditDiffKind::Added
    );
    assert_eq!(
        diff_direct.entry_diffs[2]
            .utilization_delta
            .file_count_delta,
        20
    );

    assert_eq!(diff_direct.entry_diffs[3].mod_id, "legacy.bad");
    assert_eq!(
        diff_direct.entry_diffs[3].kind,
        ModSandboxAuditDiffKind::Removed
    );
    assert_eq!(
        diff_direct.entry_diffs[3]
            .utilization_delta
            .file_count_delta,
        -10
    );

    assert_eq!(diff_direct.aggregate_before.total_mod_count, 3);
    assert_eq!(diff_direct.aggregate_after.total_mod_count, 3);
    assert_eq!(diff_direct.aggregate_delta.total_mod_count_delta, 0);
    assert_eq!(
        diff_direct.aggregate_delta.total_file_count_delta,
        (420 + 600 + 20) - (200 + 3500 + 10)
    );
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    let temp_a = TempDir::new().expect("tempdir a");
    let store_a = ModSandboxAuditStore::new(temp_a.path());
    let snap1 = build_snapshot(1, false, false);
    let snap2 = build_snapshot(2, true, true);
    store_a.save_snapshot(&snap1).expect("save 1");

    assert!(matches!(
        store_a.save_snapshot_with_fault(
            &snap2,
            ModSandboxAuditFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModSandboxAuditStoreError::CrashSimulated { .. })
    ));
    assert!(store_a.load_active().is_err());

    let safe_a = store_a.load_active_safe().expect("safe load recovers");
    assert_eq!(safe_a.snapshot, Some(snap1.clone()));
    let rep_a = safe_a.recovery_report.expect("recovery report present");
    assert_eq!(
        rep_a.active_recovery_source,
        ModSandboxAuditRecoverySource::BackupFile
    );
    assert_eq!(rep_a.active_seq, Some(1));
    assert!(!rep_a.removed_temp_files.is_empty());
    assert_eq!(rep_a.quarantined_files.len(), 1);
    assert_eq!(store_a.list_quarantined_files().expect("q").len(), 1);

    let rep_a2 = store_a.recover().expect("idempotent recover");
    assert!(!rep_a2.had_recovery_actions());
    assert_eq!(
        rep_a2.active_recovery_source,
        ModSandboxAuditRecoverySource::PrimaryIntact
    );

    let temp_b = TempDir::new().expect("tempdir b");
    let store_b = ModSandboxAuditStore::new(temp_b.path());
    store_b.save_snapshot(&snap1).expect("save 1");
    store_b.save_snapshot(&snap2).expect("save 2");

    let active_ron = fs::read_to_string(store_b.active_snapshot_path()).expect("read active");
    let tampered_active = active_ron.replace("file_count: 100,", "file_count: 101,");
    fs::write(store_b.active_snapshot_path(), tampered_active).expect("write tampered active");

    let bad_schema_hist =
        fs::read_to_string(store_b.history_snapshot_path(2)).expect("read hist 2");
    let tampered_schema = bad_schema_hist.replace(
        &format!("schema_version: {MOD_SANDBOX_AUDIT_SCHEMA_VERSION}"),
        "schema_version: 99",
    );
    fs::write(store_b.history_snapshot_path(2), tampered_schema).expect("write bad schema hist");

    assert!(matches!(
        store_b.load_active(),
        Err(ModSandboxAuditStoreError::IntegrityMismatch { .. })
    ));

    let safe_b = store_b.load_active_safe().expect("safe load fallback");
    assert_eq!(safe_b.snapshot, Some(snap1.clone()));
    let rep_b = safe_b.recovery_report.expect("report b");
    assert_eq!(
        rep_b.active_recovery_source,
        ModSandboxAuditRecoverySource::LatestValidHistory
    );
    assert_eq!(rep_b.active_seq, Some(1));
    assert_eq!(rep_b.quarantined_files.len(), 2);
    assert_eq!(store_b.list_quarantined_files().expect("q b").len(), 2);

    let temp_c = TempDir::new().expect("tempdir c");
    let store_c = ModSandboxAuditStore::new(temp_c.path());
    store_c.save_snapshot(&snap1).expect("save 1");
    fs::write(store_c.active_snapshot_path(), b"\xff\xfe\xfd").expect("corrupt active");
    fs::write(store_c.history_snapshot_path(1), b"not-valid-ron(((").expect("corrupt hist");

    let safe_c = store_c.load_active_safe().expect("degrade to empty");
    assert_eq!(safe_c.snapshot, None);
    let rep_c = safe_c.recovery_report.expect("report c");
    assert_eq!(
        rep_c.active_recovery_source,
        ModSandboxAuditRecoverySource::DegradedToEmpty
    );
    assert_eq!(rep_c.quarantined_files.len(), 2);
    assert!(!store_c.active_snapshot_path().exists());
}

#[test]
fn cross_input_order_determinism_crlf_lf_and_ron_json_into_buffer_reuse() {
    let mut policy_a = ModSandboxPolicyRecord::standard();
    policy_a.allowed_extensions.insert(String::from(".PNG"));
    policy_a
        .denied_mount_prefixes
        .insert(String::from("\\System\\"));

    let policy_b = ModSandboxPolicyRecord::standard();

    let e_a = sample_entry(
        &policy_b,
        "alpha.mod",
        ModSandboxPackageKind::FullBundle,
        ModSandboxVerdict::Pass,
        50,
        4 * 1024 * 1024,
        1024 * 1024,
        3,
        5,
        0,
        0,
        &[],
        b"alpha-order",
    );
    let e_b = sample_entry(
        &policy_b,
        "beta.mod",
        ModSandboxPackageKind::DeltaPatch,
        ModSandboxVerdict::Warn,
        3500,
        200 * 1024 * 1024,
        20 * 1024 * 1024,
        6,
        500,
        1,
        0,
        &[("QuotaWarningThresholdReached", 1)],
        b"beta-order",
    );
    let e_c = sample_entry(
        &policy_b,
        "gamma.mod",
        ModSandboxPackageKind::FullBundle,
        ModSandboxVerdict::Block,
        5000,
        300 * 1024 * 1024,
        40 * 1024 * 1024,
        9,
        1000,
        0,
        2,
        &[
            ("FileCountQuotaExceeded", 1),
            ("TotalBytesQuotaExceeded", 1),
        ],
        b"gamma-order",
    );

    let mut tags_a = BTreeSet::new();
    tags_a.insert(String::from("beta"));
    tags_a.insert(String::from("alpha"));

    let mut tags_b = BTreeSet::new();
    tags_b.insert(String::from("alpha"));
    tags_b.insert(String::from("beta"));

    let mut meta_a = BTreeMap::new();
    meta_a.insert(String::from("z_key"), String::from("z_val"));
    meta_a.insert(String::from("a_key"), String::from("a_val"));

    let mut meta_b = BTreeMap::new();
    meta_b.insert(String::from("a_key"), String::from("a_val"));
    meta_b.insert(String::from("z_key"), String::from("z_val"));

    let snap_order_1 = ModSandboxAuditSnapshot::with_metadata(
        7,
        policy_a,
        vec![e_c.clone(), e_a.clone(), e_b.clone()],
        tags_a,
        meta_a,
    )
    .expect("snap 1");

    let snap_order_2 =
        ModSandboxAuditSnapshot::with_metadata(7, policy_b, vec![e_b, e_c, e_a], tags_b, meta_b)
            .expect("snap 2");

    assert_eq!(snap_order_1, snap_order_2);
    assert_eq!(
        snap_order_1.policy_blake3_hex,
        snap_order_2.policy_blake3_hex
    );
    assert_eq!(
        snap_order_1.ledger_blake3_hex,
        snap_order_2.ledger_blake3_hex
    );
    assert_eq!(
        snap_order_1.content_blake3_hex,
        snap_order_2.content_blake3_hex
    );

    let ron_1 = to_canonical_mod_sandbox_audit_snapshot_ron(&snap_order_1).expect("ron 1");
    let ron_2 = snap_order_2.to_canonical_ron().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(ron_1.ends_with('\n'));
    assert!(!ron_1.contains('\r'));

    let mut ron_buf = String::from("dirty-stale-ron-buffer-content\r\n");
    to_canonical_mod_sandbox_audit_snapshot_ron_into(&snap_order_1, &mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());
    snap_order_2
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into 2");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());

    let ron_crlf = ron_1.replace('\n', "\r\n");
    let parsed_ron_lf = parse_mod_sandbox_audit_snapshot_ron_str(&ron_1).expect("parse ron lf");
    let parsed_ron_crlf =
        parse_mod_sandbox_audit_snapshot_ron_str(&ron_crlf).expect("parse ron crlf");
    let parsed_ron_bytes = parse_mod_sandbox_audit_snapshot_ron_bytes(ron_crlf.as_bytes(), "t.ron")
        .expect("parse ron bytes");
    assert_eq!(parsed_ron_lf, snap_order_1);
    assert_eq!(parsed_ron_crlf, snap_order_1);
    assert_eq!(parsed_ron_bytes, snap_order_1);
    assert_eq!(parsed_ron_crlf.to_canonical_ron().expect("re-ron"), ron_1);

    let json_1 = to_canonical_mod_sandbox_audit_snapshot_json(&snap_order_1).expect("json 1");
    let json_2 = snap_order_2.to_canonical_json().expect("json 2");
    assert_eq!(json_1, json_2);
    assert!(json_1.ends_with('\n'));
    assert!(!json_1.contains('\r'));

    let mut json_buf = String::from("{\"stale\": true}\r\n");
    to_canonical_mod_sandbox_audit_snapshot_json_into(&snap_order_1, &mut json_buf)
        .expect("json into");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());
    snap_order_2
        .to_canonical_json_into(&mut json_buf)
        .expect("json into 2");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());

    let json_crlf = json_1.replace('\n', "\r\n");
    let parsed_json_lf = parse_mod_sandbox_audit_snapshot_json_str(&json_1).expect("parse json lf");
    let parsed_json_crlf =
        parse_mod_sandbox_audit_snapshot_json_str(&json_crlf).expect("parse json crlf");
    let parsed_json_bytes =
        parse_mod_sandbox_audit_snapshot_json_bytes(json_crlf.as_bytes(), "t.json")
            .expect("parse json bytes");
    assert_eq!(parsed_json_lf, snap_order_1);
    assert_eq!(parsed_json_crlf, snap_order_1);
    assert_eq!(parsed_json_bytes, snap_order_1);
    assert_eq!(
        parsed_json_crlf.to_canonical_json().expect("re-json"),
        json_1
    );

    let bad_json = json_1.replace(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unknown_extra\": 42,",
    );
    assert!(matches!(
        parse_mod_sandbox_audit_snapshot_json_str(&bad_json),
        Err(ModSandboxAuditStoreError::JsonCodec { .. })
    ));

    let bad_ron = ron_1.replace(
        "schema_version: 1,",
        "schema_version: 1,\n    unknown_extra: 42,",
    );
    assert!(matches!(
        parse_mod_sandbox_audit_snapshot_ron_str(&bad_ron),
        Err(ModSandboxAuditStoreError::RonCodec { .. })
    ));
}
