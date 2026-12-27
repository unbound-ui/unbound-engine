use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION, ModSandboxAttestationComplianceDecision,
    ModSandboxAttestationDiffKind, ModSandboxAttestationFaultInjection,
    ModSandboxAttestationRecord, ModSandboxAttestationRecoverySource,
    ModSandboxAttestationSnapshot, ModSandboxAttestationStore, ModSandboxAttestationStoreConfig,
    ModSandboxAttestationStoreError, ModSandboxPackageKind, ModSandboxPolicyPreset,
    ModSandboxRevocationEnforcement, ModSandboxRevocationEntry, ModSandboxRevocationReason,
    ModSandboxRevocationTargetKind, ModSandboxVerdict, diff_mod_sandbox_attestation_snapshots,
    parse_mod_sandbox_attestation_snapshot_json_bytes,
    parse_mod_sandbox_attestation_snapshot_json_str,
    parse_mod_sandbox_attestation_snapshot_ron_bytes,
    parse_mod_sandbox_attestation_snapshot_ron_str,
    to_canonical_mod_sandbox_attestation_snapshot_json,
    to_canonical_mod_sandbox_attestation_snapshot_json_into,
    to_canonical_mod_sandbox_attestation_snapshot_ron,
    to_canonical_mod_sandbox_attestation_snapshot_ron_into,
};

fn digest_hex(seed: &[u8]) -> String {
    blake3::hash(seed).to_hex().to_string()
}

#[allow(clippy::too_many_arguments)]
fn sample_bundle(
    mod_id: &str,
    package_kind: ModSandboxPackageKind,
    issuer_id: &str,
    issued_epoch: u64,
    valid_until_epoch: u64,
    policy_preset: ModSandboxPolicyPreset,
    verdict: ModSandboxVerdict,
    warning_count: u64,
    block_count: u64,
    seed: &str,
) -> ModSandboxAttestationRecord {
    let mut paths = BTreeSet::new();
    paths.insert(format!("assets/{mod_id}/manifest.ron"));
    paths.insert(format!("textures/{mod_id}/icon.png"));

    let mut tags = BTreeMap::new();
    tags.insert(String::from("channel"), String::from("stable"));
    tags.insert(String::from("seed"), String::from(seed));

    ModSandboxAttestationRecord::new(
        mod_id,
        package_kind,
        issuer_id,
        issued_epoch,
        valid_until_epoch,
        policy_preset,
        digest_hex(format!("policy-{seed}").as_bytes()),
        digest_hex(format!("pkg-{seed}").as_bytes()),
        digest_hex(format!("audit-{seed}").as_bytes()),
        verdict,
        warning_count,
        block_count,
        paths,
        tags,
        digest_hex(format!("att-{seed}").as_bytes()),
    )
    .expect("valid attestation bundle record")
}

fn build_snapshot(
    seq: u64,
    revocation_epoch: u64,
    include_gamma: bool,
    include_revocations: bool,
) -> ModSandboxAttestationSnapshot {
    let mut bundles = vec![
        sample_bundle(
            "alpha.textures",
            ModSandboxPackageKind::FullBundle,
            "issuer.official.v1",
            100,
            500,
            ModSandboxPolicyPreset::Standard,
            ModSandboxVerdict::Pass,
            0,
            0,
            &format!("alpha-{seq}"),
        ),
        sample_bundle(
            "beta.overhaul",
            ModSandboxPackageKind::DeltaPatch,
            "issuer.community.v1",
            120,
            400,
            ModSandboxPolicyPreset::Strict,
            ModSandboxVerdict::Warn,
            1,
            0,
            &format!("beta-{seq}"),
        ),
    ];

    if include_gamma {
        bundles.push(sample_bundle(
            "gamma.scripts",
            ModSandboxPackageKind::FullBundle,
            "issuer.community.v1",
            150,
            300,
            ModSandboxPolicyPreset::Strict,
            ModSandboxVerdict::Block,
            0,
            2,
            &format!("gamma-{seq}"),
        ));
    }

    let mut revocations = Vec::new();
    if include_revocations {
        revocations.push(
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationTargetKind::ModId,
                "gamma.scripts",
                ModSandboxRevocationReason::SecurityVulnerability,
                ModSandboxRevocationEnforcement::QuarantineAndDeny,
                160,
                None,
                "secops.team",
                "critical sandbox escape vector",
            )
            .expect("valid mod revocation"),
        );
        revocations.push(
            ModSandboxRevocationEntry::new(
                ModSandboxRevocationTargetKind::IssuerId,
                "issuer.community.v1",
                ModSandboxRevocationReason::Superseded,
                ModSandboxRevocationEnforcement::WarnOnly,
                140,
                Some(250),
                "secops.team",
                "issuer key scheduled for rotation",
            )
            .expect("valid issuer warn revocation"),
        );
    }

    let mut tags = BTreeSet::new();
    tags.insert(String::from("spec-293"));
    tags.insert(format!("seq-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("lane"), String::from("persist"));
    metadata.insert(String::from("seq_label"), format!("v{seq}"));

    ModSandboxAttestationSnapshot::with_metadata(
        seq,
        revocation_epoch,
        bundles,
        revocations,
        tags,
        metadata,
    )
    .expect("valid attestation snapshot")
}

#[test]
fn atomic_save_load_anti_replay_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("tempdir");
    let store = ModSandboxAttestationStore::new(temp.path());

    assert_eq!(store.load_active().expect("empty active"), None);
    assert!(store.list_history().expect("empty history").is_empty());

    let snap1 = build_snapshot(1, 200, false, false);
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.previous_active_seq, None);
    assert_eq!(report1.revocation_epoch, 200);
    assert_eq!(
        report1.revocation_list_blake3_hex,
        snap1.revocation_list_blake3_hex
    );
    assert_eq!(report1.catalog_blake3_hex, snap1.catalog_blake3_hex);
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
    let dup_seq = build_snapshot(1, 205, true, false);
    assert!(matches!(
        store.save_snapshot(&dup_seq),
        Err(ModSandboxAttestationStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        })
    ));

    // 吊销纪元回退（重放旧吊销清单）被拒绝
    let replay_epoch = build_snapshot(2, 199, true, true);
    assert!(matches!(
        store.save_snapshot(&replay_epoch),
        Err(ModSandboxAttestationStoreError::RevocationEpochReplay {
            current_epoch: 200,
            proposed_epoch: 199
        })
    ));

    let snap2 = build_snapshot(2, 210, true, true);

    // 故障注入：替换前中止 -> 回滚且不残留历史
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            ModSandboxAttestationFaultInjection::FailBeforeReplace
        ),
        Err(ModSandboxAttestationStoreError::RolledBack { .. })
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
            ModSandboxAttestationFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModSandboxAttestationStoreError::RolledBack { .. })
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
    assert_eq!(report2.revocation_epoch, 210);
    assert_eq!(report2.retained_history_count, 2);
    assert_eq!(
        store.load_active().expect("load active 2").expect("active"),
        snap2
    );
}

#[test]
fn revocation_policy_validation_and_epoch_evaluation_enforce_security_rules() {
    // 安全策略约束：SecurityVulnerability / KeyCompromise / TamperingDetected 禁止 WarnOnly
    for reason in [
        ModSandboxRevocationReason::SecurityVulnerability,
        ModSandboxRevocationReason::KeyCompromise,
        ModSandboxRevocationReason::TamperingDetected,
    ] {
        let err = ModSandboxRevocationEntry::new(
            ModSandboxRevocationTargetKind::ModId,
            "bad.mod",
            reason,
            ModSandboxRevocationEnforcement::WarnOnly,
            100,
            None,
            "secops",
            "must not downgrade severity",
        );
        assert!(matches!(
            err,
            Err(ModSandboxAttestationStoreError::InvalidRevocationEntry { .. })
        ));
    }

    // 失效纪元早于生效纪元被拒绝
    let inverted_window = ModSandboxRevocationEntry::new(
        ModSandboxRevocationTargetKind::ModId,
        "bad.mod",
        ModSandboxRevocationReason::OperatorTombstone,
        ModSandboxRevocationEnforcement::HardDeny,
        200,
        Some(150),
        "secops",
        "inverted epoch window",
    );
    assert!(matches!(
        inverted_window,
        Err(ModSandboxAttestationStoreError::InvalidRevocationEntry { .. })
    ));

    let b_alpha = sample_bundle(
        "alpha.core",
        ModSandboxPackageKind::FullBundle,
        "issuer.official",
        100,
        300,
        ModSandboxPolicyPreset::Standard,
        ModSandboxVerdict::Pass,
        0,
        0,
        "eval-alpha",
    );
    let b_beta = sample_bundle(
        "beta.pack",
        ModSandboxPackageKind::DeltaPatch,
        "issuer.partner",
        100,
        300,
        ModSandboxPolicyPreset::Strict,
        ModSandboxVerdict::Pass,
        0,
        0,
        "eval-beta",
    );
    let b_gamma = sample_bundle(
        "gamma.mod",
        ModSandboxPackageKind::FullBundle,
        "issuer.compromised",
        100,
        300,
        ModSandboxPolicyPreset::Strict,
        ModSandboxVerdict::Pass,
        0,
        0,
        "eval-gamma",
    );

    let rev_alpha_warn = ModSandboxRevocationEntry::new(
        ModSandboxRevocationTargetKind::AttestationDigest,
        &b_alpha.attestation_blake3_hex,
        ModSandboxRevocationReason::Superseded,
        ModSandboxRevocationEnforcement::WarnOnly,
        150,
        Some(200),
        "release.bot",
        "newer attestation available",
    )
    .expect("valid alpha warn");
    let rev_beta_hard = ModSandboxRevocationEntry::new(
        ModSandboxRevocationTargetKind::PackageDigest,
        &b_beta.package_blake3_hex,
        ModSandboxRevocationReason::PolicyViolation,
        ModSandboxRevocationEnforcement::HardDeny,
        180,
        None,
        "policy.bot",
        "package revoked due to quota breach",
    )
    .expect("valid beta hard deny");
    let rev_gamma_quarantine = ModSandboxRevocationEntry::new(
        ModSandboxRevocationTargetKind::IssuerId,
        "issuer.compromised",
        ModSandboxRevocationReason::KeyCompromise,
        ModSandboxRevocationEnforcement::QuarantineAndDeny,
        120,
        None,
        "secops.lead",
        "issuer signing key compromised",
    )
    .expect("valid gamma quarantine");

    let snap = ModSandboxAttestationSnapshot::new(
        1,
        200,
        vec![b_gamma.clone(), b_alpha.clone(), b_beta.clone()],
        vec![rev_gamma_quarantine, rev_alpha_warn, rev_beta_hard],
    )
    .expect("valid eval snapshot");

    // 索引查找
    assert_eq!(snap.bundles_for_mod("alpha.core").len(), 1);
    assert_eq!(
        snap.find_bundle_by_digest(&b_alpha.attestation_blake3_hex.to_ascii_uppercase())
            .map(|b| b.mod_id.as_str()),
        Some("alpha.core")
    );

    // epoch 90: 尚未生效
    let eval_early = snap
        .evaluate_bundle_at_epoch(&b_alpha.attestation_blake3_hex, 90, true)
        .expect("eval early");
    assert!(eval_early.not_yet_valid);
    assert_eq!(
        eval_early.decision,
        ModSandboxAttestationComplianceDecision::Deny
    );

    // epoch 120: alpha 正常允许
    let eval_allow = snap
        .evaluate_bundle_at_epoch(&b_alpha.attestation_blake3_hex, 120, true)
        .expect("eval allow");
    assert_eq!(
        eval_allow.decision,
        ModSandboxAttestationComplianceDecision::Allow
    );
    assert!(eval_allow.decision.is_allowed());
    assert!(eval_allow.matched_revocations.is_empty());

    // epoch 160: alpha 命中 WarnOnly 软吊销
    let eval_warn_ok = snap
        .evaluate_bundle_at_epoch(&b_alpha.attestation_blake3_hex, 160, true)
        .expect("eval warn ok");
    assert_eq!(
        eval_warn_ok.decision,
        ModSandboxAttestationComplianceDecision::AllowWithWarnings
    );
    assert_eq!(eval_warn_ok.matched_revocations.len(), 1);

    // 不允许告警时，WarnOnly 转为 Deny
    let eval_warn_deny = snap
        .evaluate_bundle_at_epoch(&b_alpha.attestation_blake3_hex, 160, false)
        .expect("eval warn deny");
    assert_eq!(
        eval_warn_deny.decision,
        ModSandboxAttestationComplianceDecision::Deny
    );

    // epoch 210: alpha 软吊销已过 expires_at_epoch(200)，恢复 Allow
    let eval_after_expiry = snap
        .evaluate_bundle_at_epoch(&b_alpha.attestation_blake3_hex, 210, false)
        .expect("eval after expiry");
    assert_eq!(
        eval_after_expiry.decision,
        ModSandboxAttestationComplianceDecision::Allow
    );

    // epoch 301: alpha 自身有效窗口过期
    let eval_expired = snap
        .evaluate_bundle_at_epoch(&b_alpha.attestation_blake3_hex, 301, true)
        .expect("eval expired");
    assert!(eval_expired.expired);
    assert_eq!(
        eval_expired.decision,
        ModSandboxAttestationComplianceDecision::Deny
    );

    // epoch 190: beta 命中 PackageDigest HardDeny
    let eval_beta = snap
        .evaluate_bundle_at_epoch(&b_beta.attestation_blake3_hex, 190, true)
        .expect("eval beta");
    assert_eq!(
        eval_beta.decision,
        ModSandboxAttestationComplianceDecision::Deny
    );
    assert_eq!(eval_beta.matched_revocations.len(), 1);

    // epoch 150: gamma 命中 IssuerId QuarantineAndDeny
    let eval_gamma = snap
        .evaluate_bundle_at_epoch(&b_gamma.attestation_blake3_hex, 150, true)
        .expect("eval gamma");
    assert_eq!(
        eval_gamma.decision,
        ModSandboxAttestationComplianceDecision::QuarantineRequired
    );
    assert!(!eval_gamma.decision.is_allowed());
}

#[test]
fn bounded_history_pruning_rollback_and_diff_audit_work_deterministically() {
    let temp = TempDir::new().expect("tempdir");
    let config = ModSandboxAttestationStoreConfig {
        max_history: 3,
        max_quarantine_files: 8,
    };
    let store = ModSandboxAttestationStore::with_config(temp.path(), config).expect("store");

    let mut saved_snaps = Vec::new();
    for seq in 1..=5_u64 {
        let snap = build_snapshot(seq, 100 + seq * 10, seq >= 3, seq >= 4);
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
        Err(ModSandboxAttestationStoreError::SnapshotNotFound { sequence: 1 })
    ));
    assert!(matches!(
        store.load_history_sequence(2),
        Err(ModSandboxAttestationStoreError::SnapshotNotFound { sequence: 2 })
    ));

    // 差异审计：seq 3 -> seq 4 新增吊销清单条目与更新证据包
    let diff_store = store.diff_sequences(3, 4).expect("diff 3->4");
    let diff_direct =
        diff_mod_sandbox_attestation_snapshots(&saved_snaps[2], &saved_snaps[3]).expect("direct");
    assert_eq!(diff_store, diff_direct);
    assert!(!diff_store.is_empty());
    assert_eq!(diff_store.from_seq, 3);
    assert_eq!(diff_store.to_seq, 4);
    assert_eq!(diff_store.from_revocation_epoch, 130);
    assert_eq!(diff_store.to_revocation_epoch, 140);
    assert_eq!(diff_store.added_revocation_count, 2);
    assert_eq!(diff_store.removed_revocation_count, 0);
    assert_eq!(diff_store.revocation_diffs.len(), 2);
    assert!(
        diff_store
            .revocation_diffs
            .iter()
            .all(|d| d.kind == ModSandboxAttestationDiffKind::Added)
    );

    // 同版自对比无变更
    let diff_same = store.diff_sequences(4, 4).expect("diff 4->4");
    assert!(diff_same.is_empty());

    // 故障注入回滚失败不破坏当前 seq 5
    assert!(matches!(
        store.rollback_to_sequence_with_fault(
            3,
            ModSandboxAttestationFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModSandboxAttestationStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("seq 5")
            .snapshot_seq,
        5
    );

    // 正常回滚至 seq 3
    let rb = store.rollback_to_sequence(3).expect("rollback to 3");
    assert_eq!(rb.previous_active_seq, Some(5));
    assert_eq!(rb.restored_seq, 3);
    assert_eq!(rb.revocation_epoch, 130);
    assert_eq!(
        rb.revocation_list_blake3_hex,
        saved_snaps[2].revocation_list_blake3_hex
    );
    assert_eq!(rb.catalog_blake3_hex, saved_snaps[2].catalog_blake3_hex);
    assert_eq!(rb.content_blake3_hex, saved_snaps[2].content_blake3_hex);
    assert_eq!(
        store.load_active().expect("active").expect("present"),
        saved_snaps[2]
    );
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    // 场景 A：半写崩溃 -> 清理 .tmp + 隔离坏主档 + 从 .bak 无损恢复
    let temp_a = TempDir::new().expect("tempdir a");
    let store_a = ModSandboxAttestationStore::new(temp_a.path());
    let snap1 = build_snapshot(1, 100, false, false);
    let snap2 = build_snapshot(2, 120, true, true);
    store_a.save_snapshot(&snap1).expect("save 1");

    assert!(matches!(
        store_a.save_snapshot_with_fault(
            &snap2,
            ModSandboxAttestationFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModSandboxAttestationStoreError::CrashSimulated { .. })
    ));
    assert!(store_a.load_active().is_err());

    let safe_a = store_a.load_active_safe().expect("safe load recovers");
    assert_eq!(safe_a.snapshot, Some(snap1.clone()));
    let rep_a = safe_a.recovery_report.expect("recovery report present");
    assert_eq!(
        rep_a.active_recovery_source,
        ModSandboxAttestationRecoverySource::BackupFile
    );
    assert_eq!(rep_a.active_seq, Some(1));
    assert!(!rep_a.removed_temp_files.is_empty());
    assert_eq!(rep_a.quarantined_files.len(), 1);
    assert_eq!(store_a.list_quarantined_files().expect("q").len(), 1);

    let rep_a2 = store_a.recover().expect("idempotent recover");
    assert!(!rep_a2.had_recovery_actions());
    assert_eq!(
        rep_a2.active_recovery_source,
        ModSandboxAttestationRecoverySource::PrimaryIntact
    );

    // 场景 B：主激活文件字段篡改 + 最新历史 schema 篡改 -> 隔离两份坏档并降级至最新有效历史 seq 1
    let temp_b = TempDir::new().expect("tempdir b");
    let store_b = ModSandboxAttestationStore::new(temp_b.path());
    store_b.save_snapshot(&snap1).expect("save 1");
    store_b.save_snapshot(&snap2).expect("save 2");

    let active_ron = fs::read_to_string(store_b.active_snapshot_path()).expect("read active");
    let tampered_active = active_ron.replace("valid_until_epoch: 500,", "valid_until_epoch: 501,");
    fs::write(store_b.active_snapshot_path(), tampered_active).expect("write tampered active");

    let bad_schema_hist =
        fs::read_to_string(store_b.history_snapshot_path(2)).expect("read hist 2");
    let tampered_schema = bad_schema_hist.replace(
        &format!("schema_version: {MOD_SANDBOX_ATTESTATION_STORE_SCHEMA_VERSION}"),
        "schema_version: 99",
    );
    fs::write(store_b.history_snapshot_path(2), tampered_schema).expect("write bad schema hist");

    assert!(matches!(
        store_b.load_active(),
        Err(ModSandboxAttestationStoreError::IntegrityMismatch { .. })
    ));

    let safe_b = store_b.load_active_safe().expect("safe load fallback");
    assert_eq!(safe_b.snapshot, Some(snap1.clone()));
    let rep_b = safe_b.recovery_report.expect("report b");
    assert_eq!(
        rep_b.active_recovery_source,
        ModSandboxAttestationRecoverySource::LatestValidHistory
    );
    assert_eq!(rep_b.active_seq, Some(1));
    assert_eq!(rep_b.quarantined_files.len(), 2);
    assert_eq!(store_b.list_quarantined_files().expect("q b").len(), 2);

    // 场景 C：主文件与所有历史均损坏 -> 隔离并安全降级为空状态
    let temp_c = TempDir::new().expect("tempdir c");
    let store_c = ModSandboxAttestationStore::new(temp_c.path());
    store_c.save_snapshot(&snap1).expect("save 1");
    fs::write(store_c.active_snapshot_path(), b"\xff\xfe\xfd").expect("corrupt active");
    fs::write(store_c.history_snapshot_path(1), b"not-valid-ron(((").expect("corrupt hist");

    let safe_c = store_c.load_active_safe().expect("degrade to empty");
    assert_eq!(safe_c.snapshot, None);
    let rep_c = safe_c.recovery_report.expect("report c");
    assert_eq!(
        rep_c.active_recovery_source,
        ModSandboxAttestationRecoverySource::DegradedToEmpty
    );
    assert_eq!(rep_c.quarantined_files.len(), 2);
    assert!(!store_c.active_snapshot_path().exists());
}

#[test]
fn cross_input_order_determinism_crlf_lf_and_ron_json_into_buffer_reuse() {
    let b1 = sample_bundle(
        "alpha.mod",
        ModSandboxPackageKind::FullBundle,
        "  issuer.official  ",
        10,
        200,
        ModSandboxPolicyPreset::Standard,
        ModSandboxVerdict::Pass,
        0,
        0,
        "order-a",
    );
    let b2 = sample_bundle(
        "beta.mod",
        ModSandboxPackageKind::DeltaPatch,
        "issuer.official",
        20,
        300,
        ModSandboxPolicyPreset::Strict,
        ModSandboxVerdict::Warn,
        1,
        0,
        "order-b",
    );
    let b3 = sample_bundle(
        "gamma.mod",
        ModSandboxPackageKind::FullBundle,
        "issuer.community",
        30,
        400,
        ModSandboxPolicyPreset::Permissive,
        ModSandboxVerdict::Block,
        0,
        1,
        "order-c",
    );

    let r1 = ModSandboxRevocationEntry::new(
        ModSandboxRevocationTargetKind::AttestationDigest,
        b1.attestation_blake3_hex.to_ascii_uppercase(),
        ModSandboxRevocationReason::Superseded,
        ModSandboxRevocationEnforcement::WarnOnly,
        50,
        Some(100),
        "ops.a",
        "superseded by v2",
    )
    .expect("r1");
    let r2 = ModSandboxRevocationEntry::new(
        ModSandboxRevocationTargetKind::ModId,
        "gamma.mod",
        ModSandboxRevocationReason::TamperingDetected,
        ModSandboxRevocationEnforcement::QuarantineAndDeny,
        60,
        None,
        "ops.b",
        "tampering detected",
    )
    .expect("r2");

    let mut tags_a = BTreeSet::new();
    tags_a.insert(String::from("zeta"));
    tags_a.insert(String::from("alpha"));

    let mut tags_b = BTreeSet::new();
    tags_b.insert(String::from("alpha"));
    tags_b.insert(String::from("zeta"));

    let mut meta_a = BTreeMap::new();
    meta_a.insert(String::from("z_key"), String::from("z_val"));
    meta_a.insert(String::from("a_key"), String::from("a_val"));

    let mut meta_b = BTreeMap::new();
    meta_b.insert(String::from("a_key"), String::from("a_val"));
    meta_b.insert(String::from("z_key"), String::from("z_val"));

    let snap_order_1 = ModSandboxAttestationSnapshot::with_metadata(
        7,
        500,
        vec![b3.clone(), b1.clone(), b2.clone()],
        vec![r2.clone(), r1.clone()],
        tags_a,
        meta_a,
    )
    .expect("snap 1");

    let snap_order_2 = ModSandboxAttestationSnapshot::with_metadata(
        7,
        500,
        vec![b2, b3, b1],
        vec![r1, r2],
        tags_b,
        meta_b,
    )
    .expect("snap 2");

    assert_eq!(snap_order_1, snap_order_2);
    assert_eq!(
        snap_order_1.revocation_list_blake3_hex,
        snap_order_2.revocation_list_blake3_hex
    );
    assert_eq!(
        snap_order_1.catalog_blake3_hex,
        snap_order_2.catalog_blake3_hex
    );
    assert_eq!(
        snap_order_1.content_blake3_hex,
        snap_order_2.content_blake3_hex
    );

    let ron_1 = to_canonical_mod_sandbox_attestation_snapshot_ron(&snap_order_1).expect("ron 1");
    let ron_2 = snap_order_2.to_canonical_ron().expect("ron 2");
    assert_eq!(ron_1, ron_2);
    assert!(ron_1.ends_with('\n'));
    assert!(!ron_1.contains('\r'));

    let mut ron_buf = String::from("dirty-stale-ron-buffer\r\n");
    to_canonical_mod_sandbox_attestation_snapshot_ron_into(&snap_order_1, &mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());
    snap_order_2
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into 2");
    assert_eq!(ron_buf.as_bytes(), ron_1.as_bytes());

    let ron_crlf = ron_1.replace('\n', "\r\n");
    let parsed_ron_lf =
        parse_mod_sandbox_attestation_snapshot_ron_str(&ron_1).expect("parse ron lf");
    let parsed_ron_crlf =
        parse_mod_sandbox_attestation_snapshot_ron_str(&ron_crlf).expect("parse ron crlf");
    let parsed_ron_bytes =
        parse_mod_sandbox_attestation_snapshot_ron_bytes(ron_crlf.as_bytes(), "t.ron")
            .expect("parse ron bytes");
    assert_eq!(parsed_ron_lf, snap_order_1);
    assert_eq!(parsed_ron_crlf, snap_order_1);
    assert_eq!(parsed_ron_bytes, snap_order_1);
    assert_eq!(parsed_ron_crlf.to_canonical_ron().expect("re-ron"), ron_1);

    let json_1 = to_canonical_mod_sandbox_attestation_snapshot_json(&snap_order_1).expect("json 1");
    let json_2 = snap_order_2.to_canonical_json().expect("json 2");
    assert_eq!(json_1, json_2);
    assert!(json_1.ends_with('\n'));
    assert!(!json_1.contains('\r'));

    let mut json_buf = String::from("{\"stale\": true}\r\n");
    to_canonical_mod_sandbox_attestation_snapshot_json_into(&snap_order_1, &mut json_buf)
        .expect("json into");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());
    snap_order_2
        .to_canonical_json_into(&mut json_buf)
        .expect("json into 2");
    assert_eq!(json_buf.as_bytes(), json_1.as_bytes());

    let json_crlf = json_1.replace('\n', "\r\n");
    let parsed_json_lf =
        parse_mod_sandbox_attestation_snapshot_json_str(&json_1).expect("parse json lf");
    let parsed_json_crlf =
        parse_mod_sandbox_attestation_snapshot_json_str(&json_crlf).expect("parse json crlf");
    let parsed_json_bytes =
        parse_mod_sandbox_attestation_snapshot_json_bytes(json_crlf.as_bytes(), "t.json")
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
        parse_mod_sandbox_attestation_snapshot_json_str(&bad_json),
        Err(ModSandboxAttestationStoreError::JsonCodec { .. })
    ));

    let bad_ron = ron_1.replace(
        "schema_version: 1,",
        "schema_version: 1,\n    unknown_extra: 42,",
    );
    assert!(matches!(
        parse_mod_sandbox_attestation_snapshot_ron_str(&bad_ron),
        Err(ModSandboxAttestationStoreError::RonCodec { .. })
    ));
}
