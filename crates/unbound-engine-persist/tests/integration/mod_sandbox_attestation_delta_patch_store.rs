use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    ModSandboxAttestationBaselineSnapshot, ModSandboxAttestationDeltaApprovalOptions,
    ModSandboxAttestationDeltaAuditFinding, ModSandboxAttestationDeltaAuditStatus,
    ModSandboxAttestationDeltaLockPolicy, ModSandboxAttestationDeltaOpKind,
    ModSandboxAttestationDeltaPatchBuildParams, ModSandboxAttestationDeltaPatchDiffChangeKind,
    ModSandboxAttestationDeltaPatchFaultInjection, ModSandboxAttestationDeltaPatchRecoverySource,
    ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStore,
    ModSandboxAttestationDeltaPatchStoreConfig, ModSandboxAttestationDeltaPatchStoreError,
    ModSandboxAttestationDeltaPreflightAudit, ModSandboxAttestationDeltaRecord,
    ModSandboxAttestationDeltaRecordDelta, ModSandboxAttestationDeltaRevocationDelta,
    ModSandboxAttestationDeltaRevocationEntry, ModSandboxAttestationDeltaRevocationKey,
    ModSandboxAttestationDeltaRevocationSeverity, ModSandboxAttestationDeltaRevocationTargetKind,
    ModSandboxAttestationDeltaSignaturePolicy, ModSandboxAttestationDeltaTrustAnchor,
    ModSandboxAttestationDeltaTrustAnchorDelta, ModSandboxAttestationDeltaTrustTier,
    apply_mod_sandbox_attestation_delta_patch_to_baseline,
    apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options,
    diff_mod_sandbox_attestation_delta_patch_snapshots,
    parse_mod_sandbox_attestation_delta_patch_json_bytes,
    parse_mod_sandbox_attestation_delta_patch_json_str,
    parse_mod_sandbox_attestation_delta_patch_ron_bytes,
    parse_mod_sandbox_attestation_delta_patch_ron_str,
    to_canonical_mod_sandbox_attestation_delta_patch_json,
    to_canonical_mod_sandbox_attestation_delta_patch_json_into,
    to_canonical_mod_sandbox_attestation_delta_patch_ron,
    to_canonical_mod_sandbox_attestation_delta_patch_ron_into,
    validate_mod_sandbox_attestation_baseline_id, validate_mod_sandbox_attestation_delta_patch_id,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_anchor(
    id: &str,
    issuer: &str,
    tier: ModSandboxAttestationDeltaTrustTier,
    sig: ModSandboxAttestationDeltaSignaturePolicy,
    lock: ModSandboxAttestationDeltaLockPolicy,
) -> ModSandboxAttestationDeltaTrustAnchor {
    let mut prefixes = BTreeSet::new();
    prefixes.insert(String::from("mod."));
    ModSandboxAttestationDeltaTrustAnchor {
        anchor_id: id.to_owned(),
        issuer_id: issuer.to_owned(),
        public_key_digest_blake3_hex: hex64('1'),
        trust_tier: tier,
        signature_policy: sig,
        max_chain_depth: 4,
        lock_policy: lock,
        allowed_mod_prefixes: prefixes,
        notes: String::from("integration anchor"),
    }
}

fn make_record(
    mod_id: &str,
    issuer: &str,
    anchor_id: &str,
    tier: ModSandboxAttestationDeltaTrustTier,
    sig: ModSandboxAttestationDeltaSignaturePolicy,
    lock: ModSandboxAttestationDeltaLockPolicy,
    digest_ch: char,
) -> ModSandboxAttestationDeltaRecord {
    ModSandboxAttestationDeltaRecord {
        mod_id: mod_id.to_owned(),
        issuer_id: issuer.to_owned(),
        anchor_id: anchor_id.to_owned(),
        attestation_digest_blake3_hex: hex64(digest_ch),
        package_digest_blake3_hex: hex64('2'),
        policy_digest_blake3_hex: hex64('3'),
        issued_epoch: 100,
        valid_until_epoch: 1000,
        trust_tier: tier,
        signature_policy: sig,
        lock_policy: lock,
        notes: String::from("integration record"),
    }
}

fn make_revocation(
    kind: ModSandboxAttestationDeltaRevocationTargetKind,
    target: &str,
    severity: ModSandboxAttestationDeltaRevocationSeverity,
    epoch: u64,
) -> ModSandboxAttestationDeltaRevocationEntry {
    ModSandboxAttestationDeltaRevocationEntry {
        key: ModSandboxAttestationDeltaRevocationKey {
            kind,
            target: target.to_owned(),
        },
        severity,
        revoked_at_epoch: epoch,
        reason: String::from("security policy enforcement"),
    }
}

fn make_baseline() -> ModSandboxAttestationBaselineSnapshot {
    let mut anchors = BTreeMap::new();
    anchors.insert(
        String::from("anchor-root"),
        make_anchor(
            "anchor-root",
            "issuer.unbound.root",
            ModSandboxAttestationDeltaTrustTier::CoreSystem,
            ModSandboxAttestationDeltaSignaturePolicy::Ed25519MultiSig,
            ModSandboxAttestationDeltaLockPolicy::Immutable,
        ),
    );
    anchors.insert(
        String::from("anchor-community"),
        make_anchor(
            "anchor-community",
            "issuer.unbound.community",
            ModSandboxAttestationDeltaTrustTier::Verified,
            ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
            ModSandboxAttestationDeltaLockPolicy::Protected,
        ),
    );

    let mut attestations = BTreeMap::new();
    attestations.insert(
        String::from("mod.core.engine"),
        make_record(
            "mod.core.engine",
            "issuer.unbound.root",
            "anchor-root",
            ModSandboxAttestationDeltaTrustTier::CoreSystem,
            ModSandboxAttestationDeltaSignaturePolicy::HardwareRooted,
            ModSandboxAttestationDeltaLockPolicy::Immutable,
            'a',
        ),
    );
    attestations.insert(
        String::from("mod.community.ui"),
        make_record(
            "mod.community.ui",
            "issuer.unbound.community",
            "anchor-community",
            ModSandboxAttestationDeltaTrustTier::Verified,
            ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
            ModSandboxAttestationDeltaLockPolicy::Protected,
            'b',
        ),
    );

    let mut revocations = BTreeMap::new();
    let crit = make_revocation(
        ModSandboxAttestationDeltaRevocationTargetKind::ModId,
        "mod.malicious.loader",
        ModSandboxAttestationDeltaRevocationSeverity::Critical,
        150,
    );
    revocations.insert(crit.key.canonical_key(), crit);
    let adv = make_revocation(
        ModSandboxAttestationDeltaRevocationTargetKind::PackageDigest,
        &hex64('f'),
        ModSandboxAttestationDeltaRevocationSeverity::Advisory,
        140,
    );
    revocations.insert(adv.key.canonical_key(), adv);

    let Ok(baseline) = ModSandboxAttestationBaselineSnapshot::new(
        "trust-baseline-prod",
        10,
        ModSandboxAttestationDeltaTrustTier::Community,
        anchors,
        attestations,
        revocations,
    ) else {
        panic!("baseline construction failed");
    };
    baseline
}

fn make_add_mod_patch(
    baseline: &ModSandboxAttestationBaselineSnapshot,
    patch_id: &str,
    sequence: u64,
    mod_id: &str,
    digest_ch: char,
) -> ModSandboxAttestationDeltaPatchSnapshot {
    let mut attestation_deltas = BTreeMap::new();
    let rec = make_record(
        mod_id,
        "issuer.unbound.community",
        "anchor-community",
        ModSandboxAttestationDeltaTrustTier::Verified,
        ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
        ModSandboxAttestationDeltaLockPolicy::Unlocked,
        digest_ch,
    );
    attestation_deltas.insert(
        mod_id.to_owned(),
        ModSandboxAttestationDeltaRecordDelta {
            mod_id: mod_id.to_owned(),
            op: ModSandboxAttestationDeltaOpKind::Add,
            before_record: None,
            after_record: Some(rec),
            reason: String::from("register verified community mod"),
        },
    );
    let Ok(patch) = ModSandboxAttestationDeltaPatchSnapshot::build(
        ModSandboxAttestationDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            sequence,
            logical_timestamp_ticks: 1000 + sequence * 10,
            base_baseline_id: baseline.baseline_id.clone(),
            base_baseline_sequence: baseline.sequence,
            base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
            base_minimum_trust_tier: baseline.minimum_trust_tier,
            target_baseline_sequence: baseline.sequence + 1,
            target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
            anchor_deltas: BTreeMap::new(),
            attestation_deltas,
            revocation_deltas: BTreeMap::new(),
            preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
            notes: format!("patch {patch_id}"),
        },
    ) else {
        panic!("patch build failed");
    };
    patch
}

#[test]
fn end_to_end_save_load_apply_and_identifier_validation() {
    assert!(validate_mod_sandbox_attestation_delta_patch_id("patch-2026.01").is_ok());
    assert!(validate_mod_sandbox_attestation_delta_patch_id("BAD_UPPER").is_err());
    assert!(validate_mod_sandbox_attestation_baseline_id("baseline-main").is_ok());
    assert!(validate_mod_sandbox_attestation_baseline_id("a..b").is_err());

    let Ok(temp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let Ok(store) = ModSandboxAttestationDeltaPatchStore::open(temp.path()) else {
        panic!("store open failed");
    };

    let baseline = make_baseline();
    let patch = make_add_mod_patch(&baseline, "patch-add-mod-01", 1, "mod.community.hud", 'c');
    let Ok(report) = store.save_snapshot(&patch) else {
        panic!("save_snapshot failed");
    };
    assert_eq!(report.sequence, 1);
    assert_eq!(report.patch_id, "patch-add-mod-01");
    assert_eq!(report.payload_blake3_hex, patch.payload_blake3_hex);
    assert_eq!(report.content_blake3_hex, patch.content_blake3_hex);

    let Ok(loaded) = store.load_active() else {
        panic!("load_active failed");
    };
    assert_eq!(loaded, patch);

    let Ok(next_baseline) = store.apply_active_to_baseline_snapshot(&baseline) else {
        panic!("apply_active_to_baseline_snapshot failed");
    };
    assert_eq!(next_baseline.sequence, 11);
    assert_eq!(
        next_baseline.minimum_trust_tier,
        ModSandboxAttestationDeltaTrustTier::Verified
    );
    assert!(next_baseline.attestations.contains_key("mod.community.hud"));
    assert_ne!(
        next_baseline.baseline_blake3_hex,
        baseline.baseline_blake3_hex
    );
}

#[test]
fn security_gates_enforce_immutable_protected_downgrade_and_revocation_policies() {
    let baseline = make_baseline();

    // 1. Blocked preflight audit is always rejected
    let mut blocked_patch =
        make_add_mod_patch(&baseline, "patch-blocked-01", 1, "mod.new.one", 'd');
    blocked_patch.preflight_audit = ModSandboxAttestationDeltaPreflightAudit {
        status: ModSandboxAttestationDeltaAuditStatus::Blocked,
        findings: vec![ModSandboxAttestationDeltaAuditFinding {
            code: String::from("AUDIT_BLOCK"),
            target_id: String::from("mod.new.one"),
            blocking: true,
            message: String::from("blocked by security review"),
        }],
        ..ModSandboxAttestationDeltaPreflightAudit::default()
    };
    blocked_patch.payload_blake3_hex = blocked_patch.compute_payload_blake3_hex();
    blocked_patch.content_blake3_hex = blocked_patch.compute_content_blake3_hex();
    assert!(matches!(
        apply_mod_sandbox_attestation_delta_patch_to_baseline(&baseline, &blocked_patch),
        Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked { .. })
    ));

    // 2. Immutable attestation mutation requires allow_immutable_mutation
    let Some(imm_before) = baseline.attestations.get("mod.core.engine").cloned() else {
        panic!("missing immutable record");
    };
    let mut imm_after = imm_before.clone();
    imm_after.notes = String::from("updated core engine note");
    let mut imm_deltas = BTreeMap::new();
    imm_deltas.insert(
        String::from("mod.core.engine"),
        ModSandboxAttestationDeltaRecordDelta {
            mod_id: String::from("mod.core.engine"),
            op: ModSandboxAttestationDeltaOpKind::Update,
            before_record: Some(imm_before),
            after_record: Some(imm_after),
            reason: String::from("update immutable"),
        },
    );
    let Ok(imm_patch) = ModSandboxAttestationDeltaPatchSnapshot::build(
        ModSandboxAttestationDeltaPatchBuildParams {
            patch_id: String::from("patch-immutable-01"),
            sequence: 2,
            logical_timestamp_ticks: 2000,
            base_baseline_id: baseline.baseline_id.clone(),
            base_baseline_sequence: baseline.sequence,
            base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
            base_minimum_trust_tier: baseline.minimum_trust_tier,
            target_baseline_sequence: baseline.sequence + 1,
            target_minimum_trust_tier: baseline.minimum_trust_tier,
            anchor_deltas: BTreeMap::new(),
            attestation_deltas: imm_deltas,
            revocation_deltas: BTreeMap::new(),
            preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
            notes: String::from("immutable edit"),
        },
    ) else {
        panic!("imm_patch build failed");
    };
    assert!(matches!(
        apply_mod_sandbox_attestation_delta_patch_to_baseline(&baseline, &imm_patch),
        Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked { .. })
    ));
    let imm_opts = ModSandboxAttestationDeltaApprovalOptions {
        allow_immutable_mutation: true,
        ..ModSandboxAttestationDeltaApprovalOptions::default()
    };
    assert!(
        apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            &baseline, &imm_patch, &imm_opts
        )
        .is_ok()
    );

    // 3. High-risk (Critical) revocation removal requires allow_high_risk_revocation_removal
    let crit_key = String::from("mod_id:mod.malicious.loader");
    let Some(crit_before) = baseline.revocations.get(&crit_key).cloned() else {
        panic!("missing critical revocation");
    };
    let mut rev_deltas = BTreeMap::new();
    rev_deltas.insert(
        crit_key.clone(),
        ModSandboxAttestationDeltaRevocationDelta {
            revocation_key: crit_key.clone(),
            op: ModSandboxAttestationDeltaOpKind::Remove,
            before_entry: Some(crit_before),
            after_entry: None,
            reason: String::from("false positive cleared"),
        },
    );
    let Ok(rev_patch) = ModSandboxAttestationDeltaPatchSnapshot::build(
        ModSandboxAttestationDeltaPatchBuildParams {
            patch_id: String::from("patch-rev-remove-01"),
            sequence: 3,
            logical_timestamp_ticks: 3000,
            base_baseline_id: baseline.baseline_id.clone(),
            base_baseline_sequence: baseline.sequence,
            base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
            base_minimum_trust_tier: baseline.minimum_trust_tier,
            target_baseline_sequence: baseline.sequence + 1,
            target_minimum_trust_tier: baseline.minimum_trust_tier,
            anchor_deltas: BTreeMap::new(),
            attestation_deltas: BTreeMap::new(),
            revocation_deltas: rev_deltas,
            preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
            notes: String::from("remove critical revocation"),
        },
    ) else {
        panic!("rev_patch build failed");
    };
    // allow_revocation_rollback alone is NOT enough for Critical!
    let advisory_only_opts = ModSandboxAttestationDeltaApprovalOptions {
        allow_revocation_rollback: true,
        ..ModSandboxAttestationDeltaApprovalOptions::default()
    };
    assert!(matches!(
        apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            &baseline,
            &rev_patch,
            &advisory_only_opts
        ),
        Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked { .. })
    ));
    let high_risk_opts = ModSandboxAttestationDeltaApprovalOptions {
        allow_high_risk_revocation_removal: true,
        ..ModSandboxAttestationDeltaApprovalOptions::default()
    };
    let Ok(updated) = apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
        &baseline,
        &rev_patch,
        &high_risk_opts,
    ) else {
        panic!("high risk revocation removal with approval failed");
    };
    assert!(!updated.revocations.contains_key(&crit_key));

    // 4. Protected anchor signature policy downgrade requires both protected approval and sig downgrade approval
    let Some(anchor_before) = baseline.trust_anchors.get("anchor-community").cloned() else {
        panic!("missing anchor-community");
    };
    let mut anchor_after = anchor_before.clone();
    anchor_after.signature_policy = ModSandboxAttestationDeltaSignaturePolicy::DigestOnly;
    let mut anchor_deltas = BTreeMap::new();
    anchor_deltas.insert(
        String::from("anchor-community"),
        ModSandboxAttestationDeltaTrustAnchorDelta {
            anchor_id: String::from("anchor-community"),
            op: ModSandboxAttestationDeltaOpKind::Update,
            before_anchor: Some(anchor_before),
            after_anchor: Some(anchor_after),
            reason: String::from("test sig downgrade"),
        },
    );
    let Ok(sig_patch) = ModSandboxAttestationDeltaPatchSnapshot::build(
        ModSandboxAttestationDeltaPatchBuildParams {
            patch_id: String::from("patch-sig-down-01"),
            sequence: 4,
            logical_timestamp_ticks: 4000,
            base_baseline_id: baseline.baseline_id.clone(),
            base_baseline_sequence: baseline.sequence,
            base_baseline_blake3_hex: baseline.baseline_blake3_hex.clone(),
            base_minimum_trust_tier: baseline.minimum_trust_tier,
            target_baseline_sequence: baseline.sequence + 1,
            target_minimum_trust_tier: baseline.minimum_trust_tier,
            anchor_deltas,
            attestation_deltas: BTreeMap::new(),
            revocation_deltas: BTreeMap::new(),
            preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
            notes: String::from("downgrade anchor signature policy"),
        },
    ) else {
        panic!("sig_patch build failed");
    };
    let mut partial_opts = ModSandboxAttestationDeltaApprovalOptions::default();
    partial_opts
        .approved_protected_anchors
        .insert(String::from("anchor-community"));
    assert!(matches!(
        apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            &baseline,
            &sig_patch,
            &partial_opts
        ),
        Err(ModSandboxAttestationDeltaPatchStoreError::ApplyBlocked { .. })
    ));
    partial_opts.allow_signature_policy_downgrade = true;
    assert!(
        apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            &baseline,
            &sig_patch,
            &partial_opts
        )
        .is_ok()
    );
}

#[test]
fn fault_injection_and_multi_tier_recovery_including_strict_backup() {
    let Ok(temp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let Ok(store) = ModSandboxAttestationDeltaPatchStore::open(temp.path()) else {
        panic!("store open failed");
    };
    let baseline = make_baseline();
    let p1 = make_add_mod_patch(&baseline, "patch-seq-01", 1, "mod.community.one", 'c');
    let p2 = make_add_mod_patch(&baseline, "patch-seq-02", 2, "mod.community.two", 'd');
    let p3 = make_add_mod_patch(&baseline, "patch-seq-03", 3, "mod.community.three", 'e');

    assert!(store.save_snapshot(&p1).is_ok());

    // FailBeforeReplace leaves p1 active and untouched
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            ModSandboxAttestationDeltaPatchFaultInjection::FailBeforeReplace
        ),
        Err(ModSandboxAttestationDeltaPatchStoreError::FaultInjected { .. })
    ));
    let Ok(active_after_f1) = store.load_active() else {
        panic!("load_active after FailBeforeReplace");
    };
    assert_eq!(active_after_f1, p1);

    // FailDuringReplaceRollback keeps p1 active and writes .bak
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            ModSandboxAttestationDeltaPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModSandboxAttestationDeltaPatchStoreError::FaultInjected { .. })
    ));
    let Ok(active_after_f2) = store.load_active() else {
        panic!("load_active after FailDuringReplaceRollback");
    };
    assert_eq!(active_after_f2, p1);

    // Save p2 normally so p2 is active and p1 is in .bak
    assert!(store.save_snapshot(&p2).is_ok());

    // SimulateHalfWriteCrash on p3 corrupts active while preserving p2 in .bak
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            ModSandboxAttestationDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModSandboxAttestationDeltaPatchStoreError::FaultInjected { .. })
    ));
    assert!(store.load_active().is_err());

    // Strict backup recovery restores p2 from .bak and quarantines corrupt active
    let Ok(strict_rec) = store.recover_from_backup_strict() else {
        panic!("recover_from_backup_strict failed");
    };
    assert_eq!(
        strict_rec.source,
        Some(ModSandboxAttestationDeltaPatchRecoverySource::Backup)
    );
    assert_eq!(strict_rec.recovered_snapshot.as_ref(), Some(&p2));
    assert_eq!(strict_rec.quarantined_files.len(), 1);

    // Corrupt BOTH active and backup -> load_active_safe recovers from history (p2)
    assert!(fs::write(store.active_path(), b"corrupted active").is_ok());
    assert!(fs::write(store.active_backup_path(), b"corrupted backup").is_ok());
    let Ok(safe_outcome) = store.load_active_safe() else {
        panic!("load_active_safe from history failed");
    };
    assert_eq!(
        safe_outcome.source,
        ModSandboxAttestationDeltaPatchRecoverySource::History
    );
    assert_eq!(safe_outcome.snapshot, p2);
    assert_eq!(safe_outcome.quarantined_files.len(), 2);
}

#[test]
fn bounded_history_pruning_rollback_and_structured_diff() {
    let Ok(temp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let config = ModSandboxAttestationDeltaPatchStoreConfig {
        max_history: 3,
        max_quarantine: 4,
        ..ModSandboxAttestationDeltaPatchStoreConfig::default()
    };
    let Ok(store) = ModSandboxAttestationDeltaPatchStore::open_with_config(temp.path(), config)
    else {
        panic!("store open failed");
    };
    let baseline = make_baseline();

    for seq in 1..=5_u64 {
        let patch = make_add_mod_patch(
            &baseline,
            &format!("patch-ring-{seq:02}"),
            seq,
            &format!("mod.community.m{seq}"),
            'c',
        );
        let Ok(report) = store.save_snapshot(&patch) else {
            panic!("save_snapshot seq {seq} failed");
        };
        if seq <= 3 {
            assert_eq!(report.pruned_history_count, 0);
        } else {
            assert_eq!(report.pruned_history_count, 1);
        }
    }

    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    let seqs: Vec<u64> = history.iter().map(|s| s.sequence).collect();
    assert_eq!(seqs, vec![3, 4, 5]);
    assert!(store.load_history_sequence(1).is_err());

    // Diff between seq 3 and seq 5
    let Ok(diff) = store.diff_sequences(3, 5) else {
        panic!("diff_sequences failed");
    };
    assert_eq!(diff.from_sequence, 3);
    assert_eq!(diff.to_sequence, 5);
    assert_eq!(diff.added_count, 1);
    assert_eq!(diff.removed_count, 1);
    assert_eq!(diff.modified_count, 0);
    assert!(diff.entries.iter().any(|e| {
        e.target_id == "mod.community.m5"
            && e.change == ModSandboxAttestationDeltaPatchDiffChangeKind::Added
    }));
    assert!(diff.entries.iter().any(|e| {
        e.target_id == "mod.community.m3"
            && e.change == ModSandboxAttestationDeltaPatchDiffChangeKind::Removed
    }));

    // Deterministic diff digest check
    let Ok(s3) = store.load_history_sequence(3) else {
        panic!("load seq 3");
    };
    let Ok(s5) = store.load_history_sequence(5) else {
        panic!("load seq 5");
    };
    let Ok(diff_again) = diff_mod_sandbox_attestation_delta_patch_snapshots(&s3, &s5) else {
        panic!("diff_again failed");
    };
    assert_eq!(diff.diff_blake3_hex, diff_again.diff_blake3_hex);

    // Rollback by sequence
    let Ok(rb_seq) = store.rollback_to_sequence(4) else {
        panic!("rollback_to_sequence failed");
    };
    assert_eq!(rb_seq.target_sequence, 4);
    assert_eq!(rb_seq.previous_sequence, Some(5));
    let Ok(active_4) = store.load_active() else {
        panic!("load_active 4");
    };
    assert_eq!(active_4.sequence, 4);

    // Rollback by patch_id
    let Ok(rb_id) = store.rollback_to_patch_id("patch-ring-03") else {
        panic!("rollback_to_patch_id failed");
    };
    assert_eq!(rb_id.target_patch_id, "patch-ring-03");
    assert_eq!(rb_id.target_sequence, 3);
    let Ok(active_3) = store.load_active() else {
        panic!("load_active 3");
    };
    assert_eq!(active_3.patch_id, "patch-ring-03");
}

#[test]
fn canonical_ron_and_json_buffer_reuse_crlf_and_tamper_detection() {
    let baseline = make_baseline();
    let patch = make_add_mod_patch(&baseline, "patch-codec-01", 1, "mod.community.codec", 'e');

    let Ok(ron_a) = to_canonical_mod_sandbox_attestation_delta_patch_ron(&patch) else {
        panic!("to_canonical_ron failed");
    };
    let mut ron_buf = String::from("previous garbage");
    assert!(
        to_canonical_mod_sandbox_attestation_delta_patch_ron_into(&patch, &mut ron_buf).is_ok()
    );
    assert_eq!(ron_a, ron_buf);
    assert!(!ron_a.contains('\r'));

    let crlf_ron = ron_a.replace('\n', "\r\n");
    let Ok(from_ron_bytes) =
        parse_mod_sandbox_attestation_delta_patch_ron_bytes(crlf_ron.as_bytes())
    else {
        panic!("parse_ron_bytes failed");
    };
    assert_eq!(from_ron_bytes, patch);
    let Ok(from_ron_str) = parse_mod_sandbox_attestation_delta_patch_ron_str(&crlf_ron) else {
        panic!("parse_ron_str failed");
    };
    assert_eq!(from_ron_str, patch);

    let Ok(json_a) = to_canonical_mod_sandbox_attestation_delta_patch_json(&patch) else {
        panic!("to_canonical_json failed");
    };
    let mut json_buf = String::from("previous garbage");
    assert!(
        to_canonical_mod_sandbox_attestation_delta_patch_json_into(&patch, &mut json_buf).is_ok()
    );
    assert_eq!(json_a, json_buf);
    assert!(!json_a.contains('\r'));

    let crlf_json = json_a.replace('\n', "\r\n");
    let Ok(from_json_bytes) =
        parse_mod_sandbox_attestation_delta_patch_json_bytes(crlf_json.as_bytes())
    else {
        panic!("parse_json_bytes failed");
    };
    assert_eq!(from_json_bytes, patch);
    let Ok(from_json_str) = parse_mod_sandbox_attestation_delta_patch_json_str(&crlf_json) else {
        panic!("parse_json_str failed");
    };
    assert_eq!(from_json_str, patch);

    // Tamper payload_blake3_hex -> PayloadDigestMismatch
    let bad_payload_json = json_a.replacen(&patch.payload_blake3_hex, &hex64('0'), 1);
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_json_str(&bad_payload_json),
        Err(ModSandboxAttestationDeltaPatchStoreError::PayloadDigestMismatch { .. })
    ));

    // Reject unknown RON field
    let bad_ron = ron_a.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    extra_bad: 1,",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_attestation_delta_patch_ron_str(&bad_ron),
        Err(ModSandboxAttestationDeltaPatchStoreError::RonCodec { .. })
    ));
}
