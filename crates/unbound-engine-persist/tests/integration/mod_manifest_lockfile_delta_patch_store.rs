use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaApprovalOptions,
    ModManifestLockfileDeltaAssetChecksum, ModManifestLockfileDeltaCompatConstraint,
    ModManifestLockfileDeltaDependencyRef, ModManifestLockfileDeltaEntryRecord,
    ModManifestLockfileDeltaLockLevel, ModManifestLockfileDeltaPatchFaultInjection,
    ModManifestLockfileDeltaPatchRecoverySource, ModManifestLockfileDeltaPatchSnapshot,
    ModManifestLockfileDeltaPatchStore, ModManifestLockfileDeltaPatchStoreConfig,
    ModManifestLockfileDeltaPatchStoreError, ModManifestLockfileDeltaPreflightVerdict,
    ModManifestLockfileDeltaSignatureStatus, ModManifestLockfileDeltaSourceKind,
    ModManifestLockfileDeltaSourceRecord, apply_mod_manifest_lockfile_delta_patch_to_baseline,
    apply_mod_manifest_lockfile_delta_patch_to_baseline_with_options,
    diff_mod_manifest_lockfile_delta_patch_snapshots,
    parse_mod_manifest_lockfile_delta_patch_json_bytes,
    parse_mod_manifest_lockfile_delta_patch_json_str,
    parse_mod_manifest_lockfile_delta_patch_ron_bytes,
    parse_mod_manifest_lockfile_delta_patch_ron_str,
    to_canonical_mod_manifest_lockfile_delta_patch_json,
    to_canonical_mod_manifest_lockfile_delta_patch_json_into,
    to_canonical_mod_manifest_lockfile_delta_patch_ron,
    to_canonical_mod_manifest_lockfile_delta_patch_ron_into,
    validate_mod_manifest_lockfile_approval_token, validate_mod_manifest_lockfile_delta_patch_id,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn signed_source(uri: &str, signer_ch: char, sig_ch: char) -> ModManifestLockfileDeltaSourceRecord {
    ModManifestLockfileDeltaSourceRecord {
        source_kind: ModManifestLockfileDeltaSourceKind::OfficialRegistry,
        source_uri: uri.to_string(),
        signature_status: ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
        signer_fingerprint_hex: Some(hex64(signer_ch)),
        signature_blake3_hex: Some(hex64(sig_ch)),
    }
}

fn make_entry(
    mod_id: &str,
    version: &str,
    load_order: u32,
    lock_level: ModManifestLockfileDeltaLockLevel,
    digest_ch: char,
) -> ModManifestLockfileDeltaEntryRecord {
    ModManifestLockfileDeltaEntryRecord::new(
        mod_id,
        version,
        load_order,
        lock_level,
        hex64(digest_ch),
        hex64(digest_ch),
        signed_source(
            &format!("https://registry.unbound.example/mods/{mod_id}/{version}.zip"),
            'a',
            'b',
        ),
        ModManifestLockfileDeltaCompatConstraint {
            min_engine_version: "0.1.0".to_string(),
            max_engine_version: Some("1.9.9".to_string()),
        },
    )
    .expect("valid entry")
    .with_asset(
        "manifest.ron",
        ModManifestLockfileDeltaAssetChecksum::from_bytes(b"manifest-payload"),
    )
    .with_tag("verified")
    .with_metadata("channel", "stable")
}

fn make_initial_baseline() -> ModManifestLockfileBaselineSnapshot {
    let mut entries = BTreeMap::new();
    entries.insert(
        "core_rules".to_string(),
        make_entry(
            "core_rules",
            "1.0.0",
            0,
            ModManifestLockfileDeltaLockLevel::Protected,
            '1',
        ),
    );
    entries.insert(
        "ui_theme".to_string(),
        make_entry(
            "ui_theme",
            "1.0.0",
            10,
            ModManifestLockfileDeltaLockLevel::Standard,
            '2',
        )
        .with_dependency(ModManifestLockfileDeltaDependencyRef {
            mod_id: "core_rules".to_string(),
            min_version: "1.0.0".to_string(),
            optional: false,
        }),
    );

    let mut protected_mod_ids = BTreeSet::new();
    protected_mod_ids.insert("core_rules".to_string());

    ModManifestLockfileBaselineSnapshot {
        workspace_id: "ws-main-campaign".to_string(),
        revision: 1,
        engine_version: "0.5.0".to_string(),
        entries,
        protected_mod_ids,
    }
}

fn make_v2_baseline(
    v1: &ModManifestLockfileBaselineSnapshot,
) -> ModManifestLockfileBaselineSnapshot {
    let mut v2 = v1.clone();
    v2.revision = 2;
    v2.engine_version = "0.6.0".to_string();
    v2.entries.insert(
        "audio_pack".to_string(),
        make_entry(
            "audio_pack",
            "1.2.0",
            20,
            ModManifestLockfileDeltaLockLevel::Pinned,
            '3',
        )
        .with_dependency(ModManifestLockfileDeltaDependencyRef {
            mod_id: "core_rules".to_string(),
            min_version: "1.0.0".to_string(),
            optional: false,
        }),
    );
    v2
}

fn make_v3_baseline(
    v2: &ModManifestLockfileBaselineSnapshot,
) -> ModManifestLockfileBaselineSnapshot {
    let mut v3 = v2.clone();
    v3.revision = 3;
    v3.entries.insert(
        "ui_theme".to_string(),
        make_entry(
            "ui_theme",
            "1.1.0",
            10,
            ModManifestLockfileDeltaLockLevel::Standard,
            '4',
        )
        .with_dependency(ModManifestLockfileDeltaDependencyRef {
            mod_id: "core_rules".to_string(),
            min_version: "1.0.0".to_string(),
            optional: false,
        }),
    );
    v3
}

#[test]
fn lifecycle_save_query_diff_rollback_and_replay() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModManifestLockfileDeltaPatchStore::open(tmp.path()).expect("open store");

    assert!(store.load_active().expect("empty active").is_none());
    assert!(store.list_history().expect("empty history").is_empty());

    let b1 = make_initial_baseline();
    let b2 = make_v2_baseline(&b1);
    let b3 = make_v3_baseline(&b2);

    let p1 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-lock-0001",
        1,
        "release-bot",
        "add pinned audio pack and bump engine",
        None,
        &b1,
        &b2,
        BTreeMap::new(),
    )
    .expect("build p1");
    assert_eq!(
        p1.preflight_audit.verdict,
        ModManifestLockfileDeltaPreflightVerdict::Warning
    );

    let r1 = store.save_snapshot(&p1).expect("save p1");
    assert_eq!(r1.saved_sequence, 1);
    assert_eq!(r1.previous_sequence, None);
    assert!(!r1.archived_previous);

    let p2 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-lock-0002",
        2,
        "release-bot",
        "upgrade ui_theme to 1.1.0",
        Some(p1.content_blake3_hex.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("build p2");

    let r2 = store.save_snapshot(&p2).expect("save p2");
    assert_eq!(r2.saved_sequence, 2);
    assert_eq!(r2.previous_sequence, Some(1));
    assert!(r2.archived_previous);

    assert_eq!(store.load_active().expect("active"), Some(p2.clone()));
    assert_eq!(
        store.load_history_sequence(1).expect("seq 1"),
        Some(p1.clone())
    );
    assert_eq!(
        store.load_by_patch_id("patch-lock-0001").expect("by id 1"),
        Some(p1.clone())
    );
    assert_eq!(
        store.load_by_patch_id("patch-lock-0002").expect("by id 2"),
        Some(p2.clone())
    );

    let history = store.list_history().expect("list history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].sequence, 1);

    // Structured diff between seq 1 and seq 2
    let diff_store = store.diff_sequences(1, 2).expect("diff seq 1..2");
    let diff_direct = diff_mod_manifest_lockfile_delta_patch_snapshots(&p1, &p2).expect("diff");
    assert_eq!(diff_store, diff_direct);
    assert!(!diff_store.entries.is_empty());
    assert_eq!(diff_store.diff_blake3_hex.len(), 64);

    // Replay history onto initial baseline (partial & full)
    let partial_replay = store
        .replay_history_onto_baseline(
            &b1,
            Some(1),
            &ModManifestLockfileDeltaApprovalOptions::default(),
        )
        .expect("partial replay");
    assert_eq!(partial_replay.applied_sequences, vec![1]);
    assert_eq!(partial_replay.resulting_snapshot, b2);
    assert_eq!(
        partial_replay.resulting_digest_hex,
        b2.compute_digest_hex().expect("b2 digest")
    );

    let full_replay = store
        .replay_history_onto_baseline(
            &b1,
            None,
            &ModManifestLockfileDeltaApprovalOptions::default(),
        )
        .expect("full replay");
    assert_eq!(full_replay.applied_sequences, vec![1, 2]);
    assert_eq!(full_replay.resulting_snapshot, b3);
    assert_eq!(
        full_replay.resulting_digest_hex,
        b3.compute_digest_hex().expect("b3 digest")
    );

    // Rollback by sequence -> creates sequence 3 copying patch 1's delta body
    let rb1 = store
        .rollback_to_sequence(1, "patch-rollback-0003", "ops-lead", "revert ui_theme")
        .expect("rollback seq 1");
    assert_eq!(rb1.previous_sequence, 2);
    assert_eq!(rb1.restored_from_sequence, 1);
    assert_eq!(rb1.restored_from_patch_id, "patch-lock-0001");
    assert_eq!(rb1.new_sequence, 3);
    assert_eq!(
        rb1.snapshot.previous_snapshot_blake3_hex,
        Some(p2.content_blake3_hex.clone())
    );
    assert_eq!(rb1.snapshot.entry_deltas, p1.entry_deltas);

    // Rollback by patch_id -> creates sequence 4 copying patch 2's delta body
    let rb2 = store
        .rollback_to_patch_id(
            "patch-lock-0002",
            "patch-rollback-0004",
            "ops-lead",
            "re-apply ui_theme",
        )
        .expect("rollback patch_id 2");
    assert_eq!(rb2.previous_sequence, 3);
    assert_eq!(rb2.restored_from_sequence, 2);
    assert_eq!(rb2.new_sequence, 4);
    assert_eq!(rb2.snapshot.entry_deltas, p2.entry_deltas);
}

#[test]
fn history_ring_pruning_and_monotonic_duplicate_chain_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModManifestLockfileDeltaPatchStore::open_with_config(
        tmp.path(),
        ModManifestLockfileDeltaPatchStoreConfig {
            max_history: 2,
            max_quarantine: 4,
            max_payload_bytes: 512 * 1024,
        },
    )
    .expect("open store");

    let b1 = make_initial_baseline();
    let mut prev_base = b1.clone();
    let mut prev_hash: Option<String> = None;

    for seq in 1..=4u64 {
        let mut next_base = prev_base.clone();
        next_base.revision = seq + 1;
        next_base.entries.insert(
            "ui_theme".to_string(),
            make_entry(
                "ui_theme",
                &format!("1.{seq}.0"),
                10,
                ModManifestLockfileDeltaLockLevel::Standard,
                char::from_digit((seq as u32) + 2, 16).unwrap_or('9'),
            )
            .with_dependency(ModManifestLockfileDeltaDependencyRef {
                mod_id: "core_rules".to_string(),
                min_version: "1.0.0".to_string(),
                optional: false,
            }),
        );

        let patch = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
            format!("patch-ring-{seq:04}"),
            seq,
            "ci-bot",
            format!("bump ui_theme step {seq}"),
            prev_hash.clone(),
            &prev_base,
            &next_base,
            BTreeMap::new(),
        )
        .expect("build patch");
        let report = store.save_snapshot(&patch).expect("save patch");
        if seq == 4 {
            assert_eq!(report.pruned_sequences, vec![1]);
        }
        prev_hash = Some(patch.content_blake3_hex.clone());
        prev_base = next_base;
    }

    // Active is seq 4; archived history holds seq 2 and seq 3 (max_history = 2)
    assert!(store.load_history_sequence(1).expect("seq 1").is_none());
    assert!(store.load_history_sequence(2).expect("seq 2").is_some());
    assert!(store.load_history_sequence(3).expect("seq 3").is_some());
    assert!(store.load_history_sequence(4).expect("seq 4").is_none());
    assert_eq!(
        store
            .load_active()
            .expect("active seq 4")
            .map(|s| s.sequence),
        Some(4)
    );

    // Non-monotonic sequence rejected without mutating active
    let active_before = store.load_active().expect("active before").unwrap();
    let mut next_base = prev_base.clone();
    next_base.revision = 99;
    let bad_seq = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-ring-bad-seq",
        4,
        "ci-bot",
        "non-monotonic",
        Some(active_before.content_blake3_hex.clone()),
        &prev_base,
        &next_base,
        BTreeMap::new(),
    )
    .expect("build bad_seq");
    let err = store
        .save_snapshot(&bad_seq)
        .expect_err("must reject non-monotonic");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::NonMonotonicSequence {
            current: 4,
            proposed: 4
        }
    ));

    // Duplicate patch_id rejected
    let dup_id = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-ring-0003",
        5,
        "ci-bot",
        "duplicate id",
        Some(active_before.content_blake3_hex.clone()),
        &prev_base,
        &next_base,
        BTreeMap::new(),
    )
    .expect("build dup_id");
    let err = store
        .save_snapshot(&dup_id)
        .expect_err("must reject duplicate patch_id");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::DuplicatePatchId { .. }
    ));

    // Broken previous_snapshot_blake3_hex audit chain rejected
    let bad_chain = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-ring-0005",
        5,
        "ci-bot",
        "broken chain",
        Some(hex64('f')),
        &prev_base,
        &next_base,
        BTreeMap::new(),
    )
    .expect("build bad_chain");
    let err = store
        .save_snapshot(&bad_chain)
        .expect_err("must reject chain mismatch");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch { .. }
    ));

    // Active remained completely untouched
    assert_eq!(
        store.load_active().expect("active after"),
        Some(active_before)
    );
}

#[test]
fn protected_and_pinned_approval_gates_reject_with_zero_side_effects() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModManifestLockfileDeltaPatchStore::open(tmp.path()).expect("open store");

    let b1 = make_initial_baseline();
    let b2 = make_v2_baseline(&b1);

    // 1. Downgrading a Pinned entry (`audio_pack`) without approval is blocked
    let mut b_downgrade = b2.clone();
    b_downgrade.revision = 3;
    b_downgrade
        .entries
        .get_mut("audio_pack")
        .expect("audio_pack")
        .lock_level = ModManifestLockfileDeltaLockLevel::Standard;

    let patch_downgrade = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-gate-downgrade",
        1,
        "operator",
        "downgrade audio_pack from Pinned to Standard",
        None,
        &b2,
        &b_downgrade,
        BTreeMap::new(),
    )
    .expect("build downgrade patch");
    assert_eq!(
        patch_downgrade.preflight_audit.verdict,
        ModManifestLockfileDeltaPreflightVerdict::Blocked
    );

    let b2_before_digest = b2.compute_digest_hex().expect("digest");
    let err = apply_mod_manifest_lockfile_delta_patch_to_baseline(&b2, &patch_downgrade)
        .expect_err("must block unauthorized downgrade");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::ApprovalRejected { .. }
    ));
    assert_eq!(b2.compute_digest_hex().expect("digest"), b2_before_digest);

    // Store save_snapshot succeeded? No, we haven't saved it; now save it and test store.apply_active_to_baseline
    store
        .save_snapshot(&patch_downgrade)
        .expect("save patch_downgrade");
    let active_before = store.load_active().expect("active").unwrap();
    let err = store
        .apply_active_to_baseline(&b2)
        .expect_err("store apply must block without approval");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::ApprovalRejected { .. }
    ));
    assert_eq!(
        store.load_active().expect("active unchanged"),
        Some(active_before)
    );

    // Invalid approval token is rejected
    let bad_token_opts = ModManifestLockfileDeltaApprovalOptions {
        allow_protected_downgrade_or_removal: true,
        ..Default::default()
    }
    .with_approval_token("short");
    let err = store
        .apply_active_to_baseline_with_options(&b2, &bad_token_opts)
        .expect_err("must reject invalid token");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::ApprovalRejected { .. }
            | ModManifestLockfileDeltaPatchStoreError::InvalidField { .. }
    ));

    // Explicit mod-scoped approval + valid token succeeds
    let mut approved_ids = BTreeSet::new();
    approved_ids.insert("audio_pack".to_string());
    let valid_opts = ModManifestLockfileDeltaApprovalOptions {
        allow_protected_downgrade_or_removal: false,
        approved_protected_mod_ids: approved_ids,
        allow_protected_mod_set_removal: false,
        approval_token: Some("APPROVAL-SEC-2026-0042".to_string()),
        ..Default::default()
    };
    let applied = store
        .apply_active_to_baseline_with_options(&b2, &valid_opts)
        .expect("authorized downgrade succeeds");
    assert_eq!(applied, b_downgrade);

    // 2. Removing `core_rules` from `protected_mod_ids` requires `allow_protected_mod_set_removal`
    let mut b_unprotect = b2.clone();
    b_unprotect.revision = 4;
    b_unprotect.protected_mod_ids.remove("core_rules");

    let patch_unprotect = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-gate-unprotect",
        2,
        "operator",
        "remove core_rules from protected set",
        Some(patch_downgrade.content_blake3_hex.clone()),
        &b2,
        &b_unprotect,
        BTreeMap::new(),
    )
    .expect("build unprotect patch");
    assert_eq!(
        patch_unprotect.preflight_audit.verdict,
        ModManifestLockfileDeltaPreflightVerdict::Blocked
    );

    let err = apply_mod_manifest_lockfile_delta_patch_to_baseline_with_options(
        &b2,
        &patch_unprotect,
        &valid_opts,
    )
    .expect_err("must block protected_mod_ids removal without flag");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::ApprovalRejected { .. }
    ));

    let allow_all_opts = ModManifestLockfileDeltaApprovalOptions::allow_all()
        .with_approval_token("APPROVAL-SEC-2026-0099");
    let applied_unprotect = apply_mod_manifest_lockfile_delta_patch_to_baseline_with_options(
        &b2,
        &patch_unprotect,
        &allow_all_opts,
    )
    .expect("authorized unprotect succeeds");
    assert_eq!(applied_unprotect, b_unprotect);
}

#[test]
fn dependency_closure_and_engine_compat_violations_rejected() {
    let b1 = make_initial_baseline();
    let b2 = make_v2_baseline(&b1);

    // Removing `core_rules` while `ui_theme` and `audio_pack` depend on it fails closure validation
    let mut b_broken_dep = b2.clone();
    b_broken_dep.revision = 3;
    b_broken_dep.entries.remove("core_rules");

    let err = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-broken-dep",
        1,
        "operator",
        "remove core_rules breaking dependency closure",
        None,
        &b2,
        &b_broken_dep,
        BTreeMap::new(),
    )
    .expect_err("must reject broken dependency closure at baseline validation");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::DanglingDependency { .. }
    ));

    // Engine version bumped past max_engine_version (1.9.9) fails compatibility check
    let mut b_incompat = b2.clone();
    b_incompat.revision = 4;
    b_incompat.engine_version = "2.0.0".to_string();
    let err = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-incompat-engine",
        2,
        "operator",
        "bump engine past max compatible version",
        None,
        &b2,
        &b_incompat,
        BTreeMap::new(),
    )
    .expect_err("must reject engine incompatibility at baseline validation");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::CompatViolation { .. }
    ));
}

#[test]
fn fault_injection_bounded_quarantine_and_multilevel_idempotent_recovery() {
    let tmp = TempDir::new().expect("tempdir");
    let store = ModManifestLockfileDeltaPatchStore::open_with_config(
        tmp.path(),
        ModManifestLockfileDeltaPatchStoreConfig {
            max_history: 8,
            max_quarantine: 2,
            max_payload_bytes: 512 * 1024,
        },
    )
    .expect("open store");

    let b1 = make_initial_baseline();
    let b2 = make_v2_baseline(&b1);
    let b3 = make_v3_baseline(&b2);

    let p1 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-fault-0001",
        1,
        "ops",
        "initial",
        None,
        &b1,
        &b2,
        BTreeMap::new(),
    )
    .expect("p1");
    let p2 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-fault-0002",
        2,
        "ops",
        "second",
        Some(p1.content_blake3_hex.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("p2");

    store.save_snapshot(&p1).expect("save p1");

    // 1. FailBeforeReplace: rolls back cleanly, active stays p1
    let err = store
        .save_snapshot_with_fault(
            &p2,
            ModManifestLockfileDeltaPatchFaultInjection::FailBeforeReplace,
        )
        .expect_err("injected FailBeforeReplace");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::RolledBack { .. }
            | ModManifestLockfileDeltaPatchStoreError::CrashSimulated { .. }
    ));
    assert_eq!(
        store.load_active().expect("active still p1"),
        Some(p1.clone())
    );
    // Simulate a leftover orphan .tmp file from an abrupt power loss and verify recover cleans it
    let orphan_tmp = store.root_dir().join("active.ron.tmp");
    fs::write(&orphan_tmp, b"partial-temp-payload").expect("write orphan tmp");
    let rec1 = store.recover().expect("recover temp");
    assert!(!rec1.removed_temp_files.is_empty());
    assert!(!orphan_tmp.exists());
    assert_eq!(rec1.active_sequence, Some(1));

    // 2. FailDuringReplaceRollback: rolls back active to p1 immediately
    let err = store
        .save_snapshot_with_fault(
            &p2,
            ModManifestLockfileDeltaPatchFaultInjection::FailDuringReplaceRollback,
        )
        .expect_err("injected FailDuringReplaceRollback");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::RolledBack { .. }
            | ModManifestLockfileDeltaPatchStoreError::CrashSimulated { .. }
    ));
    assert_eq!(
        store.load_active().expect("active rolled back to p1"),
        Some(p1.clone())
    );

    // 3. SimulateHalfWriteCrash: active corrupted, .bak holds valid p1
    let err = store
        .save_snapshot_with_fault(
            &p2,
            ModManifestLockfileDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        )
        .expect_err("injected SimulateHalfWriteCrash");
    assert!(matches!(
        err,
        ModManifestLockfileDeltaPatchStoreError::RolledBack { .. }
            | ModManifestLockfileDeltaPatchStoreError::CrashSimulated { .. }
    ));
    assert!(store.load_active().is_err());

    // Strict backup recovery restores p1 directly from .bak
    let strict_restored = store
        .recover_from_backup_strict()
        .expect("strict backup recovery");
    assert_eq!(strict_restored, p1);
    assert_eq!(
        store.load_active().expect("active restored"),
        Some(p1.clone())
    );
    assert_eq!(store.list_quarantine().expect("quarantine").len(), 0);

    // 4. Save p2 normally (archives p1 in history), then corrupt BOTH active and backup
    store.save_snapshot(&p2).expect("save p2");
    fs::write(store.active_path(), b"corrupted-active-1").expect("corrupt active");
    fs::write(store.active_backup_path(), b"corrupted-backup-1").expect("corrupt backup");

    // load_active_safe falls back to History (p1) and enforces max_quarantine = 2
    let safe = store.load_active_safe().expect("safe load from history");
    assert_eq!(safe.snapshot, Some(p1.clone()));
    assert_eq!(
        safe.source,
        Some(ModManifestLockfileDeltaPatchRecoverySource::History)
    );
    assert!(safe.recovery.had_recovery_actions());
    assert!(store.list_quarantine().expect("bounded quarantine").len() <= 2);

    // 5. Idempotency: a second recover() does zero actions and confirms Active source
    let rec_idem = store.recover().expect("idempotent recover");
    assert!(!rec_idem.had_recovery_actions());
    assert_eq!(
        rec_idem.restored_from,
        Some(ModManifestLockfileDeltaPatchRecoverySource::Active)
    );
    assert_eq!(rec_idem.active_sequence, Some(1));
}

#[test]
fn canonical_ron_and_json_roundtrip_crlf_reuse_and_adversarial_rejection() {
    let b1 = make_initial_baseline();
    let b2 = make_v2_baseline(&b1);
    let patch = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "patch-codec-0001",
        1,
        "codec-tester",
        "verify deterministic ron and json codecs",
        None,
        &b1,
        &b2,
        BTreeMap::from([("ticket".to_string(), "SPEC-293".to_string())]),
    )
    .expect("build patch");

    // Canonical RON + buffer reuse + CRLF tolerance
    let ron_text = to_canonical_mod_manifest_lockfile_delta_patch_ron(&patch).expect("ron");
    assert!(!ron_text.contains('\r'));
    let mut ron_buf = String::from("stale-buffer-content");
    to_canonical_mod_manifest_lockfile_delta_patch_ron_into(&patch, &mut ron_buf)
        .expect("ron_into");
    assert_eq!(ron_text, ron_buf);

    let parsed_ron =
        parse_mod_manifest_lockfile_delta_patch_ron_str(&ron_text, "test.ron").expect("parse ron");
    assert_eq!(parsed_ron, patch);

    let crlf_ron = ron_text.replace('\n', "\r\n");
    let parsed_crlf =
        parse_mod_manifest_lockfile_delta_patch_ron_bytes(crlf_ron.as_bytes(), "test-crlf.ron")
            .expect("parse crlf ron");
    assert_eq!(parsed_crlf, patch);

    // Canonical JSON + buffer reuse
    let json_text = to_canonical_mod_manifest_lockfile_delta_patch_json(&patch).expect("json");
    assert!(!json_text.contains('\r'));
    let mut json_buf = String::from("stale-json-content");
    to_canonical_mod_manifest_lockfile_delta_patch_json_into(&patch, &mut json_buf)
        .expect("json_into");
    assert_eq!(json_text, json_buf);

    let parsed_json = parse_mod_manifest_lockfile_delta_patch_json_str(&json_text, "test.json")
        .expect("parse json");
    assert_eq!(parsed_json, patch);
    let parsed_json_bytes =
        parse_mod_manifest_lockfile_delta_patch_json_bytes(json_text.as_bytes(), "test.json")
            .expect("parse json bytes");
    assert_eq!(parsed_json_bytes, patch);

    // Adversarial rejections:
    // 1. Unknown field in JSON & RON
    let json_unknown = json_text.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"rogue_field\": 1,",
        1,
    );
    assert!(
        parse_mod_manifest_lockfile_delta_patch_json_str(&json_unknown, "unknown.json").is_err()
    );

    let ron_unknown = ron_text.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_field: 1,",
        1,
    );
    assert!(parse_mod_manifest_lockfile_delta_patch_ron_str(&ron_unknown, "unknown.ron").is_err());

    // 2. Duplicate key in JSON
    let json_dup = json_text.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"schema_version\": 1,",
        1,
    );
    assert!(parse_mod_manifest_lockfile_delta_patch_json_str(&json_dup, "dup.json").is_err());

    // 3. Float in JSON & RON
    let json_float = json_text.replacen("\"sequence\": 1,", "\"sequence\": 1.5,", 1);
    assert!(parse_mod_manifest_lockfile_delta_patch_json_str(&json_float, "float.json").is_err());

    let ron_float = ron_text.replacen("sequence: 1,", "sequence: 1.5,", 1);
    assert!(parse_mod_manifest_lockfile_delta_patch_ron_str(&ron_float, "float.ron").is_err());

    // 4. Invalid UTF-8 bytes
    assert!(parse_mod_manifest_lockfile_delta_patch_ron_bytes(&[0xff, 0xfe], "utf8.ron").is_err());
    assert!(
        parse_mod_manifest_lockfile_delta_patch_json_bytes(&[0xff, 0xfe], "utf8.json").is_err()
    );

    // 5. Tampered content_blake3_hex & payload_blake3_hex
    let tampered_content = json_text.replace(&patch.content_blake3_hex, &hex64('e'));
    assert!(matches!(
        parse_mod_manifest_lockfile_delta_patch_json_str(&tampered_content, "tamper.json"),
        Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    let tampered_payload = ron_text.replace(&patch.payload_blake3_hex, &hex64('d'));
    assert!(matches!(
        parse_mod_manifest_lockfile_delta_patch_ron_str(&tampered_payload, "tamper.ron"),
        Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    // 6. Identifier & approval token validation helpers
    assert!(validate_mod_manifest_lockfile_delta_patch_id("patch-ok-01").is_ok());
    assert!(validate_mod_manifest_lockfile_delta_patch_id("bad id!").is_err());
    assert!(validate_mod_manifest_lockfile_approval_token("APPROVAL-OK-2026").is_ok());
    assert!(validate_mod_manifest_lockfile_approval_token("no").is_err());
}
