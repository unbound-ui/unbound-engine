use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION, ModQuarantineBaselineSnapshot,
    ModQuarantineDeltaApprovalOptions, ModQuarantineDeltaBlocklistEnforcement,
    ModQuarantineDeltaBlocklistRuleRecord, ModQuarantineDeltaBlocklistScope,
    ModQuarantineDeltaEntryRecord, ModQuarantineDeltaPatchFaultInjection,
    ModQuarantineDeltaPatchRecoverySource, ModQuarantineDeltaPatchSnapshot,
    ModQuarantineDeltaPatchStore, ModQuarantineDeltaPatchStoreConfig,
    ModQuarantineDeltaPatchStoreError, ModQuarantineDeltaPreflightVerdict,
    ModQuarantineDeltaReasonKind, ModQuarantineDeltaSeverity, ModQuarantineDeltaStatus,
    apply_mod_quarantine_delta_patch_to_baseline,
    apply_mod_quarantine_delta_patch_to_baseline_with_options,
    diff_mod_quarantine_delta_patch_snapshots, parse_mod_quarantine_delta_patch_json_bytes,
    parse_mod_quarantine_delta_patch_json_str, parse_mod_quarantine_delta_patch_ron_bytes,
    parse_mod_quarantine_delta_patch_ron_str, to_canonical_mod_quarantine_delta_patch_json,
    to_canonical_mod_quarantine_delta_patch_json_into, to_canonical_mod_quarantine_delta_patch_ron,
    to_canonical_mod_quarantine_delta_patch_ron_into, validate_mod_quarantine_delta_patch_id,
    validate_mod_quarantine_entry_id, validate_mod_quarantine_rule_id,
};

fn sample_entry(entry_id: &str, mod_id: &str, locked: bool) -> ModQuarantineDeltaEntryRecord {
    ModQuarantineDeltaEntryRecord::new(
        entry_id,
        mod_id,
        ModQuarantineDeltaSeverity::High,
        ModQuarantineDeltaReasonKind::SandboxViolation,
        "attempted unauthorized filesystem access",
        "sec_bot",
    )
    .expect("valid quarantine entry")
    .with_status(ModQuarantineDeltaStatus::Active)
    .with_locked(locked)
    .with_affected_version("1.0.0")
    .with_tag("sandbox")
    .with_metadata("ticket", "SEC-101")
}

fn sample_rule(
    rule_id: &str,
    mod_id: &str,
    enforcement: ModQuarantineDeltaBlocklistEnforcement,
    permanent: bool,
) -> ModQuarantineDeltaBlocklistRuleRecord {
    ModQuarantineDeltaBlocklistRuleRecord::new(
        rule_id,
        ModQuarantineDeltaBlocklistScope::ModId,
        mod_id,
        enforcement,
        "confirmed malicious payload",
        "trust_team",
    )
    .expect("valid blocklist rule")
    .with_permanent(permanent)
    .with_tag("security")
    .with_metadata("advisory", "ADV-2026-01")
}

fn baseline_v1() -> ModQuarantineBaselineSnapshot {
    let mut quarantine_entries = BTreeMap::new();
    quarantine_entries.insert(
        String::from("q_mod_alpha"),
        sample_entry("q_mod_alpha", "alpha_mod", false),
    );
    quarantine_entries.insert(
        String::from("q_mod_locked"),
        sample_entry("q_mod_locked", "locked_mod", true),
    );

    let mut blocklist_entries = BTreeMap::new();
    blocklist_entries.insert(
        String::from("rule_perm_01"),
        sample_rule(
            "rule_perm_01",
            "bad_mod_one",
            ModQuarantineDeltaBlocklistEnforcement::HardRevoke,
            true,
        ),
    );
    blocklist_entries.insert(
        String::from("rule_temp_01"),
        sample_rule(
            "rule_temp_01",
            "warn_mod_one",
            ModQuarantineDeltaBlocklistEnforcement::BlockLoad,
            false,
        ),
    );

    let mut protected_rule_ids = BTreeSet::new();
    protected_rule_ids.insert(String::from("rule_perm_01"));

    ModQuarantineBaselineSnapshot {
        workspace_id: String::from("ws_security_main"),
        revision: 1,
        policy_epoch: 10,
        quarantine_entries,
        blocklist_entries,
        protected_rule_ids,
    }
}

fn baseline_v2(v1: &ModQuarantineBaselineSnapshot) -> ModQuarantineBaselineSnapshot {
    let mut next = v1.clone();
    next.revision = 2;
    next.policy_epoch = 11;
    next.quarantine_entries.insert(
        String::from("q_mod_beta"),
        sample_entry("q_mod_beta", "beta_mod", false),
    );
    if let Some(entry) = next.quarantine_entries.get_mut("q_mod_alpha") {
        entry.status = ModQuarantineDeltaStatus::UnderReview;
    }
    next.blocklist_entries.insert(
        String::from("rule_digest_01"),
        ModQuarantineDeltaBlocklistRuleRecord::new(
            "rule_digest_01",
            ModQuarantineDeltaBlocklistScope::ContentDigest,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ModQuarantineDeltaBlocklistEnforcement::BlockLoad,
            "compromised artifact hash",
            "trust_team",
        )
        .expect("valid digest rule"),
    );
    next
}

fn baseline_v3(v2: &ModQuarantineBaselineSnapshot) -> ModQuarantineBaselineSnapshot {
    let mut next = v2.clone();
    next.revision = 3;
    next.policy_epoch = 11;
    next.quarantine_entries.remove("q_mod_alpha");
    if let Some(rule) = next.blocklist_entries.get_mut("rule_temp_01") {
        rule.enforcement = ModQuarantineDeltaBlocklistEnforcement::HardRevoke;
    }
    next
}

#[test]
fn end_to_end_save_query_diff_rollback_and_replay() {
    let dir = TempDir::new().expect("temp dir");
    let store = ModQuarantineDeltaPatchStore::open(dir.path()).expect("open store");

    let b1 = baseline_v1();
    let b2 = baseline_v2(&b1);
    let b3 = baseline_v3(&b2);

    let p1 = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_001",
        1,
        "sec_ops",
        "add beta quarantine and digest blocklist",
        None,
        &b1,
        &b2,
        BTreeMap::from([(String::from("ticket"), String::from("SEC-201"))]),
    )
    .expect("build patch 1");
    assert_eq!(p1.schema_version, MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION);
    assert_eq!(p1.stats.quarantine_added, 1);
    assert_eq!(p1.stats.quarantine_updated, 1);
    assert_eq!(p1.stats.blocklist_added, 1);
    assert!(p1.stats.policy_epoch_changed);

    let r1 = store.save_snapshot(&p1).expect("save patch 1");
    assert_eq!(r1.saved_sequence, 1);
    assert_eq!(r1.previous_sequence, None);
    assert!(!r1.archived_previous);

    let p2 = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_002",
        2,
        "sec_ops",
        "remove alpha and escalate temp rule",
        Some(p1.content_blake3_hex.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("build patch 2");

    let r2 = store.save_snapshot(&p2).expect("save patch 2");
    assert_eq!(r2.saved_sequence, 2);
    assert_eq!(r2.previous_sequence, Some(1));
    assert!(r2.archived_previous);

    let loaded = store.load_active().expect("load active").expect("some");
    assert_eq!(loaded, p2);
    assert_eq!(
        store.load_history_sequence(1).expect("load history 1"),
        Some(p1.clone())
    );
    assert_eq!(
        store.load_by_patch_id("patch_001").expect("load by id"),
        Some(p1.clone())
    );
    assert_eq!(
        store
            .load_by_patch_id("patch_002")
            .expect("load active by id"),
        Some(p2.clone())
    );

    let history = store.list_history().expect("list history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].sequence, 1);

    let diff = store.diff_sequences(1, 2).expect("diff 1..2");
    let direct_diff = diff_mod_quarantine_delta_patch_snapshots(&p1, &p2).expect("direct diff");
    assert_eq!(diff, direct_diff);
    assert!(!diff.entries.is_empty());

    let replay_partial = store
        .replay_history_onto_baseline(&b1, Some(1), &ModQuarantineDeltaApprovalOptions::default())
        .expect("partial replay");
    assert_eq!(replay_partial.applied_sequences, vec![1]);
    assert_eq!(replay_partial.resulting_snapshot, b2);

    let replay_full = store
        .replay_history_onto_baseline(&b1, None, &ModQuarantineDeltaApprovalOptions::default())
        .expect("full replay");
    assert_eq!(replay_full.applied_sequences, vec![1, 2]);
    assert_eq!(replay_full.resulting_snapshot, b3);
    assert!(
        replay_full
            .resulting_snapshot
            .is_mod_quarantined("beta_mod")
    );
    assert!(
        replay_full
            .resulting_snapshot
            .is_mod_blocked("warn_mod_one")
    );

    let rb_seq = store
        .rollback_to_sequence(1, "patch_rb_003", "sec_lead", "rollback to seq 1")
        .expect("rollback by sequence");
    assert_eq!(rb_seq.new_sequence, 3);
    assert_eq!(rb_seq.restored_from_sequence, 1);
    assert_eq!(rb_seq.restored_from_patch_id, "patch_001");
    assert_eq!(
        rb_seq.snapshot.previous_snapshot_blake3_hex.as_deref(),
        Some(p2.content_blake3_hex.as_str())
    );
    assert_eq!(rb_seq.snapshot.payload_blake3_hex, p1.payload_blake3_hex);

    let rb_id = store
        .rollback_to_patch_id("patch_002", "patch_rb_004", "sec_lead", "restore patch 2")
        .expect("rollback by patch_id");
    assert_eq!(rb_id.new_sequence, 4);
    assert_eq!(rb_id.restored_from_sequence, 2);
    assert_eq!(rb_id.snapshot.payload_blake3_hex, p2.payload_blake3_hex);
}

#[test]
fn history_ring_pruning_and_monotonic_sequence_guards() {
    let dir = TempDir::new().expect("temp dir");
    let config = ModQuarantineDeltaPatchStoreConfig {
        max_history: 2,
        max_quarantine: 4,
        max_payload_bytes: 256 * 1024,
    };
    let store =
        ModQuarantineDeltaPatchStore::open_with_config(dir.path(), config).expect("open store");

    let mut cur = baseline_v1();
    let mut prev_digest: Option<String> = None;
    for seq in 1..=4_u64 {
        let mut next = cur.clone();
        next.revision = seq + 1;
        let entry_id = format!("q_ring_{seq:02}");
        let mod_id = format!("ring_mod_{seq:02}");
        next.quarantine_entries
            .insert(entry_id.clone(), sample_entry(&entry_id, &mod_id, false));
        let patch = ModQuarantineDeltaPatchSnapshot::from_baselines(
            format!("patch_ring_{seq:02}"),
            seq,
            "sec_ops",
            "ring test",
            prev_digest.clone(),
            &cur,
            &next,
            BTreeMap::new(),
        )
        .expect("build ring patch");
        let report = store.save_snapshot(&patch).expect("save ring patch");
        if seq == 4 {
            assert_eq!(report.pruned_sequences, vec![1]);
        }
        prev_digest = Some(patch.content_blake3_hex);
        cur = next;
    }

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.sequence).collect();
    assert_eq!(seqs, vec![2, 3]);

    let dup_seq = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_ring_dup_seq",
        4,
        "sec_ops",
        "non monotonic",
        prev_digest.clone(),
        &cur,
        &{
            let mut n = cur.clone();
            n.revision += 1;
            n.policy_epoch += 1;
            n
        },
        BTreeMap::new(),
    )
    .expect("build dup seq");
    assert!(matches!(
        store.save_snapshot(&dup_seq),
        Err(ModQuarantineDeltaPatchStoreError::NonMonotonicSequence {
            current: 4,
            proposed: 4
        })
    ));

    let dup_id = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_ring_03",
        5,
        "sec_ops",
        "dup id",
        prev_digest,
        &cur,
        &{
            let mut n = cur.clone();
            n.revision += 1;
            n.policy_epoch += 1;
            n
        },
        BTreeMap::new(),
    )
    .expect("build dup id");
    assert!(matches!(
        store.save_snapshot(&dup_id),
        Err(ModQuarantineDeltaPatchStoreError::DuplicatePatchId { .. })
    ));
}

#[test]
fn policy_epoch_locked_entry_and_permanent_rule_approval_gates() {
    let b1 = baseline_v1();

    let mut b_locked = b1.clone();
    b_locked.revision = 2;
    if let Some(locked_entry) = b_locked.quarantine_entries.get_mut("q_mod_locked") {
        locked_entry.status = ModQuarantineDeltaStatus::Released;
    }
    let locked_patch = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_locked_01",
        1,
        "ops",
        "release locked entry",
        None,
        &b1,
        &b_locked,
        BTreeMap::new(),
    )
    .expect("build locked patch");
    assert_eq!(
        locked_patch.preflight_audit.verdict,
        ModQuarantineDeltaPreflightVerdict::Blocked
    );

    let err = apply_mod_quarantine_delta_patch_to_baseline(&b1, &locked_patch)
        .expect_err("locked mutation must be blocked by default");
    assert!(matches!(
        err,
        ModQuarantineDeltaPatchStoreError::ApprovalRejected {
            code: "LOCKED_QUARANTINE_MUTATION_BLOCKED",
            ..
        }
    ));

    let mut opts = ModQuarantineDeltaApprovalOptions::default();
    opts.approved_locked_entry_ids
        .insert(String::from("q_mod_locked"));
    let applied =
        apply_mod_quarantine_delta_patch_to_baseline_with_options(&b1, &locked_patch, &opts)
            .expect("approved locked mutation succeeds");
    assert_eq!(applied, b_locked);

    let mut b_downgrade = b1.clone();
    b_downgrade.revision = 2;
    if let Some(rule) = b_downgrade.blocklist_entries.get_mut("rule_perm_01") {
        rule.enforcement = ModQuarantineDeltaBlocklistEnforcement::WarnOnly;
    }
    let downgrade_patch = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_downgrade_01",
        1,
        "ops",
        "downgrade permanent rule",
        None,
        &b1,
        &b_downgrade,
        BTreeMap::new(),
    )
    .expect("build downgrade patch");
    let err = apply_mod_quarantine_delta_patch_to_baseline(&b1, &downgrade_patch)
        .expect_err("permanent rule downgrade must be blocked");
    assert!(matches!(
        err,
        ModQuarantineDeltaPatchStoreError::ApprovalRejected {
            code: "PERMANENT_BLOCKLIST_RELAXATION_BLOCKED",
            ..
        }
    ));

    let mut perm_opts = ModQuarantineDeltaApprovalOptions::default();
    perm_opts
        .approved_permanent_rule_ids
        .insert(String::from("rule_perm_01"));
    let applied_perm = apply_mod_quarantine_delta_patch_to_baseline_with_options(
        &b1,
        &downgrade_patch,
        &perm_opts,
    )
    .expect("approved permanent rule downgrade succeeds");
    assert_eq!(applied_perm, b_downgrade);

    let mut b_unprotect = b1.clone();
    b_unprotect.revision = 2;
    b_unprotect.protected_rule_ids.remove("rule_perm_01");
    b_unprotect.blocklist_entries.remove("rule_perm_01");
    let unprotect_patch = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_unprotect_01",
        1,
        "ops",
        "remove protected permanent rule",
        None,
        &b1,
        &b_unprotect,
        BTreeMap::new(),
    )
    .expect("build unprotect patch");
    assert!(matches!(
        apply_mod_quarantine_delta_patch_to_baseline(&b1, &unprotect_patch),
        Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
            code: "PROTECTED_RULE_POLICY_CHANGE_BLOCKED",
            ..
        })
    ));
    let applied_all = apply_mod_quarantine_delta_patch_to_baseline_with_options(
        &b1,
        &unprotect_patch,
        &ModQuarantineDeltaApprovalOptions::allow_all(),
    )
    .expect("allow_all permits protected rule removal");
    assert_eq!(applied_all, b_unprotect);

    let mut b_epoch_regress = b1.clone();
    b_epoch_regress.revision = 2;
    b_epoch_regress.policy_epoch = 9;
    let epoch_patch = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_epoch_regress",
        1,
        "ops",
        "regress policy epoch",
        None,
        &b1,
        &b_epoch_regress,
        BTreeMap::new(),
    )
    .expect("build epoch regress patch");
    assert!(matches!(
        apply_mod_quarantine_delta_patch_to_baseline(&b1, &epoch_patch),
        Err(ModQuarantineDeltaPatchStoreError::ApprovalRejected {
            code: "POLICY_EPOCH_REGRESSION_BLOCKED",
            ..
        })
    ));

    let mut b_drifted = b1.clone();
    b_drifted.policy_epoch = 99;
    assert!(matches!(
        apply_mod_quarantine_delta_patch_to_baseline(&b_drifted, &locked_patch),
        Err(
            ModQuarantineDeltaPatchStoreError::BaselinePolicyEpochMismatch {
                expected: 10,
                actual: 99
            }
        )
    ));
}

#[test]
fn fault_injection_quarantine_and_idempotent_multi_level_recovery() {
    let dir = TempDir::new().expect("temp dir");
    let config = ModQuarantineDeltaPatchStoreConfig {
        max_history: 8,
        max_quarantine: 2,
        max_payload_bytes: 256 * 1024,
    };
    let store =
        ModQuarantineDeltaPatchStore::open_with_config(dir.path(), config).expect("open store");

    let b1 = baseline_v1();
    let b2 = baseline_v2(&b1);
    let b3 = baseline_v3(&b2);

    let p1 = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_fault_01",
        1,
        "sec_ops",
        "initial patch",
        None,
        &b1,
        &b2,
        BTreeMap::new(),
    )
    .expect("build p1");
    store.save_snapshot(&p1).expect("save p1");

    let p2 = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_fault_02",
        2,
        "sec_ops",
        "second patch",
        Some(p1.content_blake3_hex.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("build p2");

    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            ModQuarantineDeltaPatchFaultInjection::FailBeforeReplace
        ),
        Err(ModQuarantineDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(store.load_active().expect("load active"), Some(p1.clone()));

    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            ModQuarantineDeltaPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(ModQuarantineDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(store.load_active().expect("load active"), Some(p1.clone()));

    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            ModQuarantineDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModQuarantineDeltaPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.active_backup_path().exists());

    let strict_recovered = store
        .recover_from_backup_strict()
        .expect("strict backup recovery");
    assert_eq!(strict_recovered, p1);
    assert_eq!(store.load_active().expect("load active"), Some(p1.clone()));

    store.save_snapshot(&p2).expect("save p2");
    fs::write(store.active_path(), "corrupted active payload").expect("corrupt active");
    fs::write(store.active_backup_path(), "corrupted backup payload").expect("corrupt backup");

    let outcome = store.load_active_safe().expect("safe load from history");
    assert_eq!(outcome.snapshot, Some(p1.clone()));
    assert_eq!(
        outcome.source,
        Some(ModQuarantineDeltaPatchRecoverySource::History)
    );
    assert!(outcome.recovery.had_recovery_actions());
    assert!(!outcome.recovery.quarantined_files.is_empty());

    let second_recover = store.recover().expect("idempotent second recover");
    assert!(!second_recover.had_recovery_actions());
    assert_eq!(
        second_recover.restored_from,
        Some(ModQuarantineDeltaPatchRecoverySource::Active)
    );

    for idx in 0..4 {
        let extra = store
            .quarantine_dir()
            .join(format!("extra_corrupt_{idx}.corrupt"));
        fs::write(extra, "bad").expect("write extra corrupt");
    }
    let prune_report = store.recover().expect("prune quarantine");
    assert!(!prune_report.pruned_quarantine_files.is_empty());
    let remaining_q = store.list_quarantine().expect("list quarantine");
    assert!(remaining_q.len() <= 2);
}

#[test]
fn ron_and_json_codecs_roundtrip_crlf_buffer_reuse_and_strict_rejections() {
    let b1 = baseline_v1();
    let b2 = baseline_v2(&b1);
    let patch = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch_codec_01",
        1,
        "codec_tester",
        "verify canonical codecs with \"quotes\" and \\ slash",
        None,
        &b1,
        &b2,
        BTreeMap::from([(String::from("note"), String::from("ok"))]),
    )
    .expect("build codec patch");

    let ron_text = to_canonical_mod_quarantine_delta_patch_ron(&patch).expect("encode ron");
    assert!(!ron_text.contains('\r'));
    assert!(ron_text.ends_with('\n'));
    let mut ron_buf = String::from("stale");
    to_canonical_mod_quarantine_delta_patch_ron_into(&patch, &mut ron_buf)
        .expect("encode ron into");
    assert_eq!(ron_buf, ron_text);

    let ron_crlf = ron_text.replace('\n', "\r\n");
    assert_eq!(
        parse_mod_quarantine_delta_patch_ron_str(&ron_crlf, "test.ron").expect("parse ron crlf"),
        patch
    );
    assert_eq!(
        parse_mod_quarantine_delta_patch_ron_bytes(ron_text.as_bytes(), "test.ron")
            .expect("parse ron bytes"),
        patch
    );

    let json_text = to_canonical_mod_quarantine_delta_patch_json(&patch).expect("encode json");
    assert!(!json_text.contains('\r'));
    assert!(json_text.ends_with('\n'));
    let mut json_buf = String::from("stale");
    to_canonical_mod_quarantine_delta_patch_json_into(&patch, &mut json_buf)
        .expect("encode json into");
    assert_eq!(json_buf, json_text);

    let json_crlf = json_text.replace('\n', "\r\n");
    assert_eq!(
        parse_mod_quarantine_delta_patch_json_str(&json_crlf, "test.json")
            .expect("parse json crlf"),
        patch
    );
    assert_eq!(
        parse_mod_quarantine_delta_patch_json_bytes(json_text.as_bytes(), "test.json")
            .expect("parse json bytes"),
        patch
    );

    let tampered_json = json_text.replace("codec_tester", "evil_actor");
    assert!(matches!(
        parse_mod_quarantine_delta_patch_json_str(&tampered_json, "tampered.json"),
        Err(ModQuarantineDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    let unknown_field_json = json_text.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unknown_extra\": true,",
        1,
    );
    assert!(matches!(
        parse_mod_quarantine_delta_patch_json_str(&unknown_field_json, "unknown.json"),
        Err(ModQuarantineDeltaPatchStoreError::JsonCodec { .. })
    ));

    let dup_key_json = json_text.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        parse_mod_quarantine_delta_patch_json_str(&dup_key_json, "dup.json"),
        Err(ModQuarantineDeltaPatchStoreError::JsonCodec { .. })
    ));

    let float_json = json_text.replacen("\"sequence\": 1,", "\"sequence\": 1.5,", 1);
    assert!(matches!(
        parse_mod_quarantine_delta_patch_json_str(&float_json, "float.json"),
        Err(ModQuarantineDeltaPatchStoreError::JsonCodec { .. })
    ));

    assert!(matches!(
        parse_mod_quarantine_delta_patch_json_bytes(&[0xFF, 0xFE], "bad_utf8.json"),
        Err(ModQuarantineDeltaPatchStoreError::InvalidUtf8 { .. })
    ));
    assert!(matches!(
        parse_mod_quarantine_delta_patch_ron_bytes(&[0xFF, 0xFE], "bad_utf8.ron"),
        Err(ModQuarantineDeltaPatchStoreError::InvalidUtf8 { .. })
    ));

    assert!(validate_mod_quarantine_delta_patch_id("../escape").is_err());
    assert!(validate_mod_quarantine_delta_patch_id("ab").is_err());
    assert!(validate_mod_quarantine_entry_id("").is_err());
    assert!(validate_mod_quarantine_rule_id("bad/rule").is_err());
}
