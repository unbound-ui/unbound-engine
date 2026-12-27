use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION, I18nLocalePluralRuleSet, I18nPluralCategory,
    I18nPluralIntRange, I18nPluralModuloCondition, I18nPluralPlaceholderContract,
    I18nPluralPlaceholderSlotSpec, I18nPluralPlaceholderValueType, I18nPluralPredicateClause,
    I18nPluralRuleBaselineSnapshot, I18nPluralRuleBranch, I18nPluralRuleDeltaApprovalOptions,
    I18nPluralRuleDeltaPatchFaultInjection, I18nPluralRuleDeltaPatchRecoverySource,
    I18nPluralRuleDeltaPatchSnapshot, I18nPluralRuleDeltaPatchStore,
    I18nPluralRuleDeltaPatchStoreConfig, I18nPluralRuleDeltaPatchStoreError,
    I18nPluralRuleDeltaPreflightVerdict, apply_i18n_plural_rule_delta_patch_to_baseline,
    apply_i18n_plural_rule_delta_patch_to_baseline_with_options,
    diff_i18n_plural_rule_delta_patch_snapshots, parse_i18n_plural_rule_delta_patch_json_bytes,
    parse_i18n_plural_rule_delta_patch_json_str, parse_i18n_plural_rule_delta_patch_ron_bytes,
    parse_i18n_plural_rule_delta_patch_ron_str, to_canonical_i18n_plural_rule_delta_patch_json,
    to_canonical_i18n_plural_rule_delta_patch_json_into,
    to_canonical_i18n_plural_rule_delta_patch_ron,
    to_canonical_i18n_plural_rule_delta_patch_ron_into,
};

fn make_en_rule(protected: bool) -> I18nLocalePluralRuleSet {
    let mut custom_overrides = BTreeMap::new();
    custom_overrides.insert(String::from("cldr_version"), String::from("46.0"));
    I18nLocalePluralRuleSet {
        locale: String::from("en-US"),
        branches: vec![
            I18nPluralRuleBranch::new(
                I18nPluralCategory::One,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::exact(1),
                ])],
            ),
            I18nPluralRuleBranch::other_fallback(),
        ],
        protected,
        custom_overrides,
        notes: Some(String::from("English cardinal plural rules")),
    }
}

fn make_ru_rule(protected: bool) -> I18nLocalePluralRuleSet {
    I18nLocalePluralRuleSet {
        locale: String::from("ru-RU"),
        branches: vec![
            I18nPluralRuleBranch::new(
                I18nPluralCategory::One,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::mod_in(10, vec![I18nPluralIntRange::single(1)]),
                    I18nPluralModuloCondition::mod_not_in(
                        100,
                        vec![I18nPluralIntRange::single(11)],
                    ),
                ])],
            ),
            I18nPluralRuleBranch::new(
                I18nPluralCategory::Few,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::mod_in(
                        10,
                        vec![I18nPluralIntRange::inclusive(2, 4)],
                    ),
                    I18nPluralModuloCondition::mod_not_in(
                        100,
                        vec![I18nPluralIntRange::inclusive(12, 14)],
                    ),
                ])],
            ),
            I18nPluralRuleBranch::new(
                I18nPluralCategory::Many,
                vec![
                    I18nPluralPredicateClause::all_of(vec![I18nPluralModuloCondition::mod_in(
                        10,
                        vec![I18nPluralIntRange::single(0)],
                    )]),
                    I18nPluralPredicateClause::all_of(vec![I18nPluralModuloCondition::mod_in(
                        10,
                        vec![I18nPluralIntRange::inclusive(5, 9)],
                    )]),
                    I18nPluralPredicateClause::all_of(vec![I18nPluralModuloCondition::mod_in(
                        100,
                        vec![I18nPluralIntRange::inclusive(11, 14)],
                    )]),
                ],
            ),
            I18nPluralRuleBranch::other_fallback(),
        ],
        protected,
        custom_overrides: BTreeMap::new(),
        notes: Some(String::from("Russian Slavic cardinal rules")),
    }
}

fn make_ja_rule() -> I18nLocalePluralRuleSet {
    let mut custom_overrides = BTreeMap::new();
    custom_overrides.insert(String::from("counter_style"), String::from("neutral"));
    I18nLocalePluralRuleSet {
        locale: String::from("ja-JP"),
        branches: vec![I18nPluralRuleBranch::other_fallback()],
        protected: false,
        custom_overrides,
        notes: Some(String::from("Japanese invariant plural rule")),
    }
}

fn make_ar_rule() -> I18nLocalePluralRuleSet {
    I18nLocalePluralRuleSet {
        locale: String::from("ar-EG"),
        branches: vec![
            I18nPluralRuleBranch::new(
                I18nPluralCategory::Zero,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::exact(0),
                ])],
            ),
            I18nPluralRuleBranch::new(
                I18nPluralCategory::One,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::exact(1),
                ])],
            ),
            I18nPluralRuleBranch::new(
                I18nPluralCategory::Two,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::exact(2),
                ])],
            ),
            I18nPluralRuleBranch::new(
                I18nPluralCategory::Few,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::mod_in(
                        100,
                        vec![I18nPluralIntRange::inclusive(3, 10)],
                    ),
                ])],
            ),
            I18nPluralRuleBranch::new(
                I18nPluralCategory::Many,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::mod_in(
                        100,
                        vec![I18nPluralIntRange::inclusive(11, 99)],
                    ),
                ])],
            ),
            I18nPluralRuleBranch::other_fallback(),
        ],
        protected: false,
        custom_overrides: BTreeMap::new(),
        notes: Some(String::from("Arabic 6-category cardinal rules")),
    }
}

fn make_contract(
    message_key: &str,
    plural_required: bool,
    protected: bool,
    extra_slot: Option<&str>,
) -> I18nPluralPlaceholderContract {
    let mut slots = BTreeMap::new();
    slots.insert(
        String::from("count"),
        I18nPluralPlaceholderSlotSpec {
            name: String::from("count"),
            value_type: I18nPluralPlaceholderValueType::Uint,
            required: true,
            plural_driver: true,
            format_hint: Some(String::from("integer")),
        },
    );
    if let Some(name) = extra_slot {
        slots.insert(
            String::from(name),
            I18nPluralPlaceholderSlotSpec {
                name: String::from(name),
                value_type: I18nPluralPlaceholderValueType::String,
                required: false,
                plural_driver: false,
                format_hint: None,
            },
        );
    }
    let mut tags = BTreeSet::new();
    tags.insert(String::from("ui"));
    I18nPluralPlaceholderContract {
        message_key: String::from(message_key),
        slots,
        plural_required,
        allow_extra_placeholders: false,
        protected,
        custom_overrides: BTreeMap::new(),
        tags,
    }
}

fn sample_baseline_v1() -> I18nPluralRuleBaselineSnapshot {
    let mut protected_key_prefixes = BTreeSet::new();
    protected_key_prefixes.insert(String::from("sys."));
    protected_key_prefixes.insert(String::from("legal."));

    let mut plural_rules = BTreeMap::new();
    plural_rules.insert(String::from("en-US"), make_en_rule(true));
    plural_rules.insert(String::from("ja-JP"), make_ja_rule());

    let mut placeholder_contracts = BTreeMap::new();
    placeholder_contracts.insert(
        String::from("sys.error.retry_count"),
        make_contract("sys.error.retry_count", true, true, None),
    );
    placeholder_contracts.insert(
        String::from("ui.inventory.item_count"),
        make_contract("ui.inventory.item_count", true, false, Some("item_name")),
    );

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("cldr_release"), String::from("46.0"));
    metadata.insert(String::from("channel"), String::from("main"));

    I18nPluralRuleBaselineSnapshot {
        workspace_id: String::from("ws-unbound-i18n-main"),
        revision: 1,
        base_locale: String::from("en-US"),
        protected_key_prefixes,
        plural_rules,
        placeholder_contracts,
        metadata,
    }
}

fn sample_baseline_v2(v1: &I18nPluralRuleBaselineSnapshot) -> I18nPluralRuleBaselineSnapshot {
    let mut v2 = v1.clone();
    v2.revision = 2;
    v2.plural_rules
        .insert(String::from("ru-RU"), make_ru_rule(false));
    v2.placeholder_contracts.insert(
        String::from("ui.quest.objectives_remaining"),
        make_contract("ui.quest.objectives_remaining", true, false, None),
    );
    v2.metadata
        .insert(String::from("cldr_release"), String::from("46.1"));
    v2
}

fn sample_baseline_v3(v2: &I18nPluralRuleBaselineSnapshot) -> I18nPluralRuleBaselineSnapshot {
    let mut v3 = v2.clone();
    v3.revision = 3;
    v3.plural_rules
        .insert(String::from("ar-EG"), make_ar_rule());
    if let Some(ja) = v3.plural_rules.get_mut("ja-JP") {
        ja.custom_overrides
            .insert(String::from("honorific_mode"), String::from("polite"));
    }
    v3.placeholder_contracts.remove("ui.inventory.item_count");
    v3
}

fn build_patch(
    base: &I18nPluralRuleBaselineSnapshot,
    target: &I18nPluralRuleBaselineSnapshot,
    patch_id: &str,
    sequence: u64,
    prev_audit_hash: Option<&str>,
) -> I18nPluralRuleDeltaPatchSnapshot {
    let Ok(patch) = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        patch_id,
        sequence,
        "i18n-pipeline",
        "sync plural rules",
        prev_audit_hash.map(str::to_owned),
        base,
        target,
        BTreeMap::new(),
    ) else {
        panic!("expected valid plural rule delta patch {patch_id}");
    };
    patch
}

#[test]
fn full_lifecycle_save_query_diff_rollback_audit_chain_and_replay() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let Ok(store) = I18nPluralRuleDeltaPatchStore::open(temp_dir.path()) else {
        panic!("failed to open store");
    };

    let b1 = sample_baseline_v1();
    let b2 = sample_baseline_v2(&b1);
    let b3 = sample_baseline_v3(&b2);

    let p1 = build_patch(&b1, &b2, "patch-plural-001", 1, None);
    assert_eq!(
        p1.schema_version,
        I18N_PLURAL_RULE_DELTA_PATCH_SCHEMA_VERSION
    );
    assert_eq!(
        p1.preflight_audit.verdict,
        I18nPluralRuleDeltaPreflightVerdict::Approved
    );

    let Ok(r1) = store.save_snapshot(&p1) else {
        panic!("save p1 failed");
    };
    assert_eq!(r1.saved_sequence, 1);
    assert_eq!(r1.previous_sequence, None);
    assert!(!r1.archived_previous);
    assert_eq!(r1.audit_hash, p1.audit_hash);

    let p2 = build_patch(&b2, &b3, "patch-plural-002", 2, Some(&p1.audit_hash));
    let Ok(r2) = store.save_snapshot(&p2) else {
        panic!("save p2 failed");
    };
    assert_eq!(r2.saved_sequence, 2);
    assert_eq!(r2.previous_sequence, Some(1));
    assert!(r2.archived_previous);
    assert_eq!(r2.prev_audit_hash.as_deref(), Some(p1.audit_hash.as_str()));

    let Ok(Some(active)) = store.load_active() else {
        panic!("load_active failed");
    };
    assert_eq!(active, p2);

    let Ok(Some(by_seq)) = store.load_history_sequence(1) else {
        panic!("load_history_sequence(1) failed");
    };
    assert_eq!(by_seq, p1);

    let Ok(Some(by_id)) = store.load_by_patch_id("patch-plural-001") else {
        panic!("load_by_patch_id failed");
    };
    assert_eq!(by_id, p1);

    let Ok(diff_a) = store.diff_sequences(1, 2) else {
        panic!("diff_sequences(1, 2) failed");
    };
    let Ok(diff_b) = diff_i18n_plural_rule_delta_patch_snapshots(&p1, &p2) else {
        panic!("direct diff failed");
    };
    assert_eq!(diff_a, diff_b);
    assert!(!diff_a.entries.is_empty());

    let Ok(chain_report) = store.verify_audit_chain() else {
        panic!("verify_audit_chain failed");
    };
    assert_eq!(chain_report.verified_sequences, vec![1, 2]);
    assert_eq!(
        chain_report.verified_patch_ids,
        vec![
            String::from("patch-plural-001"),
            String::from("patch-plural-002")
        ]
    );
    assert_eq!(
        chain_report.head_audit_hash.as_deref(),
        Some(p2.audit_hash.as_str())
    );

    let Ok(replay) = store.replay_history_onto_baseline(
        &b1,
        None,
        &I18nPluralRuleDeltaApprovalOptions::default(),
    ) else {
        panic!("replay_history_onto_baseline failed");
    };
    assert_eq!(replay.initial_revision, 1);
    assert_eq!(replay.final_revision, 3);
    assert_eq!(replay.applied_sequences, vec![1, 2]);
    assert_eq!(replay.resulting_snapshot, b3);
    let Ok(expected_b3_digest) = b3.compute_digest_hex() else {
        panic!("b3 digest failed");
    };
    assert_eq!(replay.resulting_digest_hex, expected_b3_digest);
    if let Some(ru) = replay.resulting_snapshot.plural_rules.get("ru-RU") {
        assert_eq!(ru.classify(1), I18nPluralCategory::One);
        assert_eq!(ru.classify(3), I18nPluralCategory::Few);
        assert_eq!(ru.classify(11), I18nPluralCategory::Many);
        assert_eq!(ru.classify(21), I18nPluralCategory::One);
    } else {
        panic!("ru-RU rule missing after replay");
    }
    if let Some(ar) = replay.resulting_snapshot.plural_rules.get("ar-EG") {
        assert_eq!(ar.classify(0), I18nPluralCategory::Zero);
        assert_eq!(ar.classify(2), I18nPluralCategory::Two);
        assert_eq!(ar.classify(7), I18nPluralCategory::Few);
        assert_eq!(ar.classify(42), I18nPluralCategory::Many);
        assert_eq!(ar.classify(100), I18nPluralCategory::Other);
    } else {
        panic!("ar-EG rule missing after replay");
    }

    // Rollback by sequence (to seq 1) -> produces new monotonic seq 3 chained to seq 2
    let Ok(rb_seq) = store.rollback_to_sequence(
        1,
        "patch-plural-rb-seq",
        "i18n-operator",
        "rollback to sequence 1",
    ) else {
        panic!("rollback_to_sequence(1) failed");
    };
    assert_eq!(rb_seq.previous_sequence, 2);
    assert_eq!(rb_seq.restored_from_sequence, 1);
    assert_eq!(rb_seq.restored_from_patch_id, "patch-plural-001");
    assert_eq!(rb_seq.new_sequence, 3);
    assert_eq!(
        rb_seq.snapshot.prev_audit_hash.as_deref(),
        Some(p2.audit_hash.as_str())
    );
    assert_eq!(rb_seq.snapshot.content_blake3_hex, p1.content_blake3_hex);

    // Rollback by patch_id (to patch-plural-002) -> produces seq 4 chained to seq 3
    let Ok(rb_id) = store.rollback_to_patch_id(
        "patch-plural-002",
        "patch-plural-rb-id",
        "i18n-operator",
        "rollback to patch-plural-002",
    ) else {
        panic!("rollback_to_patch_id failed");
    };
    assert_eq!(rb_id.previous_sequence, 3);
    assert_eq!(rb_id.restored_from_sequence, 2);
    assert_eq!(rb_id.restored_from_patch_id, "patch-plural-002");
    assert_eq!(rb_id.new_sequence, 4);
    assert_eq!(
        rb_id.snapshot.prev_audit_hash.as_deref(),
        Some(rb_seq.snapshot.audit_hash.as_str())
    );

    let Ok(final_chain) = store.verify_audit_chain() else {
        panic!("verify_audit_chain after rollbacks failed");
    };
    assert_eq!(final_chain.verified_sequences, vec![1, 2, 3, 4]);
    assert_eq!(
        final_chain.head_audit_hash.as_deref(),
        Some(rb_id.snapshot.audit_hash.as_str())
    );
}

#[test]
fn history_pruning_monotonic_sequence_duplicate_patch_id_and_broken_chain_guards() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let config = I18nPluralRuleDeltaPatchStoreConfig {
        max_history: 2,
        max_quarantine: 4,
        ..I18nPluralRuleDeltaPatchStoreConfig::default()
    };
    let Ok(store) = I18nPluralRuleDeltaPatchStore::open_with_config(temp_dir.path(), config) else {
        panic!("open_with_config failed");
    };

    let mut prev_base = sample_baseline_v1();
    let mut prev_hash: Option<String> = None;
    let mut saved_hashes = Vec::new();

    for seq in 1_u64..=4 {
        let mut next_base = prev_base.clone();
        next_base.revision = seq + 1;
        next_base
            .metadata
            .insert(String::from("step"), format!("step-{seq}"));
        let patch_id = format!("patch-ring-{seq:03}");
        let patch = build_patch(&prev_base, &next_base, &patch_id, seq, prev_hash.as_deref());
        let Ok(report) = store.save_snapshot(&patch) else {
            panic!("save seq {seq} failed");
        };
        if seq == 4 {
            assert_eq!(report.pruned_sequences, vec![1]);
        }
        prev_hash = Some(patch.audit_hash.clone());
        saved_hashes.push(patch.audit_hash);
        prev_base = next_base;
    }

    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    let seqs: Vec<u64> = history.iter().map(|h| h.sequence).collect();
    assert_eq!(seqs, vec![2, 3]);

    // Non-monotonic sequence rejected without modifying active
    let mut next_base = prev_base.clone();
    next_base.revision = 99;
    next_base
        .metadata
        .insert(String::from("step"), String::from("bad-seq"));
    let non_mono = build_patch(
        &prev_base,
        &next_base,
        "patch-non-mono",
        4,
        prev_hash.as_deref(),
    );
    assert!(matches!(
        store.save_snapshot(&non_mono),
        Err(I18nPluralRuleDeltaPatchStoreError::NonMonotonicSequence {
            current: 4,
            proposed: 4
        })
    ));

    // Duplicate patch_id rejected
    let dup_id = build_patch(
        &prev_base,
        &next_base,
        "patch-ring-003",
        5,
        prev_hash.as_deref(),
    );
    assert!(matches!(
        store.save_snapshot(&dup_id),
        Err(I18nPluralRuleDeltaPatchStoreError::DuplicatePatchId { .. })
    ));

    // Broken prev_audit_hash chain rejected
    let broken_chain = build_patch(
        &prev_base,
        &next_base,
        "patch-broken-chain",
        5,
        Some(&saved_hashes[0]),
    );
    assert!(matches!(
        store.save_snapshot(&broken_chain),
        Err(I18nPluralRuleDeltaPatchStoreError::AuditChainBroken { sequence: 5, .. })
    ));

    // Verify active remained untouched at seq 4
    let Ok(Some(active)) = store.load_active() else {
        panic!("load_active failed");
    };
    assert_eq!(active.sequence, 4);
    assert_eq!(active.patch_id, "patch-ring-004");
}

#[test]
fn protected_zone_approval_gate_zero_side_effect_rejection_and_authorized_apply() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let Ok(store) = I18nPluralRuleDeltaPatchStore::open(temp_dir.path()) else {
        panic!("open failed");
    };

    let b1 = sample_baseline_v1();
    let b2 = sample_baseline_v2(&b1);
    let p1 = build_patch(&b1, &b2, "patch-safe-001", 1, None);
    let Ok(_) = store.save_snapshot(&p1) else {
        panic!("initial safe save failed");
    };

    // Case 1: Changing base_locale without approval -> zero-side-effect rejection
    let mut b_base_locale_change = b2.clone();
    b_base_locale_change.revision = 3;
    b_base_locale_change.base_locale = String::from("ja-JP");
    let p_base_locale = build_patch(
        &b2,
        &b_base_locale_change,
        "patch-base-locale-mut",
        2,
        Some(&p1.audit_hash),
    );
    assert_eq!(
        p_base_locale.preflight_audit.verdict,
        I18nPluralRuleDeltaPreflightVerdict::Blocked
    );

    assert!(matches!(
        store.save_snapshot(&p_base_locale),
        Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected { .. })
    ));
    // Verify zero side effects on disk, sequence, history, and audit chain
    let Ok(Some(active_after_reject)) = store.load_active() else {
        panic!("load_active failed");
    };
    assert_eq!(active_after_reject.sequence, 1);
    assert_eq!(active_after_reject.audit_hash, p1.audit_hash);
    assert!(store.list_history().is_ok_and(|h| h.is_empty()));

    // Case 2: Removing protected_key_prefixes & modifying protected sys.* contract without approval
    let mut b_prefix_change = b2.clone();
    b_prefix_change.revision = 3;
    b_prefix_change.protected_key_prefixes.remove("legal.");
    if let Some(sys_contract) = b_prefix_change
        .placeholder_contracts
        .get_mut("sys.error.retry_count")
    {
        sys_contract.allow_extra_placeholders = true;
    }
    let p_protected = build_patch(
        &b2,
        &b_prefix_change,
        "patch-protected-prefix-mut",
        2,
        Some(&p1.audit_hash),
    );
    assert_eq!(
        p_protected.preflight_audit.verdict,
        I18nPluralRuleDeltaPreflightVerdict::Blocked
    );

    // Invalid (too short) approval token rejected
    let bad_token_opts = I18nPluralRuleDeltaApprovalOptions::default().with_approval_token("short");
    assert!(matches!(
        store.save_snapshot_with_options(&p_protected, &bad_token_opts),
        Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
            code: "INVALID_APPROVAL_TOKEN",
            ..
        })
    ));

    // Mismatched required_approval_token rejected
    let mut mismatch_opts =
        I18nPluralRuleDeltaApprovalOptions::default().with_approval_token("token-wrong-12345");
    mismatch_opts.required_approval_token = Some(String::from("token-expected-999"));
    assert!(matches!(
        store.save_snapshot_with_options(&p_protected, &mismatch_opts),
        Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected {
            code: "APPROVAL_TOKEN_MISMATCH",
            ..
        })
    ));

    // Still zero side effects
    assert_eq!(
        store.load_active().ok().flatten().map(|s| s.sequence),
        Some(1)
    );

    // Valid approval token succeeds for both save and apply_to_baseline
    let mut approved_opts =
        I18nPluralRuleDeltaApprovalOptions::default().with_approval_token("apr-i18n-sec-2026-01");
    approved_opts.required_approval_token = Some(String::from("apr-i18n-sec-2026-01"));

    let Ok(save_rep) = store.save_snapshot_with_options(&p_protected, &approved_opts) else {
        panic!("approved save must succeed");
    };
    assert_eq!(save_rep.saved_sequence, 2);

    // Unapproved apply_to_baseline still rejects
    assert!(matches!(
        apply_i18n_plural_rule_delta_patch_to_baseline(&b2, &p_protected),
        Err(I18nPluralRuleDeltaPatchStoreError::ApprovalRejected { .. })
    ));

    // Approved apply succeeds and matches target baseline
    let Ok(applied) = apply_i18n_plural_rule_delta_patch_to_baseline_with_options(
        &b2,
        &p_protected,
        &approved_opts,
    ) else {
        panic!("approved apply must succeed");
    };
    assert_eq!(applied, b_prefix_change);

    let Ok(active_applied) = store.apply_active_to_baseline_with_options(&b2, &approved_opts)
    else {
        panic!("store.apply_active_to_baseline_with_options must succeed");
    };
    assert_eq!(active_applied, b_prefix_change);
}

#[test]
fn fault_injection_strict_backup_recovery_multi_level_fallback_and_quarantine_eviction() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create TempDir");
    };
    let config = I18nPluralRuleDeltaPatchStoreConfig {
        max_history: 8,
        max_quarantine: 2,
        ..I18nPluralRuleDeltaPatchStoreConfig::default()
    };
    let Ok(store) = I18nPluralRuleDeltaPatchStore::open_with_config(temp_dir.path(), config) else {
        panic!("open_with_config failed");
    };

    let b1 = sample_baseline_v1();
    let b2 = sample_baseline_v2(&b1);
    let b3 = sample_baseline_v3(&b2);

    let p1 = build_patch(&b1, &b2, "patch-fi-001", 1, None);
    let Ok(_) = store.save_snapshot(&p1) else {
        panic!("save p1 failed");
    };

    let p2 = build_patch(&b2, &b3, "patch-fi-002", 2, Some(&p1.audit_hash));

    // Non-crash fault injections roll back cleanly leaving p1 active and intact
    for fault in [
        I18nPluralRuleDeltaPatchFaultInjection::FailBeforeWrite,
        I18nPluralRuleDeltaPatchFaultInjection::FailAfterTempSync,
        I18nPluralRuleDeltaPatchFaultInjection::FailDuringBackupSwap,
        I18nPluralRuleDeltaPatchFaultInjection::FailReadbackVerify,
    ] {
        let err = store.save_snapshot_with_fault(&p2, fault);
        assert!(
            matches!(
                err,
                Err(I18nPluralRuleDeltaPatchStoreError::RolledBack { .. })
            ),
            "expected RolledBack for {fault:?}, got {err:?}"
        );
        let Ok(Some(active)) = store.load_active() else {
            panic!("active must stay intact after {fault:?}");
        };
        assert_eq!(active, p1);
    }

    // Half-write crash leaves active corrupted and .bak intact -> recover_from_backup_strict restores p1
    let crash_err = store.save_snapshot_with_fault(
        &p2,
        I18nPluralRuleDeltaPatchFaultInjection::SimulateHalfWriteCrash,
    );
    assert!(matches!(
        crash_err,
        Err(I18nPluralRuleDeltaPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    let Ok(strict_snapshot) = store.recover_from_backup_strict() else {
        panic!("recover_from_backup_strict failed");
    };
    assert_eq!(strict_snapshot, p1);
    assert_eq!(store.load_active().ok().flatten(), Some(p1.clone()));
    assert!(!store.active_backup_path().exists());

    // Now save p2 cleanly so history has seq 1 and active has seq 2
    let Ok(_) = store.save_snapshot(&p2) else {
        panic!("save p2 after strict recovery failed");
    };

    // Corrupt BOTH active and backup -> load_active_safe falls back to History (seq 1)
    assert!(fs::write(store.active_path(), b"<<<corrupt active>>>").is_ok());
    assert!(fs::write(store.active_backup_path(), b"<<<corrupt backup>>>").is_ok());

    let Ok(safe_outcome) = store.load_active_safe() else {
        panic!("load_active_safe failed");
    };
    assert_eq!(
        safe_outcome.source,
        Some(I18nPluralRuleDeltaPatchRecoverySource::History)
    );
    assert_eq!(safe_outcome.snapshot.as_ref(), Some(&p1));
    assert!(safe_outcome.recovery.had_recovery_actions());

    // Bounded quarantine eviction: max_quarantine = 2
    let Ok(quarantined) = store.list_quarantine() else {
        panic!("list_quarantine failed");
    };
    assert!(
        quarantined.len() <= 2,
        "quarantine exceeded max_quarantine=2: {quarantined:?}"
    );

    // Trigger additional corruptions to guarantee eviction runs and stays bounded at 2
    for idx in 0..3 {
        assert!(fs::write(store.active_path(), format!("corrupt-{idx}")).is_ok());
        let Ok(rep) = store.recover() else {
            panic!("recover #{idx} failed");
        };
        assert!(rep.had_recovery_actions());
    }
    let Ok(quarantined_after) = store.list_quarantine() else {
        panic!("list_quarantine after eviction failed");
    };
    assert_eq!(quarantined_after.len(), 2);

    // Idempotent recover when healthy
    let Ok(clean_rep) = store.recover() else {
        panic!("idempotent recover failed");
    };
    assert!(!clean_rep.had_recovery_actions());
    assert_eq!(clean_rep.active_sequence, Some(1));
}

#[test]
fn canonical_ron_and_deterministic_json_roundtrip_and_tamper_detection() {
    let b1 = sample_baseline_v1();
    let b2 = sample_baseline_v2(&b1);
    let patch = build_patch(&b1, &b2, "patch-codec-001", 1, None);

    // Dual-run bit-identical RON & JSON + LF-only + *_into buffer reuse
    let Ok(ron_a) = to_canonical_i18n_plural_rule_delta_patch_ron(&patch) else {
        panic!("to_canonical_ron failed");
    };
    let mut ron_buf = String::from("stale-buffer-content");
    assert!(to_canonical_i18n_plural_rule_delta_patch_ron_into(&patch, &mut ron_buf).is_ok());
    assert_eq!(ron_a, ron_buf);
    assert!(!ron_a.contains("\r\n"));

    let Ok(ron_parsed_str) = parse_i18n_plural_rule_delta_patch_ron_str(&ron_a, "test.ron") else {
        panic!("parse_ron_str failed");
    };
    assert_eq!(ron_parsed_str, patch);

    // CRLF tolerance on RON bytes
    let crlf_ron = ron_a.replace('\n', "\r\n");
    let Ok(ron_parsed_crlf) =
        parse_i18n_plural_rule_delta_patch_ron_bytes(crlf_ron.as_bytes(), "test-crlf.ron")
    else {
        panic!("CRLF RON should parse");
    };
    assert_eq!(ron_parsed_crlf, patch);

    let Ok(json_a) = to_canonical_i18n_plural_rule_delta_patch_json(&patch) else {
        panic!("to_canonical_json failed");
    };
    let mut json_buf = String::from("stale-json");
    assert!(to_canonical_i18n_plural_rule_delta_patch_json_into(&patch, &mut json_buf).is_ok());
    assert_eq!(json_a, json_buf);
    assert!(!json_a.contains("\r\n"));

    let Ok(json_parsed_str) = parse_i18n_plural_rule_delta_patch_json_str(&json_a, "test.json")
    else {
        panic!("parse_json_str failed");
    };
    assert_eq!(json_parsed_str, patch);

    let Ok(json_parsed_bytes) =
        parse_i18n_plural_rule_delta_patch_json_bytes(json_a.as_bytes(), "test.json")
    else {
        panic!("parse_json_bytes failed");
    };
    assert_eq!(json_parsed_bytes, patch);

    // Adversarial: invalid UTF-8 rejected
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_ron_bytes(&[0xff, 0xfe], "bad-utf8.ron"),
        Err(I18nPluralRuleDeltaPatchStoreError::InvalidUtf8 { .. })
    ));
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_json_bytes(&[0xff, 0xfe], "bad-utf8.json"),
        Err(I18nPluralRuleDeltaPatchStoreError::InvalidUtf8 { .. })
    ));

    // Adversarial: duplicate JSON key rejected
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_json_str(
            r#"{"schema_version":1,"schema_version":1}"#,
            "dup.json",
        ),
        Err(I18nPluralRuleDeltaPatchStoreError::JsonCodec { .. })
    ));

    // Adversarial: floating-point number in JSON rejected
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_json_str(r#"{"schema_version":1.5}"#, "float.json"),
        Err(I18nPluralRuleDeltaPatchStoreError::JsonCodec { .. })
    ));

    // Adversarial: tampered content_blake3_hex rejected
    let tampered_content_ron = ron_a.replacen(&patch.content_blake3_hex, &"0".repeat(64), 1);
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_ron_str(&tampered_content_ron, "tampered-content.ron"),
        Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    // Adversarial: tampered audit_hash rejected
    let tampered_audit_json = json_a.replacen(&patch.audit_hash, &"f".repeat(64), 1);
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_json_str(&tampered_audit_json, "tampered-audit.json"),
        Err(I18nPluralRuleDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}
