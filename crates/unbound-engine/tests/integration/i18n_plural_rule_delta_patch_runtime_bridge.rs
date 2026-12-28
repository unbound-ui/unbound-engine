use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::i18n_plural_rule_delta_patch::{
    I18nPluralRuleSnapshot, LocalePluralRuleSet, PlaceholderFormatContract, PlaceholderSlotSpec,
    PlaceholderValueType, PluralIntRange, PluralModuloCondition, PluralPredicateClause,
    PluralRuleBranch, PluralRuleCategory, plan_i18n_plural_rule_delta,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::i18n_plural_rule_delta_patch_store::{
    I18nPluralRuleDeltaPatchFaultInjection, I18nPluralRuleDeltaPatchRecoverySource,
    I18nPluralRuleDeltaPatchStore,
};
use unbound_engine::{
    I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME, I18nPluralRuleDeltaAuditGatePolicy,
    I18nPluralRuleDeltaBridgeError, I18nPluralRuleDeltaGateVerdict,
    I18nPluralRuleDeltaHotSwapFault, I18nPluralRuleDeltaPatchRuntimeBridge,
    I18nPluralRuleDeltaPersistRequest, I18nPluralRuleDeltaRuntimePolicy,
    I18nPluralRuleDeltaRuntimeSnapshot, I18nPluralRuleDeltaStoreLoadMode,
    I18nPluralRuleDeltaTxStatus,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!(
            "unbound_engine_i18n_plural_bridge_{label}_{pid}_{seq}"
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp store dir");
        Self { path }
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn en_us_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: String::from("en-US"),
        branches: vec![
            PluralRuleBranch::new(
                PluralRuleCategory::One,
                vec![PluralPredicateClause::all_of(vec![
                    PluralModuloCondition::exact(1),
                ])],
            ),
            PluralRuleBranch::other_fallback(),
        ],
        protected,
        notes: Some(String::from("English cardinal")),
    }
}

fn zh_cn_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: String::from("zh-CN"),
        branches: vec![PluralRuleBranch::other_fallback()],
        protected,
        notes: Some(String::from("Chinese cardinal")),
    }
}

fn ru_ru_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: String::from("ru-RU"),
        branches: vec![
            PluralRuleBranch::new(
                PluralRuleCategory::One,
                vec![PluralPredicateClause::all_of(vec![
                    PluralModuloCondition::mod_in(10, vec![PluralIntRange::single(1)]),
                    PluralModuloCondition::mod_not_in(100, vec![PluralIntRange::single(11)]),
                ])],
            ),
            PluralRuleBranch::new(
                PluralRuleCategory::Few,
                vec![PluralPredicateClause::all_of(vec![
                    PluralModuloCondition::mod_in(10, vec![PluralIntRange::inclusive(2, 4)]),
                    PluralModuloCondition::mod_not_in(100, vec![PluralIntRange::inclusive(12, 14)]),
                ])],
            ),
            PluralRuleBranch::other_fallback(),
        ],
        protected,
        notes: Some(String::from("Russian cardinal")),
    }
}

fn pl_pl_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: String::from("pl-PL"),
        branches: vec![
            PluralRuleBranch::new(
                PluralRuleCategory::One,
                vec![PluralPredicateClause::all_of(vec![
                    PluralModuloCondition::exact(1),
                ])],
            ),
            PluralRuleBranch::new(
                PluralRuleCategory::Few,
                vec![PluralPredicateClause::all_of(vec![
                    PluralModuloCondition::mod_in(10, vec![PluralIntRange::inclusive(2, 4)]),
                    PluralModuloCondition::mod_not_in(100, vec![PluralIntRange::inclusive(12, 14)]),
                ])],
            ),
            PluralRuleBranch::other_fallback(),
        ],
        protected,
        notes: Some(String::from("Polish cardinal")),
    }
}

fn make_contract(key: &str, protected: bool, extra_slot: bool) -> PlaceholderFormatContract {
    let mut slots = BTreeMap::new();
    slots.insert(
        String::from("count"),
        PlaceholderSlotSpec {
            name: String::from("count"),
            value_type: PlaceholderValueType::Uint,
            required: true,
            plural_driver: true,
            format_hint: Some(String::from("decimal")),
        },
    );
    if extra_slot {
        slots.insert(
            String::from("item"),
            PlaceholderSlotSpec {
                name: String::from("item"),
                value_type: PlaceholderValueType::String,
                required: false,
                plural_driver: false,
                format_hint: None,
            },
        );
    }
    PlaceholderFormatContract {
        message_key: key.to_owned(),
        slots,
        plural_required: true,
        allow_extra_placeholders: false,
        protected,
        tags: BTreeSet::from([String::from("gameplay")]),
    }
}

fn build_v1_snapshot() -> I18nPluralRuleSnapshot {
    I18nPluralRuleSnapshot::builder("ws-plural-e2e", "en-US")
        .revision(1)
        .with_protected_key_prefix("sys.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(zh_cn_rule(false))
        .with_placeholder_contract(make_contract("ui.loot.drop", false, false))
        .with_placeholder_contract(make_contract("sys.legal.terms", false, false))
        .build()
        .expect("build v1 snapshot")
}

fn build_v2_snapshot() -> I18nPluralRuleSnapshot {
    I18nPluralRuleSnapshot::builder("ws-plural-e2e", "en-US")
        .revision(2)
        .with_protected_key_prefix("sys.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(zh_cn_rule(false))
        .with_plural_rule_set(ru_ru_rule(false))
        .with_placeholder_contract(make_contract("ui.loot.drop", false, true))
        .with_placeholder_contract(make_contract("sys.legal.terms", false, false))
        .build()
        .expect("build v2 snapshot")
}

fn build_v3_snapshot() -> I18nPluralRuleSnapshot {
    I18nPluralRuleSnapshot::builder("ws-plural-e2e", "en-US")
        .revision(3)
        .with_protected_key_prefix("sys.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(zh_cn_rule(false))
        .with_plural_rule_set(ru_ru_rule(false))
        .with_plural_rule_set(pl_pl_rule(false))
        .with_placeholder_contract(make_contract("ui.loot.drop", false, true))
        .with_placeholder_contract(make_contract("sys.legal.terms", false, false))
        .build()
        .expect("build v3 snapshot")
}

#[test]
fn i18n_plural_rule_bridge_e2e_hot_swap_persist_rollback_and_replay() {
    let dir = TempStoreDir::new("e2e_hot_swap");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir.path).expect("open store");

    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();
    let v3 = build_v3_snapshot();

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        v1.clone(),
        I18nPluralRuleDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");
    assert_eq!(bridge.active_snapshot().revision, 1);
    assert_eq!(
        bridge.classify_plural("en-US", 1),
        Some(PluralRuleCategory::One)
    );
    assert_eq!(
        bridge.classify_plural("en-US", 5),
        Some(PluralRuleCategory::Other)
    );

    let req1 = I18nPluralRuleDeltaPersistRequest::new(
        "patch-plural-001",
        1,
        "qa-bot",
        "add Russian plural rules and item slot",
    );
    let out1 = bridge
        .hot_swap_to_target_snapshot(
            &v2,
            Some(&store),
            Some(&req1),
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect("apply v1 -> v2");
    assert_eq!(out1.status, I18nPluralRuleDeltaTxStatus::Committed);
    assert!(out1.persisted);
    assert_eq!(out1.persisted_sequence, Some(1));
    assert_eq!(
        bridge.classify_plural("ru-RU", 21),
        Some(PluralRuleCategory::One)
    );
    assert_eq!(
        bridge.classify_plural("ru-RU", 23),
        Some(PluralRuleCategory::Few)
    );
    assert_eq!(
        bridge.classify_plural("ru-RU", 11),
        Some(PluralRuleCategory::Other)
    );

    let req2 = I18nPluralRuleDeltaPersistRequest::new(
        "patch-plural-002",
        2,
        "qa-bot",
        "add Polish plural rules",
    );
    let out2 = bridge
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&store),
            Some(&req2),
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect("apply v2 -> v3");
    assert_eq!(out2.status, I18nPluralRuleDeltaTxStatus::Committed);
    assert_eq!(out2.persisted_sequence, Some(2));
    assert_eq!(
        bridge.classify_plural("pl-PL", 3),
        Some(PluralRuleCategory::Few)
    );

    let mem_rb = bridge
        .rollback_last_transaction()
        .expect("in-memory rollback v3 -> v2");
    assert_eq!(mem_rb.from_revision, 3);
    assert_eq!(mem_rb.restored_revision, 2);
    assert_eq!(
        bridge.active_snapshot().snapshot_digest_blake3,
        v2.snapshot_digest_blake3
    );

    let mut fresh_bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        v1.clone(),
        I18nPluralRuleDeltaRuntimePolicy::default(),
    )
    .expect("create fresh bridge");
    let loaded = fresh_bridge
        .load_from_store(&store, I18nPluralRuleDeltaStoreLoadMode::Strict)
        .expect("strict load from store");
    assert_eq!(loaded.loaded_sequence, Some(2));
    assert_eq!(loaded.active_revision, 3);
    assert!(!loaded.recovered);
    assert_eq!(
        fresh_bridge.active_snapshot().snapshot_digest_blake3,
        v3.snapshot_digest_blake3
    );

    let store_rb = fresh_bridge
        .rollback_to_store_patch_id(
            &store,
            "patch-plural-001",
            "patch-plural-rb-003",
            "qa-bot",
            "rollback Polish addition",
            None,
        )
        .expect("rollback store to patch-plural-001");
    assert_eq!(store_rb.restored_revision, 2);
    assert_eq!(store_rb.persisted_rollback_sequence, Some(3));
    assert_eq!(
        fresh_bridge.active_snapshot().snapshot_digest_blake3,
        v2.snapshot_digest_blake3
    );

    let mut replay_bridge =
        I18nPluralRuleDeltaPatchRuntimeBridge::new(v1, I18nPluralRuleDeltaRuntimePolicy::default())
            .expect("create replay bridge");
    let replay = replay_bridge
        .replay_store_history(&store, Some(1))
        .expect("replay history to seq 1");
    assert_eq!(replay.final_revision, 2);
    assert_eq!(replay.applied_sequences, vec![1]);
    assert_eq!(
        replay_bridge.active_snapshot().snapshot_digest_blake3,
        v2.snapshot_digest_blake3
    );
}

#[test]
fn i18n_plural_rule_bridge_pie_isolation_and_zero_leak_recovery() {
    let dir = TempStoreDir::new("pie_isolation");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir.path).expect("open store");

    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        v1.clone(),
        I18nPluralRuleDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");
    assert_eq!(
        bridge.participant_name(),
        I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME
    );

    for round in 0..3_u64 {
        let pre_hash = bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_pie_active());
        assert!(matches!(
            bridge.enter_pie_session(),
            Err(I18nPluralRuleDeltaBridgeError::PieAlreadyActive)
        ));

        let blocked_req = I18nPluralRuleDeltaPersistRequest::new(
            format!("pie-blocked-{round}"),
            round + 1,
            "pie-user",
            "should be blocked during PIE",
        );
        let persist_err = bridge
            .hot_swap_to_target_snapshot(
                &v2,
                Some(&store),
                Some(&blocked_req),
                I18nPluralRuleDeltaHotSwapFault::None,
            )
            .expect_err("persistence must be blocked during PIE");
        assert!(matches!(
            persist_err,
            I18nPluralRuleDeltaBridgeError::PiePersistenceBlocked
        ));
        assert!(store.load_active().expect("check store").is_none());

        bridge.advance_logical_tick(10 + round);
        let mem_outcome = bridge
            .hot_swap_to_target_snapshot(&v2, None, None, I18nPluralRuleDeltaHotSwapFault::None)
            .expect("in-memory hot swap allowed during PIE");
        assert_eq!(mem_outcome.active_revision, 2);
        assert_ne!(bridge.state_hash(), pre_hash);

        bridge.reset_pie_state();
        let post_hash = bridge.exit_pie_session().expect("exit PIE");
        assert!(!bridge.is_pie_active());
        assert_eq!(post_hash, pre_hash);
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(bridge.logical_tick(), 0);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_blake3,
            v1.snapshot_digest_blake3
        );
    }

    assert!(matches!(
        bridge.exit_pie_session(),
        Err(I18nPluralRuleDeltaBridgeError::PieNotActive)
    ));
}

#[test]
fn i18n_plural_rule_bridge_strict_vs_safe_recover_store_load() {
    let dir = TempStoreDir::new("strict_vs_safe_recover");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir.path).expect("open store");

    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();
    let v3 = build_v3_snapshot();

    let mut writer = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        v1.clone(),
        I18nPluralRuleDeltaRuntimePolicy::default(),
    )
    .expect("writer bridge");
    let req1 = I18nPluralRuleDeltaPersistRequest::new(
        "patch-plural-rec-001",
        1,
        "ops",
        "persist v2 into history",
    );
    writer
        .hot_swap_to_target_snapshot(
            &v2,
            Some(&store),
            Some(&req1),
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect("persist v2");
    let req2 = I18nPluralRuleDeltaPersistRequest::new(
        "patch-plural-rec-002",
        2,
        "ops",
        "persist v3 before corruption",
    );
    writer
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&store),
            Some(&req2),
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect("persist v3");

    std::fs::write(store.active_path(), "CORRUPTED_RON_PAYLOAD{{{").expect("corrupt active");

    let mut strict_bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        v1.clone(),
        I18nPluralRuleDeltaRuntimePolicy::default(),
    )
    .expect("strict bridge");
    let strict_err = strict_bridge
        .load_from_store(&store, I18nPluralRuleDeltaStoreLoadMode::Strict)
        .expect_err("Strict mode must fail on corrupted active file");
    assert!(matches!(
        strict_err,
        I18nPluralRuleDeltaBridgeError::Store(_)
    ));
    assert_eq!(strict_bridge.active_snapshot().revision, 1);

    let mut recover_bridge =
        I18nPluralRuleDeltaPatchRuntimeBridge::new(v1, I18nPluralRuleDeltaRuntimePolicy::default())
            .expect("recover bridge");
    let recovered = recover_bridge
        .load_from_store(&store, I18nPluralRuleDeltaStoreLoadMode::SafeRecover)
        .expect("SafeRecover must quarantine and restore from history");
    assert!(recovered.recovered);
    assert_eq!(recovered.quarantined_file_count, 1);
    assert!(matches!(
        recovered.recovery_source,
        Some(
            I18nPluralRuleDeltaPatchRecoverySource::Backup
                | I18nPluralRuleDeltaPatchRecoverySource::History
        )
    ));
    assert_eq!(recovered.active_revision, 2);
    assert_eq!(
        recover_bridge.active_snapshot().snapshot_digest_blake3,
        v2.snapshot_digest_blake3
    );
}

#[test]
fn i18n_plural_rule_bridge_double_blake3_and_protected_gate_enforcement() {
    let dir = TempStoreDir::new("double_blake3_and_gate");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir.path).expect("open store");

    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        v1.clone(),
        I18nPluralRuleDeltaRuntimePolicy::default(),
    )
    .expect("bridge");

    let mut tampered = plan_i18n_plural_rule_delta(&v1, &v2).expect("plan");
    tampered.payload_digest_blake3[0] ^= 0x5A;
    let err = bridge
        .apply_asset_patch(&tampered, None, None, I18nPluralRuleDeltaHotSwapFault::None)
        .expect_err("tampered payload digest rejected");
    assert!(matches!(
        err,
        I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
            layer: "asset.payload_digest_blake3",
            ..
        }
    ));

    let v2_base_locale_mut = I18nPluralRuleSnapshot::builder("ws-plural-e2e", "zh-CN")
        .revision(2)
        .with_protected_key_prefix("sys.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(zh_cn_rule(false))
        .with_placeholder_contract(make_contract("ui.loot.drop", false, false))
        .with_placeholder_contract(make_contract("sys.legal.terms", false, false))
        .build()
        .expect("build base_locale change snapshot");

    let blocked_base = bridge
        .hot_swap_to_target_snapshot(
            &v2_base_locale_mut,
            None,
            None,
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect_err("unapproved base_locale change must require approval");
    assert!(matches!(
        blocked_base,
        I18nPluralRuleDeltaBridgeError::GateApprovalRequired(ref d) if d.touches_base_locale
    ));

    let v2_prefix_mut = I18nPluralRuleSnapshot::builder("ws-plural-e2e", "en-US")
        .revision(2)
        .with_protected_key_prefix("sys.")
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(en_us_rule(true))
        .with_plural_rule_set(zh_cn_rule(false))
        .with_placeholder_contract(make_contract("ui.loot.drop", false, false))
        .with_placeholder_contract(make_contract("sys.legal.terms", false, false))
        .build()
        .expect("build protected prefix change snapshot");

    let strict_policy = I18nPluralRuleDeltaRuntimePolicy {
        audit_gate_policy: I18nPluralRuleDeltaAuditGatePolicy::StrictApprovedOnly,
        ..I18nPluralRuleDeltaRuntimePolicy::default()
    };
    bridge.set_policy(strict_policy).expect("set strict policy");
    let strict_prefix_err = bridge
        .hot_swap_to_target_snapshot(
            &v2_prefix_mut,
            None,
            None,
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect_err("StrictApprovedOnly must hard-block protected prefix change");
    assert!(matches!(
        strict_prefix_err,
        I18nPluralRuleDeltaBridgeError::GateBlocked(ref d) if d.touches_protected_prefix
    ));

    let approved_policy = I18nPluralRuleDeltaRuntimePolicy {
        audit_gate_policy: I18nPluralRuleDeltaAuditGatePolicy::AllowWarningWithPolicy,
        allow_base_locale_mutation: true,
        allow_protected_prefix_mutation: true,
        required_approval_token: Some(String::from("tok-plural-approved-297")),
        ..I18nPluralRuleDeltaRuntimePolicy::default()
    };
    bridge
        .set_policy(approved_policy)
        .expect("set approved policy");

    let wrong_req =
        I18nPluralRuleDeltaPersistRequest::new("patch-wrong-tok", 1, "ops", "wrong token attempt")
            .with_approval_token("tok-wrong-999");
    let wrong_err = bridge
        .hot_swap_to_target_snapshot(
            &v2_base_locale_mut,
            Some(&store),
            Some(&wrong_req),
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect_err("wrong approval token must be rejected");
    assert!(matches!(
        wrong_err,
        I18nPluralRuleDeltaBridgeError::GateApprovalRequired(_)
    ));

    let ok_req = I18nPluralRuleDeltaPersistRequest::new(
        "patch-approved-base",
        1,
        "ops",
        "approved base_locale migration",
    )
    .with_approval_token("tok-plural-approved-297")
    .with_approval_note("ticket", "SPEC-297");
    let ok_out = bridge
        .hot_swap_to_target_snapshot(
            &v2_base_locale_mut,
            Some(&store),
            Some(&ok_req),
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect("approved base_locale change must succeed");
    assert_eq!(ok_out.gate.verdict, I18nPluralRuleDeltaGateVerdict::Allow);
    assert_eq!(bridge.active_snapshot().base_locale, "zh-CN");
    assert!(ok_out.persisted);
}

#[test]
fn i18n_plural_rule_bridge_four_stage_fault_injection_and_canonical_lf_codec() {
    let dir = TempStoreDir::new("fault_injection_4_stage");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir.path).expect("open store");

    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        v1.clone(),
        I18nPluralRuleDeltaRuntimePolicy::default(),
    )
    .expect("bridge");

    let req =
        I18nPluralRuleDeltaPersistRequest::new("patch-fault-001", 1, "qa", "4-stage fault test");

    let stage_faults = [
        I18nPluralRuleDeltaHotSwapFault::FailDuringValidation,
        I18nPluralRuleDeltaHotSwapFault::FailDuringStaging,
        I18nPluralRuleDeltaHotSwapFault::FailDuringAtomicSwap,
        I18nPluralRuleDeltaHotSwapFault::FailDuringPersist(
            I18nPluralRuleDeltaPatchFaultInjection::FailBeforeWrite,
        ),
        I18nPluralRuleDeltaHotSwapFault::FailDuringPersist(
            I18nPluralRuleDeltaPatchFaultInjection::FailAfterTempSync,
        ),
    ];

    for fault in stage_faults {
        let res = bridge.hot_swap_to_target_snapshot(&v2, Some(&store), Some(&req), fault);
        assert!(res.is_err(), "fault {fault:?} must fail");
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_blake3,
            v1.snapshot_digest_blake3
        );
        assert_eq!(bridge.rollback_depth(), 0);
        assert!(store.load_active().expect("store active check").is_none());
    }

    let ok = bridge
        .hot_swap_to_target_snapshot(
            &v2,
            Some(&store),
            Some(&req),
            I18nPluralRuleDeltaHotSwapFault::None,
        )
        .expect("clean apply after faults must succeed");
    assert_eq!(ok.active_revision, 2);

    let snap = bridge.capture_runtime_snapshot();
    assert!(snap.verify_self_digest());
    let summary = bridge.status_summary();
    assert_eq!(summary.active_revision, 2);
    assert_eq!(summary.locale_count, 3);
    assert_eq!(summary.protected_prefix_count, 1);

    let mut ron_buf = String::from("stale_content_must_be_cleared");
    snap.to_canonical_ron_into(&mut ron_buf);
    assert!(!ron_buf.contains("stale_content"));
    assert!(!ron_buf.contains('\r'));
    assert!(ron_buf.ends_with('\n'));
    let parsed_ron =
        I18nPluralRuleDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("RON roundtrip");
    assert_eq!(parsed_ron, snap);

    let mut json_buf = String::from("stale_json");
    snap.to_canonical_json_into(&mut json_buf, true);
    assert!(!json_buf.contains("stale_json"));
    assert!(!json_buf.contains('\r'));
    assert!(json_buf.ends_with('\n'));
    let parsed_json =
        I18nPluralRuleDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("JSON roundtrip");
    assert_eq!(parsed_json, snap);

    let mut compact_json = String::new();
    snap.to_canonical_json_into(&mut compact_json, false);
    assert!(!compact_json.contains('\n'));
    assert!(!compact_json.contains('\r'));
    let parsed_compact =
        I18nPluralRuleDeltaRuntimeSnapshot::from_json_str(&compact_json).expect("compact JSON");
    assert_eq!(parsed_compact, snap);

    let tampered_ron = ron_buf.replacen(&snap.self_digest_hex, &"0".repeat(64), 1);
    let tamper_err = I18nPluralRuleDeltaRuntimeSnapshot::from_ron_str(&tampered_ron)
        .expect_err("tampered self_digest_hex must fail");
    assert!(matches!(
        tamper_err,
        I18nPluralRuleDeltaBridgeError::SnapshotDigestMismatch { .. }
    ));

    let unknown_field_json = json_buf.replacen('{', "{\"extra_field\": 1,", 1);
    let unknown_err = I18nPluralRuleDeltaRuntimeSnapshot::from_json_str(&unknown_field_json)
        .expect_err("unknown field must fail");
    assert!(matches!(
        unknown_err,
        I18nPluralRuleDeltaBridgeError::CodecError(_)
    ));
}
