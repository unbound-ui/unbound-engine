use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::PieParticipant;
use unbound_engine::{
    I18nPluralRuleAuditGatePolicy, I18nPluralRuleDeltaPatchRuntimeBridge,
    I18nPluralRuleGateVerdict, I18nPluralRuleHotSwapFault, I18nPluralRuleRuntimeBridgeError,
    I18nPluralRuleRuntimePolicy, I18nPluralRuleRuntimeSnapshot, I18nPluralRuleStoreLoadMode,
    I18nPluralRuleTxStatus,
};
use unbound_engine_assets::i18n_plural_rule_delta_patch::{
    I18nPluralRuleSnapshot, I18nPluralRuleSnapshotBuilder, LocalePluralRuleSet,
    PlaceholderFormatContract, PlaceholderSlotSpec, PlaceholderValueType, PluralModuloCondition,
    PluralPredicateClause, PluralRuleBranch, PluralRuleCategory, plan_i18n_plural_rule_delta,
};
use unbound_engine_persist::i18n_plural_rule_delta_patch_store::{
    I18nLocalePluralRuleSet as StoreLocalePluralRuleSet, I18nPluralCategory as StorePluralCategory,
    I18nPluralModuloCondition as StorePluralModuloCondition,
    I18nPluralPredicateClause as StorePluralPredicateClause,
    I18nPluralRuleBaselineSnapshot as StoreBaselineSnapshot,
    I18nPluralRuleBranch as StorePluralRuleBranch, I18nPluralRuleDeltaApprovalOptions,
    I18nPluralRuleDeltaPatchFaultInjection, I18nPluralRuleDeltaPatchSnapshot,
    I18nPluralRuleDeltaPatchStore,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_engine_plural_rule_bridge_{tag}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn asset_snapshot(
    revision: u64,
    base_locale: &str,
    with_fr: bool,
    sys_prefix: bool,
) -> I18nPluralRuleSnapshot {
    let mut builder = I18nPluralRuleSnapshotBuilder::new("ws_plural", base_locale)
        .revision(revision)
        .with_plural_rule_set(LocalePluralRuleSet {
            locale: base_locale.to_owned(),
            branches: vec![
                PluralRuleBranch {
                    category: PluralRuleCategory::One,
                    clauses: vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::exact(1),
                    ])],
                },
                PluralRuleBranch::other_fallback(),
            ],
            protected: true,
            notes: Some("base rule".to_owned()),
        })
        .with_placeholder_contract(PlaceholderFormatContract {
            message_key: "hud.items".to_owned(),
            slots: BTreeMap::from([(
                "count".to_owned(),
                PlaceholderSlotSpec {
                    name: "count".to_owned(),
                    value_type: PlaceholderValueType::Uint,
                    required: true,
                    plural_driver: true,
                    format_hint: None,
                },
            )]),
            plural_required: true,
            allow_extra_placeholders: false,
            protected: false,
            tags: BTreeSet::new(),
        });
    if sys_prefix {
        builder = builder.with_protected_key_prefix("sys.");
    }
    if with_fr {
        builder = builder.with_plural_rule_set(LocalePluralRuleSet {
            locale: "fr-FR".to_owned(),
            branches: vec![PluralRuleBranch::other_fallback()],
            protected: false,
            notes: Some("added fr".to_owned()),
        });
    }
    builder.build().expect("valid asset snapshot")
}

fn store_baseline(
    revision: u64,
    base_locale: &str,
    with_fr: bool,
    sys_prefix: bool,
) -> StoreBaselineSnapshot {
    let mut plural_rules = BTreeMap::new();
    plural_rules.insert(
        base_locale.to_owned(),
        StoreLocalePluralRuleSet {
            locale: base_locale.to_owned(),
            branches: vec![
                StorePluralRuleBranch::new(
                    StorePluralCategory::One,
                    vec![StorePluralPredicateClause::all_of(vec![
                        StorePluralModuloCondition::exact(1),
                    ])],
                ),
                StorePluralRuleBranch::other_fallback(),
            ],
            protected: true,
            custom_overrides: BTreeMap::new(),
            notes: Some("base rule".to_owned()),
        },
    );
    if with_fr {
        plural_rules.insert(
            "fr-FR".to_owned(),
            StoreLocalePluralRuleSet {
                locale: "fr-FR".to_owned(),
                branches: vec![StorePluralRuleBranch::other_fallback()],
                protected: false,
                custom_overrides: BTreeMap::new(),
                notes: Some("added fr".to_owned()),
            },
        );
    }
    let mut protected_key_prefixes = BTreeSet::new();
    if sys_prefix {
        protected_key_prefixes.insert("sys.".to_owned());
    }
    StoreBaselineSnapshot {
        workspace_id: "ws_plural".to_owned(),
        revision,
        base_locale: base_locale.to_owned(),
        protected_key_prefixes,
        plural_rules,
        placeholder_contracts: BTreeMap::new(),
        metadata: BTreeMap::new(),
    }
}

fn make_matching_base_and_store_pair(
    base_locale: &str,
    with_fr_target: bool,
) -> (
    I18nPluralRuleSnapshot,
    StoreBaselineSnapshot,
    StoreBaselineSnapshot,
) {
    let asset = I18nPluralRuleSnapshotBuilder::new("ws_plural", base_locale)
        .revision(1)
        .with_protected_key_prefix("sys.")
        .with_plural_rule_set(LocalePluralRuleSet {
            locale: base_locale.to_owned(),
            branches: vec![
                PluralRuleBranch {
                    category: PluralRuleCategory::One,
                    clauses: vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::exact(1),
                    ])],
                },
                PluralRuleBranch::other_fallback(),
            ],
            protected: true,
            notes: Some("base rule".to_owned()),
        })
        .build()
        .expect("asset");
    let sb1 = store_baseline(1, base_locale, false, true);
    let sb2 = store_baseline(2, base_locale, with_fr_target, true);
    (asset, sb1, sb2)
}

#[test]
fn hot_swap_and_rollback_with_asset_delta_patch() {
    let base = asset_snapshot(1, "en-US", false, true);
    let target = asset_snapshot(2, "en-US", true, true);
    let patch = plan_i18n_plural_rule_delta(&base, &target).expect("plan patch");

    let mut bridge =
        I18nPluralRuleDeltaPatchRuntimeBridge::new(base, I18nPluralRuleRuntimePolicy::default())
            .expect("bridge");
    let before_digest = bridge.state_digest_hex();

    let report = bridge.verify_delta_patch(&patch);
    assert!(report.verified);

    let outcome = bridge.apply_delta_patch(&patch).expect("apply patch");
    assert_eq!(outcome.status, I18nPluralRuleTxStatus::Committed);
    assert_eq!(bridge.active_snapshot().revision, 2);
    assert!(bridge.active_locale_rule_set("fr-FR").is_some());
    assert_ne!(bridge.state_digest_hex(), before_digest);

    let rb = bridge.rollback_last_transaction().expect("rollback");
    assert_eq!(rb.status, I18nPluralRuleTxStatus::RolledBack);
    assert_eq!(bridge.active_snapshot().revision, 1);
    assert!(bridge.active_locale_rule_set("fr-FR").is_none());
}

#[test]
fn dual_blake3_integrity_checks_reject_tampered_patch_and_store_snapshot() {
    let base = asset_snapshot(1, "en-US", false, true);
    let target = asset_snapshot(2, "en-US", true, true);
    let mut patch = plan_i18n_plural_rule_delta(&base, &target).expect("plan");

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        base.clone(),
        I18nPluralRuleRuntimePolicy::default(),
    )
    .expect("bridge");

    patch.payload_digest_blake3[0] ^= 0xFF;
    let err = bridge
        .apply_delta_patch(&patch)
        .expect_err("tampered payload");
    assert!(matches!(
        err,
        I18nPluralRuleRuntimeBridgeError::DigestMismatch { .. }
    ));

    let mut patch2 = plan_i18n_plural_rule_delta(&base, &target).expect("plan2");
    patch2.patch_digest_blake3[0] ^= 0xAA;
    let err2 = bridge
        .apply_delta_patch(&patch2)
        .expect_err("tampered patch");
    assert!(matches!(
        err2,
        I18nPluralRuleRuntimeBridgeError::DigestMismatch { .. }
    ));

    let (_, sb1, sb2) = make_matching_base_and_store_pair("en-US", true);
    let mut store_snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-tamper-1",
        1,
        "tester",
        "add fr-FR",
        None,
        &sb1,
        &sb2,
        BTreeMap::new(),
    )
    .expect("store snap");
    store_snap.content_blake3_hex = "0".repeat(64);
    let preflight = bridge.preflight_store_snapshot(&store_snap);
    assert_eq!(preflight.verdict, I18nPluralRuleGateVerdict::Blocked);
    assert!(!preflight.content_digest_verified);
}

#[test]
fn protected_base_locale_and_prefix_approval_gate() {
    let (base_asset, sb1, mut sb2) = make_matching_base_and_store_pair("en-US", false);
    sb2.base_locale = "de-DE".to_owned();
    sb2.plural_rules.insert(
        "de-DE".to_owned(),
        StoreLocalePluralRuleSet {
            locale: "de-DE".to_owned(),
            branches: vec![StorePluralRuleBranch::other_fallback()],
            protected: false,
            custom_overrides: BTreeMap::new(),
            notes: None,
        },
    );
    sb2.protected_key_prefixes.insert("core.".to_owned());

    let store_snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-protected-1",
        1,
        "tester",
        "change base locale and protected prefix",
        None,
        &sb1,
        &sb2,
        BTreeMap::new(),
    )
    .expect("store snap");

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        base_asset.clone(),
        I18nPluralRuleRuntimePolicy::default(),
    )
    .expect("bridge");
    let preflight = bridge.preflight_store_snapshot(&store_snap);
    assert!(matches!(
        preflight.verdict,
        I18nPluralRuleGateVerdict::Blocked | I18nPluralRuleGateVerdict::ApprovalRequired
    ));
    assert!(preflight.base_locale_mutation_detected);
    assert!(preflight.protected_prefix_mutation_detected);

    let err = bridge
        .apply_store_snapshot(&store_snap)
        .expect_err("must require approval or be blocked");
    assert!(matches!(
        err,
        I18nPluralRuleRuntimeBridgeError::GateBlocked { .. }
            | I18nPluralRuleRuntimeBridgeError::ApprovalRequired { .. }
    ));

    let approved_policy = I18nPluralRuleRuntimePolicy::default()
        .with_audit_gate_policy(I18nPluralRuleAuditGatePolicy::AllowAll)
        .with_allow_base_locale_mutation(true)
        .with_allow_protected_prefix_mutation(true)
        .with_approval_tokens(
            Some("approve-plural-123".to_owned()),
            Some("approve-plural-123".to_owned()),
        );
    bridge
        .update_policy(approved_policy)
        .expect("update policy");
    let preflight_ok = bridge.preflight_store_snapshot(&store_snap);
    assert_eq!(preflight_ok.verdict, I18nPluralRuleGateVerdict::Allowed);
    let outcome = bridge
        .apply_store_snapshot(&store_snap)
        .expect("approved apply");
    assert_eq!(outcome.status, I18nPluralRuleTxStatus::Committed);
    assert_eq!(bridge.active_snapshot().base_locale, "de-DE");
}

#[test]
fn four_stage_fault_injection_leaves_memory_and_disk_clean() {
    let dir = temp_store_dir("faults");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir).expect("open store");
    let (base_asset, sb1, sb2) = make_matching_base_and_store_pair("en-US", true);
    let store_snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-fault-1",
        1,
        "tester",
        "fault injection test",
        None,
        &sb1,
        &sb2,
        BTreeMap::new(),
    )
    .expect("store snap");

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        base_asset,
        I18nPluralRuleRuntimePolicy::default(),
    )
    .expect("bridge");

    let stages = [
        I18nPluralRuleHotSwapFault::FailDuringValidation,
        I18nPluralRuleHotSwapFault::FailDuringStaging,
        I18nPluralRuleHotSwapFault::FailDuringAtomicSwap,
        I18nPluralRuleHotSwapFault::FailDuringStorePersist(
            I18nPluralRuleDeltaPatchFaultInjection::FailAfterTempSync,
        ),
    ];

    for fault in stages {
        let err = bridge
            .persist_and_apply_store_snapshot_with_fault(&store, &store_snap, fault)
            .expect_err("fault must abort");
        assert!(matches!(
            err,
            I18nPluralRuleRuntimeBridgeError::FaultInjected { .. }
        ));
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert!(bridge.active_locale_rule_set("fr-FR").is_none());
        assert!(store.load_active().expect("load active").is_none());
    }

    assert_eq!(bridge.stats().fault_injections_triggered, 4);
    let ok = bridge
        .persist_and_apply_store_snapshot(&store, &store_snap)
        .expect("clean commit");
    assert_eq!(ok.status, I18nPluralRuleTxStatus::Committed);
    assert!(store.load_active().expect("load active").is_some());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn strict_vs_safe_recover_store_load_modes() {
    let dir = temp_store_dir("modes");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir).expect("open store");
    let (base_asset, sb1, sb2) = make_matching_base_and_store_pair("en-US", true);
    let snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-load-1",
        1,
        "tester",
        "initial load",
        None,
        &sb1,
        &sb2,
        BTreeMap::new(),
    )
    .expect("snap");
    store
        .save_snapshot_with_options(&snap, &I18nPluralRuleDeltaApprovalOptions::default())
        .expect("save snap");

    fs::write(store.active_path(), "CORRUPTED{{{RON").expect("corrupt active");

    let strict_err = I18nPluralRuleDeltaPatchRuntimeBridge::from_store(
        &store,
        base_asset.clone(),
        I18nPluralRuleRuntimePolicy::default()
            .with_store_load_mode(I18nPluralRuleStoreLoadMode::Strict),
    )
    .expect_err("strict must fail on corrupt file");
    assert!(matches!(
        strict_err,
        I18nPluralRuleRuntimeBridgeError::Store { .. }
    ));

    let (safe_bridge, safe_outcome) = I18nPluralRuleDeltaPatchRuntimeBridge::from_store(
        &store,
        base_asset,
        I18nPluralRuleRuntimePolicy::default()
            .with_store_load_mode(I18nPluralRuleStoreLoadMode::SafeRecover),
    )
    .expect("safe recover must succeed");
    assert!(matches!(
        safe_outcome.status,
        I18nPluralRuleTxStatus::Committed
            | I18nPluralRuleTxStatus::RecoveredFallback
            | I18nPluralRuleTxStatus::NoopReplay
    ));
    assert!(safe_bridge.stats().store_recoveries + safe_bridge.stats().store_fallbacks >= 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pie_isolation_blocks_store_writes_and_restores_editor_state() {
    let dir = temp_store_dir("pie");
    let store = I18nPluralRuleDeltaPatchStore::open(&dir).expect("open store");
    let (base_asset, sb1, sb2) = make_matching_base_and_store_pair("en-US", true);
    let store_snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-pie-1",
        1,
        "tester",
        "pie test",
        None,
        &sb1,
        &sb2,
        BTreeMap::new(),
    )
    .expect("store snap");

    let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
        base_asset.clone(),
        I18nPluralRuleRuntimePolicy::default(),
    )
    .expect("bridge");
    assert_eq!(
        bridge.participant_name(),
        "i18n_plural_rule_delta_patch_runtime_bridge"
    );

    bridge.enter_pie_session();
    assert!(bridge.is_pie_session_active());
    let err = bridge
        .persist_and_apply_store_snapshot(&store, &store_snap)
        .expect_err("store write must be blocked during PIE");
    assert!(matches!(
        err,
        I18nPluralRuleRuntimeBridgeError::StoreWriteRejectedDuringPie
    ));

    let target = asset_snapshot(2, "en-US", true, true);
    bridge
        .apply_target_snapshot(&target)
        .expect("in-memory PIE mutation");
    assert_eq!(bridge.active_snapshot().revision, 2);

    bridge.reset_pie_state();
    assert_eq!(bridge.active_snapshot().revision, 1);

    bridge.exit_pie_session();
    assert!(!bridge.is_pie_session_active());
    assert_eq!(bridge.active_snapshot().revision, 1);
    assert!(store.load_active().expect("load").is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn canonical_lf_ron_and_json_roundtrip_and_tamper_detection() {
    let base = asset_snapshot(1, "en-US", true, true);
    let bridge =
        I18nPluralRuleDeltaPatchRuntimeBridge::new(base, I18nPluralRuleRuntimePolicy::default())
            .expect("bridge");
    let snap = bridge.capture_snapshot();

    let mut ron = String::new();
    snap.to_canonical_ron_into(&mut ron);
    assert!(!ron.contains('\r'));
    assert!(ron.ends_with('\n'));
    let ron_parsed = I18nPluralRuleRuntimeSnapshot::from_ron_str(&ron).expect("parse ron");
    assert_eq!(ron_parsed, snap);

    let tampered_ron = ron.replacen("active_revision: 1", "active_revision: 99", 1);
    let err = I18nPluralRuleRuntimeSnapshot::from_ron_str(&tampered_ron)
        .expect_err("tampered ron must fail digest");
    assert!(matches!(
        err,
        I18nPluralRuleRuntimeBridgeError::DigestMismatch { .. }
    ));

    let mut json = String::new();
    snap.to_deterministic_json_into(&mut json, true);
    assert!(!json.contains('\r'));
    assert!(json.ends_with('\n'));
    let json_parsed = I18nPluralRuleRuntimeSnapshot::from_json_str(&json).expect("parse json");
    assert_eq!(json_parsed, snap);
}
