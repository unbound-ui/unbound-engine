use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::{
    GlossaryConsistencyRule, GlossaryRuleKind, GlossaryRuleSeverity,
    GlossaryTermDeltaDiagnosticCode, GlossaryTermEntry, GlossaryTermLockPolicy,
    GlossaryTermManifest, plan_i18n_glossary_term_delta,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::{
    I18nGlossaryComplianceReview, I18nGlossaryComplianceVerdict, I18nGlossaryConsistencyRule,
    I18nGlossaryLockPolicy, I18nGlossaryRuleKind, I18nGlossaryRuleSeverity, I18nGlossaryTermEntry,
    I18nGlossaryTermFaultInjection, I18nGlossaryTermSnapshot, I18nGlossaryTermStore,
};
use unbound_engine::{
    I18N_GLOSSARY_TERM_BRIDGE_PARTICIPANT_NAME, I18nGlossaryComplianceGatePolicy,
    I18nGlossaryStoreLoadMode, I18nGlossaryTermDiagnosticCode, I18nGlossaryTermEventKind,
    I18nGlossaryTermHotSwapFault, I18nGlossaryTermRuntimeBridge,
    I18nGlossaryTermRuntimeBridgeError, I18nGlossaryTermRuntimePolicy,
    I18nGlossaryTermRuntimeSnapshot, I18nGlossaryTermTxKind, I18nGlossaryTermTxStatus,
};

static NEXT_TEMP_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let id = NEXT_TEMP_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_engine_i18n_glossary_bridge_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn make_asset_term(
    term_id: &str,
    source_text: &str,
    zh_text: &str,
    ja_text: &str,
    lock_policy: GlossaryTermLockPolicy,
    forbidden_zh: &[&str],
) -> GlossaryTermEntry {
    let mut translations = BTreeMap::new();
    translations.insert(String::from("zh-Hans"), zh_text.to_owned());
    translations.insert(String::from("ja-JP"), ja_text.to_owned());
    let mut forbidden = BTreeMap::new();
    if !forbidden_zh.is_empty() {
        forbidden.insert(
            String::from("zh-Hans"),
            forbidden_zh.iter().map(|s| (*s).to_owned()).collect(),
        );
    }
    GlossaryTermEntry::new(
        term_id,
        "en-US",
        source_text,
        translations,
        lock_policy,
        forbidden,
        BTreeSet::new(),
        [String::from("combat"), String::from("ui")]
            .into_iter()
            .collect(),
        "integration test term",
    )
    .expect("valid asset term")
}

fn make_asset_rule(rule_id: &str, kind: GlossaryRuleKind) -> GlossaryConsistencyRule {
    GlossaryConsistencyRule::new(
        rule_id,
        kind,
        GlossaryRuleSeverity::Blocking,
        true,
        ["zh-Hans", "ja-JP"],
        ["combat"],
        "integration consistency rule",
    )
    .expect("valid asset rule")
}

fn build_manifest(
    glossary_id: &str,
    terms: Vec<GlossaryTermEntry>,
    rules: Vec<GlossaryConsistencyRule>,
) -> GlossaryTermManifest {
    GlossaryTermManifest::builder()
        .with_glossary_id(glossary_id)
        .with_base_locale("en-US")
        .add_terms(terms)
        .add_rules(rules)
        .build()
        .expect("valid manifest")
}

fn make_store_term(
    term_id: &str,
    source_text: &str,
    zh_text: &str,
    lock_policy: I18nGlossaryLockPolicy,
) -> I18nGlossaryTermEntry {
    let mut translations = BTreeMap::new();
    translations.insert(String::from("zh-Hans"), zh_text.to_owned());
    I18nGlossaryTermEntry::new(
        term_id,
        "en-US",
        source_text,
        translations,
        lock_policy,
        BTreeMap::new(),
        BTreeSet::new(),
        [String::from("combat")].into_iter().collect(),
        "store term",
    )
    .expect("valid store term")
}

fn build_store_snapshot(
    seq: u64,
    glossary_id: &str,
    terms_list: Vec<I18nGlossaryTermEntry>,
    verdict: I18nGlossaryComplianceVerdict,
    blocking_count: u32,
) -> I18nGlossaryTermSnapshot {
    let rule = I18nGlossaryConsistencyRule::new(
        "rule_forbid_banned",
        I18nGlossaryRuleKind::ForbidTerms,
        I18nGlossaryRuleSeverity::Blocking,
        true,
        [String::from("zh-Hans")].into_iter().collect(),
        [String::from("combat")].into_iter().collect(),
        "forbid banned translations",
    )
    .expect("valid store rule");

    let findings = if blocking_count > 0 {
        vec![String::from("blocking forbidden term detected")]
    } else {
        vec![]
    };
    let review = I18nGlossaryComplianceReview::new(
        "integration-reviewer",
        seq,
        verdict,
        0,
        u32::from(verdict == I18nGlossaryComplianceVerdict::CompliantWithWarnings),
        0,
        blocking_count,
        findings,
    )
    .expect("valid review");

    I18nGlossaryTermSnapshot::new(seq, glossary_id, "en-US", terms_list, vec![rule], review)
        .expect("valid store snapshot")
}

#[test]
fn store_load_strict_vs_safe_recover_persist_and_rollback_e2e() {
    let root = unique_temp_dir("store_e2e");
    let store = I18nGlossaryTermStore::new(&root);

    let snap1 = build_store_snapshot(
        1,
        "glossary-release-001",
        vec![make_store_term(
            "hp_stat",
            "Health Points",
            "生命值",
            I18nGlossaryLockPolicy::StrictLocked,
        )],
        I18nGlossaryComplianceVerdict::Compliant,
        0,
    );
    store.save_snapshot(&snap1).expect("save snap1");

    let snap2 = build_store_snapshot(
        2,
        "glossary-release-002",
        vec![
            make_store_term(
                "hp_stat",
                "Health Points",
                "生命值",
                I18nGlossaryLockPolicy::StrictLocked,
            ),
            make_store_term(
                "mp_stat",
                "Mana Points",
                "法力值",
                I18nGlossaryLockPolicy::Preferred,
            ),
        ],
        I18nGlossaryComplianceVerdict::CompliantWithWarnings,
        0,
    );
    store.save_snapshot(&snap2).expect("save snap2");

    let active_path = store.active_snapshot_path();
    std::fs::write(&active_path, "CORRUPTED_RON_PAYLOAD{{{").expect("corrupt active");

    let strict_err = I18nGlossaryTermRuntimeBridge::from_store(
        &store,
        I18nGlossaryTermRuntimePolicy::default()
            .with_store_load_mode(I18nGlossaryStoreLoadMode::Strict),
    )
    .expect_err("strict load must fail on corrupted active file");
    assert!(matches!(
        strict_err,
        I18nGlossaryTermRuntimeBridgeError::Store(_)
    ));

    let (mut bridge, load_outcome) = I18nGlossaryTermRuntimeBridge::from_store(
        &store,
        I18nGlossaryTermRuntimePolicy::default()
            .with_store_load_mode(I18nGlossaryStoreLoadMode::SafeRecover),
    )
    .expect("safe recover must restore active snapshot");
    assert_eq!(load_outcome.status, I18nGlossaryTermTxStatus::Committed);
    assert!(load_outcome.recovery_report.is_some());
    assert_eq!(bridge.stats().store_loads, 1);
    assert_eq!(bridge.stats().store_recoveries, 1);
    assert_eq!(
        bridge.resolve_translation("hp_stat", "zh-Hans"),
        Some("生命值")
    );
    assert_eq!(
        bridge.resolve_translation("mp_stat", "zh-Hans"),
        Some("法力值")
    );
    assert_eq!(
        bridge.active_store_snapshot().map(|s| s.snapshot_seq),
        Some(2)
    );

    let snap3 = build_store_snapshot(
        3,
        "glossary-release-003",
        vec![
            make_store_term(
                "hp_stat",
                "Health Points",
                "生命值",
                I18nGlossaryLockPolicy::StrictLocked,
            ),
            make_store_term(
                "mp_stat",
                "Mana Points",
                "法力值",
                I18nGlossaryLockPolicy::Preferred,
            ),
            make_store_term(
                "stamina_stat",
                "Stamina",
                "耐力",
                I18nGlossaryLockPolicy::Preferred,
            ),
        ],
        I18nGlossaryComplianceVerdict::Compliant,
        0,
    );
    let digest_before_fault = bridge.active_manifest().manifest_digest_hex();
    let fault_err = bridge
        .persist_and_apply_store_snapshot(
            &store,
            snap3.clone(),
            I18nGlossaryTermHotSwapFault::FailDuringStorePersist(
                I18nGlossaryTermFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("injected store fault must fail and roll back");
    assert!(matches!(
        fault_err,
        I18nGlossaryTermRuntimeBridgeError::Store(_)
    ));
    assert_eq!(
        bridge.active_manifest().manifest_digest_hex(),
        digest_before_fault
    );
    assert!(!bridge.is_term_active("stamina_stat"));
    assert_eq!(bridge.stats().fault_rollbacks, 1);

    let ok3 = bridge
        .persist_and_apply_store_snapshot(&store, snap3, I18nGlossaryTermHotSwapFault::None)
        .expect("clean persist and apply");
    assert_eq!(ok3.status, I18nGlossaryTermTxStatus::Committed);
    assert!(bridge.is_term_active("stamina_stat"));
    assert_eq!(
        bridge
            .active_store_snapshot()
            .map(|s| s.glossary_id.as_str()),
        Some("glossary-release-003")
    );

    let rb_seq = bridge
        .rollback_to_store_sequence(&store, 2, I18nGlossaryTermHotSwapFault::None)
        .expect("rollback to store sequence 2");
    assert_eq!(rb_seq.kind, I18nGlossaryTermTxKind::RollbackToStoreSequence);
    assert_eq!(rb_seq.status, I18nGlossaryTermTxStatus::Committed);
    assert!(!bridge.is_term_active("stamina_stat"));
    assert!(bridge.is_term_active("mp_stat"));

    let rb_id = bridge
        .rollback_to_store_glossary_id(
            &store,
            "glossary-release-001",
            I18nGlossaryTermHotSwapFault::None,
        )
        .expect("rollback to glossary-release-001");
    assert_eq!(
        rb_id.kind,
        I18nGlossaryTermTxKind::RollbackToStoreGlossaryId
    );
    assert_eq!(rb_id.status, I18nGlossaryTermTxStatus::Committed);
    assert!(!bridge.is_term_active("mp_stat"));
    assert!(bridge.is_term_active("hp_stat"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hot_swap_intercepts_forbidden_terms_locked_mutations_bad_bcp47_tamper_and_blocked_compliance() {
    let base = build_manifest(
        "main-glossary",
        vec![
            make_asset_term(
                "brand_name",
                "Unbound Engine",
                "Unbound Engine",
                "Unbound Engine",
                GlossaryTermLockPolicy::DoNotTranslate,
                &[],
            ),
            make_asset_term(
                "hp_stat",
                "Health Points",
                "生命值",
                "体力",
                GlossaryTermLockPolicy::StrictLocked,
                &["血条"],
            ),
            make_asset_term(
                "shield_stat",
                "Shield",
                "护盾",
                "シールド",
                GlossaryTermLockPolicy::Preferred,
                &["铁皮"],
            ),
        ],
        vec![make_asset_rule(
            "rule_forbid",
            GlossaryRuleKind::ForbidTerms,
        )],
    );

    let mut bridge =
        I18nGlossaryTermRuntimeBridge::new(base.clone(), I18nGlossaryTermRuntimePolicy::default())
            .expect("bootstrap");

    let remove_locked_target = build_manifest(
        "main-glossary",
        vec![
            make_asset_term(
                "brand_name",
                "Unbound Engine",
                "Unbound Engine",
                "Unbound Engine",
                GlossaryTermLockPolicy::DoNotTranslate,
                &[],
            ),
            make_asset_term(
                "shield_stat",
                "Shield",
                "护盾",
                "シールド",
                GlossaryTermLockPolicy::Preferred,
                &["铁皮"],
            ),
        ],
        vec![make_asset_rule(
            "rule_forbid",
            GlossaryRuleKind::ForbidTerms,
        )],
    );
    let err = bridge
        .apply_target_manifest(&remove_locked_target, 1)
        .expect_err("unapproved locked term removal must be intercepted");
    assert!(matches!(
        err,
        I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
            code: GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved,
            ..
        }
    ));
    assert_eq!(bridge.active_manifest(), &base);

    let valid_target = build_manifest(
        "main-glossary",
        vec![
            make_asset_term(
                "brand_name",
                "Unbound Engine",
                "Unbound Engine",
                "Unbound Engine",
                GlossaryTermLockPolicy::DoNotTranslate,
                &[],
            ),
            make_asset_term(
                "hp_stat",
                "Health Points",
                "生命值",
                "体力",
                GlossaryTermLockPolicy::StrictLocked,
                &["血条"],
            ),
            make_asset_term(
                "shield_stat",
                "Shield",
                "护盾值",
                "シールド",
                GlossaryTermLockPolicy::Preferred,
                &["铁皮"],
            ),
        ],
        vec![make_asset_rule(
            "rule_forbid",
            GlossaryRuleKind::ForbidTerms,
        )],
    );

    let mut forbidden_patch =
        plan_i18n_glossary_term_delta(&base, &valid_target, 2).expect("plan valid patch");
    if let Some(after) = forbidden_patch.term_deltas[0].target_entry.as_mut() {
        after
            .target_translations
            .insert(String::from("zh-Hans"), String::from("超级铁皮"));
    }
    let mut scratch = Vec::new();
    forbidden_patch.patch_digest_blake3 = forbidden_patch.compute_digest_blake3_into(&mut scratch);
    let err = bridge
        .apply_glossary_patch(&forbidden_patch)
        .expect_err("forbidden term hit in patch must be rejected");
    assert!(matches!(
        err,
        I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
            code: GlossaryTermDeltaDiagnosticCode::ForbiddenTermViolation,
            ..
        }
    ));
    assert_eq!(bridge.active_manifest(), &base);

    let mut bad_locale_patch =
        plan_i18n_glossary_term_delta(&base, &valid_target, 3).expect("plan valid patch");
    if let Some(after) = bad_locale_patch.term_deltas[0].target_entry.as_mut() {
        after
            .target_translations
            .insert(String::from("zh_CN_bad"), String::from("护盾值"));
    }
    bad_locale_patch.patch_digest_blake3 =
        bad_locale_patch.compute_digest_blake3_into(&mut scratch);
    let err = bridge
        .apply_glossary_patch(&bad_locale_patch)
        .expect_err("non-canonical BCP-47 locale tag must be rejected");
    assert!(matches!(
        err,
        I18nGlossaryTermRuntimeBridgeError::HotSwapPreflightRejected {
            code: GlossaryTermDeltaDiagnosticCode::InvalidLocale,
            ..
        }
    ));
    assert_eq!(bridge.active_manifest(), &base);

    let mut tampered_patch =
        plan_i18n_glossary_term_delta(&base, &valid_target, 4).expect("plan valid patch");
    tampered_patch.logical_patch_version = 999;
    let err = bridge
        .apply_glossary_patch(&tampered_patch)
        .expect_err("tampered patch digest must be rejected");
    assert!(matches!(
        err,
        I18nGlossaryTermRuntimeBridgeError::TamperedSnapshot { .. }
    ));
    assert_eq!(bridge.active_manifest(), &base);

    let blocked_store_snap = build_store_snapshot(
        1,
        "main-glossary",
        vec![make_store_term(
            "hp_stat",
            "Health Points",
            "生命值",
            I18nGlossaryLockPolicy::StrictLocked,
        )],
        I18nGlossaryComplianceVerdict::Rejected,
        1,
    );
    let err = bridge
        .apply_store_snapshot(blocked_store_snap, I18nGlossaryTermHotSwapFault::None)
        .expect_err("rejected compliance verdict must be blocked");
    assert!(matches!(
        err,
        I18nGlossaryTermRuntimeBridgeError::ComplianceVerdictRejected { .. }
    ));
    assert_eq!(bridge.active_manifest(), &base);

    let diag_codes: BTreeSet<I18nGlossaryTermDiagnosticCode> =
        bridge.diagnostics().iter().map(|d| d.code).collect();
    assert!(diag_codes.contains(&I18nGlossaryTermDiagnosticCode::LockedTermMutationUnapproved));
    assert!(diag_codes.contains(&I18nGlossaryTermDiagnosticCode::ForbiddenTermViolation));
    assert!(diag_codes.contains(&I18nGlossaryTermDiagnosticCode::InvalidLocale));
    assert!(diag_codes.contains(&I18nGlossaryTermDiagnosticCode::TamperDetected));
    assert!(diag_codes.contains(&I18nGlossaryTermDiagnosticCode::ComplianceVerdictRejected));

    let ok = bridge
        .apply_target_manifest(&valid_target, 5)
        .expect("valid target commits cleanly after rejections");
    assert_eq!(ok.status, I18nGlossaryTermTxStatus::Committed);
    assert_eq!(
        bridge.resolve_translation("shield_stat", "zh-Hans"),
        Some("护盾值")
    );
}

#[test]
fn pie_isolation_blocks_store_writes_and_restores_across_multiple_rounds() {
    let root = unique_temp_dir("pie_isolation");
    let store = I18nGlossaryTermStore::new(&root);

    let base = build_manifest(
        "pie-glossary",
        vec![make_asset_term(
            "mana_stat",
            "Mana",
            "法力值",
            "マナ",
            GlossaryTermLockPolicy::Preferred,
            &[],
        )],
        vec![],
    );
    let mut bridge = I18nGlossaryTermRuntimeBridge::new(
        base.clone(),
        I18nGlossaryTermRuntimePolicy::default()
            .with_compliance_gate_policy(I18nGlossaryComplianceGatePolicy::AllowWarnings),
    )
    .expect("bootstrap");

    assert_eq!(
        bridge.participant_name(),
        I18N_GLOSSARY_TERM_BRIDGE_PARTICIPANT_NAME
    );

    let baseline_hash = bridge.state_hash();
    let baseline_snapshot = bridge.capture_snapshot();

    bridge.enter_pie_session().expect("enter PIE");
    assert!(bridge.is_pie_session_active());
    assert!(matches!(
        bridge.enter_pie_session(),
        Err(I18nGlossaryTermRuntimeBridgeError::PieSessionAlreadyActive)
    ));

    let pie_target = build_manifest(
        "pie-glossary",
        vec![
            make_asset_term(
                "mana_stat",
                "Mana",
                "灵能值",
                "マナ",
                GlossaryTermLockPolicy::Preferred,
                &[],
            ),
            make_asset_term(
                "pie_temp_term",
                "PIE Temp",
                "临时术语",
                "一時用語",
                GlossaryTermLockPolicy::Preferred,
                &[],
            ),
        ],
        vec![],
    );
    bridge
        .apply_target_manifest(&pie_target, 1)
        .expect("in-memory PIE hot-swap allowed");
    assert!(bridge.is_term_active("pie_temp_term"));

    let store_snap = build_store_snapshot(
        1,
        "pie-glossary",
        vec![make_store_term(
            "pie_leaked_term",
            "Leaked",
            "泄漏词条",
            I18nGlossaryLockPolicy::Preferred,
        )],
        I18nGlossaryComplianceVerdict::Compliant,
        0,
    );
    let blocked = bridge
        .persist_and_apply_store_snapshot(&store, store_snap, I18nGlossaryTermHotSwapFault::None)
        .expect_err("store writes must be blocked during PIE");
    assert!(matches!(
        blocked,
        I18nGlossaryTermRuntimeBridgeError::StoreWriteBlockedInPie { .. }
    ));
    assert!(store.load_active().expect("load active").is_none());

    bridge.exit_pie_session().expect("exit PIE");
    assert!(!bridge.is_pie_session_active());
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert_eq!(bridge.capture_snapshot(), baseline_snapshot);

    bridge.capture_pie_snapshot();
    bridge
        .apply_target_manifest(&pie_target, 2)
        .expect("mutate in PIE round 2");
    assert!(bridge.is_term_active("pie_temp_term"));

    bridge.reset_pie_state();
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert!(!bridge.is_term_active("pie_temp_term"));

    bridge
        .apply_target_manifest(&pie_target, 3)
        .expect("mutate again after reset");
    bridge.restore_pie_snapshot();
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert_eq!(bridge.capture_snapshot(), baseline_snapshot);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn deterministic_snapshot_export_is_insertion_order_invariant_and_supports_buffer_reuse() {
    let term_alpha = make_asset_term(
        "alpha_term",
        "Alpha",
        "阿尔法",
        "アルファ",
        GlossaryTermLockPolicy::StrictLocked,
        &["甲"],
    );
    let term_beta = make_asset_term(
        "beta_term",
        "Beta",
        "贝塔",
        "ベータ",
        GlossaryTermLockPolicy::Preferred,
        &[],
    );
    let term_gamma = make_asset_term(
        "gamma_term",
        "Gamma",
        "伽马",
        "ガンマ",
        GlossaryTermLockPolicy::Preferred,
        &[],
    );
    let rule_a = make_asset_rule("rule_alpha", GlossaryRuleKind::ForbidTerms);
    let rule_b = make_asset_rule("rule_beta", GlossaryRuleKind::ExactMatch);

    let base_a = build_manifest(
        "det-glossary",
        vec![term_alpha.clone(), term_beta.clone()],
        vec![rule_a.clone(), rule_b.clone()],
    );
    let base_b = build_manifest(
        "det-glossary",
        vec![term_beta.clone(), term_alpha.clone()],
        vec![rule_b.clone(), rule_a.clone()],
    );

    let target_a = build_manifest(
        "det-glossary",
        vec![term_alpha.clone(), term_beta.clone(), term_gamma.clone()],
        vec![rule_a.clone(), rule_b.clone()],
    );
    let target_b = build_manifest(
        "det-glossary",
        vec![term_gamma, term_alpha, term_beta],
        vec![rule_b, rule_a],
    );

    let mut bridge_a =
        I18nGlossaryTermRuntimeBridge::new(base_a, I18nGlossaryTermRuntimePolicy::default())
            .expect("bridge a");
    let mut bridge_b =
        I18nGlossaryTermRuntimeBridge::new(base_b, I18nGlossaryTermRuntimePolicy::default())
            .expect("bridge b");

    bridge_a
        .apply_target_manifest(&target_a, 1)
        .expect("hot-swap a");
    bridge_b
        .apply_target_manifest(&target_b, 1)
        .expect("hot-swap b");

    let snap_a = bridge_a.capture_snapshot();
    let snap_b = bridge_b.capture_snapshot();
    assert_eq!(snap_a.state_digest_blake3, snap_b.state_digest_blake3);
    assert_eq!(snap_a.snapshot_digest_blake3, snap_b.snapshot_digest_blake3);
    assert_eq!(snap_a.to_canonical_ron(), snap_b.to_canonical_ron());
    assert_eq!(
        snap_a.to_deterministic_json(true),
        snap_b.to_deterministic_json(true)
    );
    assert_eq!(
        snap_a.to_deterministic_json(false),
        snap_b.to_deterministic_json(false)
    );

    let mut ron_reused = String::from("dirty_prefix_to_clear");
    snap_a.to_canonical_ron_into(&mut ron_reused);
    assert!(!ron_reused.contains('\r'));
    assert!(ron_reused.ends_with('\n'));
    let rt_ron = I18nGlossaryTermRuntimeSnapshot::from_ron_str(&ron_reused).expect("ron roundtrip");
    assert_eq!(rt_ron, snap_a);

    let mut json_reused = String::from("dirty_json_prefix");
    snap_a.to_deterministic_json_into(&mut json_reused, false);
    let rt_json =
        I18nGlossaryTermRuntimeSnapshot::from_json_str(&json_reused).expect("json roundtrip");
    assert_eq!(rt_json, snap_a);
    assert!(
        snap_a
            .events
            .iter()
            .any(|e| e.kind == I18nGlossaryTermEventKind::HotSwapCommitted)
    );
}
