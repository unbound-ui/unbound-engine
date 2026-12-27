use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    GlossaryConsistencyRule, GlossaryRuleKind, GlossaryRuleSeverity,
    GlossaryTermDeltaDiagnosticCode, GlossaryTermDeltaError, GlossaryTermDeltaOpKind,
    GlossaryTermDeltaPatch, GlossaryTermDeltaPreflightOptions, GlossaryTermDeltaRollbackPlan,
    GlossaryTermEntry, GlossaryTermLockPolicy, GlossaryTermManifest,
    I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION, apply_i18n_glossary_term_delta,
    apply_i18n_glossary_term_delta_cloned_with_options, apply_i18n_glossary_term_delta_rollback,
    apply_i18n_glossary_term_delta_with_options, diagnose_i18n_glossary_term_delta,
    diagnose_i18n_glossary_term_delta_with_options, plan_i18n_glossary_term_delta,
    verify_i18n_glossary_term_delta, verify_i18n_glossary_term_delta_with_options,
};

#[allow(clippy::too_many_arguments)]
fn make_term(
    term_id: &str,
    source_locale: &str,
    source_text: &str,
    translations: &[(&str, &str)],
    lock_policy: GlossaryTermLockPolicy,
    forbidden: &[(&str, &[&str])],
    ambiguous: &[&str],
    domains: &[&str],
    notes: &str,
) -> GlossaryTermEntry {
    let mut tr_map = BTreeMap::new();
    for &(loc, text) in translations {
        tr_map.insert(loc.to_owned(), text.to_owned());
    }
    let mut forb_map = BTreeMap::new();
    for &(loc, phrases) in forbidden {
        forb_map.insert(
            loc.to_owned(),
            phrases.iter().map(|p| (*p).to_owned()).collect(),
        );
    }
    GlossaryTermEntry::new(
        term_id,
        source_locale,
        source_text,
        tr_map,
        lock_policy,
        forb_map,
        ambiguous.iter().map(|a| (*a).to_owned()).collect(),
        domains.iter().map(|d| (*d).to_owned()).collect(),
        notes,
    )
    .expect("valid glossary term entry")
}

fn make_rule(
    rule_id: &str,
    kind: GlossaryRuleKind,
    severity: GlossaryRuleSeverity,
    enabled: bool,
    locales: &[&str],
    domains: &[&str],
    desc: &str,
) -> GlossaryConsistencyRule {
    GlossaryConsistencyRule::new(
        rule_id,
        kind,
        severity,
        enabled,
        locales.iter().copied(),
        domains.iter().copied(),
        desc,
    )
    .expect("valid consistency rule")
}

fn build_base_manifest() -> GlossaryTermManifest {
    GlossaryTermManifest::builder()
        .with_glossary_id("game-core-v1")
        .with_base_locale("en-US")
        .add_term(make_term(
            "brand.unbound",
            "en-US",
            "UnboundEngine",
            &[("zh-Hans-CN", "UnboundEngine"), ("ja-JP", "UnboundEngine")],
            GlossaryTermLockPolicy::DoNotTranslate,
            &[("zh-Hans-CN", &["无界引擎"])],
            &[],
            &["brand"],
            "Official engine brand name",
        ))
        .add_term(make_term(
            "combat.crit",
            "en-US",
            "Critical Strike",
            &[("zh-Hans-CN", "致命一击"), ("ja-JP", "クリティカル")],
            GlossaryTermLockPolicy::StrictLocked,
            &[("zh-Hans-CN", &["暴击伤害"])],
            &["Crit"],
            &["combat"],
            "Locked combat term",
        ))
        .add_term(make_term(
            "ui.settings",
            "en-US",
            "Settings",
            &[("zh-Hans-CN", "设置"), ("ja-JP", "設定")],
            GlossaryTermLockPolicy::Preferred,
            &[],
            &["Options"],
            &["ui"],
            "Primary menu label",
        ))
        .add_term(make_term(
            "lore.legacy_relic",
            "en-US",
            "Legacy Relic",
            &[("zh-Hans-CN", "旧日遗物")],
            GlossaryTermLockPolicy::ContextualReview,
            &[],
            &["Artifact"],
            &["lore"],
            "Scheduled for removal",
        ))
        .add_rule(make_rule(
            "rule.forbid_terms",
            GlossaryRuleKind::ForbidTerms,
            GlossaryRuleSeverity::Blocking,
            true,
            &["zh-Hans-CN", "ja-JP"],
            &["combat", "brand"],
            "Reject forbidden terminology in combat and brand domains",
        ))
        .add_rule(make_rule(
            "rule.dnt_brand",
            GlossaryRuleKind::DoNotTranslateMatch,
            GlossaryRuleSeverity::Error,
            true,
            &[],
            &["brand"],
            "Brand names must remain untranslated",
        ))
        .add_rule(make_rule(
            "rule.legacy_notice",
            GlossaryRuleKind::DisambiguateAmbiguous,
            GlossaryRuleSeverity::Warning,
            true,
            &["zh-Hans-CN"],
            &["lore"],
            "Review ambiguous lore terms",
        ))
        .build()
        .expect("build base manifest")
}

fn build_target_manifest() -> GlossaryTermManifest {
    GlossaryTermManifest::builder()
        .with_glossary_id("game-core-v2")
        .with_base_locale("en-US")
        .add_term(make_term(
            "brand.unbound",
            "en-US",
            "UnboundEngine",
            &[("zh-Hans-CN", "UnboundEngine"), ("ja-JP", "UnboundEngine")],
            GlossaryTermLockPolicy::DoNotTranslate,
            &[("zh-Hans-CN", &["无界引擎"])],
            &[],
            &["brand"],
            "Official engine brand name",
        ))
        .add_term(make_term(
            "combat.crit",
            "en-US",
            "Critical Strike",
            &[
                ("zh-Hans-CN", "暴击"),
                ("ja-JP", "クリティカルヒット"),
                ("ko-KR", "치명타"),
            ],
            GlossaryTermLockPolicy::StrictLocked,
            &[("zh-Hans-CN", &["暴击伤害"])],
            &["Crit"],
            &["combat"],
            "Updated locked combat term after LQA signoff",
        ))
        .add_term(make_term(
            "ui.settings",
            "en-US",
            "Settings",
            &[
                ("zh-Hans-CN", "系统设置"),
                ("ja-JP", "設定"),
                ("ko-KR", "설정"),
            ],
            GlossaryTermLockPolicy::Preferred,
            &[],
            &["Options"],
            &["ui"],
            "Refined menu label",
        ))
        .add_term(make_term(
            "combat.stamina",
            "en-US",
            "Stamina",
            &[("zh-Hans-CN", "耐力"), ("ja-JP", "スタミナ")],
            GlossaryTermLockPolicy::StrictLocked,
            &[("zh-Hans-CN", &["体力值"])],
            &["Energy"],
            &["combat"],
            "Added combat stamina term",
        ))
        .add_rule(make_rule(
            "rule.forbid_terms",
            GlossaryRuleKind::ForbidTerms,
            GlossaryRuleSeverity::Blocking,
            true,
            &["zh-Hans-CN", "ja-JP", "ko-KR"],
            &["combat", "brand"],
            "Reject forbidden terminology across CJK locales",
        ))
        .add_rule(make_rule(
            "rule.dnt_brand",
            GlossaryRuleKind::DoNotTranslateMatch,
            GlossaryRuleSeverity::Error,
            true,
            &[],
            &["brand"],
            "Brand names must remain untranslated",
        ))
        .add_rule(make_rule(
            "rule.preserve_placeholders",
            GlossaryRuleKind::PreservePlaceholders,
            GlossaryRuleSeverity::Blocking,
            true,
            &[],
            &[],
            "Preserve all named format placeholders",
        ))
        .build()
        .expect("build target manifest")
}

#[test]
fn e5_end_to_end_plan_preflight_apply_and_rollback_lifecycle() {
    let base = build_base_manifest();
    let target = build_target_manifest();

    // 1. 规划无变更空补丁
    let noop = plan_i18n_glossary_term_delta(&base, &base, 1).expect("noop plan");
    assert!(noop.is_no_op());
    assert!(noop.verify_self_digest());
    let noop_ver = verify_i18n_glossary_term_delta(&base, &noop).expect("noop verify");
    assert!(noop_ver.verify_self_digest());
    assert_eq!(noop_ver.term_ops_verified, 0);
    assert_eq!(noop_ver.rule_ops_verified, 0);

    // 2. 规划完整增量补丁
    let patch = plan_i18n_glossary_term_delta(&base, &target, 2).expect("plan patch");
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.logical_patch_version, 2);
    assert_eq!(patch.stats.terms_added, 1);
    assert_eq!(patch.stats.terms_modified, 2);
    assert_eq!(patch.stats.terms_removed, 1);
    assert_eq!(patch.stats.terms_unchanged, 1);
    assert_eq!(patch.stats.locked_terms_modified, 1);
    assert_eq!(patch.stats.locked_terms_removed, 0);
    assert_eq!(patch.stats.rules_added, 1);
    assert_eq!(patch.stats.rules_modified, 1);
    assert_eq!(patch.stats.rules_removed, 1);
    assert_eq!(patch.stats.rules_unchanged, 1);
    assert!(patch.stats.glossary_id_changed);
    assert!(!patch.stats.base_locale_changed);
    assert_eq!(patch.stats.base_total_translations, 7);
    assert_eq!(patch.stats.target_total_translations, 10);
    assert_eq!(patch.stats.net_translation_delta, 3);

    // 3. 默认严格门禁拦截未审批的锁定术语修改（零副作用）
    let diag_unapproved = diagnose_i18n_glossary_term_delta(&base, &patch);
    assert!(diag_unapproved.has_errors());
    assert!(diag_unapproved.verify_self_digest());
    assert!(diag_unapproved.diagnostics.iter().any(|d| {
        d.code == GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved
            && d.subject == "combat.crit"
    }));
    let mut working = base.clone();
    assert!(matches!(
        apply_i18n_glossary_term_delta(&mut working, &patch),
        Err(GlossaryTermDeltaError::LockedTermMutationUnapproved {
            term_id,
            lock_policy: GlossaryTermLockPolicy::StrictLocked,
            op: GlossaryTermDeltaOpKind::Modify,
            ..
        }) if term_id == "combat.crit"
    ));
    assert_eq!(working, base);

    // 4. 传入锁定术语审批白名单后：诊断清零、预检通过、原子应用并生成可执行回滚计划
    let approved_opts =
        GlossaryTermDeltaPreflightOptions::with_approved_locked_terms(["combat.crit"]);
    let diag_ok = diagnose_i18n_glossary_term_delta_with_options(&base, &patch, &approved_opts);
    assert!(!diag_ok.has_errors());
    assert!(diag_ok.diagnostics.is_empty());
    assert!(diag_ok.verify_self_digest());

    let preflight = verify_i18n_glossary_term_delta_with_options(&base, &patch, &approved_opts)
        .expect("verify");
    assert!(preflight.verify_self_digest());
    assert_eq!(preflight.approved_locked_mutations, 1);
    assert_eq!(
        preflight.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    let (cloned_target, cloned_outcome) =
        apply_i18n_glossary_term_delta_cloned_with_options(&base, &patch, &approved_opts)
            .expect("apply cloned");
    assert_eq!(cloned_target, target);
    assert_eq!(cloned_outcome.verification, preflight);

    let outcome = apply_i18n_glossary_term_delta_with_options(&mut working, &patch, &approved_opts)
        .expect("apply in place");
    assert_eq!(working, target);
    assert_eq!(outcome, cloned_outcome);
    assert!(outcome.rollback.verify_self_digest());
    assert!(outcome.rollback.validate_integrity().is_ok());

    // 5. 执行逆向回滚：精确还原至应用前基线
    let rb_report =
        apply_i18n_glossary_term_delta_rollback(&mut working, &outcome.rollback).expect("rollback");
    assert_eq!(working, base);
    assert!(rb_report.verify_self_digest());
    assert_eq!(
        rb_report.simulated_target_digest_blake3,
        base.manifest_digest_blake3
    );
}

#[test]
fn e5_cross_input_order_determinism_is_byte_identical() {
    let base_a = build_base_manifest();
    let target_a = build_target_manifest();

    // 以完全乱序且非规范大小写/下划线语言标签重建等价基线清单
    let base_b = GlossaryTermManifest::builder()
        .with_glossary_id("game-core-v1")
        .with_base_locale("EN_us")
        .add_term(make_term(
            "lore.legacy_relic",
            "en_US",
            "Legacy Relic",
            &[("zh_hans_cn", "旧日遗物")],
            GlossaryTermLockPolicy::ContextualReview,
            &[],
            &["Artifact"],
            &["lore"],
            "Scheduled for removal",
        ))
        .add_term(make_term(
            "ui.settings",
            "en-us",
            "Settings",
            &[("JA-jp", "設定"), ("ZH-HANS-CN", "设置")],
            GlossaryTermLockPolicy::Preferred,
            &[],
            &["Options"],
            &["ui"],
            "Primary menu label",
        ))
        .add_term(make_term(
            "combat.crit",
            "EN-US",
            "Critical Strike",
            &[("ja_JP", "クリティカル"), ("zh-hans-cn", "致命一击")],
            GlossaryTermLockPolicy::StrictLocked,
            &[("ZH-hans-cn", &["暴击伤害"])],
            &["Crit"],
            &["combat"],
            "Locked combat term",
        ))
        .add_term(make_term(
            "brand.unbound",
            "en-US",
            "UnboundEngine",
            &[("ja-jp", "UnboundEngine"), ("zh_Hans_CN", "UnboundEngine")],
            GlossaryTermLockPolicy::DoNotTranslate,
            &[("zh-Hans-CN", &["无界引擎"])],
            &[],
            &["brand"],
            "Official engine brand name",
        ))
        .add_rule(make_rule(
            "rule.legacy_notice",
            GlossaryRuleKind::DisambiguateAmbiguous,
            GlossaryRuleSeverity::Warning,
            true,
            &["zh_hans_cn"],
            &["lore"],
            "Review ambiguous lore terms",
        ))
        .add_rule(make_rule(
            "rule.dnt_brand",
            GlossaryRuleKind::DoNotTranslateMatch,
            GlossaryRuleSeverity::Error,
            true,
            &[],
            &["brand"],
            "Brand names must remain untranslated",
        ))
        .add_rule(make_rule(
            "rule.forbid_terms",
            GlossaryRuleKind::ForbidTerms,
            GlossaryRuleSeverity::Blocking,
            true,
            &["JA_jp", "zh-HANS-cn"],
            &["brand", "combat"],
            "Reject forbidden terminology in combat and brand domains",
        ))
        .build()
        .expect("build base_b");

    assert_eq!(base_a, base_b);
    assert_eq!(base_a.manifest_digest_blake3, base_b.manifest_digest_blake3);
    assert_eq!(
        base_a.to_canonical_ron().expect("ron a"),
        base_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        base_a.to_deterministic_json(true),
        base_b.to_deterministic_json(true)
    );

    let patch_a = plan_i18n_glossary_term_delta(&base_a, &target_a, 7).expect("patch a");
    let patch_b = plan_i18n_glossary_term_delta(&base_b, &target_a, 7).expect("patch b");
    assert_eq!(patch_a, patch_b);
    assert_eq!(patch_a.patch_digest_blake3, patch_b.patch_digest_blake3);
    assert_eq!(
        patch_a.to_canonical_ron().expect("patch ron a"),
        patch_b.to_canonical_ron().expect("patch ron b")
    );
    assert_eq!(
        patch_a.to_deterministic_json(true),
        patch_b.to_deterministic_json(true)
    );
    assert_eq!(
        patch_a.to_deterministic_json(false),
        patch_b.to_deterministic_json(false)
    );
}

#[test]
fn e5_strict_lf_ron_json_roundtrip_crlf_and_buffer_reuse() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_i18n_glossary_term_delta(&base, &target, 3).expect("patch");
    let opts = GlossaryTermDeltaPreflightOptions::with_approved_locked_terms(["combat.crit"]);
    let (_, outcome) =
        apply_i18n_glossary_term_delta_cloned_with_options(&base, &patch, &opts).expect("apply");
    let diag = diagnose_i18n_glossary_term_delta(&base, &patch);

    // 规范 LF 检查 + CRLF 往返一致性：Manifest
    let manifest_ron = base.to_canonical_ron().expect("manifest ron");
    assert!(manifest_ron.ends_with('\n') && !manifest_ron.contains('\r'));
    let manifest_ron_crlf = manifest_ron.replace('\n', "\r\n");
    let parsed_manifest_ron =
        GlossaryTermManifest::from_ron_str(&manifest_ron_crlf).expect("parse manifest ron crlf");
    assert_eq!(parsed_manifest_ron, base);
    assert_eq!(
        parsed_manifest_ron.to_canonical_ron().expect("re-ron"),
        manifest_ron
    );

    let manifest_json = base.to_deterministic_json(true);
    assert!(manifest_json.ends_with('\n') && !manifest_json.contains('\r'));
    let manifest_json_crlf = manifest_json.replace('\n', "\r\n");
    let parsed_manifest_json =
        GlossaryTermManifest::from_json_str(&manifest_json_crlf).expect("parse manifest json crlf");
    assert_eq!(parsed_manifest_json, base);
    assert_eq!(
        parsed_manifest_json.to_deterministic_json(true),
        manifest_json
    );

    // Patch RON & JSON CRLF 往返
    let patch_ron = patch.to_canonical_ron().expect("patch ron");
    assert!(patch_ron.ends_with('\n') && !patch_ron.contains('\r'));
    let parsed_patch_ron =
        GlossaryTermDeltaPatch::from_ron_str(&patch_ron.replace('\n', "\r\n")).expect("patch ron");
    assert_eq!(parsed_patch_ron, patch);

    let patch_json = patch.to_deterministic_json(true);
    assert!(patch_json.ends_with('\n') && !patch_json.contains('\r'));
    let parsed_patch_json =
        GlossaryTermDeltaPatch::from_json_str(&patch_json.replace('\n', "\r\n"))
            .expect("patch json");
    assert_eq!(parsed_patch_json, patch);

    // RollbackPlan RON & JSON CRLF 往返
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    assert!(rb_ron.ends_with('\n') && !rb_ron.contains('\r'));
    let parsed_rb_ron =
        GlossaryTermDeltaRollbackPlan::from_ron_str(&rb_ron.replace('\n', "\r\n")).expect("rb ron");
    assert_eq!(parsed_rb_ron, outcome.rollback);

    let rb_json = outcome.rollback.to_deterministic_json(false);
    assert!(rb_json.ends_with('\n') && !rb_json.contains('\r'));
    let parsed_rb_json =
        GlossaryTermDeltaRollbackPlan::from_json_str(&rb_json.replace('\n', "\r\n"))
            .expect("rb json");
    assert_eq!(parsed_rb_json, outcome.rollback);

    // *_into(&mut String) 脏缓冲复用逐字节一致
    let mut reuse_buf = String::from("DIRTY_PREFIX_SHOULD_BE_CLEARED");
    base.to_canonical_ron_into(&mut reuse_buf)
        .expect("manifest ron into");
    assert_eq!(reuse_buf, manifest_ron);
    base.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, manifest_json);

    patch
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("patch ron into");
    assert_eq!(reuse_buf, patch_ron);
    patch.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, patch_json);

    outcome
        .verification
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("ver ron into");
    assert_eq!(
        reuse_buf,
        outcome.verification.to_canonical_ron().expect("ver ron")
    );
    outcome
        .verification
        .to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, outcome.verification.to_deterministic_json(true));

    outcome
        .rollback
        .to_canonical_ron_into(&mut reuse_buf)
        .expect("rb ron into");
    assert_eq!(reuse_buf, rb_ron);
    outcome
        .rollback
        .to_deterministic_json_into(&mut reuse_buf, false);
    assert_eq!(reuse_buf, rb_json);

    diag.to_canonical_ron_into(&mut reuse_buf)
        .expect("diag ron into");
    assert_eq!(reuse_buf, diag.to_canonical_ron().expect("diag ron"));
    diag.to_deterministic_json_into(&mut reuse_buf, true);
    assert_eq!(reuse_buf, diag.to_deterministic_json(true));

    // 严格拒绝未知字段（RON 与 JSON）与 JSON 重复键
    let ron_unknown = patch_ron.replacen("schema_version:", "rogue_field: 1, schema_version:", 1);
    assert!(matches!(
        GlossaryTermDeltaPatch::from_ron_str(&ron_unknown),
        Err(GlossaryTermDeltaError::Deserialize { format: "RON", .. })
    ));
    let json_unknown = patch_json.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 1, \"schema_version\":",
        1,
    );
    assert!(matches!(
        GlossaryTermDeltaPatch::from_json_str(&json_unknown),
        Err(GlossaryTermDeltaError::Deserialize { format: "JSON", .. })
    ));
    let json_dup_key = patch_json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"schema_version\": 1,",
        1,
    );
    assert!(matches!(
        GlossaryTermDeltaPatch::from_json_str(&json_dup_key),
        Err(GlossaryTermDeltaError::Deserialize { format: "JSON", .. })
    ));
}

#[test]
fn e5_fault_injection_rejects_with_zero_side_effects() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_i18n_glossary_term_delta(&base, &target, 4).expect("patch");
    let opts = GlossaryTermDeltaPreflightOptions::with_approved_locked_terms(["combat.crit"]);

    // 1. 逻辑版本号为 0 被拒绝
    assert!(matches!(
        plan_i18n_glossary_term_delta(&base, &target, 0),
        Err(GlossaryTermDeltaError::InvalidPatchVersion { version: 0 })
    ));

    // 2. 自摘要篡改被拒绝，且原清单零副作用
    let mut tampered_patch = patch.clone();
    tampered_patch.patch_digest_blake3[0] ^= 0xff;
    let mut working = base.clone();
    assert!(matches!(
        apply_i18n_glossary_term_delta_with_options(&mut working, &tampered_patch, &opts),
        Err(GlossaryTermDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(working, base);
    let tamper_diag = diagnose_i18n_glossary_term_delta_with_options(&base, &tampered_patch, &opts);
    assert!(tamper_diag.has_errors());
    assert!(
        tamper_diag
            .diagnostics
            .iter()
            .any(|d| d.code == GlossaryTermDeltaDiagnosticCode::SelfDigestMismatch)
    );

    // 3. 基线漂移（当前清单已变化）被拒绝，零副作用
    let drifted_base = GlossaryTermManifest::builder()
        .with_glossary_id("game-core-v1")
        .with_base_locale("en-US")
        .add_terms(base.terms.values().cloned())
        .add_rules(base.rules.values().cloned())
        .add_term(make_term(
            "ui.extra",
            "en-US",
            "Extra",
            &[("zh-Hans-CN", "额外")],
            GlossaryTermLockPolicy::Preferred,
            &[],
            &[],
            &["ui"],
            "drifted",
        ))
        .build()
        .expect("drifted base");
    let mut working_drifted = drifted_base.clone();
    assert!(matches!(
        apply_i18n_glossary_term_delta_with_options(&mut working_drifted, &patch, &opts),
        Err(GlossaryTermDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(working_drifted, drifted_base);

    // 4. 非规范 BCP-47 语言标签直接注入补丁被拒绝
    let mut bad_locale_patch = patch.clone();
    bad_locale_patch.base_locale = String::from("en_us");
    assert!(matches!(
        verify_i18n_glossary_term_delta_with_options(&base, &bad_locale_patch, &opts),
        Err(GlossaryTermDeltaError::InvalidLocale { .. })
    ));

    // 5. 锁定术语（DoNotTranslate）无审批删除被拒绝
    let target_del_brand = GlossaryTermManifest::builder()
        .with_glossary_id("game-core-v1")
        .with_base_locale("en-US")
        .add_terms(
            base.terms
                .values()
                .filter(|t| t.term_id != "brand.unbound")
                .cloned(),
        )
        .add_rules(base.rules.values().cloned())
        .build()
        .expect("target del brand");
    let del_brand_patch =
        plan_i18n_glossary_term_delta(&base, &target_del_brand, 5).expect("del brand patch");
    assert_eq!(del_brand_patch.stats.locked_terms_removed, 1);
    let mut working_brand = base.clone();
    assert!(matches!(
        apply_i18n_glossary_term_delta(&mut working_brand, &del_brand_patch),
        Err(GlossaryTermDeltaError::LockedTermMutationUnapproved {
            term_id,
            lock_policy: GlossaryTermLockPolicy::DoNotTranslate,
            op: GlossaryTermDeltaOpKind::Remove,
            ..
        }) if term_id == "brand.unbound"
    ));
    assert_eq!(working_brand, base);

    // 6. 重复条目与非规范顺序被拒绝
    let mut dup_patch = patch.clone();
    if let Some(first) = dup_patch.term_deltas.first().cloned() {
        dup_patch.term_deltas.insert(0, first);
    }
    assert!(matches!(
        dup_patch.validate_integrity(),
        Err(GlossaryTermDeltaError::DuplicateDeltaKey { .. })
    ));

    let mut unordered_patch = patch.clone();
    unordered_patch.term_deltas.reverse();
    assert!(matches!(
        unordered_patch.validate_integrity(),
        Err(GlossaryTermDeltaError::NonCanonicalOrder { .. })
    ));

    // 7. 译文命中禁用词被拦截（含大小写不敏感）
    let mut bad_tr = BTreeMap::new();
    bad_tr.insert(String::from("en-US"), String::from("ForbiddenWord"));
    let mut bad_forb = BTreeMap::new();
    bad_forb.insert(
        String::from("en-US"),
        BTreeSet::from([String::from("forbiddenword")]),
    );
    assert!(matches!(
        GlossaryTermEntry::new(
            "ui.forbid_test",
            "en-US",
            "ForbiddenWord",
            bad_tr,
            GlossaryTermLockPolicy::Preferred,
            bad_forb,
            BTreeSet::new(),
            BTreeSet::from([String::from("ui")]),
            "should fail",
        ),
        Err(GlossaryTermDeltaError::ForbiddenTermViolation { .. })
    ));

    // 8. 篡改回滚计划摘要与回滚时当前清单漂移均零副作用拒绝
    let mut applied = base.clone();
    let outcome =
        apply_i18n_glossary_term_delta_with_options(&mut applied, &patch, &opts).expect("apply");
    let mut tampered_rb = outcome.rollback.clone();
    tampered_rb.rollback_digest_blake3[0] ^= 0xaa;
    assert!(matches!(
        apply_i18n_glossary_term_delta_rollback(&mut applied, &tampered_rb),
        Err(GlossaryTermDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(applied, target);

    let mut wrong_current = base.clone();
    assert!(matches!(
        apply_i18n_glossary_term_delta_rollback(&mut wrong_current, &outcome.rollback),
        Err(GlossaryTermDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(wrong_current, base);

    // 9. 不支持的 schema 版本被拒绝
    let mut bad_schema = patch;
    bad_schema.schema_version = I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION + 99;
    assert!(matches!(
        bad_schema.validate_integrity(),
        Err(GlossaryTermDeltaError::UnsupportedSchemaVersion { .. })
    ));
}
