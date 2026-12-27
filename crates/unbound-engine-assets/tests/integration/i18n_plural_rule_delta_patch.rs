use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION, I18nPluralRuleConflictKind,
    I18nPluralRuleDeltaDiagnosticCode, I18nPluralRuleDeltaError, I18nPluralRuleDeltaPatch,
    I18nPluralRuleDeltaPreflightOptions, I18nPluralRuleDeltaRollbackPlan, I18nPluralRuleSnapshot,
    LocalePluralRuleSet, PlaceholderFormatContract, PlaceholderSlotSpec, PlaceholderValueType,
    PluralIntRange, PluralModuloCondition, PluralPredicateClause, PluralRuleBranch,
    PluralRuleCategory, apply_i18n_plural_rule_delta, apply_i18n_plural_rule_delta_cloned,
    apply_i18n_plural_rule_delta_rollback, apply_i18n_plural_rule_delta_with_options,
    detect_i18n_plural_rule_patch_conflicts, diagnose_i18n_plural_rule_delta,
    parse_placeholder_tokens, plan_i18n_plural_rule_delta,
    plan_i18n_plural_rule_delta_with_rollback, preflight_i18n_plural_rule_delta,
    validate_plural_locale_tag, verify_i18n_plural_rule_delta_with_options,
};

fn make_en_rule(protected: bool) -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: "en-US".to_owned(),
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
        notes: Some("English cardinal plural rules".to_owned()),
    }
}

fn make_zh_rule() -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: "zh-CN".to_owned(),
        branches: vec![PluralRuleBranch::other_fallback()],
        protected: false,
        notes: Some("Chinese other-only plural rules".to_owned()),
    }
}

fn make_ru_rule() -> LocalePluralRuleSet {
    LocalePluralRuleSet {
        locale: "ru-RU".to_owned(),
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
            PluralRuleBranch::new(
                PluralRuleCategory::Many,
                vec![
                    PluralPredicateClause::all_of(vec![PluralModuloCondition::mod_in(
                        10,
                        vec![PluralIntRange::single(0)],
                    )]),
                    PluralPredicateClause::all_of(vec![PluralModuloCondition::mod_in(
                        10,
                        vec![PluralIntRange::inclusive(5, 9)],
                    )]),
                    PluralPredicateClause::all_of(vec![PluralModuloCondition::mod_in(
                        100,
                        vec![PluralIntRange::inclusive(11, 14)],
                    )]),
                ],
            ),
            PluralRuleBranch::other_fallback(),
        ],
        protected: false,
        notes: Some("Russian cardinal plural rules".to_owned()),
    }
}

fn make_kills_contract(protected: bool) -> PlaceholderFormatContract {
    let mut slots = BTreeMap::new();
    slots.insert(
        "count".to_owned(),
        PlaceholderSlotSpec {
            name: "count".to_owned(),
            value_type: PlaceholderValueType::Uint,
            required: true,
            plural_driver: true,
            format_hint: Some("uint".to_owned()),
        },
    );
    slots.insert(
        "player".to_owned(),
        PlaceholderSlotSpec {
            name: "player".to_owned(),
            value_type: PlaceholderValueType::String,
            required: true,
            plural_driver: false,
            format_hint: None,
        },
    );
    let mut tags = BTreeSet::new();
    tags.insert("hud".to_owned());
    PlaceholderFormatContract {
        message_key: "core.hud.kills".to_owned(),
        slots,
        plural_required: true,
        allow_extra_placeholders: false,
        protected,
        tags,
    }
}

fn make_loot_contract() -> PlaceholderFormatContract {
    let mut slots = BTreeMap::new();
    slots.insert(
        "amount".to_owned(),
        PlaceholderSlotSpec {
            name: "amount".to_owned(),
            value_type: PlaceholderValueType::Int,
            required: true,
            plural_driver: true,
            format_hint: Some("int".to_owned()),
        },
    );
    slots.insert(
        "item_id".to_owned(),
        PlaceholderSlotSpec {
            name: "item_id".to_owned(),
            value_type: PlaceholderValueType::Identifier,
            required: false,
            plural_driver: false,
            format_hint: Some("id".to_owned()),
        },
    );
    PlaceholderFormatContract {
        message_key: "loot.drop.count".to_owned(),
        slots,
        plural_required: true,
        allow_extra_placeholders: false,
        protected: false,
        tags: BTreeSet::new(),
    }
}

fn baseline_snapshot() -> I18nPluralRuleSnapshot {
    I18nPluralRuleSnapshot::builder("survivor-i18n", "en-us")
        .revision(1)
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(make_en_rule(true))
        .with_plural_rule_set(make_zh_rule())
        .with_placeholder_contract(make_kills_contract(true))
        .with_metadata("pipeline", "spec-297")
        .build()
        .expect("build baseline snapshot")
}

#[test]
fn plan_apply_idempotent_replay_and_single_step_rollback() {
    let base = baseline_snapshot();
    assert_eq!(base.schema_version, I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION);
    assert_eq!(base.base_locale, "en-US");
    assert_eq!(
        validate_plural_locale_tag("zh_hans_cn").expect("norm"),
        "zh-Hans-CN"
    );

    let target = I18nPluralRuleSnapshot::builder("survivor-i18n", "en-US")
        .revision(2)
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(make_en_rule(true))
        .with_plural_rule_set(make_zh_rule())
        .with_plural_rule_set(make_ru_rule())
        .with_placeholder_contract(make_kills_contract(true))
        .with_placeholder_contract(make_loot_contract())
        .with_metadata("pipeline", "spec-297")
        .with_metadata("release", "e5")
        .build()
        .expect("build target snapshot");

    let (patch, rollback_plan) =
        plan_i18n_plural_rule_delta_with_rollback(&base, &target).expect("plan with rollback");
    assert_eq!(patch.stats.added_locales, 1);
    assert_eq!(patch.stats.added_contracts, 1);
    assert_eq!(patch.stats.metadata_changes, 1);
    assert_eq!(
        patch.payload_digest_blake3,
        patch.compute_payload_digest_blake3()
    );
    assert_eq!(
        patch.patch_digest_blake3,
        patch.compute_patch_digest_blake3()
    );

    let preflight = preflight_i18n_plural_rule_delta(&base, &patch);
    assert!(preflight.verified);
    assert!(!preflight.is_noop_replay);
    assert_eq!(preflight.error_count, 0);

    let mut live = base.clone();
    let outcome = apply_i18n_plural_rule_delta(&mut live, &patch).expect("apply delta");
    assert!(outcome.applied);
    assert!(!outcome.was_noop_replay);
    assert_eq!(outcome.previous_revision, 1);
    assert_eq!(outcome.new_revision, 2);
    assert_eq!(live, target);
    assert_eq!(outcome.audit_summary.locale_count, 3);
    assert_eq!(outcome.audit_summary.contract_count, 2);
    assert_eq!(outcome.audit_summary.plural_required_contract_count, 2);

    // 验证新增俄语复数规则分类确定性
    let ru = live.plural_rules.get("ru-RU").expect("ru-RU present");
    assert_eq!(ru.classify(1), PluralRuleCategory::One);
    assert_eq!(ru.classify(3), PluralRuleCategory::Few);
    assert_eq!(ru.classify(11), PluralRuleCategory::Many);
    assert_eq!(ru.classify(20), PluralRuleCategory::Many);

    // 幂等重放检测（默认允许）
    let replay_outcome =
        apply_i18n_plural_rule_delta(&mut live, &patch).expect("idempotent replay");
    assert!(!replay_outcome.applied);
    assert!(replay_outcome.was_noop_replay);
    assert_eq!(live, target);

    // 禁用幂等重放时拒绝且零副作用
    let disallow_replay = I18nPluralRuleDeltaPreflightOptions {
        allow_noop_replay: false,
        ..I18nPluralRuleDeltaPreflightOptions::default()
    };
    let err = apply_i18n_plural_rule_delta_with_options(&mut live, &patch, &disallow_replay)
        .expect_err("replay rejected");
    let I18nPluralRuleDeltaError::PreflightRejected { report } = err else {
        panic!("expected PreflightRejected");
    };
    assert!(
        report
            .diagnostic_report
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::IdempotentReplayDetected)
    );
    assert_eq!(live, target);

    // 单步可逆回滚精确恢复至 base
    let rb_outcome =
        apply_i18n_plural_rule_delta_rollback(&mut live, &rollback_plan).expect("rollback");
    assert!(rb_outcome.applied);
    assert_eq!(live, base);
}

#[test]
fn rejects_digest_tampering_base_drift_revision_conflict_and_missing_other_zero_side_effects() {
    let base = baseline_snapshot();
    let target = I18nPluralRuleSnapshot::builder("survivor-i18n", "en-US")
        .revision(2)
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(make_en_rule(true))
        .with_plural_rule_set(make_zh_rule())
        .with_plural_rule_set(make_ru_rule())
        .with_placeholder_contract(make_kills_contract(true))
        .with_metadata("pipeline", "spec-297")
        .build()
        .expect("build target");

    let patch = plan_i18n_plural_rule_delta(&base, &target).expect("plan");

    // 1. 内层 payload 摘要篡改
    let mut bad_payload = patch.clone();
    bad_payload.payload_digest_blake3[0] ^= 0xff;
    let mut live = base.clone();
    let err = apply_i18n_plural_rule_delta(&mut live, &bad_payload).expect_err("tampered payload");
    let I18nPluralRuleDeltaError::PreflightRejected { report } = err else {
        panic!("expected PreflightRejected");
    };
    assert!(
        report
            .diagnostic_report
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::PayloadDigestTampered)
    );
    assert_eq!(live, base);

    // 2. 外层 patch 摘要篡改
    let mut bad_envelope = patch.clone();
    bad_envelope.patch_digest_blake3[31] ^= 0x01;
    let diag = diagnose_i18n_plural_rule_delta(&base, &bad_envelope);
    assert!(
        diag.diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::PatchDigestTampered)
    );

    // 3. 基线摘要漂移 + 修订号冲突
    let drifted = I18nPluralRuleSnapshot::builder("survivor-i18n", "en-US")
        .revision(5)
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(make_en_rule(true))
        .with_plural_rule_set(make_zh_rule())
        .with_placeholder_contract(make_kills_contract(true))
        .with_metadata("pipeline", "drifted")
        .build()
        .expect("drifted");
    let drifted_diag = diagnose_i18n_plural_rule_delta(&drifted, &patch);
    assert!(
        drifted_diag
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::BaseDigestDrift)
    );
    assert!(
        drifted_diag
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::RevisionConflict)
    );

    // 4. 缺失 other 兜底分支（构造篡改补丁后重算摘要）
    let mut missing_other_patch = patch.clone();
    if let Some(ru_delta) = missing_other_patch
        .locale_rule_deltas
        .iter_mut()
        .find(|d| d.locale == "ru-RU")
        && let Some(rule) = ru_delta.next.as_mut()
    {
        rule.branches
            .retain(|b| b.category != PluralRuleCategory::Other);
    }
    missing_other_patch.recompute_digests();
    let missing_other_diag = diagnose_i18n_plural_rule_delta(&base, &missing_other_patch);
    assert!(
        missing_other_diag
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::MissingOtherFallbackBranch)
    );
    assert!(apply_i18n_plural_rule_delta_cloned(&base, &missing_other_patch).is_err());
}

#[test]
fn protected_base_locale_and_core_key_contracts_require_explicit_approval_token() {
    let base = baseline_snapshot();

    // 降级受保护核心契约（移除 required 槽位或改为可选）并变更 base_locale
    let mut downgraded_kills = make_kills_contract(true);
    if let Some(player_slot) = downgraded_kills.slots.get_mut("player") {
        player_slot.required = false;
    }

    let target = I18nPluralRuleSnapshot::builder("survivor-i18n", "zh-CN")
        .revision(2)
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(make_en_rule(true))
        .with_plural_rule_set(make_zh_rule())
        .with_placeholder_contract(downgraded_kills)
        .with_metadata("pipeline", "spec-297")
        .build()
        .expect("build protected target");

    let (patch, rollback) =
        plan_i18n_plural_rule_delta_with_rollback(&base, &target).expect("plan");

    // 无审批令牌必须被拦截，且零副作用
    let mut live = base.clone();
    let err = apply_i18n_plural_rule_delta(&mut live, &patch).expect_err("must reject");
    let I18nPluralRuleDeltaError::PreflightRejected { report } = err else {
        panic!("expected PreflightRejected");
    };
    assert!(
        report
            .diagnostic_report
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::ProtectedBaseLocaleViolation)
    );
    assert!(
        report
            .diagnostic_report
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::ProtectedContractViolation)
    );
    assert_eq!(live, base);

    // 审批令牌不匹配时拒绝
    let wrong_token_opts = I18nPluralRuleDeltaPreflightOptions {
        allow_protected_mutation: true,
        approval_token: Some("wrong-token-123".to_owned()),
        required_approval_token: Some("release-297-approved".to_owned()),
        ..I18nPluralRuleDeltaPreflightOptions::default()
    };
    let wrong_verify = verify_i18n_plural_rule_delta_with_options(&base, &patch, &wrong_token_opts);
    assert!(!wrong_verify.verified);
    assert!(
        wrong_verify
            .diagnostic_report
            .diagnostics
            .iter()
            .any(|d| d.code == I18nPluralRuleDeltaDiagnosticCode::ApprovalTokenInvalid)
    );

    // 提供合法显式审批令牌后允许合入，并支持单步回滚恢复
    let approved_opts = I18nPluralRuleDeltaPreflightOptions {
        allow_protected_mutation: true,
        approval_token: Some("release-297-approved".to_owned()),
        required_approval_token: Some("release-297-approved".to_owned()),
        ..I18nPluralRuleDeltaPreflightOptions::default()
    };
    let outcome = apply_i18n_plural_rule_delta_with_options(&mut live, &patch, &approved_opts)
        .expect("approved apply");
    assert!(outcome.applied);
    assert_eq!(live, target);

    apply_i18n_plural_rule_delta_rollback(&mut live, &rollback).expect("rollback approved change");
    assert_eq!(live, base);
}

#[test]
fn concurrent_patch_conflict_detection_and_ron_json_roundtrip_strictness() {
    let base = baseline_snapshot();

    let target_left = I18nPluralRuleSnapshot::builder("survivor-i18n", "en-US")
        .revision(2)
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(make_en_rule(true))
        .with_plural_rule_set(make_zh_rule())
        .with_plural_rule_set(make_ru_rule())
        .with_placeholder_contract(make_kills_contract(true))
        .with_placeholder_contract(make_loot_contract())
        .with_metadata("pipeline", "spec-297")
        .build()
        .expect("left target");

    let mut alt_loot = make_loot_contract();
    alt_loot.allow_extra_placeholders = true;
    let target_right = I18nPluralRuleSnapshot::builder("survivor-i18n", "en-US")
        .revision(2)
        .with_protected_key_prefix("core.")
        .with_plural_rule_set(make_en_rule(true))
        .with_plural_rule_set(make_zh_rule())
        .with_placeholder_contract(make_kills_contract(true))
        .with_placeholder_contract(alt_loot)
        .with_metadata("pipeline", "spec-297")
        .build()
        .expect("right target");

    let (patch_left, rollback_left) =
        plan_i18n_plural_rule_delta_with_rollback(&base, &target_left).expect("left");
    let patch_right = plan_i18n_plural_rule_delta(&base, &target_right).expect("right");

    let conflict_report =
        detect_i18n_plural_rule_patch_conflicts(&patch_left, &patch_right).expect("conflicts");
    assert!(conflict_report.has_conflicts);
    assert!(conflict_report.conflicts.iter().any(|c| {
        c.kind == I18nPluralRuleConflictKind::PlaceholderContractConflict
            && c.subject == "loot.drop.count"
    }));

    // 规范 LF RON 与严格 JSON 双向编解码（含 *_into 缓冲复用）
    let mut ron_buf = String::from("stale-content");
    base.to_ron_pretty_into(&mut ron_buf).expect("snap ron");
    assert!(!ron_buf.contains("\r\n"));
    assert_eq!(
        I18nPluralRuleSnapshot::from_ron_str(&ron_buf).expect("snap from ron"),
        base
    );

    let mut json_buf = String::from("stale-content");
    patch_left.to_json_into(&mut json_buf).expect("patch json");
    assert_eq!(
        I18nPluralRuleDeltaPatch::from_json_str(&json_buf).expect("patch from json"),
        patch_left
    );

    rollback_left
        .to_json_into(&mut json_buf)
        .expect("rollback json");
    assert_eq!(
        I18nPluralRuleDeltaRollbackPlan::from_json_str(&json_buf).expect("rollback from json"),
        rollback_left
    );

    // 严格拒绝未知字段、重复键与浮点数
    let with_unknown = json_buf.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"extra\":0",
        1,
    );
    assert!(I18nPluralRuleDeltaRollbackPlan::from_json_str(&with_unknown).is_err());

    let with_dup = json_buf.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(I18nPluralRuleDeltaRollbackPlan::from_json_str(&with_dup).is_err());

    let with_float = json_buf.replacen("\"schema_version\":1", "\"schema_version\":1.0", 1);
    assert!(I18nPluralRuleDeltaRollbackPlan::from_json_str(&with_float).is_err());

    // 占位符语法解析器校验
    let tokens =
        parse_placeholder_tokens("{player} got {count:int} pts {{literal}}").expect("parse tokens");
    assert_eq!(
        tokens,
        vec![
            ("player".to_owned(), None),
            ("count".to_owned(), Some("int".to_owned()))
        ]
    );
    assert!(parse_placeholder_tokens("{BadName}").is_err());
    assert!(parse_placeholder_tokens("{unclosed").is_err());
}
