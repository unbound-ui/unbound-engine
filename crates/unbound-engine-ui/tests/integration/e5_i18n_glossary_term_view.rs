use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    GlossaryDispositionTarget, GlossaryReviewPhase, GlossaryReviewVerdict, GlossaryTermEntryInput,
    GlossaryTermLockPolicy, GlossaryTermReviewStatus, GlossaryViolationKind,
    GlossaryViolationSeverity, GlossaryViolationView, I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION,
    I18nGlossaryTermAction, I18nGlossaryTermCodecError, I18nGlossaryTermError,
    I18nGlossaryTermFilter, I18nGlossaryTermIntent, I18nGlossaryTermSortOrder,
    I18nGlossaryTermViewModel, compute_glossary_approval_token, diff_i18n_glossary_term_views,
    extract_glossary_placeholders, format_i18n_glossary_term_summary,
    format_i18n_glossary_term_summary_into, format_i18n_glossary_term_view_json,
    format_i18n_glossary_term_view_json_into, format_i18n_glossary_term_view_ron,
    format_i18n_glossary_term_view_ron_into, parse_i18n_glossary_term_view_json_strict,
    parse_i18n_glossary_term_view_ron_strict,
};

fn make_term_clean() -> GlossaryTermEntryInput {
    GlossaryTermEntryInput {
        term_id: "combat.stamina".to_string(),
        source_locale: "en_us".to_string(),
        source_text: "Restore {amount} Stamina".to_string(),
        target_translations: BTreeMap::from([
            ("zh_hans_cn".to_string(), "恢复 {amount} 点耐力".to_string()),
            ("ja_jp".to_string(), "スタミナを {amount} 回復".to_string()),
        ]),
        expected_target_locales: BTreeSet::from(["zh-Hans-CN".to_string(), "ja-JP".to_string()]),
        lock_policy: GlossaryTermLockPolicy::StrictLocked,
        forbidden_terms: BTreeMap::from([(
            "zh-Hans-CN".to_string(),
            BTreeSet::from(["体力".to_string()]),
        )]),
        required_placeholders: BTreeSet::from(["{amount}".to_string()]),
        case_sensitive: false,
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["combat".to_string(), "hud".to_string()]),
        notes: "核心战斗资源术语".to_string(),
        initial_review_status: GlossaryTermReviewStatus::Pending,
        extra_violations: Vec::new(),
    }
}

fn make_term_forbidden_and_placeholder() -> GlossaryTermEntryInput {
    GlossaryTermEntryInput {
        term_id: "combat.crit_hit".to_string(),
        source_locale: "en-US".to_string(),
        source_text: "Deal {dmg} Critical Strike".to_string(),
        target_translations: BTreeMap::from([
            ("zh-Hans-CN".to_string(), "造成暴击伤害 {wrong}".to_string()),
            ("ja-JP".to_string(), "{dmg} の会心の一撃".to_string()),
        ]),
        expected_target_locales: BTreeSet::from([
            "zh-Hans-CN".to_string(),
            "ja-JP".to_string(),
            "ko-KR".to_string(),
        ]),
        lock_policy: GlossaryTermLockPolicy::StrictLocked,
        forbidden_terms: BTreeMap::from([(
            "zh-Hans-CN".to_string(),
            BTreeSet::from(["暴击伤害".to_string()]),
        )]),
        required_placeholders: BTreeSet::new(),
        case_sensitive: false,
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["combat".to_string()]),
        notes: "应使用致命一击并保留 {dmg}".to_string(),
        initial_review_status: GlossaryTermReviewStatus::Pending,
        extra_violations: Vec::new(),
    }
}

fn make_term_case_mismatch_dnt() -> GlossaryTermEntryInput {
    GlossaryTermEntryInput {
        term_id: "brand.engine".to_string(),
        source_locale: "en-US".to_string(),
        source_text: "UnboundEngine".to_string(),
        target_translations: BTreeMap::from([("de-DE".to_string(), "unboundengine".to_string())]),
        expected_target_locales: BTreeSet::from(["de-DE".to_string()]),
        lock_policy: GlossaryTermLockPolicy::DoNotTranslate,
        forbidden_terms: BTreeMap::new(),
        required_placeholders: BTreeSet::new(),
        case_sensitive: true,
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["brand".to_string()]),
        notes: "品牌词禁止翻译且区分大小写".to_string(),
        initial_review_status: GlossaryTermReviewStatus::Pending,
        extra_violations: Vec::new(),
    }
}

fn make_term_warning_ambiguous() -> GlossaryTermEntryInput {
    GlossaryTermEntryInput {
        term_id: "ui.charge".to_string(),
        source_locale: "en-US".to_string(),
        source_text: "Charge".to_string(),
        target_translations: BTreeMap::from([("zh-Hans-CN".to_string(), "充能".to_string())]),
        expected_target_locales: BTreeSet::from(["zh-Hans-CN".to_string()]),
        lock_policy: GlossaryTermLockPolicy::ContextualReview,
        forbidden_terms: BTreeMap::new(),
        required_placeholders: BTreeSet::new(),
        case_sensitive: false,
        ambiguous_terms: BTreeSet::from(["充能".to_string(), "冲锋".to_string()]),
        domain_tags: BTreeSet::from(["ui".to_string()]),
        notes: "存在多义词，需语境确认".to_string(),
        initial_review_status: GlossaryTermReviewStatus::Pending,
        extra_violations: vec![GlossaryViolationView {
            violation_id: "ext:info_note".to_string(),
            kind: GlossaryViolationKind::AmbiguousConflict,
            severity: GlossaryViolationSeverity::Info,
            locale_tag: "zh-Hans-CN".to_string(),
            rule_code: "I_GLOSSARY_CONTEXT_HINT".to_string(),
            matched_token: "Charge".to_string(),
            detail: "UI 按钮场景优先使用充能".to_string(),
            resolved: false,
        }],
    }
}

fn make_term_error_preferred_missing() -> GlossaryTermEntryInput {
    GlossaryTermEntryInput {
        term_id: "lore.citadel".to_string(),
        source_locale: "en-US".to_string(),
        source_text: "Citadel".to_string(),
        target_translations: BTreeMap::from([("zh-Hans-CN".to_string(), "要塞".to_string())]),
        expected_target_locales: BTreeSet::from(["zh-Hans-CN".to_string(), "fr-FR".to_string()]),
        lock_policy: GlossaryTermLockPolicy::Preferred,
        forbidden_terms: BTreeMap::new(),
        required_placeholders: BTreeSet::new(),
        case_sensitive: false,
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["lore".to_string()]),
        notes: "世界观地名".to_string(),
        initial_review_status: GlossaryTermReviewStatus::Pending,
        extra_violations: Vec::new(),
    }
}

#[test]
fn detects_all_five_violation_kinds_verdicts_and_cross_term_conflicts() {
    let conflict_a = GlossaryTermEntryInput {
        term_id: "combat.fury_a".to_string(),
        source_locale: "en-US".to_string(),
        source_text: "Fury".to_string(),
        target_translations: BTreeMap::from([("zh-Hans-CN".to_string(), "怒气".to_string())]),
        expected_target_locales: BTreeSet::from(["zh-Hans-CN".to_string()]),
        lock_policy: GlossaryTermLockPolicy::StrictLocked,
        forbidden_terms: BTreeMap::new(),
        required_placeholders: BTreeSet::new(),
        case_sensitive: false,
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["combat".to_string()]),
        notes: String::new(),
        initial_review_status: GlossaryTermReviewStatus::Pending,
        extra_violations: Vec::new(),
    };
    let conflict_b = GlossaryTermEntryInput {
        term_id: "combat.fury_b".to_string(),
        source_locale: "en-US".to_string(),
        source_text: "Fury".to_string(),
        target_translations: BTreeMap::from([("zh-Hans-CN".to_string(), "狂怒".to_string())]),
        expected_target_locales: BTreeSet::from(["zh-Hans-CN".to_string()]),
        lock_policy: GlossaryTermLockPolicy::Preferred,
        forbidden_terms: BTreeMap::new(),
        required_placeholders: BTreeSet::new(),
        case_sensitive: false,
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["combat".to_string()]),
        notes: String::new(),
        initial_review_status: GlossaryTermReviewStatus::Pending,
        extra_violations: Vec::new(),
    };

    let vm = I18nGlossaryTermViewModel::new(vec![
        make_term_clean(),
        make_term_forbidden_and_placeholder(),
        make_term_case_mismatch_dnt(),
        make_term_warning_ambiguous(),
        make_term_error_preferred_missing(),
        conflict_a,
        conflict_b,
    ]);
    let snap = vm.snapshot();

    assert_eq!(snap.schema_version, I18N_GLOSSARY_TERM_VIEW_SCHEMA_VERSION);
    assert_eq!(snap.summary.total_terms, 7);
    assert_eq!(snap.summary.visible_terms, 7);
    assert_eq!(snap.summary.overall_verdict, GlossaryReviewVerdict::Blocked);
    assert_eq!(snap.summary.verdict_approved_count, 1);
    assert_eq!(snap.summary.verdict_warning_count, 1);
    assert_eq!(snap.summary.verdict_needs_fix_count, 1);
    assert_eq!(snap.summary.verdict_blocked_count, 4);

    let by_id: BTreeMap<&str, _> = snap.items.iter().map(|i| (i.term_id.as_str(), i)).collect();

    let clean = by_id["combat.stamina"];
    assert_eq!(clean.verdict, GlossaryReviewVerdict::Approved);
    assert!(clean.approve_allowed);
    assert!(clean.violations.is_empty());

    let crit = by_id["combat.crit_hit"];
    assert_eq!(crit.verdict, GlossaryReviewVerdict::Blocked);
    assert!(!crit.approve_allowed);
    assert!(
        crit.violations
            .iter()
            .any(|v| v.kind == GlossaryViolationKind::MissingTranslation && v.locale_tag == "ko-KR")
    );
    assert!(
        crit.violations
            .iter()
            .any(|v| v.kind == GlossaryViolationKind::ForbiddenTermHit)
    );
    assert!(
        crit.violations.iter().any(
            |v| v.kind == GlossaryViolationKind::PlaceholderDrift && v.matched_token == "{dmg}"
        )
    );
    assert!(
        crit.violations
            .iter()
            .any(|v| v.kind == GlossaryViolationKind::PlaceholderDrift
                && v.matched_token == "{wrong}")
    );

    let brand = by_id["brand.engine"];
    assert_eq!(brand.verdict, GlossaryReviewVerdict::Blocked);
    assert!(
        brand
            .violations
            .iter()
            .any(|v| v.kind == GlossaryViolationKind::CaseMismatch
                && v.severity == GlossaryViolationSeverity::Blocking)
    );

    let charge = by_id["ui.charge"];
    assert_eq!(charge.verdict, GlossaryReviewVerdict::ApprovedWithWarnings);
    assert!(charge.approve_allowed);
    assert_eq!(charge.unresolved_warning_count, 1);
    assert_eq!(charge.unresolved_info_count, 1);

    let citadel = by_id["lore.citadel"];
    assert_eq!(citadel.verdict, GlossaryReviewVerdict::NeedsTranslatorFix);
    assert!(citadel.approve_allowed);
    assert_eq!(citadel.unresolved_error_count, 1);

    let fury_a = by_id["combat.fury_a"];
    assert_eq!(fury_a.verdict, GlossaryReviewVerdict::Blocked);
    assert!(
        fury_a
            .violations
            .iter()
            .any(|v| v.kind == GlossaryViolationKind::AmbiguousConflict)
    );
}

#[test]
fn cross_input_order_determinism_filtering_and_stable_sorting() {
    let items_a = vec![
        make_term_clean(),
        make_term_forbidden_and_placeholder(),
        make_term_case_mismatch_dnt(),
        make_term_warning_ambiguous(),
        make_term_error_preferred_missing(),
    ];
    let mut items_b = items_a.clone();
    items_b.reverse();

    let vm_a = I18nGlossaryTermViewModel::new(items_a);
    let vm_b = I18nGlossaryTermViewModel::new(items_b);
    let snap_a = vm_a.snapshot();
    let snap_b = vm_b.snapshot();

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(snap_a.view_digest_blake3, snap_b.view_digest_blake3);
    assert_eq!(
        format_i18n_glossary_term_view_json(&snap_a),
        format_i18n_glossary_term_view_json(&snap_b)
    );
    assert_eq!(
        format_i18n_glossary_term_view_ron(&snap_a),
        format_i18n_glossary_term_view_ron(&snap_b)
    );

    // 多维筛选：语种 + 领域 + 违规类型 + 最低严重级别 + 审阅状态 + 关键字
    let mut vm = vm_a;
    vm.dispatch(I18nGlossaryTermAction::SetFilter {
        filter: I18nGlossaryTermFilter {
            locale_tag: Some("zh_hans_cn".to_string()),
            domain_tag: Some("combat".to_string()),
            violation_kind: Some(GlossaryViolationKind::ForbiddenTermHit),
            min_severity: Some(GlossaryViolationSeverity::Blocking),
            review_status: Some(GlossaryTermReviewStatus::Pending),
            unresolved_only: true,
            keyword: "CRITICAL".to_string(),
        },
    })
    .expect("set filter");
    let filtered = vm.snapshot();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].term_id, "combat.crit_hit");

    // 复位筛选并验证多种稳定排序
    vm.dispatch(I18nGlossaryTermAction::ResetFilter)
        .expect("reset filter");

    vm.dispatch(I18nGlossaryTermAction::SetSortOrder {
        sort_order: I18nGlossaryTermSortOrder::IdAsc,
    })
    .expect("id asc");
    let ids: Vec<String> = vm.snapshot().items.into_iter().map(|i| i.term_id).collect();
    assert_eq!(
        ids,
        vec![
            "brand.engine",
            "combat.crit_hit",
            "combat.stamina",
            "lore.citadel",
            "ui.charge",
        ]
    );

    vm.dispatch(I18nGlossaryTermAction::SetSortOrder {
        sort_order: I18nGlossaryTermSortOrder::UnresolvedCountDescThenIdAsc,
    })
    .expect("unresolved desc");
    assert_eq!(vm.snapshot().items[0].term_id, "combat.crit_hit");

    vm.dispatch(I18nGlossaryTermAction::SetSortOrder {
        sort_order: I18nGlossaryTermSortOrder::SourceTextAscThenIdAsc,
    })
    .expect("source asc");
    assert_eq!(vm.snapshot().items[0].term_id, "ui.charge");
}

#[test]
fn two_phase_approval_state_machine_enforces_blocking_gate_and_token_verification() {
    let mut vm = I18nGlossaryTermViewModel::new(vec![
        make_term_clean(),
        make_term_case_mismatch_dnt(),
        make_term_warning_ambiguous(),
    ]);

    // 1. 存在 Blocking 违规时强制拦截 Approve
    let blocked_err = vm
        .dispatch(I18nGlossaryTermAction::PreviewDisposition {
            term_id: "brand.engine".to_string(),
            target: GlossaryDispositionTarget::Approve,
            reason: Some("尝试直接放行".to_string()),
        })
        .expect_err("blocking violation must block Approve");
    assert!(matches!(
        blocked_err,
        I18nGlossaryTermError::ApproveBlocked { .. }
    ));

    // 2. 允许在存在 Blocking 违规时执行 Defer（完整两阶段）
    let p_defer = vm
        .dispatch(I18nGlossaryTermAction::PreviewDisposition {
            term_id: "brand.engine".to_string(),
            target: GlossaryDispositionTarget::Defer,
            reason: Some("等待品牌方确认大小写".to_string()),
        })
        .expect("preview defer");
    assert_eq!(p_defer.phase, GlossaryReviewPhase::Previewed);

    let req_defer = vm
        .dispatch(I18nGlossaryTermAction::RequestApproval)
        .expect("request defer token");
    assert_eq!(req_defer.phase, GlossaryReviewPhase::AwaitingApproval);
    let token_defer = req_defer.confirmation_token.clone().expect("token issued");

    // 校验外部确定性令牌计算函数与状态机完全一致
    let snap_await = vm.snapshot();
    let expected_token = compute_glossary_approval_token(
        "brand.engine",
        &snap_await
            .selected_detail
            .as_ref()
            .expect("selected detail")
            .item_digest_blake3,
        GlossaryDispositionTarget::Defer,
        &snap_await.state_digest_blake3,
    );
    assert_eq!(token_defer, expected_token);

    // 伪造令牌被拒绝
    assert!(matches!(
        vm.dispatch(I18nGlossaryTermAction::ConfirmApproval {
            confirmation_token: "0".repeat(64),
        }),
        Err(I18nGlossaryTermError::InvalidConfirmationToken { .. })
    ));

    let conf_defer = vm
        .dispatch(I18nGlossaryTermAction::ConfirmApproval {
            confirmation_token: token_defer.clone(),
        })
        .expect("confirm defer");
    assert_eq!(conf_defer.phase, GlossaryReviewPhase::Deferred);
    assert!(matches!(
        conf_defer.emitted_intent,
        Some(I18nGlossaryTermIntent::CommitDisposition {
            disposition: GlossaryDispositionTarget::Defer,
            ..
        })
    ));

    // 3. 允许在存在 Blocking 违规时执行 Reject，并支持 Cancel / Reset
    vm.dispatch(I18nGlossaryTermAction::PreviewDisposition {
        term_id: "brand.engine".to_string(),
        target: GlossaryDispositionTarget::Reject,
        reason: Some("退回译者修正".to_string()),
    })
    .expect("preview reject");
    let cancel_out = vm
        .dispatch(I18nGlossaryTermAction::CancelReview)
        .expect("cancel");
    assert_eq!(cancel_out.phase, GlossaryReviewPhase::Cancelled);
    let reset_out = vm
        .dispatch(I18nGlossaryTermAction::ResetReview)
        .expect("reset");
    assert_eq!(reset_out.phase, GlossaryReviewPhase::Idle);

    // 再次走完 Reject
    vm.dispatch(I18nGlossaryTermAction::PreviewDisposition {
        term_id: "brand.engine".to_string(),
        target: GlossaryDispositionTarget::Reject,
        reason: Some("确认退回".to_string()),
    })
    .expect("preview reject 2");
    let tok_rej = vm
        .dispatch(I18nGlossaryTermAction::RequestApproval)
        .expect("req reject")
        .confirmation_token
        .expect("reject token");
    let conf_rej = vm
        .dispatch(I18nGlossaryTermAction::ConfirmApproval {
            confirmation_token: tok_rej,
        })
        .expect("confirm reject");
    assert_eq!(conf_rej.phase, GlossaryReviewPhase::Rejected);

    // 4. 解决 Blocking 违规后，Approve 自动解锁放行
    vm.dispatch(I18nGlossaryTermAction::SetViolationResolved {
        term_id: "brand.engine".to_string(),
        violation_id: "auto:case_dnt:de-DE".to_string(),
        resolved: true,
    })
    .expect("resolve blocking violation");

    vm.dispatch(I18nGlossaryTermAction::PreviewDisposition {
        term_id: "brand.engine".to_string(),
        target: GlossaryDispositionTarget::Approve,
        reason: Some("已人工豁免".to_string()),
    })
    .expect("preview approve after resolve");
    let tok_app = vm
        .dispatch(I18nGlossaryTermAction::RequestApproval)
        .expect("req approve")
        .confirmation_token
        .expect("approve token");
    let conf_app = vm
        .dispatch(I18nGlossaryTermAction::ConfirmApproval {
            confirmation_token: tok_app,
        })
        .expect("confirm approve");
    assert_eq!(conf_app.phase, GlossaryReviewPhase::Approved);

    let intents = vm.drain_pending_intents();
    assert_eq!(intents.len(), 3);
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn baseline_vs_target_diff_preview_and_buffer_reuse_export_and_strict_roundtrip() {
    let mut base_vm =
        I18nGlossaryTermViewModel::new(vec![make_term_clean(), make_term_case_mismatch_dnt()]);
    base_vm
        .dispatch(I18nGlossaryTermAction::SetDiffBaseline {
            term_id: Some("combat.stamina".to_string()),
        })
        .expect("set baseline");
    base_vm
        .dispatch(I18nGlossaryTermAction::SelectTerm {
            term_id: Some("brand.engine".to_string()),
        })
        .expect("select target");
    let base_snap = base_vm.snapshot();

    // 单条术语差异预览
    let term_diff = base_snap.term_diff.as_ref().expect("term diff present");
    assert_eq!(term_diff.baseline_term_id, "combat.stamina");
    assert_eq!(term_diff.target_term_id, "brand.engine");
    assert!(term_diff.source_text_changed);
    assert!(term_diff.lock_policy_changed);
    assert!(term_diff.case_sensitive_changed);
    assert!(term_diff.verdict_changed);
    assert_eq!(term_diff.unresolved_blocking_delta, 1);
    assert_eq!(term_diff.added_locales, vec!["de-DE"]);
    assert_eq!(term_diff.removed_locales, vec!["ja-JP", "zh-Hans-CN"]);

    // 整表基线 vs 目标差异预览
    let mut updated_clean = make_term_clean();
    updated_clean.target_translations.remove("zh_hans_cn");
    updated_clean
        .target_translations
        .insert("zh-Hans-CN".to_string(), "回复 {amount} 耐力".to_string());
    let target_vm =
        I18nGlossaryTermViewModel::new(vec![updated_clean, make_term_warning_ambiguous()]);
    let target_snap = target_vm.snapshot();
    let table_diff = diff_i18n_glossary_term_views(&base_snap, &target_snap);
    assert_eq!(table_diff.added_term_ids, vec!["ui.charge"]);
    assert_eq!(table_diff.removed_term_ids, vec!["brand.engine"]);
    assert_eq!(table_diff.modified_term_diffs.len(), 1);
    assert_eq!(
        table_diff.modified_term_diffs[0].modified_locales,
        vec!["zh-Hans-CN"]
    );
    assert_eq!(table_diff.unchanged_term_count, 0);
    assert_eq!(table_diff.diff_digest_blake3.len(), 64);

    // *_into(&mut String) 缓冲复用逐字节一致 & LF 规范化
    let json_fresh = format_i18n_glossary_term_view_json(&base_snap);
    let mut json_buf = String::from("dirty-prefix-data");
    format_i18n_glossary_term_view_json_into(&base_snap, &mut json_buf);
    assert_eq!(json_fresh, json_buf);
    assert!(json_buf.ends_with('\n'));
    assert!(!json_buf.contains('\r'));

    let ron_fresh = format_i18n_glossary_term_view_ron(&base_snap);
    let mut ron_buf = String::from("dirty-prefix-data");
    format_i18n_glossary_term_view_ron_into(&base_snap, &mut ron_buf);
    assert_eq!(ron_fresh, ron_buf);
    assert!(ron_buf.ends_with('\n'));
    assert!(!ron_buf.contains('\r'));

    let summary_fresh = format_i18n_glossary_term_summary(&base_snap);
    let mut summary_buf = String::from("dirty");
    format_i18n_glossary_term_summary_into(&base_snap, &mut summary_buf);
    assert_eq!(summary_fresh, summary_buf);

    // 严格 JSON/RON 往返一致
    assert_eq!(
        parse_i18n_glossary_term_view_json_strict(&json_fresh).expect("json strict roundtrip"),
        base_snap
    );
    assert_eq!(
        parse_i18n_glossary_term_view_ron_strict(&ron_fresh).expect("ron strict roundtrip"),
        base_snap
    );

    // 拒绝未知字段
    let bad_unknown_json = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"extra_unknown\":true",
        1,
    );
    assert!(matches!(
        parse_i18n_glossary_term_view_json_strict(&bad_unknown_json),
        Err(I18nGlossaryTermCodecError::UnknownField { .. })
    ));

    // 拒绝重复字段
    let bad_dup_json = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_i18n_glossary_term_view_json_strict(&bad_dup_json),
        Err(I18nGlossaryTermCodecError::DuplicateField { .. })
    ));

    // 拒绝缺失字段
    let bad_missing_json = json_fresh.replacen("\"view_revision\":2,", "", 1);
    assert!(matches!(
        parse_i18n_glossary_term_view_json_strict(&bad_missing_json),
        Err(I18nGlossaryTermCodecError::MissingField { .. })
    ));

    // 拒绝不支持的版本号
    let bad_ver_json = json_fresh.replacen("\"schema_version\":1", "\"schema_version\":99", 1);
    assert!(matches!(
        parse_i18n_glossary_term_view_json_strict(&bad_ver_json),
        Err(I18nGlossaryTermCodecError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1
        })
    ));

    // 拒绝摘要篡改（JSON 与 RON）
    let mut tampered_digest = base_snap.view_digest_blake3.clone();
    let replacement_char = if tampered_digest.starts_with('a') {
        'b'
    } else {
        'a'
    };
    tampered_digest.replace_range(0..1, &replacement_char.to_string());
    let bad_digest_json = json_fresh.replace(&base_snap.view_digest_blake3, &tampered_digest);
    assert!(matches!(
        parse_i18n_glossary_term_view_json_strict(&bad_digest_json),
        Err(I18nGlossaryTermCodecError::DigestMismatch { .. })
    ));
    let bad_digest_ron = ron_fresh.replace(&base_snap.view_digest_blake3, &tampered_digest);
    assert!(matches!(
        parse_i18n_glossary_term_view_ron_strict(&bad_digest_ron),
        Err(I18nGlossaryTermCodecError::DigestMismatch { .. })
    ));

    // 占位符提取边界验证
    assert_eq!(
        extract_glossary_placeholders("No placeholders { } {bad space} {ok_1} {a.b-c}"),
        BTreeSet::from(["{a.b-c}".to_string(), "{ok_1}".to_string()])
    );
}
