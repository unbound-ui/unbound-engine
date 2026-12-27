use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION, ModI18nOverlayDeltaAnnotationInput,
    ModI18nOverlayDeltaBatchInput, ModI18nOverlayDeltaDecisionTarget,
    ModI18nOverlayDeltaEntryInput, ModI18nOverlayDeltaFilter, ModI18nOverlayDeltaKind,
    ModI18nOverlayDeltaOpKind, ModI18nOverlayDeltaPatchAction, ModI18nOverlayDeltaPatchCodecError,
    ModI18nOverlayDeltaPatchError, ModI18nOverlayDeltaPatchIntent,
    ModI18nOverlayDeltaPatchViewModel, ModI18nOverlayDeltaReviewPhase,
    ModI18nOverlayDeltaReviewStatus, ModI18nOverlayDeltaReviewVerdict, ModI18nOverlayDeltaRiskKind,
    ModI18nOverlayDeltaRiskSeverity, ModI18nOverlayDeltaSortOrder, ModI18nOverlayDiffLineKind,
    ModI18nOverlayLockPolicy, ModI18nOverlayPlaceholderContractStatus,
    ModI18nOverlayPlaceholderDiffStatus, ModI18nOverlayPolicyTargetKind,
    compute_mod_i18n_overlay_delta_batch_token, compute_mod_i18n_overlay_delta_decision_token,
    format_mod_i18n_overlay_delta_patch_summary, format_mod_i18n_overlay_delta_patch_summary_into,
    format_mod_i18n_overlay_delta_patch_view_json,
    format_mod_i18n_overlay_delta_patch_view_json_into,
    format_mod_i18n_overlay_delta_patch_view_ron,
    format_mod_i18n_overlay_delta_patch_view_ron_into,
    parse_mod_i18n_overlay_delta_patch_view_json_strict,
    parse_mod_i18n_overlay_delta_patch_view_ron_strict,
};

fn make_batch(
    patch_id: &str,
    snapshot_seq: u64,
    base_digest: &str,
    expected_base: Option<&str>,
) -> ModI18nOverlayDeltaBatchInput {
    ModI18nOverlayDeltaBatchInput {
        patch_id: patch_id.to_string(),
        snapshot_seq,
        logical_patch_version: 200 + snapshot_seq,
        base_manifest_id: "overlay.manifest.base".to_string(),
        target_manifest_id: "overlay.manifest.target".to_string(),
        base_default_locale: "en-US".to_string(),
        target_default_locale: "en-US".to_string(),
        base_manifest_blake3_hex: base_digest.to_string(),
        expected_base_manifest_blake3_hex: expected_base.map(str::to_string),
        target_manifest_blake3_hex: format!("target_{patch_id}_digest"),
        payload_blake3_hex: format!("payload_{patch_id}_digest"),
        content_blake3_hex: format!("content_{patch_id}_digest"),
        rollback_plan_available: true,
        rollback_digest_blake3: Some(format!("rollback_{patch_id}_digest")),
        applied_to_active: false,
        allow_protected_override: false,
        allow_immutable_override: false,
        approved_protected_namespaces: BTreeSet::new(),
        approved_protected_keys: BTreeSet::new(),
        approved_mods: BTreeSet::new(),
        tags: BTreeSet::from(["spec297".to_string(), "mod-overlay".to_string()]),
        metadata: BTreeMap::from([("track".to_string(), "ui".to_string())]),
    }
}

fn make_entry_delta(
    entry_id: &str,
    patch_id: &str,
    target: (&str, &str, &str),
    op_kind: ModI18nOverlayDeltaOpKind,
    texts: (Option<&str>, Option<&str>),
) -> ModI18nOverlayDeltaEntryInput {
    let (mod_id, locale, message_key) = target;
    let (base_text, target_text) = texts;
    ModI18nOverlayDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModI18nOverlayDeltaKind::Entry,
        op_kind,
        mod_id: Some(mod_id.to_string()),
        locale: Some(locale.to_string()),
        message_key: Some(message_key.to_string()),
        policy_target_kind: None,
        effective_lock_policy: ModI18nOverlayLockPolicy::Unlocked,
        base_priority: None,
        target_priority: None,
        base_notes: None,
        target_notes: None,
        base_text: base_text.map(str::to_string),
        target_text: target_text.map(str::to_string),
        base_lock_policy: None,
        target_lock_policy: None,
        base_contract_placeholders: BTreeSet::new(),
        target_contract_placeholders: BTreeSet::new(),
        expected_contract_placeholders: Some(BTreeSet::from(["player".to_string()])),
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModI18nOverlayDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

fn make_layer_delta(
    entry_id: &str,
    patch_id: &str,
    mod_id: &str,
    base_priority: Option<u32>,
    target_priority: Option<u32>,
) -> ModI18nOverlayDeltaEntryInput {
    ModI18nOverlayDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModI18nOverlayDeltaKind::Layer,
        op_kind: ModI18nOverlayDeltaOpKind::Modify,
        mod_id: Some(mod_id.to_string()),
        locale: None,
        message_key: None,
        policy_target_kind: None,
        effective_lock_policy: ModI18nOverlayLockPolicy::Unlocked,
        base_priority,
        target_priority,
        base_notes: Some("旧层说明".to_string()),
        target_notes: Some("新层说明".to_string()),
        base_text: None,
        target_text: None,
        base_lock_policy: None,
        target_lock_policy: None,
        base_contract_placeholders: BTreeSet::new(),
        target_contract_placeholders: BTreeSet::new(),
        expected_contract_placeholders: None,
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModI18nOverlayDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

fn make_policy_delta(
    entry_id: &str,
    patch_id: &str,
    target_kind: ModI18nOverlayPolicyTargetKind,
    target: &str,
    base_policy: ModI18nOverlayLockPolicy,
    target_policy: ModI18nOverlayLockPolicy,
) -> ModI18nOverlayDeltaEntryInput {
    ModI18nOverlayDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModI18nOverlayDeltaKind::Policy,
        op_kind: ModI18nOverlayDeltaOpKind::Modify,
        mod_id: None,
        locale: None,
        message_key: Some(target.to_string()),
        policy_target_kind: Some(target_kind),
        effective_lock_policy: base_policy,
        base_priority: None,
        target_priority: None,
        base_notes: None,
        target_notes: None,
        base_text: None,
        target_text: None,
        base_lock_policy: Some(base_policy),
        target_lock_policy: Some(target_policy),
        base_contract_placeholders: BTreeSet::new(),
        target_contract_placeholders: BTreeSet::new(),
        expected_contract_placeholders: None,
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModI18nOverlayDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

fn make_contract_delta(
    entry_id: &str,
    patch_id: &str,
    message_key: &str,
    base_phs: &[&str],
    target_phs: &[&str],
) -> ModI18nOverlayDeltaEntryInput {
    ModI18nOverlayDeltaEntryInput {
        entry_id: entry_id.to_string(),
        patch_id: patch_id.to_string(),
        delta_kind: ModI18nOverlayDeltaKind::PlaceholderContract,
        op_kind: ModI18nOverlayDeltaOpKind::Modify,
        mod_id: None,
        locale: None,
        message_key: Some(message_key.to_string()),
        policy_target_kind: None,
        effective_lock_policy: ModI18nOverlayLockPolicy::Unlocked,
        base_priority: None,
        target_priority: None,
        base_notes: None,
        target_notes: None,
        base_text: None,
        target_text: None,
        base_lock_policy: None,
        target_lock_policy: None,
        base_contract_placeholders: base_phs.iter().map(|s| (*s).to_string()).collect(),
        target_contract_placeholders: target_phs.iter().map(|s| (*s).to_string()).collect(),
        expected_contract_placeholders: None,
        override_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: ModI18nOverlayDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

#[test]
fn mod_i18n_overlay_delta_order_invariance_filtering_sorting_and_pagination() {
    let b1 = make_batch("patch.alpha", 1, "base_aaa", Some("base_aaa"));
    let b2 = make_batch("patch.beta", 2, "base_bbb", Some("base_bbb"));

    let e1 = make_entry_delta(
        "e_entry_zh",
        "patch.alpha",
        ("mod.zh.pack", "zh-CN", "hud.welcome"),
        ModI18nOverlayDeltaOpKind::Modify,
        (Some("Hello {player}"), Some("你好，{player}！")),
    );
    let mut e2 = make_layer_delta(
        "e_layer_a",
        "patch.alpha",
        "mod.zh.pack",
        Some(10),
        Some(20),
    );
    e2.initial_annotations
        .push(ModI18nOverlayDeltaAnnotationInput {
            author: "qa-lead".to_string(),
            body: "层级优先级上调核验".to_string(),
            revision: 1,
        });
    let e3 = make_policy_delta(
        "e_policy_down",
        "patch.beta",
        ModI18nOverlayPolicyTargetKind::Namespace,
        "core.ui",
        ModI18nOverlayLockPolicy::Protected,
        ModI18nOverlayLockPolicy::Unlocked,
    );
    let e4 = make_contract_delta(
        "e_contract_mod",
        "patch.beta",
        "quest.reward",
        &["player"],
        &["player", "gold"],
    );

    let vm_fwd = ModI18nOverlayDeltaPatchViewModel::new(
        vec![b1.clone(), b2.clone()],
        vec![e1.clone(), e2.clone(), e3.clone(), e4.clone()],
    );
    let vm_rev = ModI18nOverlayDeltaPatchViewModel::new(vec![b2, b1], vec![e4, e3, e2, e1]);

    let snap_fwd = vm_fwd.snapshot();
    let snap_rev = vm_rev.snapshot();
    assert_eq!(
        snap_fwd.schema_version,
        MOD_I18N_OVERLAY_DELTA_VIEW_SCHEMA_VERSION
    );
    assert_eq!(snap_fwd.state_digest_blake3, snap_rev.state_digest_blake3);
    assert_eq!(snap_fwd.view_digest_blake3, snap_rev.view_digest_blake3);
    assert_eq!(snap_fwd, snap_rev);

    assert_eq!(snap_fwd.diff_summary.layer_delta_count, 1);
    assert_eq!(snap_fwd.diff_summary.entry_delta_count, 1);
    assert_eq!(snap_fwd.diff_summary.policy_delta_count, 1);
    assert_eq!(snap_fwd.diff_summary.contract_delta_count, 1);
    assert_eq!(snap_fwd.diff_summary.unapproved_locked_count, 1);

    // 风险优先排序时，存在阻断风险的策略降级条目排在最前
    assert_eq!(snap_fwd.items[0].entry_id, "e_policy_down");
    assert_eq!(
        snap_fwd.items[0].verdict,
        ModI18nOverlayDeltaReviewVerdict::Blocked
    );

    // 筛选 + 搜索 + 分页
    let mut vm = vm_fwd;
    vm.dispatch(ModI18nOverlayDeltaPatchAction::SetSortOrder(
        ModI18nOverlayDeltaSortOrder::AnchorAsc,
    ))
    .expect("set sort order");
    vm.dispatch(ModI18nOverlayDeltaPatchAction::SetPageSize(2))
        .expect("set page size");
    let p0 = vm.snapshot();
    assert_eq!(p0.pagination.total_items, 4);
    assert_eq!(p0.pagination.total_pages, 2);
    assert!(!p0.pagination.has_prev);
    assert!(p0.pagination.has_next);
    assert_eq!(p0.items.len(), 2);

    vm.dispatch(ModI18nOverlayDeltaPatchAction::SetPage(99))
        .expect("clamped page");
    let p1 = vm.snapshot();
    assert_eq!(p1.pagination.page_index, 1);
    assert!(p1.pagination.has_prev);
    assert!(!p1.pagination.has_next);
    assert_eq!(p1.items.len(), 2);

    vm.dispatch(ModI18nOverlayDeltaPatchAction::SetFilter(
        ModI18nOverlayDeltaFilter {
            only_annotated: true,
            search_query: Some("核验".to_string()),
            ..ModI18nOverlayDeltaFilter::default()
        },
    ))
    .expect("filter annotated");
    let filtered = vm.snapshot();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].entry_id, "e_layer_a");
}

#[test]
fn mod_i18n_overlay_delta_placeholder_diagnostics_lock_approval_and_conflicts() {
    let mut batch = make_batch("patch.guard", 5, "base_555", Some("base_555"));
    batch
        .approved_protected_namespaces
        .insert("hud".to_string());

    // 1) Protected 命名空间已审批，但缺失 {player} 且出现多余 {unknown}
    let mut e_ph_broken = make_entry_delta(
        "e_ph_broken",
        "patch.guard",
        ("mod.combat", "en-US", "hud.damage"),
        ModI18nOverlayDeltaOpKind::Modify,
        (Some("Hit {player}"), Some("Hit {unknown}")),
    );
    e_ph_broken.effective_lock_policy = ModI18nOverlayLockPolicy::Protected;

    // 2) Immutable 未审批，触发 LockedOverlayMutationUnapproved
    let mut e_immutable = make_entry_delta(
        "e_immutable",
        "patch.guard",
        ("mod.combat", "en-US", "sys.legal.eula"),
        ModI18nOverlayDeltaOpKind::Modify,
        (
            Some("Terms for {player}"),
            Some("Custom terms for {player}"),
        ),
    );
    e_immutable.effective_lock_policy = ModI18nOverlayLockPolicy::Immutable;

    // 3) 两个 Layer 指向同一优先级，触发 ModPriorityCollision 警告
    let l1 = make_layer_delta("l1", "patch.guard", "mod.alpha", Some(1), Some(50));
    let l2 = make_layer_delta("l2", "patch.guard", "mod.beta", Some(2), Some(50));

    let vm =
        ModI18nOverlayDeltaPatchViewModel::new(vec![batch], vec![e_ph_broken, e_immutable, l1, l2]);
    let snap = vm.snapshot();

    let ph_item = snap
        .items
        .iter()
        .find(|i| i.entry_id == "e_ph_broken")
        .expect("e_ph_broken");
    assert!(ph_item.lock_approval_satisfied);
    assert_eq!(
        ph_item.placeholder_contract_status,
        ModI18nOverlayPlaceholderContractStatus::Broken
    );
    assert!(ph_item.placeholder_diffs.iter().any(|d| {
        d.name == "player" && d.status == ModI18nOverlayPlaceholderDiffStatus::Missing
    }));
    assert!(ph_item.placeholder_diffs.iter().any(|d| {
        d.name == "unknown" && d.status == ModI18nOverlayPlaceholderDiffStatus::Unexpected
    }));

    let imm_item = snap
        .items
        .iter()
        .find(|i| i.entry_id == "e_immutable")
        .expect("e_immutable");
    assert!(!imm_item.lock_approval_satisfied);
    assert!(imm_item.risk_flags.iter().any(|r| {
        r.kind == ModI18nOverlayDeltaRiskKind::LockedOverlayMutationUnapproved
            && r.severity == ModI18nOverlayDeltaRiskSeverity::Blocking
    }));

    let l1_item = snap.items.iter().find(|i| i.entry_id == "l1").expect("l1");
    assert_eq!(
        l1_item.verdict,
        ModI18nOverlayDeltaReviewVerdict::NeedsReview
    );
    assert!(
        l1_item
            .risk_flags
            .iter()
            .any(|r| r.kind == ModI18nOverlayDeltaRiskKind::ModPriorityCollision)
    );
}

#[test]
fn mod_i18n_overlay_delta_two_phase_decision_batch_rollback_and_annotations() {
    let batch = make_batch("patch.flow", 3, "base_333", Some("base_333"));
    let e1 = make_entry_delta(
        "e_ok_1",
        "patch.flow",
        ("mod.story", "zh-CN", "dialog.hello"),
        ModI18nOverlayDeltaOpKind::Modify,
        (Some("Hi {player}"), Some("你好 {player}")),
    );
    let mut e2 = make_entry_delta(
        "e_ok_2",
        "patch.flow",
        ("mod.story", "ja-JP", "dialog.hello"),
        ModI18nOverlayDeltaOpKind::Add,
        (None, Some("こんにちは {player}")),
    );
    e2.rollback_supported = false;

    let mut vm = ModI18nOverlayDeltaPatchViewModel::new(vec![batch], vec![e1, e2]);

    // 验证正向差异行与回滚预览差异行互逆
    let initial = vm.snapshot();
    let item1 = initial
        .items
        .iter()
        .find(|i| i.entry_id == "e_ok_1")
        .expect("e_ok_1");
    assert!(item1.rollback_preview.eligible);
    assert_eq!(item1.diff_lines.len(), 1);
    assert_eq!(
        item1.diff_lines[0].kind,
        ModI18nOverlayDiffLineKind::Changed
    );
    assert_eq!(item1.diff_lines[0].before.as_deref(), Some("Hi {player}"));
    assert_eq!(item1.diff_lines[0].after.as_deref(), Some("你好 {player}"));
    assert_eq!(
        item1.rollback_preview.preview_lines[0].before.as_deref(),
        Some("你好 {player}")
    );
    assert_eq!(
        item1.rollback_preview.preview_lines[0].after.as_deref(),
        Some("Hi {player}")
    );

    // 不可回滚条目拒绝发起 Rollback
    assert!(matches!(
        vm.dispatch(ModI18nOverlayDeltaPatchAction::BeginDecision {
            entry_id: "e_ok_2".to_string(),
            target: ModI18nOverlayDeltaDecisionTarget::Rollback,
            reason: "尝试回滚不支持条目".to_string(),
        }),
        Err(ModI18nOverlayDeltaPatchError::RollbackNotSupported(_))
    ));

    // 单条两阶段批准 + 错误令牌/过期修订号校验
    let state_digest_before = vm.state_digest_blake3();
    let begin_out = vm
        .dispatch(ModI18nOverlayDeltaPatchAction::BeginDecision {
            entry_id: "e_ok_1".to_string(),
            target: ModI18nOverlayDeltaDecisionTarget::Approve,
            reason: "审阅通过".to_string(),
        })
        .expect("begin approve");
    let expected_token = compute_mod_i18n_overlay_delta_decision_token(
        &state_digest_before,
        "e_ok_1",
        ModI18nOverlayDeltaDecisionTarget::Approve,
        begin_out.view_revision,
    );
    assert_eq!(
        vm.snapshot().decision_state.expected_token.as_deref(),
        Some(expected_token.as_str())
    );
    assert!(matches!(
        vm.dispatch(ModI18nOverlayDeltaPatchAction::ConfirmDecision {
            token: "wrong_token".to_string(),
            expected_revision: begin_out.view_revision,
        }),
        Err(ModI18nOverlayDeltaPatchError::InvalidConfirmationToken)
    ));
    assert!(matches!(
        vm.dispatch(ModI18nOverlayDeltaPatchAction::ConfirmDecision {
            token: expected_token.clone(),
            expected_revision: begin_out.view_revision - 1,
        }),
        Err(ModI18nOverlayDeltaPatchError::StaleViewRevision { .. })
    ));

    let commit_out = vm
        .dispatch(ModI18nOverlayDeltaPatchAction::ConfirmDecision {
            token: expected_token.clone(),
            expected_revision: begin_out.view_revision,
        })
        .expect("confirm approve");
    assert_eq!(commit_out.emitted_intents.len(), 1);
    assert!(matches!(
        &commit_out.emitted_intents[0],
        ModI18nOverlayDeltaPatchIntent::DecisionCommitted {
            entry_id,
            new_status: ModI18nOverlayDeltaReviewStatus::Approved,
            ..
        } if entry_id == "e_ok_1"
    ));

    // 批量两阶段决策（延后）
    let batch_digest_before = vm.state_digest_blake3();
    let batch_ids = vec!["e_ok_2".to_string(), "e_ok_1".to_string()];
    let b_begin = vm
        .dispatch(ModI18nOverlayDeltaPatchAction::BeginBatchDecision {
            entry_ids: batch_ids.clone(),
            target: ModI18nOverlayDeltaDecisionTarget::Defer,
            reason: "延后至下个里程碑".to_string(),
        })
        .expect("begin batch defer");
    let batch_token = compute_mod_i18n_overlay_delta_batch_token(
        &batch_digest_before,
        &batch_ids,
        ModI18nOverlayDeltaDecisionTarget::Defer,
        b_begin.view_revision,
    );
    vm.dispatch(ModI18nOverlayDeltaPatchAction::ConfirmBatchDecision {
        token: batch_token,
        expected_revision: b_begin.view_revision,
    })
    .expect("confirm batch defer");
    let after_batch = vm.snapshot();
    assert_eq!(
        after_batch.batch_decision_state.phase,
        ModI18nOverlayDeltaReviewPhase::Committed
    );
    assert_eq!(after_batch.summary.deferred_count, 2);

    // 批注增删与待发意图清空
    let ann_out = vm
        .dispatch(ModI18nOverlayDeltaPatchAction::AddAnnotation {
            entry_id: "e_ok_1".to_string(),
            author: "loc-reviewer".to_string(),
            body: "已核对占位符".to_string(),
        })
        .expect("add annotation");
    let ann_id = match &ann_out.emitted_intents[0] {
        ModI18nOverlayDeltaPatchIntent::AnnotationAdded { annotation_id, .. } => {
            annotation_id.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    assert_eq!(vm.snapshot().summary.annotated_entry_count, 1);

    vm.dispatch(ModI18nOverlayDeltaPatchAction::RemoveAnnotation {
        entry_id: "e_ok_1".to_string(),
        annotation_id: ann_id,
    })
    .expect("remove annotation");
    assert_eq!(vm.snapshot().summary.annotated_entry_count, 0);
    assert!(!vm.drain_pending_intents().is_empty());
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn mod_i18n_overlay_delta_deterministic_export_buffer_reuse_and_strict_decode() {
    let batch = make_batch("patch.codec", 9, "base_999", Some("base_999"));
    let entry = make_entry_delta(
        "e_codec",
        "patch.codec",
        ("mod.codec", "zh-CN", "ui.codec.title"),
        ModI18nOverlayDeltaOpKind::Modify,
        (
            Some("Old {player}"),
            Some("新标题 \"{player}\" \\ 换行\n测试"),
        ),
    );

    let vm = ModI18nOverlayDeltaPatchViewModel::new(vec![batch], vec![entry]);
    let view = vm.snapshot();

    // 缓冲复用字节一致（带脏数据预填充验证 clear 语义）
    let mut sum_buf = String::from("DIRTY_PREFIX");
    format_mod_i18n_overlay_delta_patch_summary_into(&view, &mut sum_buf);
    assert_eq!(sum_buf, format_mod_i18n_overlay_delta_patch_summary(&view));
    assert!(!sum_buf.contains('\r'));

    let mut json_buf = String::from("DIRTY_JSON");
    format_mod_i18n_overlay_delta_patch_view_json_into(&view, &mut json_buf);
    assert_eq!(
        json_buf,
        format_mod_i18n_overlay_delta_patch_view_json(&view)
    );
    assert!(!json_buf.contains('\r'));

    let mut ron_buf = String::from("DIRTY_RON");
    format_mod_i18n_overlay_delta_patch_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron_buf, format_mod_i18n_overlay_delta_patch_view_ron(&view));
    assert!(!ron_buf.contains('\r'));

    // 严格回环一致
    assert_eq!(
        parse_mod_i18n_overlay_delta_patch_view_json_strict(&json_buf).expect("json roundtrip"),
        view
    );
    assert_eq!(
        parse_mod_i18n_overlay_delta_patch_view_ron_strict(&ron_buf).expect("ron roundtrip"),
        view
    );

    // 拒绝未知字段、重复字段、错误 schema 版本与摘要篡改
    let unknown_json = json_buf.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unknown_extra\": true,",
        1,
    );
    assert!(matches!(
        parse_mod_i18n_overlay_delta_patch_view_json_strict(&unknown_json),
        Err(ModI18nOverlayDeltaPatchCodecError::UnknownField(_))
    ));

    let dup_ron = ron_buf.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    schema_version: 1,",
        1,
    );
    assert!(matches!(
        parse_mod_i18n_overlay_delta_patch_view_ron_strict(&dup_ron),
        Err(ModI18nOverlayDeltaPatchCodecError::DuplicateField(_))
    ));

    let bad_ver_ron = ron_buf.replacen("schema_version: 1,", "schema_version: 99,", 1);
    assert!(matches!(
        parse_mod_i18n_overlay_delta_patch_view_ron_strict(&bad_ver_ron),
        Err(ModI18nOverlayDeltaPatchCodecError::SchemaVersionMismatch {
            expected: 1,
            actual: 99
        })
    ));
}
