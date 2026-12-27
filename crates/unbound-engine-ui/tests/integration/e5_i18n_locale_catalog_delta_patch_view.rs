use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION, I18nLocaleCatalogDeltaAnnotationInput,
    I18nLocaleCatalogDeltaBatchInput, I18nLocaleCatalogDeltaDecisionTarget,
    I18nLocaleCatalogDeltaEntryInput, I18nLocaleCatalogDeltaFilter, I18nLocaleCatalogDeltaOpKind,
    I18nLocaleCatalogDeltaPatchAction, I18nLocaleCatalogDeltaPatchCodecError,
    I18nLocaleCatalogDeltaPatchError, I18nLocaleCatalogDeltaPatchIntent,
    I18nLocaleCatalogDeltaPatchViewModel, I18nLocaleCatalogDeltaReviewPhase,
    I18nLocaleCatalogDeltaReviewStatus, I18nLocaleCatalogDeltaReviewVerdict,
    I18nLocaleCatalogDeltaRiskKind, I18nLocaleCatalogDeltaRiskSeverity,
    I18nLocaleCatalogDeltaSortOrder, I18nLocaleContractStatus, I18nLocaleMessageProtectionPolicy,
    I18nLocaleMessageStatus, I18nLocalePlaceholderType, I18nLocalePluralCategory,
    compute_i18n_locale_catalog_delta_batch_token,
    compute_i18n_locale_catalog_delta_decision_token,
    format_i18n_locale_catalog_delta_patch_summary,
    format_i18n_locale_catalog_delta_patch_summary_into,
    format_i18n_locale_catalog_delta_patch_view_json,
    format_i18n_locale_catalog_delta_patch_view_json_into,
    format_i18n_locale_catalog_delta_patch_view_ron,
    format_i18n_locale_catalog_delta_patch_view_ron_into,
    parse_i18n_locale_catalog_delta_patch_view_json_strict,
    parse_i18n_locale_catalog_delta_patch_view_ron_strict,
};

fn make_batch(
    batch_id: &str,
    snapshot_seq: u64,
    base_digest: &str,
    expected_base: Option<&str>,
) -> I18nLocaleCatalogDeltaBatchInput {
    I18nLocaleCatalogDeltaBatchInput {
        batch_id: batch_id.to_string(),
        catalog_id: "core.dialogue".to_string(),
        base_locale: "en-US".to_string(),
        target_locale: "zh-CN".to_string(),
        base_fallback_locale: "en-US".to_string(),
        target_fallback_locale: "en-US".to_string(),
        logical_patch_version: 10 + snapshot_seq,
        snapshot_seq,
        base_manifest_digest_blake3: base_digest.to_string(),
        expected_base_manifest_digest_blake3: expected_base.map(str::to_string),
        target_manifest_digest_blake3: format!("target_{batch_id}_digest"),
        patch_digest_blake3: format!("patch_{batch_id}_digest"),
        rollback_plan_available: true,
        rollback_digest_blake3: Some(format!("rollback_{batch_id}_digest")),
        applied_to_active: false,
        tags: BTreeSet::from(["spec297".to_string(), "l10n".to_string()]),
        notes: format!("批次 {batch_id} 审阅说明"),
    }
}

fn make_entry(
    entry_id: &str,
    batch_id: &str,
    locale: &str,
    message_key: &str,
    op_kind: I18nLocaleCatalogDeltaOpKind,
) -> I18nLocaleCatalogDeltaEntryInput {
    I18nLocaleCatalogDeltaEntryInput {
        entry_id: entry_id.to_string(),
        batch_id: batch_id.to_string(),
        locale: locale.to_string(),
        message_key: message_key.to_string(),
        op_kind,
        previous_default_text: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Add => None,
            I18nLocaleCatalogDeltaOpKind::Modify | I18nLocaleCatalogDeltaOpKind::Remove => {
                Some("Hello {name}".to_string())
            }
        },
        next_default_text: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Remove => None,
            I18nLocaleCatalogDeltaOpKind::Add | I18nLocaleCatalogDeltaOpKind::Modify => {
                Some("你好 {name}".to_string())
            }
        },
        previous_plural_forms: BTreeMap::new(),
        next_plural_forms: BTreeMap::new(),
        previous_placeholders: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Add => BTreeMap::new(),
            I18nLocaleCatalogDeltaOpKind::Modify | I18nLocaleCatalogDeltaOpKind::Remove => {
                BTreeMap::from([("name".to_string(), I18nLocalePlaceholderType::String)])
            }
        },
        next_placeholders: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Remove => BTreeMap::new(),
            I18nLocaleCatalogDeltaOpKind::Add | I18nLocaleCatalogDeltaOpKind::Modify => {
                BTreeMap::from([("name".to_string(), I18nLocalePlaceholderType::String)])
            }
        },
        max_char_width: Some(64),
        previous_status: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Add => None,
            _ => Some(I18nLocaleMessageStatus::Reviewed),
        },
        next_status: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Remove => None,
            _ => Some(I18nLocaleMessageStatus::Draft),
        },
        previous_protection_policy: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Add => None,
            _ => Some(I18nLocaleMessageProtectionPolicy::Standard),
        },
        next_protection_policy: match op_kind {
            I18nLocaleCatalogDeltaOpKind::Remove => None,
            _ => Some(I18nLocaleMessageProtectionPolicy::Standard),
        },
        locked_mutation_approved: false,
        placeholder_drift_approved: false,
        precondition_matched: true,
        rollback_supported: true,
        applied_to_active: false,
        initial_review_status: I18nLocaleCatalogDeltaReviewStatus::Pending,
        extra_risks: Vec::new(),
        initial_annotations: Vec::new(),
    }
}

#[test]
fn e5_i18n_locale_catalog_delta_filter_sort_pagination_and_order_determinism() {
    let b1 = make_batch("batch_a", 1, "base_aaa", Some("base_aaa"));
    let b2 = make_batch("batch_b", 2, "base_bbb", Some("base_bbb"));

    let e1 = make_entry(
        "e_zh_add",
        "batch_a",
        "zh-CN",
        "hud.title.play",
        I18nLocaleCatalogDeltaOpKind::Add,
    );
    let mut e2 = make_entry(
        "e_ja_mod",
        "batch_a",
        "ja-JP",
        "hud.quest.count",
        I18nLocaleCatalogDeltaOpKind::Modify,
    );
    e2.max_char_width = Some(4);
    e2.next_default_text = Some("クエスト {name} を完了しました".to_string());

    let mut e3 = make_entry(
        "e_en_rem",
        "batch_b",
        "en-US",
        "ui.deprecated.tip",
        I18nLocaleCatalogDeltaOpKind::Remove,
    );
    e3.rollback_supported = false;

    let mut e4 = make_entry(
        "e_zh_mod",
        "batch_b",
        "zh-CN",
        "dialog.npc.greet",
        I18nLocaleCatalogDeltaOpKind::Modify,
    );
    e4.next_default_text = Some("欢迎回来，{name}！".to_string());

    let vm_forward = I18nLocaleCatalogDeltaPatchViewModel::new(
        vec![b1.clone(), b2.clone()],
        vec![e1.clone(), e2.clone(), e3.clone(), e4.clone()],
    );
    let vm_shuffled = I18nLocaleCatalogDeltaPatchViewModel::new(vec![b2, b1], vec![e4, e2, e1, e3]);

    assert_eq!(
        vm_forward.state_digest_blake3(),
        vm_shuffled.state_digest_blake3()
    );
    assert_eq!(vm_forward.snapshot(), vm_shuffled.snapshot());

    let mut vm = vm_forward;
    // Filter by locale = zh-CN
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetFilter {
        filter: I18nLocaleCatalogDeltaFilter {
            locale: Some("zh-CN".to_string()),
            ..I18nLocaleCatalogDeltaFilter::default()
        },
    })
    .expect("filter zh-CN");
    let snap_zh = vm.snapshot();
    assert_eq!(snap_zh.summary.matching_entries, 2);
    assert!(snap_zh.items.iter().all(|i| i.locale == "zh-CN"));

    // Filter by keyword + op_kind
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetFilter {
        filter: I18nLocaleCatalogDeltaFilter {
            op_kind: Some(I18nLocaleCatalogDeltaOpKind::Modify),
            keyword: "quest".to_string(),
            ..I18nLocaleCatalogDeltaFilter::default()
        },
    })
    .expect("filter keyword");
    let snap_kw = vm.snapshot();
    assert_eq!(snap_kw.items.len(), 1);
    assert_eq!(snap_kw.items[0].entry_id, "e_ja_mod");

    // Reset filter, sort by MessageKeyAscThenLocaleAsc, paginate page_size = 2, test clamping
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::ResetFilter)
        .expect("reset");
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetSortOrder {
        sort_order: I18nLocaleCatalogDeltaSortOrder::MessageKeyAscThenLocaleAsc,
    })
    .expect("sort key asc");
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetPagination {
        page_index: 99,
        page_size: 2,
    })
    .expect("paginate clamp");
    let snap_p1 = vm.snapshot();
    assert_eq!(snap_p1.pagination.total_matching_items, 4);
    assert_eq!(snap_p1.pagination.total_pages, 2);
    assert_eq!(snap_p1.pagination.page_index, 1);
    assert!(snap_p1.pagination.has_prev_page);
    assert!(!snap_p1.pagination.has_next_page);
    assert_eq!(snap_p1.items.len(), 2);
    assert_eq!(snap_p1.items[0].message_key, "hud.title.play");
    assert_eq!(snap_p1.items[1].message_key, "ui.deprecated.tip");
}

#[test]
fn e5_i18n_locale_catalog_delta_risk_detection_diff_preview_and_blocking_gate() {
    // Base digest drift on batch
    let batch = make_batch("batch_risk", 1, "base_actual", Some("base_expected"));

    let mut e_risky = make_entry(
        "e_risky",
        "batch_risk",
        "ar-SA",
        "shop.bundle.price",
        I18nLocaleCatalogDeltaOpKind::Modify,
    );
    e_risky.precondition_matched = false;
    e_risky.previous_protection_policy = Some(I18nLocaleMessageProtectionPolicy::LockContent);
    e_risky.next_protection_policy = Some(I18nLocaleMessageProtectionPolicy::LockContent);
    e_risky.locked_mutation_approved = false;
    e_risky.previous_placeholders = BTreeMap::from([
        ("count".to_string(), I18nLocalePlaceholderType::Integer),
        ("currency".to_string(), I18nLocalePlaceholderType::String),
    ]);
    e_risky.next_placeholders = BTreeMap::from([
        ("count".to_string(), I18nLocalePlaceholderType::String), // type drift
        ("bonus".to_string(), I18nLocalePlaceholderType::Integer), // unexpected
    ]);
    e_risky.previous_plural_forms = BTreeMap::from([
        (
            I18nLocalePluralCategory::One,
            "1 item {currency}".to_string(),
        ),
        (
            I18nLocalePluralCategory::Other,
            "{count} items {currency}".to_string(),
        ),
    ]);
    e_risky.next_plural_forms =
        BTreeMap::from([(I18nLocalePluralCategory::One, "1 item {bonus}".to_string())]); // missing Other
    e_risky.next_default_text =
        Some("السعر \u{202E} {bonus} {undeclared} oversized_text_budget".to_string());
    e_risky.max_char_width = Some(10);

    // Entry with empty translation text
    let mut e_empty = make_entry(
        "e_empty",
        "batch_risk",
        "zh-CN",
        "menu.empty.label",
        I18nLocaleCatalogDeltaOpKind::Add,
    );
    e_empty.next_default_text = Some("   ".to_string());
    e_empty.next_placeholders.clear();

    let mut vm = I18nLocaleCatalogDeltaPatchViewModel::new(vec![batch], vec![e_risky, e_empty]);
    let snap = vm.snapshot();
    assert_eq!(
        snap.summary.overall_verdict,
        I18nLocaleCatalogDeltaReviewVerdict::Blocked
    );
    assert!(!snap.batches[0].base_digest_matched);

    let risky = snap
        .items
        .iter()
        .find(|i| i.entry_id == "e_risky")
        .expect("risky item");
    assert_eq!(risky.contract_status, I18nLocaleContractStatus::Violated);
    assert!(!risky.approve_allowed);
    assert!(!risky.plural_diffs.is_empty());
    assert!(!risky.placeholder_diffs.is_empty());

    let kinds: BTreeSet<I18nLocaleCatalogDeltaRiskKind> =
        risky.risk_flags.iter().map(|r| r.kind).collect();
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::BaseDigestMismatch));
    assert!(!risky.precondition_matched);
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::MissingPluralOtherBranch));
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::PlaceholderMissing));
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::PlaceholderUnexpected));
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::PlaceholderTypeDrift));
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::LockedMessageProtectionViolation));
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::IllegalBidiControlChar));
    assert!(kinds.contains(&I18nLocaleCatalogDeltaRiskKind::CharWidthBudgetExceeded));

    let empty_item = snap
        .items
        .iter()
        .find(|i| i.entry_id == "e_empty")
        .expect("empty item");
    assert!(
        empty_item
            .risk_flags
            .iter()
            .any(|r| r.kind == I18nLocaleCatalogDeltaRiskKind::EmptyTranslationText)
    );

    // Attempt to approve e_risky must be strictly blocked
    let err = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
            entry_id: "e_risky".to_string(),
            target: I18nLocaleCatalogDeltaDecisionTarget::Approve,
            reason: Some("try approve".to_string()),
        })
        .expect_err("blocking risk must prevent approve");
    assert!(matches!(
        err,
        I18nLocaleCatalogDeltaPatchError::ApproveBlocked { .. }
    ));

    // Resolve all blocking risks on e_empty, then approve succeeds
    let blocking_ids: Vec<String> = empty_item
        .risk_flags
        .iter()
        .filter(|r| r.severity == I18nLocaleCatalogDeltaRiskSeverity::Blocking)
        .map(|r| r.risk_id.clone())
        .collect();
    for rid in blocking_ids {
        vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SetRiskResolved {
            entry_id: "e_empty".to_string(),
            risk_id: rid,
            resolved: true,
        })
        .expect("resolve risk");
    }
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
        entry_id: "e_empty".to_string(),
        target: I18nLocaleCatalogDeltaDecisionTarget::Approve,
        reason: Some("resolved and approved".to_string()),
    })
    .expect("preview approve after resolving blocking risks");
}

#[test]
fn e5_i18n_locale_catalog_delta_annotation_crud_lifecycle() {
    let batch = make_batch("batch_ann", 1, "base_1", Some("base_1"));
    let entry = make_entry(
        "e_ann",
        "batch_ann",
        "zh-CN",
        "dialog.chapter1.intro",
        I18nLocaleCatalogDeltaOpKind::Modify,
    );

    let mut vm = I18nLocaleCatalogDeltaPatchViewModel::new(vec![batch], vec![entry]);
    let digest_initial = vm.state_digest_blake3();

    // Create annotation
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::UpsertAnnotation {
        entry_id: "e_ann".to_string(),
        annotation: I18nLocaleCatalogDeltaAnnotationInput {
            annotation_id: "ann_01".to_string(),
            author: "reviewer_a".to_string(),
            logical_tick: 100,
            body: "请确认语气是否与主线一致".to_string(),
            linked_risk_code: Some("TONE_CHECK".to_string()),
        },
    })
    .expect("create annotation");
    let snap1 = vm.snapshot();
    assert_eq!(snap1.summary.annotation_total, 1);
    assert_eq!(snap1.items[0].annotations.len(), 1);
    assert_eq!(
        snap1.items[0].annotations[0].body,
        "请确认语气是否与主线一致"
    );
    assert_ne!(vm.state_digest_blake3(), digest_initial);

    // Update existing annotation in place
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::UpsertAnnotation {
        entry_id: "e_ann".to_string(),
        annotation: I18nLocaleCatalogDeltaAnnotationInput {
            annotation_id: "ann_01".to_string(),
            author: "reviewer_a".to_string(),
            logical_tick: 105,
            body: "已核对，语气一致".to_string(),
            linked_risk_code: None,
        },
    })
    .expect("update annotation");
    let snap2 = vm.snapshot();
    assert_eq!(snap2.summary.annotation_total, 1);
    assert_eq!(snap2.items[0].annotations[0].logical_tick, 105);
    assert_eq!(snap2.items[0].annotations[0].body, "已核对，语气一致");

    // Empty body rejected
    let empty_err = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::UpsertAnnotation {
            entry_id: "e_ann".to_string(),
            annotation: I18nLocaleCatalogDeltaAnnotationInput {
                annotation_id: "ann_02".to_string(),
                author: "reviewer_b".to_string(),
                logical_tick: 106,
                body: "   ".to_string(),
                linked_risk_code: None,
            },
        })
        .expect_err("empty body must fail");
    assert!(matches!(
        empty_err,
        I18nLocaleCatalogDeltaPatchError::InvalidAnnotation { .. }
    ));

    // Remove annotation
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::RemoveAnnotation {
        entry_id: "e_ann".to_string(),
        annotation_id: "ann_01".to_string(),
    })
    .expect("remove annotation");
    assert_eq!(vm.snapshot().summary.annotation_total, 0);

    // Removing again returns AnnotationNotFound
    let missing_err = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::RemoveAnnotation {
            entry_id: "e_ann".to_string(),
            annotation_id: "ann_01".to_string(),
        })
        .expect_err("missing annotation");
    assert!(matches!(
        missing_err,
        I18nLocaleCatalogDeltaPatchError::AnnotationNotFound { .. }
    ));
}

#[test]
fn e5_i18n_locale_catalog_delta_single_and_batch_two_phase_blake3_token_machine() {
    let batch = make_batch("batch_tok", 1, "base_tok", Some("base_tok"));
    let e1 = make_entry(
        "e_1",
        "batch_tok",
        "zh-CN",
        "ui.ok",
        I18nLocaleCatalogDeltaOpKind::Modify,
    );
    let e2 = make_entry(
        "e_2",
        "batch_tok",
        "zh-CN",
        "ui.cancel",
        I18nLocaleCatalogDeltaOpKind::Add,
    );
    let mut e3 = make_entry(
        "e_3",
        "batch_tok",
        "zh-CN",
        "ui.apply",
        I18nLocaleCatalogDeltaOpKind::Modify,
    );
    e3.applied_to_active = true;

    let mut vm = I18nLocaleCatalogDeltaPatchViewModel::new(vec![batch], vec![e1, e2, e3]);

    // 1. Single entry two-phase Approve
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
        entry_id: "e_1".to_string(),
        target: I18nLocaleCatalogDeltaDecisionTarget::Approve,
        reason: Some("LGTM".to_string()),
    })
    .expect("preview e_1");
    let state_digest_before_req = vm.state_digest_blake3();
    let req_out = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::RequestConfirmation)
        .expect("request confirmation");
    assert_eq!(
        req_out.phase,
        I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation
    );
    let token = req_out.confirmation_token.clone().expect("token");
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|c| c.is_ascii_hexdigit()));

    // Verify independent token helper is deterministic
    let item_e1 = vm
        .snapshot()
        .items
        .into_iter()
        .find(|i| i.entry_id == "e_1")
        .expect("e_1");
    let helper_tok_a = compute_i18n_locale_catalog_delta_decision_token(
        "e_1",
        &item_e1.item_digest_blake3,
        I18nLocaleCatalogDeltaDecisionTarget::Approve,
        &state_digest_before_req,
    );
    let helper_tok_b = compute_i18n_locale_catalog_delta_decision_token(
        "e_1",
        &item_e1.item_digest_blake3,
        I18nLocaleCatalogDeltaDecisionTarget::Approve,
        &state_digest_before_req,
    );
    assert_eq!(helper_tok_a, helper_tok_b);
    assert_eq!(helper_tok_a.len(), 64);

    // Wrong token rejected
    let bad_tok = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::ConfirmDecision {
            confirmation_token: "deadbeef".to_string(),
        })
        .expect_err("wrong token");
    assert!(matches!(
        bad_tok,
        I18nLocaleCatalogDeltaPatchError::InvalidConfirmationToken { .. }
    ));

    // Correct token commits & emits intent
    let commit_out = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::ConfirmDecision {
            confirmation_token: token,
        })
        .expect("confirm e_1");
    assert_eq!(
        commit_out.phase,
        I18nLocaleCatalogDeltaReviewPhase::Approved
    );
    assert!(matches!(
        commit_out.emitted_intent,
        Some(I18nLocaleCatalogDeltaPatchIntent::CommitDecision {
            decision: I18nLocaleCatalogDeltaDecisionTarget::Approve,
            ..
        })
    ));

    // 2. Batch two-phase Reject on e_2 & e_3
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewBatchDecision {
        entry_ids: vec!["e_3".to_string(), "e_2".to_string()],
        target: I18nLocaleCatalogDeltaDecisionTarget::Reject,
        reason: Some("术语不统一".to_string()),
    })
    .expect("preview batch");
    let state_digest_before_batch_req = vm.state_digest_blake3();
    let batch_req = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::RequestBatchConfirmation)
        .expect("request batch confirmation");
    assert_eq!(
        batch_req.batch_phase,
        I18nLocaleCatalogDeltaReviewPhase::AwaitingConfirmation
    );
    let batch_token = batch_req
        .batch_confirmation_token
        .clone()
        .expect("batch token");
    assert_eq!(batch_token.len(), 64);
    assert!(batch_token.chars().all(|c| c.is_ascii_hexdigit()));

    let batch_helper_a = compute_i18n_locale_catalog_delta_batch_token(
        &["e_2".to_string(), "e_3".to_string()],
        I18nLocaleCatalogDeltaDecisionTarget::Reject,
        &state_digest_before_batch_req,
    );
    let batch_helper_b = compute_i18n_locale_catalog_delta_batch_token(
        &["e_3".to_string(), "e_2".to_string()],
        I18nLocaleCatalogDeltaDecisionTarget::Reject,
        &state_digest_before_batch_req,
    );
    assert_eq!(batch_helper_a, batch_helper_b);

    let batch_commit = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::ConfirmBatchDecision {
            confirmation_token: batch_token,
        })
        .expect("confirm batch");
    assert_eq!(
        batch_commit.batch_phase,
        I18nLocaleCatalogDeltaReviewPhase::Rejected
    );
    assert!(matches!(
        batch_commit.emitted_intent,
        Some(I18nLocaleCatalogDeltaPatchIntent::CommitBatchDecision {
            decision: I18nLocaleCatalogDeltaDecisionTarget::Reject,
            ..
        })
    ));

    // 3. Rollback on applied e_3 succeeds, rollback on non-applied e_2 fails
    let rb_fail = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
            entry_id: "e_2".to_string(),
            target: I18nLocaleCatalogDeltaDecisionTarget::Rollback,
            reason: None,
        })
        .expect_err("rollback non-applied must fail");
    assert!(matches!(
        rb_fail,
        I18nLocaleCatalogDeltaPatchError::RollbackNotAvailable { .. }
    ));

    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::PreviewDecision {
        entry_id: "e_3".to_string(),
        target: I18nLocaleCatalogDeltaDecisionTarget::Rollback,
        reason: Some("回滚线上文案".to_string()),
    })
    .expect("preview rollback e_3");
    let rb_tok = vm
        .dispatch(I18nLocaleCatalogDeltaPatchAction::RequestConfirmation)
        .expect("req rb")
        .confirmation_token
        .expect("rb token");
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::ConfirmDecision {
        confirmation_token: rb_tok,
    })
    .expect("confirm rb");

    let intents = vm.drain_pending_intents();
    assert_eq!(intents.len(), 3);
    assert!(vm.pending_intents().is_empty());

    let final_snap = vm.snapshot();
    assert_eq!(final_snap.summary.approved_count, 1);
    assert_eq!(final_snap.summary.rejected_count, 1);
    assert_eq!(final_snap.summary.rolled_back_count, 1);
}

#[test]
fn e5_i18n_locale_catalog_delta_exports_buffer_reuse_roundtrip_and_strict_rejection() {
    let batch = make_batch("batch_io", 3, "base_io", Some("base_io"));
    let mut entry = make_entry(
        "e_io",
        "batch_io",
        "zh-CN",
        "quest.reward.gold",
        I18nLocaleCatalogDeltaOpKind::Modify,
    );
    entry.previous_plural_forms = BTreeMap::from([(
        I18nLocalePluralCategory::Other,
        "{name} gained gold".to_string(),
    )]);
    entry.next_plural_forms = BTreeMap::from([(
        I18nLocalePluralCategory::Other,
        "{name} 获得了金币".to_string(),
    )]);

    let mut vm = I18nLocaleCatalogDeltaPatchViewModel::new(vec![batch], vec![entry]);
    vm.dispatch(I18nLocaleCatalogDeltaPatchAction::SelectEntry {
        entry_id: Some("e_io".to_string()),
    })
    .expect("select");
    let snap = vm.snapshot();
    assert_eq!(
        snap.schema_version,
        I18N_LOCALE_CATALOG_DELTA_VIEW_SCHEMA_VERSION
    );
    assert_eq!(snap.selected_entry_id.as_deref(), Some("e_io"));

    // JSON / RON / Summary *_into buffer reuse byte-identical checks
    let json = format_i18n_locale_catalog_delta_patch_view_json(&snap);
    let mut json_buf = String::from("stale_prefix_data");
    format_i18n_locale_catalog_delta_patch_view_json_into(&snap, &mut json_buf);
    assert_eq!(json, json_buf);
    assert!(json.ends_with('\n') && !json.contains('\r'));

    let ron = format_i18n_locale_catalog_delta_patch_view_ron(&snap);
    let mut ron_buf = String::from("stale_ron_data");
    format_i18n_locale_catalog_delta_patch_view_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(ron.ends_with('\n') && !ron.contains('\r'));

    let summary = format_i18n_locale_catalog_delta_patch_summary(&snap);
    let mut summary_buf = String::from("stale_summary");
    format_i18n_locale_catalog_delta_patch_summary_into(&snap, &mut summary_buf);
    assert_eq!(summary, summary_buf);
    assert!(summary.ends_with('\n') && !summary.contains('\r'));
    assert!(summary.contains("I18nLocaleCatalogDeltaPatchView v1"));
    assert!(summary.contains("plural_changes=1"));

    // Strict roundtrip
    let decoded_json =
        parse_i18n_locale_catalog_delta_patch_view_json_strict(&json).expect("json decode");
    let decoded_ron =
        parse_i18n_locale_catalog_delta_patch_view_ron_strict(&ron).expect("ron decode");
    assert_eq!(decoded_json, snap);
    assert_eq!(decoded_ron, snap);

    // Reject unknown field (JSON & RON)
    let unknown_json = json.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue_field\":42",
        1,
    );
    assert!(matches!(
        parse_i18n_locale_catalog_delta_patch_view_json_strict(&unknown_json),
        Err(I18nLocaleCatalogDeltaPatchCodecError::UnknownField { .. })
    ));

    let unknown_ron = ron.replacen("schema_version:", "rogue_field: 42, schema_version:", 1);
    assert!(matches!(
        parse_i18n_locale_catalog_delta_patch_view_ron_strict(&unknown_ron),
        Err(I18nLocaleCatalogDeltaPatchCodecError::UnknownField { .. })
    ));

    // Reject float
    let float_json = json.replacen("\"view_revision\":1", "\"view_revision\":1.25", 1);
    assert!(matches!(
        parse_i18n_locale_catalog_delta_patch_view_json_strict(&float_json),
        Err(I18nLocaleCatalogDeltaPatchCodecError::FloatForbidden { .. })
    ));

    // Reject tampered view_digest_blake3
    let tampered_view = json.replacen(
        &snap.view_digest_blake3,
        "0000000000000000000000000000000000000000000000000000000000000000",
        1,
    );
    assert!(matches!(
        parse_i18n_locale_catalog_delta_patch_view_json_strict(&tampered_view),
        Err(I18nLocaleCatalogDeltaPatchCodecError::DigestMismatch { .. })
    ));

    // Reject tampered item_digest_blake3
    let tampered_item = ron.replacen(
        &snap.items[0].item_digest_blake3,
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        1,
    );
    assert!(matches!(
        parse_i18n_locale_catalog_delta_patch_view_ron_strict(&tampered_item),
        Err(I18nLocaleCatalogDeltaPatchCodecError::DigestMismatch { .. })
    ));
}
