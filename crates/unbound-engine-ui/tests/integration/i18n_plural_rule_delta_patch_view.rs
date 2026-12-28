use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION, I18nLocalePluralRuleState,
    I18nPlaceholderContractState, I18nPlaceholderSlotState, I18nPluralBranchState,
    I18nPluralCategory, I18nPluralPlaceholderType, I18nPluralRuleDeltaAnnotationInput,
    I18nPluralRuleDeltaApprovalPolicy, I18nPluralRuleDeltaFilter, I18nPluralRuleDeltaItemInput,
    I18nPluralRuleDeltaItemKind, I18nPluralRuleDeltaOpKind, I18nPluralRuleDeltaPagination,
    I18nPluralRuleDeltaPatchAction, I18nPluralRuleDeltaPatchBatchInput,
    I18nPluralRuleDeltaPatchCodecError, I18nPluralRuleDeltaPatchError,
    I18nPluralRuleDeltaPatchIntent, I18nPluralRuleDeltaPatchViewModel,
    I18nPluralRuleDeltaSortOrder, I18nPluralRuleDiffLineKind, I18nPluralRulePolicyViolationLevel,
    I18nPluralRuleReviewStatus, I18nPluralRuleReviewVerdict, I18nPluralRuleRiskKind,
    I18nPluralRuleStatusBadge, compare_i18n_plural_rule_delta_patch_views,
    compute_i18n_plural_rule_delta_audit_hash_hex,
    compute_i18n_plural_rule_delta_content_blake3_hex,
    compute_i18n_plural_rule_delta_payload_blake3_hex, format_i18n_plural_rule_delta_patch_summary,
    format_i18n_plural_rule_delta_patch_summary_into,
    format_i18n_plural_rule_delta_patch_view_json,
    format_i18n_plural_rule_delta_patch_view_json_into,
    format_i18n_plural_rule_delta_patch_view_ron,
    format_i18n_plural_rule_delta_patch_view_ron_into,
    parse_i18n_plural_rule_delta_patch_view_json_strict,
    parse_i18n_plural_rule_delta_patch_view_ron_strict,
    rehearse_i18n_plural_rule_delta_patch_rollback,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn seal(mut batch: I18nPluralRuleDeltaPatchBatchInput) -> I18nPluralRuleDeltaPatchBatchInput {
    let payload = compute_i18n_plural_rule_delta_payload_blake3_hex(&batch);
    let content = compute_i18n_plural_rule_delta_content_blake3_hex(&batch, &payload);
    let audit = compute_i18n_plural_rule_delta_audit_hash_hex(&batch, &content);
    batch.payload_blake3_hex = payload;
    batch.content_blake3_hex = content;
    batch.audit_hash = Some(audit);
    batch
}

fn make_locale_rule(locale: &str, protected: bool) -> I18nLocalePluralRuleState {
    I18nLocalePluralRuleState {
        locale: locale.to_owned(),
        branches: vec![
            I18nPluralBranchState {
                category: I18nPluralCategory::One,
                condition_expr: "n == 1".to_owned(),
            },
            I18nPluralBranchState {
                category: I18nPluralCategory::Other,
                condition_expr: String::new(),
            },
        ],
        protected,
        notes: Some("CLDR canonical".to_owned()),
    }
}

fn make_contract(
    key: &str,
    protected: bool,
    extra_slot: Option<(&str, I18nPluralPlaceholderType, bool)>,
) -> I18nPlaceholderContractState {
    let mut slots = BTreeMap::new();
    slots.insert(
        "count".to_owned(),
        I18nPlaceholderSlotState {
            name: "count".to_owned(),
            value_type: I18nPluralPlaceholderType::Uint,
            required: true,
            plural_driver: true,
            format_hint: Some("integer".to_owned()),
        },
    );
    if let Some((name, vtype, req)) = extra_slot {
        slots.insert(
            name.to_owned(),
            I18nPlaceholderSlotState {
                name: name.to_owned(),
                value_type: vtype,
                required: req,
                plural_driver: false,
                format_hint: None,
            },
        );
    }
    I18nPlaceholderContractState {
        message_key: key.to_owned(),
        slots,
        plural_required: true,
        allow_extra_placeholders: true,
        protected,
        tags: BTreeSet::from(["l10n".to_owned()]),
    }
}

fn sample_clean_batch() -> I18nPluralRuleDeltaPatchBatchInput {
    let mut prefixes = BTreeSet::new();
    prefixes.insert("sys.".to_owned());
    prefixes.insert("engine.core.".to_owned());

    let before_quest = make_contract("quest.loot.coins", false, None);
    let after_quest = make_contract(
        "quest.loot.coins",
        false,
        Some(("bonus", I18nPluralPlaceholderType::String, false)),
    );

    seal(I18nPluralRuleDeltaPatchBatchInput {
        schema_version: I18N_PLURAL_RULE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
        patch_id: "plural-patch-2026-001".to_owned(),
        sequence: 12,
        workspace_id: "ws-survivor-i18n".to_owned(),
        base_locale: "en-US".to_owned(),
        target_base_locale: "en-US".to_owned(),
        base_revision: 40,
        target_revision: 41,
        expected_base_revision: Some(40),
        base_snapshot_blake3_hex: hex64('a'),
        expected_base_snapshot_blake3_hex: Some(hex64('a')),
        target_snapshot_blake3_hex: hex64('b'),
        payload_blake3_hex: String::new(),
        content_blake3_hex: String::new(),
        prev_audit_hash: Some(hex64('1')),
        expected_prev_audit_hash: Some(hex64('1')),
        audit_hash: None,
        author: "i18n-lead".to_owned(),
        reason: "Add Polish plural rule, optional bonus slot, and metadata tag".to_owned(),
        protected_key_prefixes: prefixes,
        approval_policy: I18nPluralRuleDeltaApprovalPolicy::default(),
        approval_notes: vec!["qa-signed".to_owned(), "cldr-v46".to_owned()],
        items: vec![
            I18nPluralRuleDeltaItemInput {
                item_id: "item-01".to_owned(),
                kind: I18nPluralRuleDeltaItemKind::LocalePluralRule,
                op: I18nPluralRuleDeltaOpKind::Add,
                subject: "pl-PL".to_owned(),
                group_key: "locales".to_owned(),
                before_locale_rule: None,
                after_locale_rule: Some(make_locale_rule("pl-PL", false)),
                before_contract: None,
                after_contract: None,
                before_value: None,
                after_value: None,
                conflict_reason: None,
                is_idempotent_replay: false,
                tags: BTreeSet::from(["cldr".to_owned(), "slavic".to_owned()]),
            },
            I18nPluralRuleDeltaItemInput {
                item_id: "item-02".to_owned(),
                kind: I18nPluralRuleDeltaItemKind::PlaceholderContract,
                op: I18nPluralRuleDeltaOpKind::Update,
                subject: "quest.loot.coins".to_owned(),
                group_key: "contracts".to_owned(),
                before_locale_rule: None,
                after_locale_rule: None,
                before_contract: Some(before_quest),
                after_contract: Some(after_quest),
                before_value: None,
                after_value: None,
                conflict_reason: None,
                is_idempotent_replay: false,
                tags: BTreeSet::from(["quest".to_owned()]),
            },
            I18nPluralRuleDeltaItemInput {
                item_id: "item-03".to_owned(),
                kind: I18nPluralRuleDeltaItemKind::Metadata,
                op: I18nPluralRuleDeltaOpKind::Update,
                subject: "cldr_version".to_owned(),
                group_key: "meta".to_owned(),
                before_locale_rule: None,
                after_locale_rule: None,
                before_contract: None,
                after_contract: None,
                before_value: Some("45.0".to_owned()),
                after_value: Some("46.0".to_owned()),
                conflict_reason: None,
                is_idempotent_replay: false,
                tags: BTreeSet::from(["release".to_owned()]),
            },
        ],
    })
}

#[test]
fn integration_two_phase_workflow_concurrency_replay_and_annotations_crud() {
    let batch = sample_clean_batch();
    let mut vm = I18nPluralRuleDeltaPatchViewModel::from_batch(&batch);
    let v1 = vm.view();
    assert_eq!(v1.view_revision, 1);
    assert!(v1.summary.can_approve_batch);
    assert_eq!(v1.summary.total_items, 3);
    assert_eq!(v1.summary.integrity_coverage_bps, 10_000);

    // Phase 1: Request item-01 approval
    let req = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::RequestItemDecision {
            item_id: "item-01".to_owned(),
            verdict: I18nPluralRuleReviewVerdict::Approve,
            actor: "alice".to_owned(),
            note: "pl-PL branches verified".to_owned(),
            expected_view_revision: 1,
        })
        .expect("request item-01 approve");
    assert_eq!(req.view_revision, 2);
    let token = match &req.intents[0] {
        I18nPluralRuleDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    assert_eq!(token.len(), 64);

    // Optimistic concurrency conflict check
    let conflict = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::ConfirmItemDecision {
            item_id: "item-01".to_owned(),
            confirm_token: token.clone(),
            expected_view_revision: 1,
        })
        .expect_err("stale revision must fail");
    assert!(matches!(
        conflict,
        I18nPluralRuleDeltaPatchError::RevisionConflict {
            expected: 1,
            actual: 2
        }
    ));

    // Wrong confirm token rejected
    let bad_tok = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::ConfirmItemDecision {
            item_id: "item-01".to_owned(),
            confirm_token: hex64('f'),
            expected_view_revision: 2,
        })
        .expect_err("wrong token must fail");
    assert!(matches!(
        bad_tok,
        I18nPluralRuleDeltaPatchError::InvalidConfirmToken { .. }
    ));

    // Phase 2: Confirm item-01 approval
    let commit = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::ConfirmItemDecision {
            item_id: "item-01".to_owned(),
            confirm_token: token.clone(),
            expected_view_revision: 2,
        })
        .expect("confirm item-01 approve");
    assert_eq!(commit.view_revision, 3);

    // Anti-replay check: reusing the consumed token fails
    let replay = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::ConfirmItemDecision {
            item_id: "item-01".to_owned(),
            confirm_token: token,
            expected_view_revision: 3,
        })
        .expect_err("token replay must fail");
    assert!(matches!(
        replay,
        I18nPluralRuleDeltaPatchError::TokenAlreadyConsumed { .. }
    ));

    // Defer & cancel flow on item-02
    let req2 = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::RequestItemDecision {
            item_id: "item-02".to_owned(),
            verdict: I18nPluralRuleReviewVerdict::Defer,
            actor: "bob".to_owned(),
            note: "hold for QA".to_owned(),
            expected_view_revision: 3,
        })
        .expect("request defer");
    assert_eq!(req2.view_revision, 4);
    let cancel2 = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::CancelItemDecision {
            item_id: "item-02".to_owned(),
            expected_view_revision: 4,
        })
        .expect("cancel defer");
    assert_eq!(cancel2.view_revision, 5);
    assert_eq!(
        vm.view()
            .items
            .iter()
            .find(|i| i.item_id == "item-02")
            .unwrap()
            .review_status,
        I18nPluralRuleReviewStatus::Unreviewed
    );

    // Batch two-phase approval
    let breq = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::RequestBatchDecision {
            verdict: I18nPluralRuleReviewVerdict::Approve,
            actor: "release-mgr".to_owned(),
            note: "ship batch".to_owned(),
            expected_view_revision: 5,
        })
        .expect("request batch approve");
    let btok = match &breq.intents[0] {
        I18nPluralRuleDeltaPatchIntent::BatchDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    let bcommit = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::ConfirmBatchDecision {
            confirm_token: btok,
            expected_view_revision: 6,
        })
        .expect("confirm batch approve");
    assert_eq!(bcommit.view_revision, 7);
    assert_eq!(
        vm.view().summary.review_status,
        I18nPluralRuleReviewStatus::Approved
    );

    // Annotations CRUD
    let add_ann = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::AddAnnotation {
            input: I18nPluralRuleDeltaAnnotationInput {
                annotation_id: "ann-01".to_owned(),
                item_id: Some("item-02".to_owned()),
                author: "carol".to_owned(),
                body: "Optional bonus slot is backwards-compatible".to_owned(),
            },
            expected_view_revision: 7,
        })
        .expect("add annotation");
    assert_eq!(add_ann.view_revision, 8);

    let dup_ann = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::AddAnnotation {
            input: I18nPluralRuleDeltaAnnotationInput {
                annotation_id: "ann-01".to_owned(),
                item_id: None,
                author: "carol".to_owned(),
                body: "dup".to_owned(),
            },
            expected_view_revision: 8,
        })
        .expect_err("duplicate annotation rejected");
    assert!(matches!(
        dup_ann,
        I18nPluralRuleDeltaPatchError::DuplicateAnnotationId { .. }
    ));

    let upd_ann = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::UpdateAnnotation {
            annotation_id: "ann-01".to_owned(),
            body: "Updated note: verified with runtime formatter".to_owned(),
            expected_view_revision: 8,
        })
        .expect("update annotation");
    assert_eq!(upd_ann.view_revision, 9);
    assert_eq!(
        vm.view().annotations.get("ann-01").unwrap().body,
        "Updated note: verified with runtime formatter"
    );

    let del_ann = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::DeleteAnnotation {
            annotation_id: "ann-01".to_owned(),
            expected_view_revision: 9,
        })
        .expect("delete annotation");
    assert_eq!(del_ann.view_revision, 10);
    assert!(vm.view().annotations.is_empty());
}

#[test]
fn integration_security_gates_protected_prefix_plural_completeness_contract_drift_and_tamper() {
    let mut batch = sample_clean_batch();
    // Baseline drift + revision regression
    batch.expected_base_revision = Some(39);
    batch.expected_base_snapshot_blake3_hex = Some(hex64('c'));
    batch.target_revision = 35;

    // 1) Protected key prefix removal without permission
    batch.items.push(I18nPluralRuleDeltaItemInput {
        item_id: "item-prot".to_owned(),
        kind: I18nPluralRuleDeltaItemKind::ProtectedKeyPrefix,
        op: I18nPluralRuleDeltaOpKind::Remove,
        subject: "sys.".to_owned(),
        group_key: "policy".to_owned(),
        before_locale_rule: None,
        after_locale_rule: None,
        before_contract: None,
        after_contract: None,
        before_value: Some("sys.".to_owned()),
        after_value: None,
        conflict_reason: None,
        is_idempotent_replay: false,
        tags: BTreeSet::new(),
    });

    // 2) Plural rule missing Other + duplicate One + invalid condition
    batch.items.push(I18nPluralRuleDeltaItemInput {
        item_id: "item-plural-bad".to_owned(),
        kind: I18nPluralRuleDeltaItemKind::LocalePluralRule,
        op: I18nPluralRuleDeltaOpKind::Add,
        subject: "ru-RU".to_owned(),
        group_key: "locales".to_owned(),
        before_locale_rule: None,
        after_locale_rule: Some(I18nLocalePluralRuleState {
            locale: "ru-RU".to_owned(),
            branches: vec![
                I18nPluralBranchState {
                    category: I18nPluralCategory::One,
                    condition_expr: "n % 10 == 1".to_owned(),
                },
                I18nPluralBranchState {
                    category: I18nPluralCategory::One,
                    condition_expr: String::new(),
                },
            ],
            protected: false,
            notes: None,
        }),
        before_contract: None,
        after_contract: None,
        before_value: None,
        after_value: None,
        conflict_reason: None,
        is_idempotent_replay: false,
        tags: BTreeSet::new(),
    });

    // 3) Breaking placeholder contract on protected prefix + conflict
    let before_sys = make_contract("sys.error.count", true, None);
    let mut after_sys = before_sys.clone();
    after_sys.slots.get_mut("count").unwrap().value_type = I18nPluralPlaceholderType::String;
    after_sys.allow_extra_placeholders = false;
    batch.items.push(I18nPluralRuleDeltaItemInput {
        item_id: "item-contract-bad".to_owned(),
        kind: I18nPluralRuleDeltaItemKind::PlaceholderContract,
        op: I18nPluralRuleDeltaOpKind::Update,
        subject: "sys.error.count".to_owned(),
        group_key: "contracts".to_owned(),
        before_locale_rule: None,
        after_locale_rule: None,
        before_contract: Some(before_sys),
        after_contract: Some(after_sys),
        before_value: None,
        after_value: None,
        conflict_reason: Some("concurrent update from patch-40b".to_owned()),
        is_idempotent_replay: false,
        tags: BTreeSet::new(),
    });

    // Seal, then tamper payload digest to trigger anti-tamper gate
    let mut tampered = seal(batch);
    tampered.payload_blake3_hex = hex64('9');

    let mut vm = I18nPluralRuleDeltaPatchViewModel::from_batch(&tampered);
    let view = vm.view();
    assert!(!view.summary.payload_digest_valid);
    assert!(!view.summary.can_approve_batch);
    assert_eq!(
        view.summary.status_badge,
        I18nPluralRuleStatusBadge::DigestTampered
    );
    assert!(
        view.summary
            .batch_risk_flags
            .iter()
            .any(|f| f.kind == I18nPluralRuleRiskKind::BaselineDrift)
    );
    assert!(
        view.summary
            .batch_risk_flags
            .iter()
            .any(|f| f.kind == I18nPluralRuleRiskKind::RevisionRegression)
    );
    assert!(
        view.summary
            .batch_risk_flags
            .iter()
            .any(|f| f.kind == I18nPluralRuleRiskKind::PayloadDigestMismatch)
    );
    assert_eq!(view.summary.plural_incomplete_items, 1);
    assert_eq!(view.summary.contract_breaking_items, 1);
    assert_eq!(view.summary.conflict_items, 1);

    // Blocking item cannot be approved, but CAN be rejected
    let err = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::RequestItemDecision {
            item_id: "item-plural-bad".to_owned(),
            verdict: I18nPluralRuleReviewVerdict::Approve,
            actor: "reviewer".to_owned(),
            note: "should block".to_owned(),
            expected_view_revision: 1,
        })
        .expect_err("blocking item approve must fail");
    assert!(matches!(
        err,
        I18nPluralRuleDeltaPatchError::BlockingItemCannotBeApproved { .. }
    ));

    vm.dispatch(I18nPluralRuleDeltaPatchAction::RequestItemDecision {
        item_id: "item-plural-bad".to_owned(),
        verdict: I18nPluralRuleReviewVerdict::Reject,
        actor: "reviewer".to_owned(),
        note: "reject missing Other branch".to_owned(),
        expected_view_revision: 1,
    })
    .expect("blocking item reject must succeed");
}

#[test]
fn integration_filter_search_sort_pagination_version_diff_and_rollback_rehearsal() {
    let batch = sample_clean_batch();
    let mut vm = I18nPluralRuleDeltaPatchViewModel::from_batch(&batch);
    let before_view = vm.view();

    // Forward & reverse diff preview check on item-02
    let item02 = before_view
        .items
        .iter()
        .find(|i| i.item_id == "item-02")
        .unwrap();
    assert!(
        item02
            .forward_diff
            .iter()
            .any(|d| d.field == "slot.bonus" && d.kind == I18nPluralRuleDiffLineKind::Added)
    );
    assert!(
        item02
            .rollback_preview
            .reverse_diff_lines
            .iter()
            .any(|d| d.field == "slot.bonus" && d.kind == I18nPluralRuleDiffLineKind::Removed)
    );
    assert!(item02.rollback_preview.restorable);

    // Batch-level rollback rehearsal
    let rehearsal = rehearse_i18n_plural_rule_delta_patch_rollback(&before_view);
    assert!(rehearsal.can_rollback);
    assert_eq!(rehearsal.restorable_count, 3);
    assert_eq!(rehearsal.blocked_count, 0);
    assert_eq!(rehearsal.steps.len(), 3);
    assert_eq!(rehearsal.rehearsal_digest_blake3_hex.len(), 64);

    // ASCII case-insensitive search + kind filter
    vm.dispatch(I18nPluralRuleDeltaPatchAction::SetFilter(
        I18nPluralRuleDeltaFilter {
            search_query: "SLAVIC".to_owned(),
            kinds: BTreeSet::from([I18nPluralRuleDeltaItemKind::LocalePluralRule]),
            ..I18nPluralRuleDeltaFilter::default()
        },
    ))
    .expect("set filter");
    let filtered_view = vm.view();
    assert_eq!(filtered_view.summary.filtered_items, 1);
    assert_eq!(filtered_view.items[0].item_id, "item-01");

    // Reset filter, sort desc, paginate 2 per page
    vm.dispatch(I18nPluralRuleDeltaPatchAction::ResetFilter)
        .expect("reset filter");
    vm.dispatch(I18nPluralRuleDeltaPatchAction::SetSortOrder(
        I18nPluralRuleDeltaSortOrder::ItemIdDesc,
    ))
    .expect("sort desc");
    vm.dispatch(I18nPluralRuleDeltaPatchAction::SetPagination(
        I18nPluralRuleDeltaPagination {
            page: 1,
            page_size: 2,
        },
    ))
    .expect("paginate");
    let p1 = vm.view();
    assert_eq!(p1.total_pages, 2);
    assert_eq!(p1.items.len(), 2);
    assert_eq!(p1.items[0].item_id, "item-03");
    assert_eq!(p1.items[1].item_id, "item-02");

    // Reset pagination, mutate state, and compare views across versions
    vm.dispatch(I18nPluralRuleDeltaPatchAction::SetPagination(
        I18nPluralRuleDeltaPagination::default(),
    ))
    .expect("reset page");
    let rev = vm.view().view_revision;
    let req = vm
        .dispatch(I18nPluralRuleDeltaPatchAction::RequestItemDecision {
            item_id: "item-03".to_owned(),
            verdict: I18nPluralRuleReviewVerdict::Rollback,
            actor: "ops".to_owned(),
            note: "revert metadata".to_owned(),
            expected_view_revision: rev,
        })
        .expect("request rollback");
    let tok = match &req.intents[0] {
        I18nPluralRuleDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(I18nPluralRuleDeltaPatchAction::ConfirmItemDecision {
        item_id: "item-03".to_owned(),
        confirm_token: tok,
        expected_view_revision: rev + 1,
    })
    .expect("confirm rollback");
    vm.dispatch(I18nPluralRuleDeltaPatchAction::AddAnnotation {
        input: I18nPluralRuleDeltaAnnotationInput {
            annotation_id: "ann-diff".to_owned(),
            item_id: Some("item-03".to_owned()),
            author: "ops".to_owned(),
            body: "rolled back metadata".to_owned(),
        },
        expected_view_revision: rev + 2,
    })
    .expect("add annotation");

    let after_view = vm.view();
    let vdiff = compare_i18n_plural_rule_delta_patch_views(&before_view, &after_view);
    assert!(vdiff.changed_item_ids.contains("item-03"));
    assert_eq!(
        vdiff.status_transitions.get("item-03"),
        Some(&(
            I18nPluralRuleReviewStatus::Unreviewed,
            I18nPluralRuleReviewStatus::RolledBack
        ))
    );
    assert!(vdiff.added_annotation_ids.contains("ann-diff"));
    assert_eq!(vdiff.diff_digest_blake3_hex.len(), 64);

    // Filter by min_violation_level should return 0 on clean batch
    vm.dispatch(I18nPluralRuleDeltaPatchAction::SetFilter(
        I18nPluralRuleDeltaFilter {
            min_violation_level: Some(I18nPluralRulePolicyViolationLevel::Warning),
            ..I18nPluralRuleDeltaFilter::default()
        },
    ))
    .expect("filter by severity");
    assert_eq!(vm.view().summary.filtered_items, 0);
}

#[test]
fn integration_permutation_invariance_lf_exports_into_and_strict_codec_rejections() {
    let batch_a = sample_clean_batch();
    let mut batch_b = batch_a.clone();
    batch_b.items.reverse();
    batch_b.approval_notes.reverse();

    let view_a = I18nPluralRuleDeltaPatchViewModel::from_batch(&batch_a).view();
    let view_b = I18nPluralRuleDeltaPatchViewModel::from_batch(&batch_b).view();
    assert_eq!(view_a.view_digest_blake3_hex, view_b.view_digest_blake3_hex);
    assert_eq!(
        view_a.summary.expected_payload_blake3_hex,
        view_b.summary.expected_payload_blake3_hex
    );
    assert_eq!(
        view_a.summary.expected_content_blake3_hex,
        view_b.summary.expected_content_blake3_hex
    );

    // LF-only summary with *_into buffer reuse
    let mut buf = "STALE_GARBAGE\r\n".to_owned();
    format_i18n_plural_rule_delta_patch_summary_into(&view_a, &mut buf);
    assert!(!buf.contains("STALE_GARBAGE"));
    assert!(!buf.contains('\r'));
    assert_eq!(buf, format_i18n_plural_rule_delta_patch_summary(&view_a));

    // JSON *_into buffer reuse + strict roundtrip
    let mut json_buf = "OLD".to_owned();
    format_i18n_plural_rule_delta_patch_view_json_into(&view_a, &mut json_buf);
    assert_eq!(
        json_buf,
        format_i18n_plural_rule_delta_patch_view_json(&view_a)
    );
    assert_eq!(
        parse_i18n_plural_rule_delta_patch_view_json_strict(&json_buf).expect("json roundtrip"),
        view_a
    );

    // RON *_into buffer reuse + strict roundtrip
    let mut ron_buf = "OLD".to_owned();
    format_i18n_plural_rule_delta_patch_view_ron_into(&view_a, &mut ron_buf);
    assert_eq!(
        ron_buf,
        format_i18n_plural_rule_delta_patch_view_ron(&view_a)
    );
    assert_eq!(
        parse_i18n_plural_rule_delta_patch_view_ron_strict(&ron_buf).expect("ron roundtrip"),
        view_a
    );

    // Strict JSON rejection: trailing input
    let trailing = format!("{json_buf} extra");
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_view_json_strict(&trailing),
        Err(I18nPluralRuleDeltaPatchCodecError::TrailingInput { .. })
    ));

    // Strict JSON rejection: unknown field
    let unknown_field = json_buf.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue_field\":true",
        1,
    );
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_view_json_strict(&unknown_field),
        Err(I18nPluralRuleDeltaPatchCodecError::UnknownField { .. })
    ));

    // Strict JSON rejection: duplicate field
    let dup_field = json_buf.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_view_json_strict(&dup_field),
        Err(I18nPluralRuleDeltaPatchCodecError::DuplicateField { .. })
    ));

    // Strict JSON rejection: unsupported schema_version
    let wrong_schema = json_buf.replacen("\"schema_version\":1", "\"schema_version\":99", 1);
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_view_json_strict(&wrong_schema),
        Err(
            I18nPluralRuleDeltaPatchCodecError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            }
        )
    ));

    // Strict JSON rejection: tampered view digest
    let tampered_json = json_buf.replacen(&view_a.view_digest_blake3_hex, &hex64('e'), 1);
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_view_json_strict(&tampered_json),
        Err(I18nPluralRuleDeltaPatchCodecError::ViewDigestMismatch { .. })
    ));

    // Strict RON rejection: tampered view digest
    let tampered_ron = ron_buf.replacen(&view_a.view_digest_blake3_hex, &hex64('e'), 1);
    assert!(matches!(
        parse_i18n_plural_rule_delta_patch_view_ron_strict(&tampered_ron),
        Err(I18nPluralRuleDeltaPatchCodecError::ViewDigestMismatch { .. })
    ));
}
