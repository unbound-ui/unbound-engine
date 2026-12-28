use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    NARRATIVE_QUEST_DELTA_PATCH_BPS_SCALE, NARRATIVE_QUEST_DELTA_PATCH_DIGEST_HEX_LEN,
    NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION, NarrativeQuestDeltaAnnotationInput,
    NarrativeQuestDeltaApprovalPolicy, NarrativeQuestDeltaFilter, NarrativeQuestDeltaItemInput,
    NarrativeQuestDeltaItemKind, NarrativeQuestDeltaOpKind, NarrativeQuestDeltaPagination,
    NarrativeQuestDeltaPatchAction, NarrativeQuestDeltaPatchBatchInput,
    NarrativeQuestDeltaPatchCodecError, NarrativeQuestDeltaPatchError,
    NarrativeQuestDeltaPatchIntent, NarrativeQuestDeltaPatchViewModel,
    NarrativeQuestDeltaSortOrder, NarrativeQuestDeltaStageKind, NarrativeQuestDiffLineKind,
    NarrativeQuestPolicyViolationLevel, NarrativeQuestProtectionPolicy, NarrativeQuestRecordState,
    NarrativeQuestReviewStatus, NarrativeQuestReviewVerdict, NarrativeQuestRiskKind,
    NarrativeQuestStageState, compute_narrative_quest_delta_content_blake3_hex,
    compute_narrative_quest_delta_payload_blake3_hex, format_narrative_quest_delta_patch_summary,
    format_narrative_quest_delta_patch_summary_into, format_narrative_quest_delta_patch_view_json,
    format_narrative_quest_delta_patch_view_json_into, format_narrative_quest_delta_patch_view_ron,
    format_narrative_quest_delta_patch_view_ron_into, is_valid_narrative_quest_digest_hex,
    parse_narrative_quest_delta_patch_view_json_strict,
    parse_narrative_quest_delta_patch_view_ron_strict,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, NARRATIVE_QUEST_DELTA_PATCH_DIGEST_HEX_LEN).collect()
}

fn make_stage(
    stage_id: &str,
    kind: NarrativeQuestDeltaStageKind,
    targets: &[&str],
    protected_milestone: bool,
) -> NarrativeQuestStageState {
    NarrativeQuestStageState {
        stage_id: stage_id.to_owned(),
        kind,
        title_loc_key: format!("quest.stage.{stage_id}.title"),
        journal_loc_key: format!("quest.stage.{stage_id}.journal"),
        objective_count: 1,
        transition_targets: targets.iter().map(|s| (*s).to_owned()).collect(),
        required_flags: BTreeSet::new(),
        forbidden_flags: BTreeSet::new(),
        protected_milestone,
        tags: BTreeSet::from(["act1".to_owned()]),
    }
}

fn make_quest(
    quest_id: &str,
    protection: NarrativeQuestProtectionPolicy,
    tag: &str,
) -> NarrativeQuestRecordState {
    let mut stages = BTreeMap::new();
    stages.insert(
        "s0".to_owned(),
        make_stage("s0", NarrativeQuestDeltaStageKind::Start, &["s1"], false),
    );
    stages.insert(
        "s1".to_owned(),
        make_stage(
            "s1",
            NarrativeQuestDeltaStageKind::Checkpoint,
            &["s2"],
            true,
        ),
    );
    stages.insert(
        "s2".to_owned(),
        make_stage("s2", NarrativeQuestDeltaStageKind::Completed, &[], false),
    );
    NarrativeQuestRecordState {
        quest_id: quest_id.to_owned(),
        title_loc_key: format!("quest.{quest_id}.title"),
        summary_loc_key: format!("quest.{quest_id}.summary"),
        protection,
        entry_stage_id: "s0".to_owned(),
        protected_stage_ids: BTreeSet::from(["s1".to_owned()]),
        prerequisite_quest_ids: BTreeSet::new(),
        reward_tags: BTreeSet::from(["reward.gold".to_owned()]),
        tags: BTreeSet::from([tag.to_owned()]),
        metadata: BTreeMap::from([("chapter".to_owned(), "1".to_owned())]),
        stages,
    }
}

fn seal(mut batch: NarrativeQuestDeltaPatchBatchInput) -> NarrativeQuestDeltaPatchBatchInput {
    let payload = compute_narrative_quest_delta_payload_blake3_hex(&batch);
    let content = compute_narrative_quest_delta_content_blake3_hex(&batch, &payload);
    batch.payload_blake3_hex = payload;
    batch.content_blake3_hex = content;
    batch
}

fn sample_clean_batch() -> NarrativeQuestDeltaPatchBatchInput {
    let mut updated_beta = make_quest(
        "q.beta",
        NarrativeQuestProtectionPolicy::Standard,
        "beta-tag",
    );
    updated_beta.summary_loc_key = "quest.q.beta.summary.v2".to_owned();

    let items = vec![
        NarrativeQuestDeltaItemInput {
            item_id: "quest:q.alpha".to_owned(),
            item_kind: NarrativeQuestDeltaItemKind::QuestRecord,
            op_kind: NarrativeQuestDeltaOpKind::Add,
            quest_id: "q.alpha".to_owned(),
            before_quest: None,
            after_quest: Some(make_quest(
                "q.alpha",
                NarrativeQuestProtectionPolicy::Standard,
                "alpha-tag",
            )),
            before_value: None,
            after_value: None,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "add alpha side quest".to_owned(),
        },
        NarrativeQuestDeltaItemInput {
            item_id: "quest:q.beta".to_owned(),
            item_kind: NarrativeQuestDeltaItemKind::QuestRecord,
            op_kind: NarrativeQuestDeltaOpKind::Update,
            quest_id: "q.beta".to_owned(),
            before_quest: Some(make_quest(
                "q.beta",
                NarrativeQuestProtectionPolicy::Standard,
                "beta-tag",
            )),
            after_quest: Some(updated_beta),
            before_value: None,
            after_value: None,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "revise beta summary localization key".to_owned(),
        },
        NarrativeQuestDeltaItemInput {
            item_id: "locale:default".to_owned(),
            item_kind: NarrativeQuestDeltaItemKind::DefaultLocale,
            op_kind: NarrativeQuestDeltaOpKind::Update,
            quest_id: "__locale__".to_owned(),
            before_quest: None,
            after_quest: None,
            before_value: Some("en-US".to_owned()),
            after_value: Some("zh-CN".to_owned()),
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "switch workspace default narrative locale".to_owned(),
        },
    ];

    seal(NarrativeQuestDeltaPatchBatchInput {
        schema_version: NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION,
        patch_id: "nqdp-2026-042".to_owned(),
        sequence: 42,
        workspace_id: "ws-narrative".to_owned(),
        base_revision: 100,
        target_revision: 101,
        expected_base_revision: Some(100),
        base_default_locale: "en-US".to_owned(),
        target_default_locale: "zh-CN".to_owned(),
        base_snapshot_blake3_hex: hex64('1'),
        expected_base_snapshot_blake3_hex: Some(hex64('1')),
        target_snapshot_blake3_hex: hex64('2'),
        previous_snapshot_blake3_hex: Some(hex64('0')),
        author: "narrative-lead".to_owned(),
        reason: "chapter 1 quest delta batch".to_owned(),
        approval_token: Some("tok-batch-ok".to_owned()),
        approval_notes: vec!["note-b".to_owned(), "note-a".to_owned()],
        approval_policy: NarrativeQuestDeltaApprovalPolicy {
            protected_mainline_quest_ids: BTreeSet::from(["q.mainline".to_owned()]),
            known_quest_ids: BTreeSet::from([
                "q.mainline".to_owned(),
                "q.alpha".to_owned(),
                "q.beta".to_owned(),
            ]),
            ..NarrativeQuestDeltaApprovalPolicy::default()
        },
        items,
        payload_blake3_hex: String::new(),
        content_blake3_hex: String::new(),
    })
}

#[test]
fn integration_normal_flow_two_phase_apply_rollback_and_annotations_crud() {
    let batch = sample_clean_batch();
    let mut vm = NarrativeQuestDeltaPatchViewModel::from_batch(&batch);
    let initial = vm.view();
    assert_eq!(
        initial.schema_version,
        NARRATIVE_QUEST_DELTA_PATCH_VIEW_SCHEMA_VERSION
    );
    assert!(initial.batch_summary.payload_digest_valid);
    assert!(initial.batch_summary.content_digest_valid);
    assert_eq!(
        initial.batch_summary.integrity_coverage_bps,
        NARRATIVE_QUEST_DELTA_PATCH_BPS_SCALE
    );
    assert_eq!(initial.batch_summary.blocking_item_count, 0);
    assert_eq!(initial.batch_summary.reviewed_ratio_bps, 0);
    assert!(is_valid_narrative_quest_digest_hex(
        &initial.view_digest_blake3
    ));
    assert!(!initial.batch_summary.group_summaries.is_empty());

    // Optimistic concurrency rejects stale revision
    let stale = vm.dispatch(NarrativeQuestDeltaPatchAction::RequestItemDecision {
        item_id: "quest:q.alpha".to_owned(),
        verdict: NarrativeQuestReviewVerdict::Approve,
        actor: "reviewer".to_owned(),
        note: "ok".to_owned(),
        expected_view_revision: 999,
    });
    assert!(matches!(
        stale,
        Err(NarrativeQuestDeltaPatchError::RevisionConflict {
            expected: 999,
            actual: 1
        })
    ));

    // Phase 1 + wrong token + Phase 2 Approve
    let req = vm
        .dispatch(NarrativeQuestDeltaPatchAction::RequestItemDecision {
            item_id: "quest:q.alpha".to_owned(),
            verdict: NarrativeQuestReviewVerdict::Approve,
            actor: "reviewer".to_owned(),
            note: "verified alpha quest".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request approve");
    let token = match &req.intents[0] {
        NarrativeQuestDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    assert!(matches!(
        vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
            item_id: "quest:q.alpha".to_owned(),
            confirm_token: hex64('0'),
            expected_view_revision: vm.view_revision(),
        }),
        Err(NarrativeQuestDeltaPatchError::InvalidConfirmToken { .. })
    ));
    vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
        item_id: "quest:q.alpha".to_owned(),
        confirm_token: token.clone(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm approve");

    // Replaying consumed token is rejected
    assert!(matches!(
        vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
            item_id: "quest:q.alpha".to_owned(),
            confirm_token: token,
            expected_view_revision: vm.view_revision(),
        }),
        Err(NarrativeQuestDeltaPatchError::TokenAlreadyConsumed { .. })
    ));

    // Phase 1 + Cancel invalidates token
    let cancel_req = vm
        .dispatch(NarrativeQuestDeltaPatchAction::RequestItemDecision {
            item_id: "quest:q.beta".to_owned(),
            verdict: NarrativeQuestReviewVerdict::Rollback,
            actor: "reviewer".to_owned(),
            note: "rollback beta".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request rollback");
    let cancelled_token = match &cancel_req.intents[0] {
        NarrativeQuestDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(NarrativeQuestDeltaPatchAction::CancelItemDecision {
        item_id: "quest:q.beta".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("cancel rollback");
    assert!(matches!(
        vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
            item_id: "quest:q.beta".to_owned(),
            confirm_token: cancelled_token,
            expected_view_revision: vm.view_revision(),
        }),
        Err(NarrativeQuestDeltaPatchError::TokenAlreadyConsumed { .. })
    ));

    // Batch two-phase Rollback execution
    let batch_req = vm
        .dispatch(NarrativeQuestDeltaPatchAction::RequestBatchDecision {
            verdict: NarrativeQuestReviewVerdict::Rollback,
            actor: "narrative-lead".to_owned(),
            note: "revert batch".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request batch rollback");
    let batch_token = match &batch_req.intents[0] {
        NarrativeQuestDeltaPatchIntent::BatchDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmBatchDecision {
        confirm_token: batch_token,
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm batch rollback");

    // Annotations CRUD
    vm.dispatch(NarrativeQuestDeltaPatchAction::AddAnnotation {
        input: NarrativeQuestDeltaAnnotationInput {
            annotation_id: "ann-01".to_owned(),
            target_item_id: Some("quest:q.alpha".to_owned()),
            author: "reviewer".to_owned(),
            body: "initial review note".to_owned(),
        },
        expected_view_revision: vm.view_revision(),
    })
    .expect("add annotation");
    vm.dispatch(NarrativeQuestDeltaPatchAction::UpdateAnnotation {
        annotation_id: "ann-01".to_owned(),
        body: "updated review note".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("update annotation");
    assert_eq!(vm.view().annotations.len(), 1);
    assert_eq!(vm.view().annotations[0].body, "updated review note");

    vm.dispatch(NarrativeQuestDeltaPatchAction::DeleteAnnotation {
        annotation_id: "ann-01".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("delete annotation");

    let final_view = vm.view();
    assert!(final_view.annotations.is_empty());
    assert_eq!(final_view.batch_summary.approved_item_count, 1);
    assert_eq!(
        final_view.batch_summary.batch_review_status,
        NarrativeQuestReviewStatus::RolledBack
    );
    assert!(final_view.batch_summary.reviewed_ratio_bps > 0);
}

#[test]
fn integration_security_gates_dual_blake3_tamper_and_protected_quest_blocks_approve() {
    let mut batch = sample_clean_batch();
    batch.approval_token = None;
    let mut degraded = make_quest(
        "q.mainline",
        NarrativeQuestProtectionPolicy::Standard,
        "mainline",
    );
    degraded.stages.remove("s1");
    degraded.protected_stage_ids.clear();

    batch.items.push(NarrativeQuestDeltaItemInput {
        item_id: "quest:q.mainline".to_owned(),
        item_kind: NarrativeQuestDeltaItemKind::QuestRecord,
        op_kind: NarrativeQuestDeltaOpKind::Update,
        quest_id: "q.mainline".to_owned(),
        before_quest: Some(make_quest(
            "q.mainline",
            NarrativeQuestProtectionPolicy::MainlineCore,
            "mainline",
        )),
        after_quest: Some(degraded),
        before_value: None,
        after_value: None,
        override_approved: false,
        requires_approval_token: true,
        approval_token: None,
        reason: "unauthorized mainline downgrade and protected stage removal".to_owned(),
    });
    batch = seal(batch);

    let mut vm = NarrativeQuestDeltaPatchViewModel::from_batch(&batch);
    let view = vm.view();
    assert_eq!(view.batch_summary.blocking_item_count, 1);
    let blocked_item = view
        .items
        .iter()
        .find(|i| i.item_id == "quest:q.mainline")
        .expect("mainline item");
    assert!(
        blocked_item
            .risk_flags
            .iter()
            .any(|f| f.kind == NarrativeQuestRiskKind::UnauthorizedLockedQuestMutation)
    );
    assert!(
        blocked_item
            .risk_flags
            .iter()
            .any(|f| f.kind == NarrativeQuestRiskKind::UnauthorizedProtectionDowngrade)
    );
    assert!(
        blocked_item
            .risk_flags
            .iter()
            .any(|f| f.kind == NarrativeQuestRiskKind::UnauthorizedProtectedStageMutation)
    );
    assert!(
        blocked_item
            .risk_flags
            .iter()
            .any(|f| f.kind == NarrativeQuestRiskKind::MissingApprovalToken)
    );

    // Blocking item cannot be approved
    assert!(matches!(
        vm.dispatch(NarrativeQuestDeltaPatchAction::RequestItemDecision {
            item_id: "quest:q.mainline".to_owned(),
            verdict: NarrativeQuestReviewVerdict::Approve,
            actor: "reviewer".to_owned(),
            note: "try approve".to_owned(),
            expected_view_revision: vm.view_revision(),
        }),
        Err(NarrativeQuestDeltaPatchError::BlockingItemCannotBeApproved { .. })
    ));

    // Blocking batch cannot be approved
    assert!(matches!(
        vm.dispatch(NarrativeQuestDeltaPatchAction::RequestBatchDecision {
            verdict: NarrativeQuestReviewVerdict::Approve,
            actor: "lead".to_owned(),
            note: "try batch approve".to_owned(),
            expected_view_revision: vm.view_revision(),
        }),
        Err(NarrativeQuestDeltaPatchError::BlockingBatchCannotBeApproved { .. })
    ));

    // Rejecting or rolling back a blocking item is permitted via two-phase gate
    let rej_req = vm
        .dispatch(NarrativeQuestDeltaPatchAction::RequestItemDecision {
            item_id: "quest:q.mainline".to_owned(),
            verdict: NarrativeQuestReviewVerdict::Reject,
            actor: "reviewer".to_owned(),
            note: "rejected by security gate".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("reject blocking item");
    let tok = match &rej_req.intents[0] {
        NarrativeQuestDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(NarrativeQuestDeltaPatchAction::ConfirmItemDecision {
        item_id: "quest:q.mainline".to_owned(),
        confirm_token: tok,
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm reject");
    assert_eq!(vm.view().batch_summary.rejected_item_count, 1);

    // Content layer-2 tamper detection (payload valid, content tampered)
    let mut tampered = sample_clean_batch();
    tampered.content_blake3_hex = hex64('e');
    let tampered_view = NarrativeQuestDeltaPatchViewModel::from_batch(&tampered).view();
    assert!(tampered_view.batch_summary.payload_digest_valid);
    assert!(!tampered_view.batch_summary.content_digest_valid);
    assert_eq!(tampered_view.batch_summary.integrity_coverage_bps, 5_000);
    assert!(
        tampered_view
            .batch_summary
            .batch_risk_flags
            .iter()
            .any(|f| f.kind == NarrativeQuestRiskKind::ContentDigestMismatch)
    );
}

#[test]
fn integration_filter_search_sort_pagination_and_diff_rollback_preview() {
    let batch = sample_clean_batch();
    let mut vm = NarrativeQuestDeltaPatchViewModel::from_batch(&batch);

    // Filter by item kind + op kind
    vm.dispatch(NarrativeQuestDeltaPatchAction::SetFilter(
        NarrativeQuestDeltaFilter {
            item_kind: Some(NarrativeQuestDeltaItemKind::QuestRecord),
            op_kind: Some(NarrativeQuestDeltaOpKind::Add),
            ..NarrativeQuestDeltaFilter::default()
        },
    ))
    .expect("set filter");
    let v1 = vm.view();
    assert_eq!(v1.total_filtered_items, 1);
    assert_eq!(v1.items[0].item_id, "quest:q.alpha");
    assert_eq!(
        v1.items[0].rollback_preview.inverse_op_kind,
        NarrativeQuestDeltaOpKind::Remove
    );
    assert!(!v1.items[0].forward_diff.is_empty());
    assert!(
        v1.items[0]
            .forward_diff
            .iter()
            .all(|d| d.kind == NarrativeQuestDiffLineKind::Added)
    );
    assert!(
        v1.items[0]
            .rollback_preview
            .diff_lines
            .iter()
            .all(|d| d.kind == NarrativeQuestDiffLineKind::Removed)
    );

    // Case-insensitive search
    vm.dispatch(NarrativeQuestDeltaPatchAction::SetFilter(
        NarrativeQuestDeltaFilter {
            search_query: "BETA-TAG".to_owned(),
            ..NarrativeQuestDeltaFilter::default()
        },
    ))
    .expect("set search");
    let v2 = vm.view();
    assert_eq!(v2.total_filtered_items, 1);
    assert_eq!(v2.items[0].item_id, "quest:q.beta");
    assert_eq!(v2.items[0].highest_violation_level, None);

    // Reset, sort, and out-of-range pagination clamping
    vm.dispatch(NarrativeQuestDeltaPatchAction::ResetFilter)
        .expect("reset filter");
    vm.dispatch(NarrativeQuestDeltaPatchAction::SetSortOrder(
        NarrativeQuestDeltaSortOrder::ItemIdAsc,
    ))
    .expect("set sort");
    vm.dispatch(NarrativeQuestDeltaPatchAction::SetPagination(
        NarrativeQuestDeltaPagination {
            page: 99,
            page_size: 2,
        },
    ))
    .expect("set pagination");
    let v3 = vm.view();
    assert_eq!(v3.total_filtered_items, 3);
    assert_eq!(v3.total_pages, 2);
    assert_eq!(v3.page, 1);
    assert_eq!(v3.items.len(), 1);
    assert_eq!(v3.items[0].item_id, "quest:q.beta");

    // Verify policy violation filter works
    vm.dispatch(NarrativeQuestDeltaPatchAction::SetFilter(
        NarrativeQuestDeltaFilter {
            min_violation_level: Some(NarrativeQuestPolicyViolationLevel::Blocking),
            ..NarrativeQuestDeltaFilter::default()
        },
    ))
    .expect("set blocking filter");
    assert_eq!(vm.view().total_filtered_items, 0);
}

#[test]
fn integration_permutation_invariance_lf_exports_into_and_strict_codec_rejections() {
    let batch1 = sample_clean_batch();
    let mut batch2 = batch1.clone();
    batch2.items.reverse();
    batch2.approval_notes.reverse();

    let view1 = NarrativeQuestDeltaPatchViewModel::from_batch(&batch1).view();
    let view2 = NarrativeQuestDeltaPatchViewModel::from_batch(&batch2).view();
    assert_eq!(view1, view2);

    // *_into reuse matches allocating helpers and enforces LF-only line endings
    let summary = format_narrative_quest_delta_patch_summary(&view1);
    let mut summary_buf = String::from("stale");
    format_narrative_quest_delta_patch_summary_into(&view1, &mut summary_buf);
    assert_eq!(summary, summary_buf);
    assert!(summary.ends_with('\n') && !summary.contains('\r'));

    let json = format_narrative_quest_delta_patch_view_json(&view1);
    let mut json_buf = String::from("stale");
    format_narrative_quest_delta_patch_view_json_into(&view1, &mut json_buf);
    assert_eq!(json, json_buf);
    assert!(json.ends_with('\n') && !json.contains('\r'));

    let ron = format_narrative_quest_delta_patch_view_ron(&view1);
    let mut ron_buf = String::from("stale");
    format_narrative_quest_delta_patch_view_ron_into(&view1, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(ron.ends_with('\n') && !ron.contains('\r'));

    // Roundtrip equality
    assert_eq!(
        parse_narrative_quest_delta_patch_view_json_strict(&json).expect("json parse"),
        view1
    );
    assert_eq!(
        parse_narrative_quest_delta_patch_view_ron_strict(&ron).expect("ron parse"),
        view1
    );

    // Reject unknown field, float, wrong schema version, and digest tampering
    let unknown_json = json.replacen(
        "{\"schema_version\":1",
        "{\"extra\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_narrative_quest_delta_patch_view_json_strict(&unknown_json),
        Err(NarrativeQuestDeltaPatchCodecError::UnknownField { .. })
    ));

    let float_json = json.replacen("\"view_revision\":1", "\"view_revision\":1.5", 1);
    assert!(matches!(
        parse_narrative_quest_delta_patch_view_json_strict(&float_json),
        Err(NarrativeQuestDeltaPatchCodecError::FloatingPointForbidden { .. })
    ));

    let wrong_schema_ron = ron.replacen("schema_version:1", "schema_version:99", 1);
    assert!(matches!(
        parse_narrative_quest_delta_patch_view_ron_strict(&wrong_schema_ron),
        Err(
            NarrativeQuestDeltaPatchCodecError::UnsupportedSchemaVersion {
                expected: 1,
                actual: 99
            }
        )
    ));

    let tampered_ron = ron.replacen("nqdp-2026-042", "nqdp-2026-999", 1);
    assert!(matches!(
        parse_narrative_quest_delta_patch_view_ron_strict(&tampered_ron),
        Err(NarrativeQuestDeltaPatchCodecError::ViewDigestMismatch { .. })
    ));
}
