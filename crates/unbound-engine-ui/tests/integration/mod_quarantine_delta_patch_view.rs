use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE, MOD_QUARANTINE_DELTA_PATCH_DIGEST_HEX_LEN,
    MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION, ModBlocklistEnforcement, ModBlocklistRuleState,
    ModBlocklistScope, ModQuarantineDeltaAnnotationInput, ModQuarantineDeltaApprovalPolicy,
    ModQuarantineDeltaFilter, ModQuarantineDeltaItemInput, ModQuarantineDeltaItemKind,
    ModQuarantineDeltaOpKind, ModQuarantineDeltaPagination, ModQuarantineDeltaPatchAction,
    ModQuarantineDeltaPatchBatchInput, ModQuarantineDeltaPatchCodecError,
    ModQuarantineDeltaPatchError, ModQuarantineDeltaPatchIntent, ModQuarantineDeltaPatchViewModel,
    ModQuarantineDeltaSortOrder, ModQuarantineDiffLineKind, ModQuarantineEntryState,
    ModQuarantinePolicyViolationLevel, ModQuarantineReasonKind, ModQuarantineReviewStatus,
    ModQuarantineReviewVerdict, ModQuarantineRiskKind, ModQuarantineSeverity, ModQuarantineStatus,
    compute_mod_quarantine_delta_content_blake3_hex,
    compute_mod_quarantine_delta_payload_blake3_hex, format_mod_quarantine_delta_patch_summary,
    format_mod_quarantine_delta_patch_summary_into, format_mod_quarantine_delta_patch_view_json,
    format_mod_quarantine_delta_patch_view_json_into, format_mod_quarantine_delta_patch_view_ron,
    format_mod_quarantine_delta_patch_view_ron_into, is_valid_quarantine_digest_hex,
    parse_mod_quarantine_delta_patch_view_json_strict,
    parse_mod_quarantine_delta_patch_view_ron_strict,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, MOD_QUARANTINE_DELTA_PATCH_DIGEST_HEX_LEN).collect()
}

fn entry(
    entry_id: &str,
    mod_id: &str,
    status: ModQuarantineStatus,
    severity: ModQuarantineSeverity,
    locked: bool,
    tag: &str,
) -> ModQuarantineEntryState {
    ModQuarantineEntryState {
        entry_id: entry_id.to_owned(),
        mod_id: mod_id.to_owned(),
        affected_versions: BTreeSet::from(["1.2.0".to_owned(), "1.2.1".to_owned()]),
        status,
        severity,
        reason_kind: ModQuarantineReasonKind::CapabilityAbuse,
        reason_detail: format!("detail for {entry_id}"),
        reported_by: "watchdog".to_owned(),
        locked,
        tags: BTreeSet::from([tag.to_owned()]),
        metadata: BTreeMap::from([("channel".to_owned(), "stable".to_owned())]),
    }
}

fn rule(
    rule_id: &str,
    scope: ModBlocklistScope,
    target_value: &str,
    enforcement: ModBlocklistEnforcement,
    permanent: bool,
    tag: &str,
) -> ModBlocklistRuleState {
    ModBlocklistRuleState {
        rule_id: rule_id.to_owned(),
        scope,
        target_value: target_value.to_owned(),
        enforcement,
        reason: format!("policy for {rule_id}"),
        issued_by: "sec-team".to_owned(),
        permanent,
        tags: BTreeSet::from([tag.to_owned()]),
        metadata: BTreeMap::from([("tier".to_owned(), "prod".to_owned())]),
    }
}

fn seal(mut batch: ModQuarantineDeltaPatchBatchInput) -> ModQuarantineDeltaPatchBatchInput {
    let payload = compute_mod_quarantine_delta_payload_blake3_hex(&batch);
    let content = compute_mod_quarantine_delta_content_blake3_hex(&batch, &payload);
    batch.payload_blake3_hex = payload;
    batch.content_blake3_hex = content;
    batch
}

fn sample_clean_batch() -> ModQuarantineDeltaPatchBatchInput {
    let items = vec![
        ModQuarantineDeltaItemInput {
            item_id: "quarantine:q-01".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::QuarantineEntry,
            op_kind: ModQuarantineDeltaOpKind::Add,
            target_id: "q-01".to_owned(),
            mod_id: "mod.alpha".to_owned(),
            before_entry: None,
            after_entry: Some(entry(
                "q-01",
                "mod.alpha",
                ModQuarantineStatus::Active,
                ModQuarantineSeverity::Low,
                false,
                "alpha-tag",
            )),
            before_rule: None,
            after_rule: None,
            protected_rule_referenced_exists: true,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "quarantine alpha mod".to_owned(),
        },
        ModQuarantineDeltaItemInput {
            item_id: "quarantine:q-02".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::QuarantineEntry,
            op_kind: ModQuarantineDeltaOpKind::Update,
            target_id: "q-02".to_owned(),
            mod_id: "mod.beta".to_owned(),
            before_entry: Some(entry(
                "q-02",
                "mod.beta",
                ModQuarantineStatus::Active,
                ModQuarantineSeverity::High,
                false,
                "beta-tag",
            )),
            after_entry: Some(entry(
                "q-02",
                "mod.beta",
                ModQuarantineStatus::UnderReview,
                ModQuarantineSeverity::High,
                false,
                "beta-tag",
            )),
            before_rule: None,
            after_rule: None,
            protected_rule_referenced_exists: true,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "move beta to manual review".to_owned(),
        },
        ModQuarantineDeltaItemInput {
            item_id: "blocklist:r-01".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::BlocklistRule,
            op_kind: ModQuarantineDeltaOpKind::Add,
            target_id: "r-01".to_owned(),
            mod_id: "mod.gamma".to_owned(),
            before_entry: None,
            after_entry: None,
            before_rule: None,
            after_rule: Some(rule(
                "r-01",
                ModBlocklistScope::PublisherKey,
                "ed25519:badkey",
                ModBlocklistEnforcement::HardRevoke,
                true,
                "gamma-key",
            )),
            protected_rule_referenced_exists: true,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "revoke malicious publisher".to_owned(),
        },
    ];

    seal(ModQuarantineDeltaPatchBatchInput {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
        patch_id: "mqdp-2026-042".to_owned(),
        sequence: 42,
        workspace_id: "ws-quarantine".to_owned(),
        base_revision: 100,
        target_revision: 101,
        expected_base_revision: Some(100),
        base_policy_epoch: 5,
        target_policy_epoch: 6,
        expected_base_policy_epoch: Some(5),
        base_snapshot_blake3_hex: hex64('1'),
        expected_base_snapshot_blake3_hex: Some(hex64('1')),
        target_snapshot_blake3_hex: hex64('2'),
        previous_snapshot_blake3_hex: Some(hex64('0')),
        author: "sec-lead".to_owned(),
        reason: "daily quarantine delta".to_owned(),
        approval_token: Some("tok-batch-ok".to_owned()),
        approval_notes: vec!["note-b".to_owned(), "note-a".to_owned()],
        approval_policy: ModQuarantineDeltaApprovalPolicy {
            core_mod_ids: BTreeSet::from(["mod.core.runtime".to_owned()]),
            known_blocklist_rule_ids: BTreeSet::from(["r-01".to_owned()]),
            ..ModQuarantineDeltaApprovalPolicy::default()
        },
        items,
        payload_blake3_hex: String::new(),
        content_blake3_hex: String::new(),
    })
}

#[test]
fn integration_normal_flow_two_phase_single_and_batch_review_with_annotations() {
    let batch = sample_clean_batch();
    let mut vm = ModQuarantineDeltaPatchViewModel::from_batch(&batch);
    let initial = vm.view();
    assert_eq!(
        initial.schema_version,
        MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION
    );
    assert!(initial.batch_summary.payload_digest_valid);
    assert!(initial.batch_summary.content_digest_valid);
    assert_eq!(initial.batch_summary.blocking_item_count, 0);
    assert_eq!(initial.batch_summary.blocking_ratio_bps, 0);
    assert_eq!(initial.batch_summary.reviewed_ratio_bps, 0);
    assert!(is_valid_quarantine_digest_hex(&initial.view_digest_blake3));

    // Optimistic concurrency guard rejects stale revision
    let stale_err = vm.dispatch(ModQuarantineDeltaPatchAction::RequestItemDecision {
        item_id: "quarantine:q-01".to_owned(),
        verdict: ModQuarantineReviewVerdict::Approve,
        actor: "auditor".to_owned(),
        note: "ok".to_owned(),
        expected_view_revision: 999,
    });
    assert!(matches!(
        stale_err,
        Err(ModQuarantineDeltaPatchError::RevisionConflict {
            expected: 999,
            actual: 1
        })
    ));

    // Single item two-phase approve + cancel test
    let req = vm
        .dispatch(ModQuarantineDeltaPatchAction::RequestItemDecision {
            item_id: "quarantine:q-01".to_owned(),
            verdict: ModQuarantineReviewVerdict::Approve,
            actor: "auditor".to_owned(),
            note: "verified alpha".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request item decision");
    let token = match &req.intents[0] {
        ModQuarantineDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };

    // Wrong token rejected
    assert!(matches!(
        vm.dispatch(ModQuarantineDeltaPatchAction::ConfirmItemDecision {
            item_id: "quarantine:q-01".to_owned(),
            confirm_token: hex64('0'),
            expected_view_revision: vm.view_revision(),
        }),
        Err(ModQuarantineDeltaPatchError::InvalidConfirmToken { .. })
    ));

    // Correct token commits
    vm.dispatch(ModQuarantineDeltaPatchAction::ConfirmItemDecision {
        item_id: "quarantine:q-01".to_owned(),
        confirm_token: token,
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm item decision");

    // Batch two-phase approve
    let batch_req = vm
        .dispatch(ModQuarantineDeltaPatchAction::RequestBatchDecision {
            verdict: ModQuarantineReviewVerdict::Approve,
            actor: "sec-lead".to_owned(),
            note: "batch approved".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request batch decision");
    let batch_token = match &batch_req.intents[0] {
        ModQuarantineDeltaPatchIntent::BatchDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(ModQuarantineDeltaPatchAction::ConfirmBatchDecision {
        confirm_token: batch_token,
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm batch decision");

    // Annotations CRUD
    vm.dispatch(ModQuarantineDeltaPatchAction::AddAnnotation {
        input: ModQuarantineDeltaAnnotationInput {
            annotation_id: "ann-1".to_owned(),
            target_item_id: Some("quarantine:q-01".to_owned()),
            author: "auditor".to_owned(),
            body: "initial note".to_owned(),
        },
        expected_view_revision: vm.view_revision(),
    })
    .expect("add annotation");
    vm.dispatch(ModQuarantineDeltaPatchAction::UpdateAnnotation {
        annotation_id: "ann-1".to_owned(),
        body: "updated note".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("update annotation");
    assert_eq!(vm.view().annotations.len(), 1);
    assert_eq!(vm.view().annotations[0].body, "updated note");

    vm.dispatch(ModQuarantineDeltaPatchAction::DeleteAnnotation {
        annotation_id: "ann-1".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("delete annotation");

    let final_view = vm.view();
    assert!(final_view.annotations.is_empty());
    assert_eq!(final_view.batch_summary.approved_item_count, 1);
    assert_eq!(
        final_view.batch_summary.batch_review_status,
        ModQuarantineReviewStatus::Approved
    );
    assert!(final_view.batch_summary.reviewed_ratio_bps > 0);
    assert!(final_view.batch_summary.reviewed_ratio_bps <= MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE);
}

#[test]
fn integration_security_gate_blocks_approval_and_allows_rejection() {
    let mut batch = sample_clean_batch();
    batch.approval_token = None;
    batch.items.push(ModQuarantineDeltaItemInput {
        item_id: "quarantine:q-core-locked".to_owned(),
        item_kind: ModQuarantineDeltaItemKind::QuarantineEntry,
        op_kind: ModQuarantineDeltaOpKind::Update,
        target_id: "q-core-locked".to_owned(),
        mod_id: "mod.core.runtime".to_owned(),
        before_entry: Some(entry(
            "q-core-locked",
            "mod.core.runtime",
            ModQuarantineStatus::Active,
            ModQuarantineSeverity::Critical,
            true,
            "locked",
        )),
        after_entry: Some(entry(
            "q-core-locked",
            "mod.core.runtime",
            ModQuarantineStatus::Released,
            ModQuarantineSeverity::Critical,
            false,
            "locked",
        )),
        before_rule: None,
        after_rule: None,
        protected_rule_referenced_exists: true,
        override_approved: false,
        requires_approval_token: true,
        approval_token: None,
        reason: "unauthorized unlock of core mod".to_owned(),
    });
    batch = seal(batch);

    let mut vm = ModQuarantineDeltaPatchViewModel::from_batch(&batch);
    let view = vm.view();
    assert_eq!(view.batch_summary.blocking_item_count, 1);

    // Blocking item cannot be approved
    let item_err = vm.dispatch(ModQuarantineDeltaPatchAction::RequestItemDecision {
        item_id: "quarantine:q-core-locked".to_owned(),
        verdict: ModQuarantineReviewVerdict::Approve,
        actor: "auditor".to_owned(),
        note: "try approve".to_owned(),
        expected_view_revision: vm.view_revision(),
    });
    assert!(matches!(
        item_err,
        Err(ModQuarantineDeltaPatchError::BlockingItemCannotBeApproved { .. })
    ));

    // Blocking batch cannot be approved
    let batch_err = vm.dispatch(ModQuarantineDeltaPatchAction::RequestBatchDecision {
        verdict: ModQuarantineReviewVerdict::Approve,
        actor: "sec-lead".to_owned(),
        note: "try batch approve".to_owned(),
        expected_view_revision: vm.view_revision(),
    });
    assert!(matches!(
        batch_err,
        Err(ModQuarantineDeltaPatchError::BlockingBatchCannotBeApproved { .. })
    ));

    // Rejecting a blocking item is allowed
    let reject_req = vm
        .dispatch(ModQuarantineDeltaPatchAction::RequestItemDecision {
            item_id: "quarantine:q-core-locked".to_owned(),
            verdict: ModQuarantineReviewVerdict::Reject,
            actor: "auditor".to_owned(),
            note: "rejected due to policy gate".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("rejecting blocking item should succeed");
    let token = match &reject_req.intents[0] {
        ModQuarantineDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(ModQuarantineDeltaPatchAction::ConfirmItemDecision {
        item_id: "quarantine:q-core-locked".to_owned(),
        confirm_token: token,
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm rejection");
    assert_eq!(vm.view().batch_summary.rejected_item_count, 1);
}

#[test]
fn integration_multidimensional_filter_sort_pagination_and_diff_rollback() {
    let batch = sample_clean_batch();
    let mut vm = ModQuarantineDeltaPatchViewModel::from_batch(&batch);

    // Filter by blocklist scope & enforcement
    vm.dispatch(ModQuarantineDeltaPatchAction::SetFilter(
        ModQuarantineDeltaFilter {
            blocklist_scope: Some(ModBlocklistScope::PublisherKey),
            blocklist_enforcement: Some(ModBlocklistEnforcement::HardRevoke),
            ..ModQuarantineDeltaFilter::default()
        },
    ))
    .expect("set filter");
    let v1 = vm.view();
    assert_eq!(v1.total_filtered_items, 1);
    assert_eq!(v1.items[0].item_id, "blocklist:r-01");
    assert_eq!(
        v1.items[0].rollback_preview.inverse_op_kind,
        ModQuarantineDeltaOpKind::Remove
    );
    assert!(!v1.items[0].forward_diff.is_empty());
    assert!(
        v1.items[0]
            .forward_diff
            .iter()
            .all(|d| d.kind == ModQuarantineDiffLineKind::Added)
    );
    assert!(
        v1.items[0]
            .rollback_preview
            .diff_lines
            .iter()
            .all(|d| d.kind == ModQuarantineDiffLineKind::Removed)
    );

    // Case-insensitive search
    vm.dispatch(ModQuarantineDeltaPatchAction::SetFilter(
        ModQuarantineDeltaFilter {
            search_query: "BETA-TAG".to_owned(),
            ..ModQuarantineDeltaFilter::default()
        },
    ))
    .expect("set search filter");
    let v2 = vm.view();
    assert_eq!(v2.total_filtered_items, 1);
    assert_eq!(v2.items[0].item_id, "quarantine:q-02");
    assert_eq!(
        v2.items[0].highest_violation_level,
        Some(ModQuarantinePolicyViolationLevel::Warning)
    );
    assert!(
        v2.items[0]
            .risk_flags
            .iter()
            .any(|f| f.kind == ModQuarantineRiskKind::HighSeverityEscalation)
    );

    // Reset, sort, and paginate safely
    vm.dispatch(ModQuarantineDeltaPatchAction::ResetFilter)
        .expect("reset filter");
    vm.dispatch(ModQuarantineDeltaPatchAction::SetSortOrder(
        ModQuarantineDeltaSortOrder::ItemIdAsc,
    ))
    .expect("set sort");
    vm.dispatch(ModQuarantineDeltaPatchAction::SetPagination(
        ModQuarantineDeltaPagination {
            page: 99,
            page_size: 2,
        },
    ))
    .expect("set pagination");
    let v3 = vm.view();
    assert_eq!(v3.total_filtered_items, 3);
    assert_eq!(v3.total_pages, 2);
    // Out-of-range page safely clamped to last page (1)
    assert_eq!(v3.page, 1);
    assert_eq!(v3.items.len(), 1);
    assert_eq!(v3.items[0].item_id, "quarantine:q-02");
}

#[test]
fn integration_permutation_invariance_exports_into_and_strict_codec_rejections() {
    let batch1 = sample_clean_batch();
    let mut batch2 = batch1.clone();
    batch2.items.reverse();
    batch2.approval_notes.reverse();

    let view1 = ModQuarantineDeltaPatchViewModel::from_batch(&batch1).view();
    let view2 = ModQuarantineDeltaPatchViewModel::from_batch(&batch2).view();
    assert_eq!(view1, view2);

    // *_into buffer reuse matches allocating helpers and uses LF line endings
    let summary = format_mod_quarantine_delta_patch_summary(&view1);
    let mut summary_buf = String::from("stale content");
    format_mod_quarantine_delta_patch_summary_into(&view1, &mut summary_buf);
    assert_eq!(summary, summary_buf);
    assert!(!summary.contains('\r'));

    let json = format_mod_quarantine_delta_patch_view_json(&view1);
    let mut json_buf = String::from("stale");
    format_mod_quarantine_delta_patch_view_json_into(&view1, &mut json_buf);
    assert_eq!(json, json_buf);

    let ron = format_mod_quarantine_delta_patch_view_ron(&view1);
    let mut ron_buf = String::from("stale");
    format_mod_quarantine_delta_patch_view_ron_into(&view1, &mut ron_buf);
    assert_eq!(ron, ron_buf);

    // Roundtrips
    assert_eq!(
        parse_mod_quarantine_delta_patch_view_json_strict(&json).expect("json parse"),
        view1
    );
    assert_eq!(
        parse_mod_quarantine_delta_patch_view_ron_strict(&ron).expect("ron parse"),
        view1
    );

    // Reject unknown field, float, wrong schema version, and digest tampering
    let unknown_json = json.replacen(
        "{\"schema_version\":1",
        "{\"extra\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_mod_quarantine_delta_patch_view_json_strict(&unknown_json),
        Err(ModQuarantineDeltaPatchCodecError::UnknownField { .. })
    ));

    let float_json = json.replacen("\"view_revision\":1", "\"view_revision\":1.5", 1);
    assert!(matches!(
        parse_mod_quarantine_delta_patch_view_json_strict(&float_json),
        Err(ModQuarantineDeltaPatchCodecError::FloatingPointForbidden { .. })
    ));

    let wrong_schema_ron = ron.replacen("schema_version:1", "schema_version:99", 1);
    assert!(matches!(
        parse_mod_quarantine_delta_patch_view_ron_strict(&wrong_schema_ron),
        Err(
            ModQuarantineDeltaPatchCodecError::UnsupportedSchemaVersion {
                expected: 1,
                actual: 99
            }
        )
    ));

    let tampered_ron = ron.replacen("mqdp-2026-042", "mqdp-2026-999", 1);
    assert!(matches!(
        parse_mod_quarantine_delta_patch_view_ron_strict(&tampered_ron),
        Err(ModQuarantineDeltaPatchCodecError::ViewDigestMismatch { .. })
    ));
}
