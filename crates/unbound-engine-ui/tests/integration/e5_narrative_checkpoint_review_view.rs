use unbound_engine_ui::{
    NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION, NarrativeCheckpointAnchorChangeKind,
    NarrativeCheckpointAnchorInput, NarrativeCheckpointEntryInput, NarrativeCheckpointImpactRisk,
    NarrativeCheckpointOrphanAuditInput, NarrativeCheckpointOrphanPolicy,
    NarrativeCheckpointReviewAction, NarrativeCheckpointReviewCodecError,
    NarrativeCheckpointReviewError, NarrativeCheckpointReviewFilter,
    NarrativeCheckpointReviewIntent, NarrativeCheckpointReviewSortOrder,
    NarrativeCheckpointReviewVerdict, NarrativeCheckpointReviewViewModel,
    NarrativeCheckpointTxStatus, NarrativeRollbackReviewPhase,
    compute_narrative_rollback_confirmation_token, format_narrative_checkpoint_review_summary,
    format_narrative_checkpoint_review_summary_into, format_narrative_checkpoint_review_view_json,
    format_narrative_checkpoint_review_view_json_into, format_narrative_checkpoint_review_view_ron,
    format_narrative_checkpoint_review_view_ron_into,
    parse_narrative_checkpoint_review_view_json_strict,
    parse_narrative_checkpoint_review_view_ron_strict,
};

fn build_fixture_checkpoints() -> Vec<NarrativeCheckpointEntryInput> {
    vec![
        NarrativeCheckpointEntryInput::new(
            "cp.gen_1",
            1,
            100,
            NarrativeCheckpointTxStatus::Committed,
            "en_us",
            "bundle_en_v1",
        )
        .with_content_blake3_hex("digest_gen1")
        .with_orphan_policy(NarrativeCheckpointOrphanPolicy::FallbackToLastSafe)
        .with_label("boot_baseline")
        .with_tags(["baseline", "ch1"])
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "main_quest",
            "chapter_1",
            "intro_camp",
            2,
        ))
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "side_smith",
            "blacksmith",
            "forge_greet",
            1,
        )),
        NarrativeCheckpointEntryInput::new(
            "cp.gen_2",
            2,
            240,
            NarrativeCheckpointTxStatus::Committed,
            "zh-CN",
            "bundle_zh_v2",
        )
        .with_active(true)
        .with_content_blake3_hex("digest_gen2")
        .with_orphan_policy(NarrativeCheckpointOrphanPolicy::FallbackToLastSafe)
        .with_label("locale_hot_reload")
        .with_tags(["hot-reload", "ch1"])
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "main_quest",
            "chapter_1",
            "forest_gate",
            5,
        ))
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "side_smith",
            "blacksmith",
            "forge_greet",
            1,
        ))
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "tavern_rumor",
            "tavern",
            "bartender_hint",
            1,
        ))
        .with_orphan_audit(NarrativeCheckpointOrphanAuditInput::new(
            "main_quest",
            "chapter_1",
            "deleted_bridge",
            Some(String::from("forest_gate")),
            NarrativeCheckpointOrphanPolicy::FallbackToLastSafe,
            "re-anchored to last safe node",
        )),
        NarrativeCheckpointEntryInput::new(
            "cp.gen_3_pending",
            3,
            310,
            NarrativeCheckpointTxStatus::PendingConfirmation,
            "zh-CN",
            "bundle_zh_v3",
        )
        .with_content_blake3_hex("digest_gen3")
        .with_orphan_policy(NarrativeCheckpointOrphanPolicy::FallbackToEntry)
        .with_label("staged_chapter2_patch")
        .with_tags(["pending", "ch2"])
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "main_quest",
            "chapter_2",
            "shrine_gate",
            6,
        )),
        NarrativeCheckpointEntryInput::new(
            "cp.gen_4_rolled_back",
            4,
            200,
            NarrativeCheckpointTxStatus::RolledBack,
            "en-US",
            "bundle_en_v1",
        )
        .with_content_blake3_hex("digest_gen4")
        .with_restored_from_generation(Some(1))
        .with_orphan_policy(NarrativeCheckpointOrphanPolicy::FallbackToLastSafe)
        .with_label("rollback_to_gen1")
        .with_tags(["rollback", "ch1"])
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "main_quest",
            "chapter_1",
            "intro_camp",
            2,
        ))
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "side_smith",
            "blacksmith",
            "forge_greet",
            1,
        )),
        NarrativeCheckpointEntryInput::new(
            "cp.gen_5_anomalous",
            5,
            400,
            NarrativeCheckpointTxStatus::Anomalous,
            "ja-JP",
            "bundle_ja_v5",
        )
        .with_content_blake3_hex("digest_gen5_tampered")
        .with_digest_verified(false)
        .with_orphan_policy(NarrativeCheckpointOrphanPolicy::FailHard)
        .with_label("corrupt_bundle_attempt")
        .with_tags(["corrupt"])
        .with_anchor(NarrativeCheckpointAnchorInput::new(
            "main_quest",
            "chapter_2",
            "broken_node",
            9,
        ))
        .with_orphan_audit(NarrativeCheckpointOrphanAuditInput::new(
            "side_shrine",
            "chapter_2",
            "missing_altar",
            None,
            NarrativeCheckpointOrphanPolicy::FailHard,
            "unresolved orphan blocked commit",
        )),
    ]
}

#[test]
fn narrative_checkpoint_review_timeline_filtering_and_deterministic_sorting() {
    let mut vm = NarrativeCheckpointReviewViewModel::from_checkpoints(&build_fixture_checkpoints())
        .expect("build review view model");

    let initial = vm.project_view();
    assert_eq!(
        initial.schema_version,
        NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION
    );
    assert!(initial.verify_digest());
    assert_eq!(initial.summary.total_checkpoints, 5);
    assert_eq!(initial.summary.visible_checkpoints, 5);
    assert_eq!(
        initial.summary.active_checkpoint_id.as_deref(),
        Some("cp.gen_2")
    );
    assert_eq!(initial.summary.active_generation, Some(2));
    assert_eq!(initial.summary.pending_confirmation_count, 1);
    assert_eq!(initial.summary.committed_count, 2);
    assert_eq!(initial.summary.rolled_back_count, 1);
    assert_eq!(initial.summary.anomalous_count, 1);
    assert_eq!(initial.summary.verified_digest_count, 4);
    assert_eq!(initial.summary.unverified_digest_count, 1);
    assert_eq!(initial.summary.rollback_eligible_count, 3);
    assert_eq!(
        initial.summary.overall_verdict,
        NarrativeCheckpointReviewVerdict::AnomalyAttentionRequired
    );

    let default_gens: Vec<u64> = initial.timeline.iter().map(|i| i.generation).collect();
    assert_eq!(default_gens, vec![5, 4, 3, 2, 1]);

    let asc = vm
        .dispatch(NarrativeCheckpointReviewAction::SetSortOrder {
            sort_order: NarrativeCheckpointReviewSortOrder::GenerationAscThenIdAsc,
        })
        .expect("sort asc");
    assert_eq!(
        asc.view
            .timeline
            .iter()
            .map(|i| i.generation)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );

    let by_tick = vm
        .dispatch(NarrativeCheckpointReviewAction::SetSortOrder {
            sort_order: NarrativeCheckpointReviewSortOrder::SimTickDescThenGenerationDesc,
        })
        .expect("sort sim_tick");
    assert_eq!(
        by_tick
            .view
            .timeline
            .iter()
            .map(|i| i.generation)
            .collect::<Vec<_>>(),
        vec![5, 3, 2, 4, 1]
    );

    let by_status = vm
        .dispatch(NarrativeCheckpointReviewAction::SetSortOrder {
            sort_order: NarrativeCheckpointReviewSortOrder::TxStatusAscThenGenerationDesc,
        })
        .expect("sort tx_status");
    assert_eq!(
        by_status
            .view
            .timeline
            .iter()
            .map(|i| i.generation)
            .collect::<Vec<_>>(),
        vec![3, 2, 1, 4, 5]
    );

    let by_anchors = vm
        .dispatch(NarrativeCheckpointReviewAction::SetSortOrder {
            sort_order: NarrativeCheckpointReviewSortOrder::AnchorCountDescThenGenerationDesc,
        })
        .expect("sort anchor_count");
    assert_eq!(
        by_anchors
            .view
            .timeline
            .iter()
            .map(|i| i.generation)
            .collect::<Vec<_>>(),
        vec![2, 4, 1, 5, 3]
    );

    let by_risk = vm
        .dispatch(NarrativeCheckpointReviewAction::SetSortOrder {
            sort_order: NarrativeCheckpointReviewSortOrder::RiskDescThenGenerationDesc,
        })
        .expect("sort risk");
    let top_two_risks: Vec<NarrativeCheckpointImpactRisk> = by_risk
        .view
        .timeline
        .iter()
        .take(2)
        .map(|i| i.rollback_risk)
        .collect();
    assert_eq!(
        top_two_risks,
        vec![
            NarrativeCheckpointImpactRisk::Blocked,
            NarrativeCheckpointImpactRisk::Blocked
        ]
    );

    for (status, expected_id) in [
        (
            NarrativeCheckpointTxStatus::PendingConfirmation,
            "cp.gen_3_pending",
        ),
        (
            NarrativeCheckpointTxStatus::RolledBack,
            "cp.gen_4_rolled_back",
        ),
        (NarrativeCheckpointTxStatus::Anomalous, "cp.gen_5_anomalous"),
    ] {
        let filtered = vm
            .dispatch(NarrativeCheckpointReviewAction::SetFilter {
                filter: NarrativeCheckpointReviewFilter::new().with_tx_status(status),
            })
            .expect("filter by tx status");
        assert_eq!(filtered.view.timeline.len(), 1);
        assert_eq!(filtered.view.timeline[0].checkpoint_id, expected_id);
    }

    let committed = vm
        .dispatch(NarrativeCheckpointReviewAction::SetFilter {
            filter: NarrativeCheckpointReviewFilter::new()
                .with_tx_status(NarrativeCheckpointTxStatus::Committed)
                .with_locale_tag("EN-us")
                .with_only_rollback_eligible(true)
                .with_keyword("BOOT"),
        })
        .expect("combined filter");
    assert_eq!(committed.view.timeline.len(), 1);
    assert_eq!(committed.view.timeline[0].checkpoint_id, "cp.gen_1");
    assert_eq!(committed.view.timeline[0].active_locale, "en-US");

    let anomalous_only = vm
        .dispatch(NarrativeCheckpointReviewAction::SetFilter {
            filter: NarrativeCheckpointReviewFilter::new().with_only_anomalous_or_unverified(true),
        })
        .expect("filter anomalous");
    assert_eq!(anomalous_only.view.timeline.len(), 1);
    assert_eq!(
        anomalous_only.view.timeline[0].checkpoint_id,
        "cp.gen_5_anomalous"
    );
}

#[test]
fn narrative_checkpoint_review_version_diff_and_rollback_impact_preview() {
    let mut vm = NarrativeCheckpointReviewViewModel::from_checkpoints(&build_fixture_checkpoints())
        .expect("build review view model");

    let selected = vm
        .dispatch(NarrativeCheckpointReviewAction::SelectCheckpoint {
            checkpoint_id: String::from("cp.gen_1"),
        })
        .expect("select cp.gen_1");
    let diff = selected
        .view
        .version_diff
        .as_ref()
        .expect("diff between active gen2 baseline and selected gen1");
    assert_eq!(diff.baseline_checkpoint_id, "cp.gen_2");
    assert_eq!(diff.target_checkpoint_id, "cp.gen_1");
    assert_eq!(diff.baseline_generation, 2);
    assert_eq!(diff.target_generation, 1);
    assert_eq!(diff.sim_tick_delta, -140);
    assert!(diff.locale_changed);
    assert_eq!(diff.baseline_locale, "zh-CN");
    assert_eq!(diff.target_locale, "en-US");
    assert!(diff.locale_bundle_changed);
    assert!(!diff.policy_changed);
    assert_eq!(diff.added_anchor_count, 0);
    assert_eq!(diff.removed_anchor_count, 1);
    assert_eq!(diff.modified_anchor_count, 1);
    assert_eq!(diff.unchanged_anchor_count, 1);
    assert_eq!(diff.added_tags, vec![String::from("baseline")]);
    assert_eq!(diff.removed_tags, vec![String::from("hot-reload")]);
    assert_eq!(diff.anchor_diffs.len(), 2);
    assert_eq!(
        diff.anchor_diffs[0].change_kind,
        NarrativeCheckpointAnchorChangeKind::Modified
    );
    assert_eq!(diff.anchor_diffs[0].anchor_key, "main_quest");
    assert_eq!(
        diff.anchor_diffs[1].change_kind,
        NarrativeCheckpointAnchorChangeKind::Removed
    );
    assert_eq!(diff.anchor_diffs[1].anchor_key, "tavern_rumor");
    assert_eq!(diff.diff_digest_blake3, diff.compute_diff_digest_blake3());

    let impact = selected
        .view
        .rollback_impact
        .as_ref()
        .expect("impact preview for selected cp.gen_1");
    assert_eq!(impact.target_checkpoint_id, "cp.gen_1");
    assert_eq!(impact.risk, NarrativeCheckpointImpactRisk::High);
    assert!(impact.is_executable);
    assert!(impact.sim_tick_regresses);
    assert_eq!(impact.sim_tick_delta, -140);
    assert!(impact.locale_will_change);
    assert!(impact.locale_bundle_will_change);
    assert_eq!(impact.affected_anchor_count, 2);
    assert_eq!(
        impact.affected_anchor_keys,
        vec![String::from("main_quest"), String::from("tavern_rumor")]
    );
    assert!(impact.blocking_reasons.is_empty());
    assert!(!impact.warnings.is_empty());

    let blocked_preview = vm
        .dispatch(NarrativeCheckpointReviewAction::PreviewRollbackImpact {
            target_checkpoint_id: String::from("cp.gen_5_anomalous"),
        })
        .expect("preview anomalous checkpoint");
    let blocked_impact = blocked_preview
        .view
        .rollback_impact
        .as_ref()
        .expect("blocked impact");
    assert_eq!(blocked_impact.risk, NarrativeCheckpointImpactRisk::Blocked);
    assert!(!blocked_impact.is_executable);
    assert_eq!(blocked_impact.blocking_reasons.len(), 2);
}

#[test]
fn narrative_checkpoint_review_safe_rollback_state_machine_and_pending_confirm() {
    let mut vm = NarrativeCheckpointReviewViewModel::from_checkpoints(&build_fixture_checkpoints())
        .expect("build review view model");

    assert_eq!(
        vm.rollback_review_phase(),
        NarrativeRollbackReviewPhase::Idle
    );

    let arm_without_preview = vm
        .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
            target_checkpoint_id: String::from("cp.gen_1"),
            reason_code: String::from("R_RECOVER"),
        })
        .expect_err("arming before preview must fail");
    assert!(matches!(
        arm_without_preview,
        NarrativeCheckpointReviewError::InvalidReviewStateTransition { .. }
    ));

    let cancel_idle = vm
        .dispatch(NarrativeCheckpointReviewAction::CancelRollbackReview)
        .expect_err("cancelling idle session must fail");
    assert!(matches!(
        cancel_idle,
        NarrativeCheckpointReviewError::InvalidReviewStateTransition { .. }
    ));

    vm.dispatch(NarrativeCheckpointReviewAction::PreviewRollbackImpact {
        target_checkpoint_id: String::from("cp.gen_5_anomalous"),
    })
    .expect("preview anomalous");
    let arm_anomalous = vm
        .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
            target_checkpoint_id: String::from("cp.gen_5_anomalous"),
            reason_code: String::from("R_TRY_BAD"),
        })
        .expect_err("arming anomalous checkpoint must fail");
    assert!(matches!(
        arm_anomalous,
        NarrativeCheckpointReviewError::RollbackBlockedForUnsafeCheckpoint { .. }
    ));

    vm.dispatch(NarrativeCheckpointReviewAction::PreviewRollbackImpact {
        target_checkpoint_id: String::from("cp.gen_2"),
    })
    .expect("preview active");
    let arm_active = vm
        .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
            target_checkpoint_id: String::from("cp.gen_2"),
            reason_code: String::from("R_TRY_ACTIVE"),
        })
        .expect_err("arming active checkpoint must fail");
    assert!(matches!(
        arm_active,
        NarrativeCheckpointReviewError::RollbackBlockedForActiveCheckpoint { .. }
    ));

    let (cloned_after_preview, preview_out) = vm
        .with_action(NarrativeCheckpointReviewAction::PreviewRollbackImpact {
            target_checkpoint_id: String::from("cp.gen_1"),
        })
        .expect("pure with_action preview");
    assert_eq!(
        vm.project_view()
            .rollback_review
            .target_checkpoint_id
            .as_deref(),
        Some("cp.gen_2")
    );
    assert_eq!(
        preview_out
            .view
            .rollback_review
            .target_checkpoint_id
            .as_deref(),
        Some("cp.gen_1")
    );
    vm = cloned_after_preview;

    let empty_reason = vm
        .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
            target_checkpoint_id: String::from("cp.gen_1"),
            reason_code: String::from("   "),
        })
        .expect_err("empty reason code must fail");
    assert!(matches!(
        empty_reason,
        NarrativeCheckpointReviewError::EmptyReasonCode { .. }
    ));

    let armed = vm
        .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
            target_checkpoint_id: String::from("cp.gen_1"),
            reason_code: String::from("R_ROLLBACK_SAFE_POINT"),
        })
        .expect("arm safe rollback");
    assert_eq!(
        armed.view.rollback_review.phase,
        NarrativeRollbackReviewPhase::AwaitingConfirmation
    );
    let token = armed
        .view
        .rollback_review
        .confirmation_token_hex
        .clone()
        .expect("confirmation token");
    assert_eq!(token.len(), 64);

    let item_gen1 = armed
        .view
        .timeline
        .iter()
        .find(|i| i.checkpoint_id == "cp.gen_1")
        .expect("cp.gen_1 item");
    let impact_gen1 = armed.view.rollback_impact.as_ref().expect("impact");
    let recomputed_token = compute_narrative_rollback_confirmation_token(
        "cp.gen_1",
        1,
        Some("cp.gen_2"),
        &item_gen1.item_digest_blake3,
        &impact_gen1.impact_digest_blake3,
        "R_ROLLBACK_SAFE_POINT",
    );
    assert_eq!(token, recomputed_token);

    let cancelled = vm
        .dispatch(NarrativeCheckpointReviewAction::CancelRollbackReview)
        .expect("cancel rollback review");
    assert_eq!(
        cancelled.view.rollback_review.phase,
        NarrativeRollbackReviewPhase::Cancelled
    );
    assert!(
        cancelled
            .view
            .rollback_review
            .confirmation_token_hex
            .is_none()
    );

    vm.dispatch(NarrativeCheckpointReviewAction::ResetRollbackReview)
        .expect("reset review");
    assert_eq!(
        vm.rollback_review_phase(),
        NarrativeRollbackReviewPhase::Idle
    );

    vm.dispatch(NarrativeCheckpointReviewAction::PreviewRollbackImpact {
        target_checkpoint_id: String::from("cp.gen_1"),
    })
    .expect("re-preview cp.gen_1");
    let rearmed = vm
        .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
            target_checkpoint_id: String::from("cp.gen_1"),
            reason_code: String::from("R_ROLLBACK_SAFE_POINT"),
        })
        .expect("re-arm cp.gen_1");
    let rearmed_token = rearmed
        .view
        .rollback_review
        .confirmation_token_hex
        .clone()
        .expect("rearmed token");
    assert_eq!(rearmed_token, token);

    let confirmed = vm
        .dispatch(NarrativeCheckpointReviewAction::ConfirmRollback {
            target_checkpoint_id: String::from("cp.gen_1"),
            confirmation_token_hex: rearmed_token,
        })
        .expect("confirm rollback");
    assert_eq!(
        confirmed.view.rollback_review.phase,
        NarrativeRollbackReviewPhase::Confirmed
    );
    assert_eq!(
        confirmed.view.summary.overall_verdict,
        NarrativeCheckpointReviewVerdict::RollbackConfirmed
    );
    assert!(matches!(
        confirmed.intent,
        NarrativeCheckpointReviewIntent::RollbackConfirmed { .. }
    ));

    let tx_confirm = vm
        .dispatch(NarrativeCheckpointReviewAction::ConfirmPendingTransaction {
            checkpoint_id: String::from("cp.gen_3_pending"),
        })
        .expect("confirm pending transaction");
    assert!(matches!(
        tx_confirm.intent,
        NarrativeCheckpointReviewIntent::TransactionConfirmed { .. }
    ));
    assert_eq!(tx_confirm.view.summary.pending_confirmation_count, 0);
    assert_eq!(tx_confirm.view.summary.committed_count, 3);

    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 2);
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn narrative_checkpoint_review_cross_input_order_determinism_and_into_parity() {
    let mut inputs_a = build_fixture_checkpoints();
    let mut inputs_b = inputs_a.clone();
    inputs_b.reverse();
    for cp in &mut inputs_b {
        cp.anchors.reverse();
        cp.orphan_audits.reverse();
        cp.tags.reverse();
    }
    let _ = &mut inputs_a;

    let mut vm_a =
        NarrativeCheckpointReviewViewModel::from_checkpoints(&inputs_a).expect("build vm_a");
    let mut vm_b =
        NarrativeCheckpointReviewViewModel::from_checkpoints(&inputs_b).expect("build vm_b");

    for vm in [&mut vm_a, &mut vm_b] {
        vm.dispatch(NarrativeCheckpointReviewAction::PreviewRollbackImpact {
            target_checkpoint_id: String::from("cp.gen_1"),
        })
        .expect("preview");
        let armed = vm
            .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
                target_checkpoint_id: String::from("cp.gen_1"),
                reason_code: String::from("R_DETERMINISM_CHECK"),
            })
            .expect("arm");
        let token = armed
            .view
            .rollback_review
            .confirmation_token_hex
            .clone()
            .expect("token");
        vm.dispatch(NarrativeCheckpointReviewAction::ConfirmRollback {
            target_checkpoint_id: String::from("cp.gen_1"),
            confirmation_token_hex: token,
        })
        .expect("confirm");
    }

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    let mut state_hex_buf = String::with_capacity(128);
    state_hex_buf.push_str("dirty");
    vm_a.state_digest_hex_into(&mut state_hex_buf);
    assert_eq!(state_hex_buf, vm_a.state_digest_hex());

    let view_a = vm_a.project_view();
    let view_b = vm_b.project_view();
    assert_eq!(view_a, view_b);

    let json = format_narrative_checkpoint_review_view_json(&view_a);
    let ron = format_narrative_checkpoint_review_view_ron(&view_a);
    let summary = format_narrative_checkpoint_review_summary(&view_a);
    assert!(!json.contains('\r') && json.ends_with('\n'));
    assert!(!ron.contains('\r') && ron.ends_with('\n'));
    assert!(!summary.contains('\r') && summary.ends_with('\n'));
    assert_eq!(json, view_b.to_json());
    assert_eq!(ron, view_b.to_ron());
    assert_eq!(summary, view_b.to_readonly_summary());

    let mut json_buf = String::with_capacity(json.len() + 256);
    let json_cap = json_buf.capacity();
    json_buf.push_str("stale_json");
    format_narrative_checkpoint_review_view_json_into(&view_a, &mut json_buf);
    assert_eq!(json_buf, json);
    assert_eq!(json_buf.capacity(), json_cap);

    let mut ron_buf = String::with_capacity(ron.len() + 256);
    let ron_cap = ron_buf.capacity();
    ron_buf.push_str("stale_ron");
    format_narrative_checkpoint_review_view_ron_into(&view_a, &mut ron_buf);
    assert_eq!(ron_buf, ron);
    assert_eq!(ron_buf.capacity(), ron_cap);

    let mut summary_buf = String::with_capacity(summary.len() + 128);
    let summary_cap = summary_buf.capacity();
    summary_buf.push_str("stale_summary");
    format_narrative_checkpoint_review_summary_into(&view_a, &mut summary_buf);
    assert_eq!(summary_buf, summary);
    assert_eq!(summary_buf.capacity(), summary_cap);

    assert_eq!(
        parse_narrative_checkpoint_review_view_json_strict(&json).expect("json strict roundtrip"),
        view_a
    );
    assert_eq!(
        parse_narrative_checkpoint_review_view_ron_strict(&ron).expect("ron strict roundtrip"),
        view_a
    );

    let tampered_json = json.replacen("\"digest_gen1\"", "\"digest_evil\"", 1);
    assert!(matches!(
        parse_narrative_checkpoint_review_view_json_strict(&tampered_json),
        Err(NarrativeCheckpointReviewCodecError::DigestMismatch { .. })
    ));

    let tampered_ron = ron.replacen("schema_version: 1", "schema_version: 99", 1);
    assert!(matches!(
        parse_narrative_checkpoint_review_view_ron_strict(&tampered_ron),
        Err(
            NarrativeCheckpointReviewCodecError::UnsupportedSchemaVersion {
                expected: 1,
                actual: 99
            }
        )
    ));

    let unknown_field_json = json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"unexpected_extra\": true,",
        1,
    );
    assert!(matches!(
        parse_narrative_checkpoint_review_view_json_strict(&unknown_field_json),
        Err(NarrativeCheckpointReviewCodecError::UnknownField { .. })
    ));
}

#[test]
fn narrative_checkpoint_review_rejects_invalid_inputs() {
    let empty_id = vec![NarrativeCheckpointEntryInput::new(
        "   ",
        1,
        10,
        NarrativeCheckpointTxStatus::Committed,
        "en-US",
        "b1",
    )];
    assert!(matches!(
        NarrativeCheckpointReviewViewModel::from_checkpoints(&empty_id),
        Err(NarrativeCheckpointReviewError::EmptyCheckpointId)
    ));

    let zero_gen = vec![NarrativeCheckpointEntryInput::new(
        "cp.0",
        0,
        10,
        NarrativeCheckpointTxStatus::Committed,
        "en-US",
        "b1",
    )];
    assert!(matches!(
        NarrativeCheckpointReviewViewModel::from_checkpoints(&zero_gen),
        Err(NarrativeCheckpointReviewError::InvalidGeneration { .. })
    ));

    let dup_gen = vec![
        NarrativeCheckpointEntryInput::new(
            "cp.a",
            1,
            10,
            NarrativeCheckpointTxStatus::Committed,
            "en-US",
            "b1",
        ),
        NarrativeCheckpointEntryInput::new(
            "cp.b",
            1,
            20,
            NarrativeCheckpointTxStatus::Committed,
            "en-US",
            "b2",
        ),
    ];
    assert!(matches!(
        NarrativeCheckpointReviewViewModel::from_checkpoints(&dup_gen),
        Err(NarrativeCheckpointReviewError::DuplicateGeneration { .. })
    ));

    let multi_active = vec![
        NarrativeCheckpointEntryInput::new(
            "cp.a",
            1,
            10,
            NarrativeCheckpointTxStatus::Committed,
            "en-US",
            "b1",
        )
        .with_active(true),
        NarrativeCheckpointEntryInput::new(
            "cp.b",
            2,
            20,
            NarrativeCheckpointTxStatus::Committed,
            "en-US",
            "b2",
        )
        .with_active(true),
    ];
    assert!(matches!(
        NarrativeCheckpointReviewViewModel::from_checkpoints(&multi_active),
        Err(NarrativeCheckpointReviewError::MultipleActiveCheckpoints { .. })
    ));
}
