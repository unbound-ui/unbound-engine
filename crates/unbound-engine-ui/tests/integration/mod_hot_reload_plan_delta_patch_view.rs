use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_HEX_LEN,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION, ModHotReloadPlanCheckpointPolicyState,
    ModHotReloadPlanDeltaAnnotationInput, ModHotReloadPlanDeltaApprovalPolicy,
    ModHotReloadPlanDeltaFilter, ModHotReloadPlanDeltaItemInput, ModHotReloadPlanDeltaItemKind,
    ModHotReloadPlanDeltaOpKind, ModHotReloadPlanDeltaPagination, ModHotReloadPlanDeltaPatchAction,
    ModHotReloadPlanDeltaPatchBatchInput, ModHotReloadPlanDeltaPatchCodecError,
    ModHotReloadPlanDeltaPatchError, ModHotReloadPlanDeltaPatchIntent,
    ModHotReloadPlanDeltaPatchViewModel, ModHotReloadPlanDeltaSortOrder,
    ModHotReloadPlanDeltaStrategy, ModHotReloadPlanDiffLineKind, ModHotReloadPlanMountEdgeState,
    ModHotReloadPlanPolicyViolationLevel, ModHotReloadPlanReviewStatus,
    ModHotReloadPlanReviewVerdict, ModHotReloadPlanRiskKind, ModHotReloadPlanStagePhase,
    ModHotReloadPlanStageState, ModHotReloadPlanStatusBadge, ModHotReloadPlanStepKind,
    ModHotReloadPlanStepState, compare_mod_hot_reload_plan_delta_patch_views,
    compute_mod_hot_reload_plan_delta_audit_hash_hex,
    compute_mod_hot_reload_plan_delta_content_blake3_hex,
    compute_mod_hot_reload_plan_delta_payload_blake3_hex,
    format_mod_hot_reload_plan_delta_patch_summary,
    format_mod_hot_reload_plan_delta_patch_summary_into,
    format_mod_hot_reload_plan_delta_patch_view_json,
    format_mod_hot_reload_plan_delta_patch_view_json_into,
    format_mod_hot_reload_plan_delta_patch_view_ron,
    format_mod_hot_reload_plan_delta_patch_view_ron_into,
    is_valid_mod_hot_reload_plan_approval_token, is_valid_mod_hot_reload_plan_digest_hex,
    parse_mod_hot_reload_plan_delta_patch_view_json_strict,
    parse_mod_hot_reload_plan_delta_patch_view_ron_strict,
    rehearse_mod_hot_reload_plan_delta_patch_rollback,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIGEST_HEX_LEN).collect()
}

fn make_step(
    step_id: &str,
    stage_id: &str,
    mod_id: &str,
    kind: ModHotReloadPlanStepKind,
    strategy: ModHotReloadPlanDeltaStrategy,
    depends_on: &[&str],
    protected: bool,
) -> ModHotReloadPlanStepState {
    ModHotReloadPlanStepState {
        step_id: step_id.to_owned(),
        stage_id: stage_id.to_owned(),
        mod_id: mod_id.to_owned(),
        kind,
        strategy,
        depends_on_steps: depends_on.iter().map(|s| (*s).to_owned()).collect(),
        asset_paths: BTreeSet::from([format!("mods/{mod_id}/bundle.pak")]),
        rollback_checkpoint_required: true,
        protected,
        tags: BTreeSet::from([format!("tag-{mod_id}")]),
        metadata: BTreeMap::from([("owner".to_owned(), "mod-team".to_owned())]),
    }
}

fn make_stage(
    stage_id: &str,
    phase: ModHotReloadPlanStagePhase,
    order_index: u32,
    strategy: ModHotReloadPlanDeltaStrategy,
    atomic_checkpoint_barrier: bool,
    protected: bool,
    steps: Vec<ModHotReloadPlanStepState>,
) -> ModHotReloadPlanStageState {
    let mut map = BTreeMap::new();
    for s in steps {
        map.insert(s.step_id.clone(), s);
    }
    ModHotReloadPlanStageState {
        stage_id: stage_id.to_owned(),
        phase,
        order_index,
        strategy,
        atomic_checkpoint_barrier,
        protected,
        steps: map,
        tags: BTreeSet::from([format!("phase-{}", phase.as_str())]),
        metadata: BTreeMap::new(),
    }
}

fn seal(mut batch: ModHotReloadPlanDeltaPatchBatchInput) -> ModHotReloadPlanDeltaPatchBatchInput {
    let payload = compute_mod_hot_reload_plan_delta_payload_blake3_hex(&batch);
    let content = compute_mod_hot_reload_plan_delta_content_blake3_hex(&batch, &payload);
    let audit = compute_mod_hot_reload_plan_delta_audit_hash_hex(&batch, &content);
    batch.payload_blake3_hex = payload;
    batch.content_blake3_hex = content;
    batch.audit_hash = Some(audit);
    batch
}

fn sample_clean_batch() -> ModHotReloadPlanDeltaPatchBatchInput {
    let stage_add = make_stage(
        "stage.assets",
        ModHotReloadPlanStagePhase::AssetInvalidate,
        1,
        ModHotReloadPlanDeltaStrategy::HotSwap,
        true,
        false,
        vec![
            make_step(
                "step.inv.1",
                "stage.assets",
                "mod.weather",
                ModHotReloadPlanStepKind::InvalidateAssets,
                ModHotReloadPlanDeltaStrategy::HotSwap,
                &[],
                false,
            ),
            make_step(
                "step.cfg.2",
                "stage.assets",
                "mod.weather",
                ModHotReloadPlanStepKind::ReloadConfigPatch,
                ModHotReloadPlanDeltaStrategy::HotSwap,
                &["step.inv.1"],
                false,
            ),
        ],
    );

    let before_cp = ModHotReloadPlanCheckpointPolicyState {
        require_atomic_checkpoint: true,
        baseline_load_plan_digest_hex: hex64('1'),
        baseline_overlay_digest_hex: hex64('2'),
        expected_checkpoint_digest_hex: hex64('3'),
        guarded_mod_ids: BTreeSet::from(["mod.weather".to_owned()]),
        rollback_asset_digests: BTreeMap::from([("weather.pak".to_owned(), hex64('4'))]),
    };
    let mut after_cp = before_cp.clone();
    after_cp.expected_checkpoint_digest_hex = hex64('5');

    let mount_edge = ModHotReloadPlanMountEdgeState {
        edge_id: "edge.weather.fx".to_owned(),
        source_mod_id: "mod.weather".to_owned(),
        target_mod_id: "mod.fx".to_owned(),
        mount_id: "mount.fx".to_owned(),
        asset_path: "fx/rain.vfx".to_owned(),
        hard_dependency: false,
    };

    seal(ModHotReloadPlanDeltaPatchBatchInput {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION,
        patch_id: "mhrp-2026-101".to_owned(),
        sequence: 101,
        workspace_id: "ws-sandbox".to_owned(),
        plan_id: "plan-overworld".to_owned(),
        base_revision: 50,
        target_revision: 51,
        expected_base_revision: Some(50),
        base_effective_strategy: ModHotReloadPlanDeltaStrategy::HotSwap,
        target_effective_strategy: ModHotReloadPlanDeltaStrategy::HotSwap,
        base_snapshot_blake3_hex: hex64('a'),
        expected_base_snapshot_blake3_hex: Some(hex64('a')),
        target_snapshot_blake3_hex: hex64('b'),
        prev_audit_hash: Some(hex64('0')),
        expected_prev_audit_hash: Some(hex64('0')),
        audit_hash: None,
        author: "mod-release-bot".to_owned(),
        reason: "hot reload weather and fx delta batch".to_owned(),
        approval_token: Some("tok-mhrp-ok-01".to_owned()),
        approval_notes: vec!["note-z".to_owned(), "note-a".to_owned()],
        approval_policy: ModHotReloadPlanDeltaApprovalPolicy {
            protected_mod_ids: BTreeSet::from(["mod.engine.core".to_owned()]),
            protected_stage_ids: BTreeSet::from(["stage.core.boot".to_owned()]),
            known_step_ids: BTreeSet::from(["step.inv.1".to_owned(), "step.cfg.2".to_owned()]),
            ..ModHotReloadPlanDeltaApprovalPolicy::default()
        },
        concurrent_conflict_item_ids: BTreeSet::new(),
        items: vec![
            ModHotReloadPlanDeltaItemInput {
                item_id: "stage:stage.assets".to_owned(),
                item_kind: ModHotReloadPlanDeltaItemKind::StageSpec,
                op_kind: ModHotReloadPlanDeltaOpKind::Add,
                target_id: "stage.assets".to_owned(),
                before_strategy: None,
                after_strategy: None,
                before_checkpoint: None,
                after_checkpoint: None,
                before_stage: None,
                after_stage: Some(stage_add),
                before_mount_edge: None,
                after_mount_edge: None,
                before_value: None,
                after_value: None,
                override_approved: false,
                requires_approval_token: false,
                approval_token: None,
                reason: "add weather invalidation stage".to_owned(),
            },
            ModHotReloadPlanDeltaItemInput {
                item_id: "checkpoint:atomic".to_owned(),
                item_kind: ModHotReloadPlanDeltaItemKind::CheckpointPolicy,
                op_kind: ModHotReloadPlanDeltaOpKind::Update,
                target_id: "plan-overworld".to_owned(),
                before_strategy: None,
                after_strategy: None,
                before_checkpoint: Some(before_cp),
                after_checkpoint: Some(after_cp),
                before_stage: None,
                after_stage: None,
                before_mount_edge: None,
                after_mount_edge: None,
                before_value: None,
                after_value: None,
                override_approved: false,
                requires_approval_token: false,
                approval_token: None,
                reason: "rotate atomic checkpoint digest".to_owned(),
            },
            ModHotReloadPlanDeltaItemInput {
                item_id: "mount:edge.weather.fx".to_owned(),
                item_kind: ModHotReloadPlanDeltaItemKind::MountEdge,
                op_kind: ModHotReloadPlanDeltaOpKind::Add,
                target_id: "edge.weather.fx".to_owned(),
                before_strategy: None,
                after_strategy: None,
                before_checkpoint: None,
                after_checkpoint: None,
                before_stage: None,
                after_stage: None,
                before_mount_edge: None,
                after_mount_edge: Some(mount_edge),
                before_value: None,
                after_value: None,
                override_approved: false,
                requires_approval_token: false,
                approval_token: None,
                reason: "link weather to fx mount".to_owned(),
            },
        ],
        payload_blake3_hex: String::new(),
        content_blake3_hex: String::new(),
    })
}

#[test]
fn integration_normal_flow_two_phase_workflow_concurrency_and_annotations_crud() {
    let batch = sample_clean_batch();
    assert!(is_valid_mod_hot_reload_plan_approval_token(
        "tok-mhrp-ok-01"
    ));
    assert!(!is_valid_mod_hot_reload_plan_approval_token("short"));

    let mut vm = ModHotReloadPlanDeltaPatchViewModel::from_batch(&batch);
    let initial = vm.view();
    assert_eq!(
        initial.schema_version,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_VIEW_SCHEMA_VERSION
    );
    assert!(initial.batch_summary.payload_digest_valid);
    assert!(initial.batch_summary.content_digest_valid);
    assert!(initial.batch_summary.audit_chain_valid);
    assert_eq!(
        initial.batch_summary.integrity_coverage_bps,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BPS_SCALE
    );
    assert_eq!(initial.batch_summary.blocking_item_count, 0);
    assert!(
        initial
            .batch_summary
            .batch_badges
            .contains(&ModHotReloadPlanStatusBadge::HotReloadReady)
    );
    assert!(is_valid_mod_hot_reload_plan_digest_hex(
        &initial.view_digest_blake3
    ));

    // Optimistic concurrency check
    assert!(matches!(
        vm.dispatch(ModHotReloadPlanDeltaPatchAction::RequestItemDecision {
            item_id: "stage:stage.assets".to_owned(),
            verdict: ModHotReloadPlanReviewVerdict::Approve,
            actor: "reviewer".to_owned(),
            note: "ok".to_owned(),
            expected_view_revision: 99,
        }),
        Err(ModHotReloadPlanDeltaPatchError::RevisionConflict {
            expected: 99,
            actual: 1
        })
    ));

    // Two-phase item approval + wrong token + replay protection
    let req = vm
        .dispatch(ModHotReloadPlanDeltaPatchAction::RequestItemDecision {
            item_id: "stage:stage.assets".to_owned(),
            verdict: ModHotReloadPlanReviewVerdict::Approve,
            actor: "reviewer".to_owned(),
            note: "verified weather stage".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request approve");
    let token = match &req.intents[0] {
        ModHotReloadPlanDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    assert!(matches!(
        vm.dispatch(ModHotReloadPlanDeltaPatchAction::ConfirmItemDecision {
            item_id: "stage:stage.assets".to_owned(),
            confirm_token: hex64('0'),
            expected_view_revision: vm.view_revision(),
        }),
        Err(ModHotReloadPlanDeltaPatchError::InvalidConfirmToken { .. })
    ));
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::ConfirmItemDecision {
        item_id: "stage:stage.assets".to_owned(),
        confirm_token: token.clone(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm approve");
    assert!(matches!(
        vm.dispatch(ModHotReloadPlanDeltaPatchAction::ConfirmItemDecision {
            item_id: "stage:stage.assets".to_owned(),
            confirm_token: token,
            expected_view_revision: vm.view_revision(),
        }),
        Err(ModHotReloadPlanDeltaPatchError::TokenAlreadyConsumed { .. })
    ));

    // Cancel pending confirmation invalidates token
    let cancel_req = vm
        .dispatch(ModHotReloadPlanDeltaPatchAction::RequestItemDecision {
            item_id: "mount:edge.weather.fx".to_owned(),
            verdict: ModHotReloadPlanReviewVerdict::Defer,
            actor: "reviewer".to_owned(),
            note: "hold".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request defer");
    let cancelled_tok = match &cancel_req.intents[0] {
        ModHotReloadPlanDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::CancelItemDecision {
        item_id: "mount:edge.weather.fx".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("cancel defer");
    assert!(matches!(
        vm.dispatch(ModHotReloadPlanDeltaPatchAction::ConfirmItemDecision {
            item_id: "mount:edge.weather.fx".to_owned(),
            confirm_token: cancelled_tok,
            expected_view_revision: vm.view_revision(),
        }),
        Err(ModHotReloadPlanDeltaPatchError::TokenAlreadyConsumed { .. })
    ));

    // Batch two-phase rollback
    let batch_req = vm
        .dispatch(ModHotReloadPlanDeltaPatchAction::RequestBatchDecision {
            verdict: ModHotReloadPlanReviewVerdict::Rollback,
            actor: "mod-lead".to_owned(),
            note: "revert batch after soak".to_owned(),
            expected_view_revision: vm.view_revision(),
        })
        .expect("request batch rollback");
    let batch_tok = match &batch_req.intents[0] {
        ModHotReloadPlanDeltaPatchIntent::BatchDecisionPending { confirm_token, .. } => {
            confirm_token.clone()
        }
        other => panic!("unexpected intent: {other:?}"),
    };
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::ConfirmBatchDecision {
        confirm_token: batch_tok,
        expected_view_revision: vm.view_revision(),
    })
    .expect("confirm batch rollback");

    // Annotations CRUD
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::AddAnnotation {
        input: ModHotReloadPlanDeltaAnnotationInput {
            annotation_id: "ann-01".to_owned(),
            target_item_id: Some("checkpoint:atomic".to_owned()),
            author: "qa-lead".to_owned(),
            body: "checkpoint hash verified".to_owned(),
        },
        expected_view_revision: vm.view_revision(),
    })
    .expect("add annotation");
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::UpdateAnnotation {
        annotation_id: "ann-01".to_owned(),
        body: "checkpoint hash verified twice".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("update annotation");
    assert_eq!(vm.view().annotations.len(), 1);
    assert_eq!(
        vm.view().annotations[0].body,
        "checkpoint hash verified twice"
    );
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::DeleteAnnotation {
        annotation_id: "ann-01".to_owned(),
        expected_view_revision: vm.view_revision(),
    })
    .expect("delete annotation");

    let final_view = vm.view();
    assert!(final_view.annotations.is_empty());
    assert_eq!(final_view.batch_summary.approved_item_count, 1);
    assert_eq!(
        final_view.batch_summary.batch_review_status,
        ModHotReloadPlanReviewStatus::RolledBack
    );
    assert!(final_view.batch_summary.reviewed_ratio_bps > 0);
}

#[test]
fn integration_security_gates_cold_restart_protected_checkpoint_dag_and_audit_tamper() {
    let mut batch = sample_clean_batch();
    batch.approval_token = None;
    batch.approval_policy.required_approval_token = Some("tok-required-999".to_owned());
    batch
        .concurrent_conflict_item_ids
        .insert("stage:stage.core.boot".to_owned());

    let before_core_stage = make_stage(
        "stage.core.boot",
        ModHotReloadPlanStagePhase::PreValidate,
        0,
        ModHotReloadPlanDeltaStrategy::ColdRestartRequired,
        true,
        true,
        vec![make_step(
            "step.core.1",
            "stage.core.boot",
            "mod.engine.core",
            ModHotReloadPlanStepKind::ColdRestartBarrier,
            ModHotReloadPlanDeltaStrategy::ColdRestartRequired,
            &[],
            true,
        )],
    );
    let after_core_stage = make_stage(
        "stage.core.boot",
        ModHotReloadPlanStagePhase::PreValidate,
        0,
        ModHotReloadPlanDeltaStrategy::HotSwap,
        false,
        true,
        vec![
            make_step(
                "step.core.1",
                "stage.core.boot",
                "mod.engine.core",
                ModHotReloadPlanStepKind::RemountModLayer,
                ModHotReloadPlanDeltaStrategy::HotSwap,
                &["step.core.2", "step.nonexistent"],
                true,
            ),
            make_step(
                "step.core.2",
                "stage.core.boot",
                "mod.engine.core",
                ModHotReloadPlanStepKind::RebindDependents,
                ModHotReloadPlanDeltaStrategy::HotSwap,
                &["step.core.1"],
                true,
            ),
        ],
    );

    batch.items.push(ModHotReloadPlanDeltaItemInput {
        item_id: "stage:stage.core.boot".to_owned(),
        item_kind: ModHotReloadPlanDeltaItemKind::StageSpec,
        op_kind: ModHotReloadPlanDeltaOpKind::Update,
        target_id: "stage.core.boot".to_owned(),
        before_strategy: None,
        after_strategy: None,
        before_checkpoint: None,
        after_checkpoint: None,
        before_stage: Some(before_core_stage),
        after_stage: Some(after_core_stage),
        before_mount_edge: None,
        after_mount_edge: None,
        before_value: None,
        after_value: None,
        override_approved: false,
        requires_approval_token: true,
        approval_token: None,
        reason: "unauthorized downgrade of protected core boot stage".to_owned(),
    });
    batch = seal(batch);

    let mut vm = ModHotReloadPlanDeltaPatchViewModel::from_batch(&batch);
    let view = vm.view();
    assert!(view.batch_summary.blocking_item_count >= 1);
    let core_item = view
        .items
        .iter()
        .find(|i| i.item_id == "stage:stage.core.boot")
        .expect("core stage item");

    // Verify all expected status badges
    for expected_badge in [
        ModHotReloadPlanStatusBadge::ColdRestartRequired,
        ModHotReloadPlanStatusBadge::ProtectedCoreMod,
        ModHotReloadPlanStatusBadge::ProtectedStage,
        ModHotReloadPlanStatusBadge::ApprovalTokenGate,
        ModHotReloadPlanStatusBadge::AtomicCheckpointGate,
        ModHotReloadPlanStatusBadge::DagCycleAlert,
        ModHotReloadPlanStatusBadge::DanglingDependencyAlert,
        ModHotReloadPlanStatusBadge::ConcurrentConflictAlert,
    ] {
        assert!(
            core_item.badges.contains(&expected_badge),
            "missing badge {expected_badge:?}"
        );
    }

    // Verify all expected blocking risk flags
    for expected_risk in [
        ModHotReloadPlanRiskKind::ColdRestartDowngradeBlocked,
        ModHotReloadPlanRiskKind::ProtectedModMutationBlocked,
        ModHotReloadPlanRiskKind::ProtectedStageMutationBlocked,
        ModHotReloadPlanRiskKind::AtomicCheckpointPolicyViolation,
        ModHotReloadPlanRiskKind::StepDependencyCycle,
        ModHotReloadPlanRiskKind::DanglingStepDependency,
        ModHotReloadPlanRiskKind::InvalidOrMissingApprovalToken,
        ModHotReloadPlanRiskKind::ConcurrentPatchConflict,
    ] {
        assert!(
            core_item.risk_flags.iter().any(|f| f.kind == expected_risk),
            "missing risk flag {expected_risk:?}"
        );
    }

    // Blocking item and blocking batch cannot be approved
    assert!(matches!(
        vm.dispatch(ModHotReloadPlanDeltaPatchAction::RequestItemDecision {
            item_id: "stage:stage.core.boot".to_owned(),
            verdict: ModHotReloadPlanReviewVerdict::Approve,
            actor: "reviewer".to_owned(),
            note: "try approve".to_owned(),
            expected_view_revision: vm.view_revision(),
        }),
        Err(ModHotReloadPlanDeltaPatchError::BlockingItemCannotBeApproved { .. })
    ));
    assert!(matches!(
        vm.dispatch(ModHotReloadPlanDeltaPatchAction::RequestBatchDecision {
            verdict: ModHotReloadPlanReviewVerdict::Approve,
            actor: "lead".to_owned(),
            note: "try batch approve".to_owned(),
            expected_view_revision: vm.view_revision(),
        }),
        Err(ModHotReloadPlanDeltaPatchError::BlockingBatchCannotBeApproved { .. })
    ));

    // Audit chain & Layer-2 tamper detection
    let mut tampered = sample_clean_batch();
    tampered.content_blake3_hex = hex64('f');
    tampered.audit_hash = Some(hex64('e'));
    let tampered_view = ModHotReloadPlanDeltaPatchViewModel::from_batch(&tampered).view();
    assert!(tampered_view.batch_summary.payload_digest_valid);
    assert!(!tampered_view.batch_summary.content_digest_valid);
    assert!(!tampered_view.batch_summary.audit_chain_valid);
    assert!(
        tampered_view
            .batch_summary
            .batch_badges
            .contains(&ModHotReloadPlanStatusBadge::AuditChainAlert)
    );
    assert!(
        tampered_view
            .batch_summary
            .batch_risk_flags
            .iter()
            .any(|f| f.kind == ModHotReloadPlanRiskKind::ContentDigestMismatch)
    );
    assert!(
        tampered_view
            .batch_summary
            .batch_risk_flags
            .iter()
            .any(|f| f.kind == ModHotReloadPlanRiskKind::AuditChainBroken)
    );
}

#[test]
fn integration_filter_search_sort_pagination_version_diff_and_rollback_rehearsal() {
    let batch = sample_clean_batch();
    let mut vm = ModHotReloadPlanDeltaPatchViewModel::from_batch(&batch);

    // Filter by item kind + op kind
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::SetFilter(
        ModHotReloadPlanDeltaFilter {
            item_kind: Some(ModHotReloadPlanDeltaItemKind::StageSpec),
            op_kind: Some(ModHotReloadPlanDeltaOpKind::Add),
            ..ModHotReloadPlanDeltaFilter::default()
        },
    ))
    .expect("set filter");
    let v1 = vm.view();
    assert_eq!(v1.total_filtered_items, 1);
    assert_eq!(v1.items[0].item_id, "stage:stage.assets");
    assert_eq!(
        v1.items[0].rollback_preview.inverse_op_kind,
        ModHotReloadPlanDeltaOpKind::Remove
    );
    assert!(
        v1.items[0]
            .forward_diff
            .iter()
            .all(|d| d.kind == ModHotReloadPlanDiffLineKind::Added)
    );
    assert!(
        v1.items[0]
            .rollback_preview
            .diff_lines
            .iter()
            .all(|d| d.kind == ModHotReloadPlanDiffLineKind::Removed)
    );

    // Case-insensitive search
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::SetFilter(
        ModHotReloadPlanDeltaFilter {
            search_query: "ATOMIC CHECKPOINT".to_owned(),
            ..ModHotReloadPlanDeltaFilter::default()
        },
    ))
    .expect("search");
    let v2 = vm.view();
    assert_eq!(v2.total_filtered_items, 1);
    assert_eq!(v2.items[0].item_id, "checkpoint:atomic");

    // Reset, sort, and out-of-range pagination clamping
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::ResetFilter)
        .expect("reset");
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::SetSortOrder(
        ModHotReloadPlanDeltaSortOrder::ItemIdAsc,
    ))
    .expect("sort");
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::SetPagination(
        ModHotReloadPlanDeltaPagination {
            page: 99,
            page_size: 2,
        },
    ))
    .expect("paginate");
    let v3 = vm.view();
    assert_eq!(v3.total_filtered_items, 3);
    assert_eq!(v3.total_pages, 2);
    assert_eq!(v3.page, 1);
    assert_eq!(v3.items.len(), 1);
    assert_eq!(v3.items[0].item_id, "stage:stage.assets");

    // Version comparison & batch rollback rehearsal
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::SetPagination(
        ModHotReloadPlanDeltaPagination::default(),
    ))
    .expect("reset pagination");
    let base_view = vm.view();

    let mut next_batch = sample_clean_batch();
    next_batch.patch_id = "mhrp-2026-102".to_owned();
    next_batch.sequence = 102;
    next_batch.base_revision = 51;
    next_batch.target_revision = 52;
    next_batch.expected_base_revision = Some(51);
    next_batch.target_effective_strategy = ModHotReloadPlanDeltaStrategy::ColdRestartRequired;
    next_batch = seal(next_batch);
    let next_view = ModHotReloadPlanDeltaPatchViewModel::from_batch(&next_batch).view();

    let version_diff = compare_mod_hot_reload_plan_delta_patch_views(&base_view, &next_view);
    assert!(version_diff.strategy_changed);
    assert!(version_diff.audit_chain_continuous);
    assert!(
        version_diff
            .newly_introduced_badges
            .contains(&ModHotReloadPlanStatusBadge::ColdRestartRequired)
    );

    let rehearsal = rehearse_mod_hot_reload_plan_delta_patch_rollback(&next_view);
    assert_eq!(rehearsal.from_revision, 52);
    assert_eq!(rehearsal.target_revision, 51);
    assert!(rehearsal.requires_cold_restart);
    assert!(rehearsal.restores_atomic_checkpoint);
    assert_eq!(rehearsal.steps.len(), 3);
    assert!(rehearsal.blocking_caveats.is_empty());

    // Violation level filter
    vm.dispatch(ModHotReloadPlanDeltaPatchAction::SetFilter(
        ModHotReloadPlanDeltaFilter {
            min_violation_level: Some(ModHotReloadPlanPolicyViolationLevel::Blocking),
            ..ModHotReloadPlanDeltaFilter::default()
        },
    ))
    .expect("blocking filter");
    assert_eq!(vm.view().total_filtered_items, 0);
}

#[test]
fn integration_permutation_invariance_lf_exports_into_and_strict_codec_rejections() {
    let batch1 = sample_clean_batch();
    let mut batch2 = batch1.clone();
    batch2.items.reverse();
    batch2.approval_notes.reverse();

    let view1 = ModHotReloadPlanDeltaPatchViewModel::from_batch(&batch1).view();
    let view2 = ModHotReloadPlanDeltaPatchViewModel::from_batch(&batch2).view();
    assert_eq!(view1, view2);

    // *_into reuse matches allocating helpers and enforces LF-only line endings
    let summary = format_mod_hot_reload_plan_delta_patch_summary(&view1);
    let mut summary_buf = String::from("stale");
    format_mod_hot_reload_plan_delta_patch_summary_into(&view1, &mut summary_buf);
    assert_eq!(summary, summary_buf);
    assert!(summary.ends_with('\n') && !summary.contains('\r'));

    let json = format_mod_hot_reload_plan_delta_patch_view_json(&view1);
    let mut json_buf = String::from("stale");
    format_mod_hot_reload_plan_delta_patch_view_json_into(&view1, &mut json_buf);
    assert_eq!(json, json_buf);
    assert!(json.ends_with('\n') && !json.contains('\r'));

    let ron = format_mod_hot_reload_plan_delta_patch_view_ron(&view1);
    let mut ron_buf = String::from("stale");
    format_mod_hot_reload_plan_delta_patch_view_ron_into(&view1, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(ron.ends_with('\n') && !ron.contains('\r'));

    // Roundtrip equality
    assert_eq!(
        parse_mod_hot_reload_plan_delta_patch_view_json_strict(&json).expect("json parse"),
        view1
    );
    assert_eq!(
        parse_mod_hot_reload_plan_delta_patch_view_ron_strict(&ron).expect("ron parse"),
        view1
    );

    // Reject unknown field, duplicate field, float, wrong schema version, and digest tampering
    let unknown_json = json.replacen(
        "{\"schema_version\":1",
        "{\"extra\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_mod_hot_reload_plan_delta_patch_view_json_strict(&unknown_json),
        Err(ModHotReloadPlanDeltaPatchCodecError::UnknownField { .. })
    ));

    let dup_json = json.replacen(
        "{\"schema_version\":1",
        "{\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_mod_hot_reload_plan_delta_patch_view_json_strict(&dup_json),
        Err(ModHotReloadPlanDeltaPatchCodecError::DuplicateField { .. })
    ));

    let float_json = json.replacen("\"view_revision\":1", "\"view_revision\":1.5", 1);
    assert!(matches!(
        parse_mod_hot_reload_plan_delta_patch_view_json_strict(&float_json),
        Err(ModHotReloadPlanDeltaPatchCodecError::FloatingPointForbidden { .. })
    ));

    let wrong_schema_ron = ron.replacen("schema_version:1", "schema_version:99", 1);
    assert!(matches!(
        parse_mod_hot_reload_plan_delta_patch_view_ron_strict(&wrong_schema_ron),
        Err(
            ModHotReloadPlanDeltaPatchCodecError::UnsupportedSchemaVersion {
                expected: 1,
                actual: 99
            }
        )
    ));

    let tampered_ron = ron.replacen("mhrp-2026-101", "mhrp-2026-999", 1);
    assert!(matches!(
        parse_mod_hot_reload_plan_delta_patch_view_ron_strict(&tampered_ron),
        Err(ModHotReloadPlanDeltaPatchCodecError::ViewDigestMismatch { .. })
    ));
}
