use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_ui::{
    MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION, ModLoadOrderDeltaAnnotationInput,
    ModLoadOrderDeltaBatchInput, ModLoadOrderDeltaDecisionTarget, ModLoadOrderDeltaEntryInput,
    ModLoadOrderDeltaFilter, ModLoadOrderDeltaOpKind, ModLoadOrderDeltaPatchAction,
    ModLoadOrderDeltaPatchCodecError, ModLoadOrderDeltaPatchError, ModLoadOrderDeltaPatchIntent,
    ModLoadOrderDeltaPatchViewModel, ModLoadOrderDeltaReviewPhase, ModLoadOrderDeltaReviewStatus,
    ModLoadOrderDeltaReviewVerdict, ModLoadOrderDeltaRiskInput, ModLoadOrderDeltaRiskKind,
    ModLoadOrderDeltaRiskSeverity, ModLoadOrderDeltaSortOrder, ModLoadOrderOverridePolicy,
    ModLoadOrderPinPolicy, compute_mod_load_order_delta_batch_token,
    compute_mod_load_order_delta_decision_token, format_mod_load_order_delta_patch_summary,
    format_mod_load_order_delta_patch_summary_into, format_mod_load_order_delta_patch_view_json,
    format_mod_load_order_delta_patch_view_json_into, format_mod_load_order_delta_patch_view_ron,
    format_mod_load_order_delta_patch_view_ron_into,
    parse_mod_load_order_delta_patch_view_json_strict,
    parse_mod_load_order_delta_patch_view_ron_strict,
};

fn digest_hex(seed: &[u8]) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(seed);
    hash_to_hex(&h.finalize())
}

fn make_batches() -> Vec<ModLoadOrderDeltaBatchInput> {
    vec![
        ModLoadOrderDeltaBatchInput {
            batch_id: "mlo-r2-hotfix".to_owned(),
            logical_patch_version: 22,
            snapshot_seq: 2,
            base_order_digest_blake3: digest_hex(b"base-r2-actual"),
            expected_base_order_digest_blake3: Some(digest_hex(b"base-r2-expected")),
            target_order_digest_blake3: digest_hex(b"target-r2"),
            patch_digest_blake3: digest_hex(b"patch-r2"),
            rollback_plan_available: false,
            rollback_digest_blake3: None,
            applied_to_active: false,
            known_baseline_mod_ids: BTreeSet::from([
                "core.engine_base".to_owned(),
                "mod.lighting_hd".to_owned(),
                "mod.weather_fx".to_owned(),
            ]),
            tags: BTreeSet::from(["hotfix".to_owned(), "risky".to_owned()]),
            notes: "第二批热修：包含基线漂移、循环依赖与核心保护触发".to_owned(),
        },
        ModLoadOrderDeltaBatchInput {
            batch_id: "mlo-r1-season".to_owned(),
            logical_patch_version: 21,
            snapshot_seq: 1,
            base_order_digest_blake3: digest_hex(b"base-r1"),
            expected_base_order_digest_blake3: Some(digest_hex(b"base-r1")),
            target_order_digest_blake3: digest_hex(b"target-r1"),
            patch_digest_blake3: digest_hex(b"patch-r1"),
            rollback_plan_available: true,
            rollback_digest_blake3: Some(digest_hex(b"rollback-r1")),
            applied_to_active: true,
            known_baseline_mod_ids: BTreeSet::from([
                "core.engine_base".to_owned(),
                "mod.combat_rebalance".to_owned(),
                "mod.ui_hud".to_owned(),
                "mod.audio_pack".to_owned(),
                "mod.legacy_quests".to_owned(),
            ]),
            tags: BTreeSet::from(["season-2".to_owned()]),
            notes: "首日加载顺序同步批次".to_owned(),
        },
    ]
}

fn make_entries() -> Vec<ModLoadOrderDeltaEntryInput> {
    vec![
        ModLoadOrderDeltaEntryInput {
            entry_id: "delta.reorder.combat".to_owned(),
            batch_id: "mlo-r1-season".to_owned(),
            mod_id: "mod.combat_rebalance".to_owned(),
            op_kind: ModLoadOrderDeltaOpKind::Reorder,
            pin_policy: ModLoadOrderPinPolicy::Unpinned,
            override_policy: ModLoadOrderOverridePolicy::LastWins,
            previous_priority_slot: Some(15),
            next_priority_slot: Some(5),
            previous_enabled: true,
            next_enabled: true,
            core_protected: false,
            load_before: BTreeSet::from(["mod.ui_hud".to_owned()]),
            load_after: BTreeSet::from(["core.engine_base".to_owned()]),
            override_domains: BTreeSet::from(["gameplay/combat".to_owned()]),
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: true,
            initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: vec![ModLoadOrderDeltaAnnotationInput {
                annotation_id: "ann-init-combat".to_owned(),
                author: "combat-lead".to_owned(),
                logical_tick: 12,
                body: "已核验战斗数值覆写顺序".to_owned(),
                linked_risk_code: None,
            }],
        },
        ModLoadOrderDeltaEntryInput {
            entry_id: "delta.pin.ui_hud".to_owned(),
            batch_id: "mlo-r1-season".to_owned(),
            mod_id: "mod.ui_hud".to_owned(),
            op_kind: ModLoadOrderDeltaOpKind::Pin,
            pin_policy: ModLoadOrderPinPolicy::PinnedOrder,
            override_policy: ModLoadOrderOverridePolicy::MergePreferHigher,
            previous_priority_slot: Some(12),
            next_priority_slot: Some(10),
            previous_enabled: true,
            next_enabled: true,
            core_protected: false,
            load_before: BTreeSet::new(),
            load_after: BTreeSet::from(["mod.combat_rebalance".to_owned()]),
            override_domains: BTreeSet::from(["ui/hud".to_owned()]),
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        ModLoadOrderDeltaEntryInput {
            entry_id: "delta.insert.audio".to_owned(),
            batch_id: "mlo-r1-season".to_owned(),
            mod_id: "mod.audio_pack".to_owned(),
            op_kind: ModLoadOrderDeltaOpKind::Insert,
            pin_policy: ModLoadOrderPinPolicy::Unpinned,
            override_policy: ModLoadOrderOverridePolicy::FirstWins,
            previous_priority_slot: None,
            next_priority_slot: Some(10),
            previous_enabled: false,
            next_enabled: true,
            core_protected: false,
            load_before: BTreeSet::new(),
            load_after: BTreeSet::from(["core.engine_base".to_owned()]),
            override_domains: BTreeSet::from(["ui/hud".to_owned()]),
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        ModLoadOrderDeltaEntryInput {
            entry_id: "delta.disable.core".to_owned(),
            batch_id: "mlo-r2-hotfix".to_owned(),
            mod_id: "core.engine_base".to_owned(),
            op_kind: ModLoadOrderDeltaOpKind::Disable,
            pin_policy: ModLoadOrderPinPolicy::CoreBaseLocked,
            override_policy: ModLoadOrderOverridePolicy::StrictFail,
            previous_priority_slot: Some(0),
            next_priority_slot: Some(25),
            previous_enabled: true,
            next_enabled: false,
            core_protected: true,
            load_before: BTreeSet::from(["mod.orphan_missing".to_owned()]),
            load_after: BTreeSet::new(),
            override_domains: BTreeSet::from(["engine/internal/core".to_owned()]),
            precondition_matched: false,
            rollback_supported: false,
            applied_to_active: false,
            initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
            extra_risks: vec![ModLoadOrderDeltaRiskInput {
                risk_id: "ext:audit_note".to_owned(),
                kind: ModLoadOrderDeltaRiskKind::Custom,
                severity: ModLoadOrderDeltaRiskSeverity::Info,
                code: "I_AUDIT_CORE_TOUCH".to_owned(),
                detail: "自动审计标记：核心基底包变更需架构师双签".to_owned(),
                resolved: false,
            }],
            initial_annotations: Vec::new(),
        },
        ModLoadOrderDeltaEntryInput {
            entry_id: "delta.override.lighting".to_owned(),
            batch_id: "mlo-r2-hotfix".to_owned(),
            mod_id: "mod.lighting_hd".to_owned(),
            op_kind: ModLoadOrderDeltaOpKind::ConflictOverride,
            pin_policy: ModLoadOrderPinPolicy::Unpinned,
            override_policy: ModLoadOrderOverridePolicy::LastWins,
            previous_priority_slot: Some(8),
            next_priority_slot: Some(9),
            previous_enabled: true,
            next_enabled: true,
            core_protected: false,
            load_before: BTreeSet::from(["mod.weather_fx".to_owned()]),
            load_after: BTreeSet::new(),
            override_domains: BTreeSet::from(["render/lighting".to_owned()]),
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        ModLoadOrderDeltaEntryInput {
            entry_id: "delta.remove.weather".to_owned(),
            batch_id: "mlo-r2-hotfix".to_owned(),
            mod_id: "mod.weather_fx".to_owned(),
            op_kind: ModLoadOrderDeltaOpKind::Remove,
            pin_policy: ModLoadOrderPinPolicy::Unpinned,
            override_policy: ModLoadOrderOverridePolicy::LastWins,
            previous_priority_slot: Some(9),
            next_priority_slot: None,
            previous_enabled: true,
            next_enabled: false,
            core_protected: false,
            load_before: BTreeSet::from(["mod.lighting_hd".to_owned()]),
            load_after: BTreeSet::new(),
            override_domains: BTreeSet::new(),
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModLoadOrderDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
    ]
}

#[test]
fn e2e_summary_stats_batch_aggregation_and_diff_preview() {
    let vm = ModLoadOrderDeltaPatchViewModel::new(make_batches(), make_entries());
    let snap = vm.snapshot();

    assert_eq!(
        snap.schema_version,
        MOD_LOAD_ORDER_DELTA_VIEW_SCHEMA_VERSION
    );
    assert_eq!(snap.summary.total_batches, 2);
    assert_eq!(snap.summary.total_entries, 6);
    assert_eq!(snap.summary.matching_entries, 6);
    assert_eq!(
        snap.summary.overall_verdict,
        ModLoadOrderDeltaReviewVerdict::Blocked
    );
    assert_eq!(snap.summary.verdict_ready_count, 1);
    assert_eq!(snap.summary.verdict_warning_count, 2);
    assert_eq!(snap.summary.verdict_blocked_count, 3);
    assert_eq!(snap.summary.annotation_total, 1);

    // 批次按 snapshot_seq 升序排列
    assert_eq!(snap.batches[0].batch_id, "mlo-r1-season");
    assert!(snap.batches[0].base_digest_matched);
    assert_eq!(snap.batches[0].total_entries, 3);
    assert_eq!(
        snap.batches[0].verdict,
        ModLoadOrderDeltaReviewVerdict::ReadyWithWarnings
    );

    assert_eq!(snap.batches[1].batch_id, "mlo-r2-hotfix");
    assert!(!snap.batches[1].base_digest_matched);
    assert_eq!(snap.batches[1].total_entries, 3);
    assert_eq!(
        snap.batches[1].verdict,
        ModLoadOrderDeltaReviewVerdict::Blocked
    );

    // 差异汇总
    assert_eq!(snap.diff_summary.insert_count, 1);
    assert_eq!(snap.diff_summary.remove_count, 1);
    assert_eq!(snap.diff_summary.reorder_count, 1);
    assert_eq!(snap.diff_summary.pin_count, 1);
    assert_eq!(snap.diff_summary.disable_count, 1);
    assert_eq!(snap.diff_summary.conflict_override_count, 1);
    assert_eq!(snap.diff_summary.rollback_ready_count, 1);
    assert_eq!(snap.diff_summary.core_protected_touched_count, 1);
    assert_eq!(snap.diff_summary.diff_digest_blake3.len(), 64);

    // 前后位次变化与风险检测验证
    let by_id: BTreeMap<&str, _> = snap
        .items
        .iter()
        .map(|i| (i.entry_id.as_str(), i))
        .collect();

    assert_eq!(by_id["delta.reorder.combat"].slot_delta, -10);
    assert_eq!(
        by_id["delta.reorder.combat"].rank_change_summary,
        "Reorder:#15->#5(-10)"
    );
    assert!(
        by_id["delta.pin.ui_hud"]
            .risk_flags
            .iter()
            .any(|r| r.kind == ModLoadOrderDeltaRiskKind::PrioritySlotConflict)
    );
    assert!(
        by_id["delta.pin.ui_hud"]
            .risk_flags
            .iter()
            .any(|r| r.kind == ModLoadOrderDeltaRiskKind::OverrideDomainConflict)
    );
    assert!(
        by_id["delta.pin.ui_hud"]
            .risk_flags
            .iter()
            .any(|r| r.kind == ModLoadOrderDeltaRiskKind::PinnedModMoved)
    );

    let core = by_id["delta.disable.core"];
    assert!(!core.approve_allowed);
    assert!(
        core.risk_flags
            .iter()
            .any(|r| r.kind == ModLoadOrderDeltaRiskKind::CoreModProtectionViolation)
    );
    assert!(
        core.risk_flags
            .iter()
            .any(|r| r.kind == ModLoadOrderDeltaRiskKind::BaseDigestMismatch)
    );
    assert!(
        core.risk_flags
            .iter()
            .any(|r| r.kind == ModLoadOrderDeltaRiskKind::DuplicateOrOrphanAnchor)
    );
    assert!(
        by_id["delta.override.lighting"]
            .risk_flags
            .iter()
            .any(|r| r.kind == ModLoadOrderDeltaRiskKind::CircularDependency)
    );
}

#[test]
fn e2e_order_invariance_multidim_filtering_sorting_and_pagination() {
    let mut batches_rev = make_batches();
    batches_rev.reverse();
    let mut entries_rev = make_entries();
    entries_rev.reverse();

    let vm_a = ModLoadOrderDeltaPatchViewModel::new(make_batches(), make_entries());
    let vm_b = ModLoadOrderDeltaPatchViewModel::new(batches_rev, entries_rev);
    let snap_a = vm_a.snapshot();
    let snap_b = vm_b.snapshot();

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(snap_a.view_digest_blake3, snap_b.view_digest_blake3);
    assert_eq!(
        format_mod_load_order_delta_patch_view_json(&snap_a),
        format_mod_load_order_delta_patch_view_json(&snap_b)
    );
    assert_eq!(
        format_mod_load_order_delta_patch_view_ron(&snap_a),
        format_mod_load_order_delta_patch_view_ron(&snap_b)
    );

    // 多维组合筛选：批次 + 操作类型 + 风险等级 + 仅冲突 + 大小写不敏感关键词
    let mut vm = vm_a;
    vm.dispatch(ModLoadOrderDeltaPatchAction::SetFilter {
        filter: ModLoadOrderDeltaFilter {
            batch_id: Some("mlo-r1-season".to_owned()),
            mod_id: Some("MOD.UI_HUD".to_owned()),
            op_kind: Some(ModLoadOrderDeltaOpKind::Pin),
            pin_policy: Some(ModLoadOrderPinPolicy::PinnedOrder),
            review_status: Some(ModLoadOrderDeltaReviewStatus::Pending),
            min_risk_severity: Some(ModLoadOrderDeltaRiskSeverity::Warning),
            conflicts_only: true,
            rollback_capable_only: false,
            keyword: "UI/HUD".to_owned(),
        },
    })
    .expect("set filter");
    let filtered = vm.snapshot();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].entry_id, "delta.pin.ui_hud");

    // 仅可回滚筛选
    vm.dispatch(ModLoadOrderDeltaPatchAction::SetFilter {
        filter: ModLoadOrderDeltaFilter {
            rollback_capable_only: true,
            ..ModLoadOrderDeltaFilter::default()
        },
    })
    .expect("rollback capable filter");
    assert_eq!(vm.snapshot().items.len(), 1);
    assert_eq!(vm.snapshot().items[0].entry_id, "delta.reorder.combat");

    // 重置筛选 + 稳定排序 + 确定性分页
    vm.dispatch(ModLoadOrderDeltaPatchAction::ResetFilter)
        .expect("reset");
    vm.dispatch(ModLoadOrderDeltaPatchAction::SetSortOrder {
        sort_order: ModLoadOrderDeltaSortOrder::SlotDeltaAbsDescThenIdAsc,
    })
    .expect("sort by slot delta");
    // delta.disable.core (|25|) > delta.reorder.combat (|-10|) > delta.pin.ui_hud (|-2|)
    assert_eq!(vm.snapshot().items[0].entry_id, "delta.disable.core");
    assert_eq!(vm.snapshot().items[1].entry_id, "delta.reorder.combat");

    vm.dispatch(ModLoadOrderDeltaPatchAction::SetSortOrder {
        sort_order: ModLoadOrderDeltaSortOrder::IdAsc,
    })
    .expect("sort id asc");
    vm.dispatch(ModLoadOrderDeltaPatchAction::SetPagination {
        page_index: 1,
        page_size: 2,
    })
    .expect("page 1 size 2");
    let p1 = vm.snapshot();
    assert_eq!(p1.pagination.total_matching_items, 6);
    assert_eq!(p1.pagination.total_pages, 3);
    assert!(p1.pagination.has_prev_page && p1.pagination.has_next_page);
    let page_ids: Vec<&str> = p1.items.iter().map(|i| i.entry_id.as_str()).collect();
    assert_eq!(
        page_ids,
        vec!["delta.override.lighting", "delta.pin.ui_hud"]
    );

    assert!(matches!(
        vm.dispatch(ModLoadOrderDeltaPatchAction::SetPagination {
            page_index: 0,
            page_size: 0,
        }),
        Err(ModLoadOrderDeltaPatchError::InvalidPagination { page_size: 0 })
    ));
}

#[test]
fn e2e_blocking_approve_gate_and_single_decision_approve_reject_rollback() {
    let mut vm = ModLoadOrderDeltaPatchViewModel::new(make_batches(), make_entries());

    // 1. 存在未解决 Blocking 风险时严格拦截 Approve
    assert!(matches!(
        vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
            entry_id: "delta.disable.core".to_owned(),
            target: ModLoadOrderDeltaDecisionTarget::Approve,
            reason: Some("尝试强行批准".to_owned()),
        }),
        Err(ModLoadOrderDeltaPatchError::ApproveBlocked {
            unresolved_blocking_count: 4,
            ..
        })
    ));

    // 2. 存在 Blocking 风险时允许执行 Reject，验证两阶段 BLAKE3 令牌与伪造拦截
    let prev_rej = vm
        .dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
            entry_id: "delta.disable.core".to_owned(),
            target: ModLoadOrderDeltaDecisionTarget::Reject,
            reason: Some("禁止禁用核心基底模块".to_owned()),
        })
        .expect("preview reject");
    assert_eq!(prev_rej.phase, ModLoadOrderDeltaReviewPhase::Previewed);

    let req_rej = vm
        .dispatch(ModLoadOrderDeltaPatchAction::RequestConfirmation)
        .expect("request reject token");
    assert_eq!(
        req_rej.phase,
        ModLoadOrderDeltaReviewPhase::AwaitingConfirmation
    );
    let tok_rej = req_rej.confirmation_token.expect("reject token");

    assert!(matches!(
        vm.dispatch(ModLoadOrderDeltaPatchAction::ConfirmDecision {
            confirmation_token: "0".repeat(64),
        }),
        Err(ModLoadOrderDeltaPatchError::InvalidConfirmationToken { .. })
    ));

    let conf_rej = vm
        .dispatch(ModLoadOrderDeltaPatchAction::ConfirmDecision {
            confirmation_token: tok_rej,
        })
        .expect("confirm reject");
    assert_eq!(conf_rej.phase, ModLoadOrderDeltaReviewPhase::Rejected);
    assert!(matches!(
        conf_rej.emitted_intent,
        Some(ModLoadOrderDeltaPatchIntent::CommitDecision {
            decision: ModLoadOrderDeltaDecisionTarget::Reject,
            ..
        })
    ));

    // 3. 未应用条目拒绝 Rollback；已应用且带回滚计划的条目允许 Rollback
    assert!(matches!(
        vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
            entry_id: "delta.pin.ui_hud".to_owned(),
            target: ModLoadOrderDeltaDecisionTarget::Rollback,
            reason: None,
        }),
        Err(ModLoadOrderDeltaPatchError::RollbackNotAvailable { .. })
    ));

    vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
        entry_id: "delta.reorder.combat".to_owned(),
        target: ModLoadOrderDeltaDecisionTarget::Rollback,
        reason: Some("恢复战斗模组原槽位".to_owned()),
    })
    .expect("preview rollback");
    let tok_rb = vm
        .dispatch(ModLoadOrderDeltaPatchAction::RequestConfirmation)
        .expect("request rollback token")
        .confirmation_token
        .expect("rollback token");
    let conf_rb = vm
        .dispatch(ModLoadOrderDeltaPatchAction::ConfirmDecision {
            confirmation_token: tok_rb,
        })
        .expect("confirm rollback");
    assert_eq!(conf_rb.phase, ModLoadOrderDeltaReviewPhase::RolledBack);

    // 回滚完成后 applied_to_active 置为 false，不可重复回滚
    assert!(matches!(
        vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewDecision {
            entry_id: "delta.reorder.combat".to_owned(),
            target: ModLoadOrderDeltaDecisionTarget::Rollback,
            reason: None,
        }),
        Err(ModLoadOrderDeltaPatchError::RollbackNotAvailable { .. })
    ));

    assert_eq!(vm.drain_pending_intents().len(), 2);
}

#[test]
fn e2e_batch_decision_token_and_review_annotations_lifecycle() {
    let mut vm = ModLoadOrderDeltaPatchViewModel::new(make_batches(), make_entries());

    // 审阅批注新增、编辑、删除
    vm.dispatch(ModLoadOrderDeltaPatchAction::UpsertAnnotation {
        entry_id: "delta.pin.ui_hud".to_owned(),
        annotation: ModLoadOrderDeltaAnnotationInput {
            annotation_id: "ann-ui-1".to_owned(),
            author: "qa-bot".to_owned(),
            logical_tick: 100,
            body: "初审：槽位 #10 存在冲突告警".to_owned(),
            linked_risk_code: Some("W_LOAD_ORDER_SLOT_CONFLICT".to_owned()),
        },
    })
    .expect("add annotation");
    vm.dispatch(ModLoadOrderDeltaPatchAction::UpsertAnnotation {
        entry_id: "delta.pin.ui_hud".to_owned(),
        annotation: ModLoadOrderDeltaAnnotationInput {
            annotation_id: "ann-ui-1".to_owned(),
            author: "qa-lead".to_owned(),
            logical_tick: 105,
            body: "复审：MergePreferHigher 策略可安全合入".to_owned(),
            linked_risk_code: Some("W_LOAD_ORDER_SLOT_CONFLICT".to_owned()),
        },
    })
    .expect("edit annotation");

    let snap_after_edit = vm.snapshot();
    let ui_item = snap_after_edit
        .items
        .iter()
        .find(|i| i.entry_id == "delta.pin.ui_hud")
        .expect("ui item");
    assert_eq!(ui_item.annotations.len(), 1);
    assert_eq!(ui_item.annotations[0].author, "qa-lead");
    assert_eq!(ui_item.annotations[0].logical_tick, 105);

    // 批量决策若包含 Blocking 条目则整批拦截
    assert!(matches!(
        vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewBatchDecision {
            entry_ids: vec![
                "delta.pin.ui_hud".to_owned(),
                "delta.override.lighting".to_owned(),
            ],
            target: ModLoadOrderDeltaDecisionTarget::Approve,
            reason: None,
        }),
        Err(ModLoadOrderDeltaPatchError::ApproveBlocked { .. })
    ));

    // 对无 Blocking 风险的两条执行批量 Approve
    let targets = vec![
        "delta.insert.audio".to_owned(),
        "delta.pin.ui_hud".to_owned(),
    ];
    vm.dispatch(ModLoadOrderDeltaPatchAction::PreviewBatchDecision {
        entry_ids: targets.clone(),
        target: ModLoadOrderDeltaDecisionTarget::Approve,
        reason: Some("第一批次音频与 UI 补丁放行".to_owned()),
    })
    .expect("preview batch");

    let req_batch = vm
        .dispatch(ModLoadOrderDeltaPatchAction::RequestBatchConfirmation)
        .expect("request batch token");
    let tok_batch = req_batch.batch_confirmation_token.expect("batch token");

    // 令牌计算对条目顺序无关
    let mut reversed_targets = targets.clone();
    reversed_targets.reverse();
    let state_digest = {
        let clone_vm = vm.clone();
        // 验证公开函数独立确定性
        let _ = compute_mod_load_order_delta_decision_token(
            "delta.pin.ui_hud",
            &ui_item.item_digest_blake3,
            ModLoadOrderDeltaDecisionTarget::Approve,
            &clone_vm.state_digest_blake3(),
        );
        clone_vm.state_digest_blake3()
    };
    assert_eq!(
        compute_mod_load_order_delta_batch_token(
            &targets,
            ModLoadOrderDeltaDecisionTarget::Approve,
            &state_digest,
        ),
        compute_mod_load_order_delta_batch_token(
            &reversed_targets,
            ModLoadOrderDeltaDecisionTarget::Approve,
            &state_digest,
        )
    );

    let conf_batch = vm
        .dispatch(ModLoadOrderDeltaPatchAction::ConfirmBatchDecision {
            confirmation_token: tok_batch,
        })
        .expect("confirm batch");
    assert_eq!(
        conf_batch.batch_phase,
        ModLoadOrderDeltaReviewPhase::Approved
    );
    assert!(matches!(
        conf_batch.emitted_intent,
        Some(ModLoadOrderDeltaPatchIntent::CommitBatchDecision {
            decision: ModLoadOrderDeltaDecisionTarget::Approve,
            ..
        })
    ));

    let final_snap = vm.snapshot();
    assert_eq!(final_snap.summary.approved_count, 2);
    assert_eq!(final_snap.batch_decision_state.last_completed_count, 2);

    // 删除批注
    vm.dispatch(ModLoadOrderDeltaPatchAction::RemoveAnnotation {
        entry_id: "delta.pin.ui_hud".to_owned(),
        annotation_id: "ann-ui-1".to_owned(),
    })
    .expect("remove annotation");
    assert_eq!(vm.snapshot().summary.annotation_total, 1);
}

#[test]
fn e2e_buffer_reuse_export_strict_roundtrip_and_tamper_unknown_field_rejection() {
    let mut vm = ModLoadOrderDeltaPatchViewModel::new(make_batches(), make_entries());
    vm.dispatch(ModLoadOrderDeltaPatchAction::SelectEntry {
        entry_id: Some("delta.reorder.combat".to_owned()),
    })
    .expect("select");
    let snap = vm.snapshot();

    // 缓冲复用导出与全新导出逐字节一致且为规范 LF
    let json_fresh = format_mod_load_order_delta_patch_view_json(&snap);
    let mut json_buf = String::from("dirty-prefix");
    format_mod_load_order_delta_patch_view_json_into(&snap, &mut json_buf);
    assert_eq!(json_fresh, json_buf);
    assert!(json_buf.ends_with('\n') && !json_buf.contains('\r'));

    let ron_fresh = format_mod_load_order_delta_patch_view_ron(&snap);
    let mut ron_buf = String::from("dirty-prefix");
    format_mod_load_order_delta_patch_view_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron_fresh, ron_buf);
    assert!(ron_buf.ends_with('\n') && !ron_buf.contains('\r'));

    let summary_fresh = format_mod_load_order_delta_patch_summary(&snap);
    let mut summary_buf = String::from("dirty");
    format_mod_load_order_delta_patch_summary_into(&snap, &mut summary_buf);
    assert_eq!(summary_fresh, summary_buf);
    assert!(summary_fresh.contains("ModLoadOrderDeltaPatchView v1"));

    // 严格往返一致
    assert_eq!(
        parse_mod_load_order_delta_patch_view_json_strict(&json_fresh).expect("json rt"),
        snap
    );
    assert_eq!(
        parse_mod_load_order_delta_patch_view_ron_strict(&ron_fresh).expect("ron rt"),
        snap
    );

    // 拒绝未知字段（JSON 与 RON）
    let bad_unknown_json = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue_field\":true",
        1,
    );
    assert!(matches!(
        parse_mod_load_order_delta_patch_view_json_strict(&bad_unknown_json),
        Err(ModLoadOrderDeltaPatchCodecError::UnknownField { .. })
    ));

    let bad_unknown_ron =
        ron_fresh.replacen("schema_version:1", "schema_version:1,rogue_field:true", 1);
    assert!(matches!(
        parse_mod_load_order_delta_patch_view_ron_strict(&bad_unknown_ron),
        Err(ModLoadOrderDeltaPatchCodecError::UnknownField { .. })
    ));

    // 拒绝重复字段
    let bad_dup = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_mod_load_order_delta_patch_view_json_strict(&bad_dup),
        Err(ModLoadOrderDeltaPatchCodecError::DuplicateField { .. })
    ));

    // 拒绝缺失字段
    let bad_missing = json_fresh.replacen("\"view_revision\":1,", "", 1);
    assert!(matches!(
        parse_mod_load_order_delta_patch_view_json_strict(&bad_missing),
        Err(ModLoadOrderDeltaPatchCodecError::MissingField { .. })
    ));

    // 拒绝不支持版本号
    let bad_ver = json_fresh.replacen("\"schema_version\":1", "\"schema_version\":99", 1);
    assert!(matches!(
        parse_mod_load_order_delta_patch_view_json_strict(&bad_ver),
        Err(ModLoadOrderDeltaPatchCodecError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1
        })
    ));

    // 拒绝摘要篡改（JSON 与 RON）
    let mut tampered = snap.view_digest_blake3.clone();
    let flip = if tampered.starts_with('a') { "b" } else { "a" };
    tampered.replace_range(0..1, flip);
    let bad_digest_json = json_fresh.replace(&snap.view_digest_blake3, &tampered);
    assert!(matches!(
        parse_mod_load_order_delta_patch_view_json_strict(&bad_digest_json),
        Err(ModLoadOrderDeltaPatchCodecError::DigestMismatch { .. })
    ));
    let bad_digest_ron = ron_fresh.replace(&snap.view_digest_blake3, &tampered);
    assert!(matches!(
        parse_mod_load_order_delta_patch_view_ron_strict(&bad_digest_ron),
        Err(ModLoadOrderDeltaPatchCodecError::DigestMismatch { .. })
    ));
}
