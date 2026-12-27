use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_ui::{
    MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_MEMORY_BYTES, MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION,
    ModSandboxQuotaCategory, ModSandboxQuotaDecisionTarget, ModSandboxQuotaDeltaAnnotationInput,
    ModSandboxQuotaDeltaBatchInput, ModSandboxQuotaDeltaEntryInput, ModSandboxQuotaDeltaFilter,
    ModSandboxQuotaDeltaOpKind, ModSandboxQuotaDeltaPatchAction,
    ModSandboxQuotaDeltaPatchCodecError, ModSandboxQuotaDeltaPatchError,
    ModSandboxQuotaDeltaPatchIntent, ModSandboxQuotaDeltaPatchViewModel,
    ModSandboxQuotaDeltaRiskInput, ModSandboxQuotaLockPolicy, ModSandboxQuotaReviewPhase,
    ModSandboxQuotaReviewStatus, ModSandboxQuotaReviewVerdict, ModSandboxQuotaRiskKind,
    ModSandboxQuotaRiskSeverity, ModSandboxQuotaSortOrder,
    compute_mod_sandbox_quota_delta_batch_token, compute_mod_sandbox_quota_delta_decision_token,
    format_mod_sandbox_quota_delta_patch_summary,
    format_mod_sandbox_quota_delta_patch_summary_into,
    format_mod_sandbox_quota_delta_patch_view_json,
    format_mod_sandbox_quota_delta_patch_view_json_into,
    format_mod_sandbox_quota_delta_patch_view_ron,
    format_mod_sandbox_quota_delta_patch_view_ron_into,
    parse_mod_sandbox_quota_delta_patch_view_json_strict,
    parse_mod_sandbox_quota_delta_patch_view_ron_strict,
};

fn digest_hex(seed: &[u8]) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(seed);
    hash_to_hex(&h.finalize())
}

fn make_batches() -> Vec<ModSandboxQuotaDeltaBatchInput> {
    vec![
        ModSandboxQuotaDeltaBatchInput {
            batch_id: "sq-r2-hotfix".to_owned(),
            profile_id: "strict-sandbox".to_owned(),
            logical_patch_version: 12,
            snapshot_seq: 2,
            base_quota_digest_blake3: digest_hex(b"quota-base-r2-actual"),
            expected_base_quota_digest_blake3: Some(digest_hex(b"quota-base-r2-expected")),
            target_quota_digest_blake3: digest_hex(b"quota-target-r2"),
            patch_digest_blake3: digest_hex(b"quota-patch-r2"),
            rollback_plan_available: false,
            rollback_digest_blake3: None,
            applied_to_active: false,
            tags: BTreeSet::from(["hotfix".to_owned(), "high-risk".to_owned()]),
            notes: "第二批热修：包含基线漂移、超硬上限、不可变锁定篡改与非法边界".to_owned(),
        },
        ModSandboxQuotaDeltaBatchInput {
            batch_id: "sq-r1-season".to_owned(),
            profile_id: "default-sandbox".to_owned(),
            logical_patch_version: 11,
            snapshot_seq: 1,
            base_quota_digest_blake3: digest_hex(b"quota-base-r1"),
            expected_base_quota_digest_blake3: Some(digest_hex(b"quota-base-r1")),
            target_quota_digest_blake3: digest_hex(b"quota-target-r1"),
            patch_digest_blake3: digest_hex(b"quota-patch-r1"),
            rollback_plan_available: true,
            rollback_digest_blake3: Some(digest_hex(b"quota-rollback-r1")),
            applied_to_active: true,
            tags: BTreeSet::from(["season-2".to_owned()]),
            notes: "首日配额微调批次".to_owned(),
        },
    ]
}

fn make_entries() -> Vec<ModSandboxQuotaDeltaEntryInput> {
    vec![
        ModSandboxQuotaDeltaEntryInput {
            entry_id: "quota.cpu.combat".to_owned(),
            batch_id: "sq-r1-season".to_owned(),
            mod_id: "mod.combat_rebalance".to_owned(),
            category: ModSandboxQuotaCategory::CpuBudgetUs,
            op_kind: ModSandboxQuotaDeltaOpKind::AdjustLimit,
            lock_policy: ModSandboxQuotaLockPolicy::Unlocked,
            before_soft_limit: Some(8_000),
            after_soft_limit: Some(9_000),
            before_hard_limit: Some(10_000),
            after_hard_limit: Some(12_000),
            custom_global_ceiling: None,
            privilege_escalation_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: true,
            initial_review_status: ModSandboxQuotaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: vec![ModSandboxQuotaDeltaAnnotationInput {
                annotation_id: "ann-init-cpu".to_owned(),
                author: "perf-lead".to_owned(),
                logical_tick: 10,
                body: "已复核战斗脚本 CPU 预算增幅（+20%）".to_owned(),
                linked_risk_code: None,
            }],
        },
        ModSandboxQuotaDeltaEntryInput {
            entry_id: "quota.mem.ui_hud".to_owned(),
            batch_id: "sq-r1-season".to_owned(),
            mod_id: "mod.ui_hud".to_owned(),
            category: ModSandboxQuotaCategory::MemoryBytes,
            op_kind: ModSandboxQuotaDeltaOpKind::AdjustSoftHardThresholds,
            lock_policy: ModSandboxQuotaLockPolicy::Unlocked,
            before_soft_limit: Some(64 * 1024 * 1024),
            after_soft_limit: Some(128 * 1024 * 1024),
            before_hard_limit: Some(128 * 1024 * 1024),
            after_hard_limit: Some(256 * 1024 * 1024),
            custom_global_ceiling: None,
            privilege_escalation_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModSandboxQuotaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        ModSandboxQuotaDeltaEntryInput {
            entry_id: "quota.handles.audio".to_owned(),
            batch_id: "sq-r1-season".to_owned(),
            mod_id: "mod.audio_pack".to_owned(),
            category: ModSandboxQuotaCategory::FileHandles,
            op_kind: ModSandboxQuotaDeltaOpKind::RemoveOverride,
            lock_policy: ModSandboxQuotaLockPolicy::Unlocked,
            before_soft_limit: Some(64),
            after_soft_limit: None,
            before_hard_limit: Some(128),
            after_hard_limit: None,
            custom_global_ceiling: None,
            privilege_escalation_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModSandboxQuotaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        ModSandboxQuotaDeltaEntryInput {
            entry_id: "quota.mem.ceiling_breach".to_owned(),
            batch_id: "sq-r2-hotfix".to_owned(),
            mod_id: "mod.texture_ultra".to_owned(),
            category: ModSandboxQuotaCategory::MemoryBytes,
            op_kind: ModSandboxQuotaDeltaOpKind::AdjustLimit,
            lock_policy: ModSandboxQuotaLockPolicy::Unlocked,
            before_soft_limit: Some(512 * 1024 * 1024),
            after_soft_limit: Some(1024 * 1024 * 1024),
            before_hard_limit: Some(1024 * 1024 * 1024),
            after_hard_limit: Some(MOD_SANDBOX_QUOTA_DELTA_HARD_MAX_MEMORY_BYTES + 1024),
            custom_global_ceiling: None,
            privilege_escalation_approved: false,
            precondition_matched: false,
            rollback_supported: false,
            applied_to_active: false,
            initial_review_status: ModSandboxQuotaReviewStatus::Pending,
            extra_risks: vec![ModSandboxQuotaDeltaRiskInput {
                risk_id: "ext:audit_mem".to_owned(),
                kind: ModSandboxQuotaRiskKind::Custom,
                severity: ModSandboxQuotaRiskSeverity::Info,
                code: "I_AUDIT_MEM_SPIKE".to_owned(),
                detail: "外部审计标记：高清贴图包申请超大内存上限".to_owned(),
                resolved: false,
            }],
            initial_annotations: Vec::new(),
        },
        ModSandboxQuotaDeltaEntryInput {
            entry_id: "quota.frame.core_locked".to_owned(),
            batch_id: "sq-r2-hotfix".to_owned(),
            mod_id: "core.engine_sandbox".to_owned(),
            category: ModSandboxQuotaCategory::FrameSliceUs,
            op_kind: ModSandboxQuotaDeltaOpKind::UnlockPolicy,
            lock_policy: ModSandboxQuotaLockPolicy::ImmutableCore,
            before_soft_limit: Some(2_000),
            after_soft_limit: Some(6_000),
            before_hard_limit: Some(4_000),
            after_hard_limit: Some(5_000),
            custom_global_ceiling: None,
            privilege_escalation_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModSandboxQuotaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
        ModSandboxQuotaDeltaEntryInput {
            entry_id: "quota.cap.net_escalation".to_owned(),
            batch_id: "sq-r2-hotfix".to_owned(),
            mod_id: "mod.net_bridge".to_owned(),
            category: ModSandboxQuotaCategory::CapabilitySwitch,
            op_kind: ModSandboxQuotaDeltaOpKind::AddQuota,
            lock_policy: ModSandboxQuotaLockPolicy::Unlocked,
            before_soft_limit: None,
            after_soft_limit: None,
            before_hard_limit: Some(0),
            after_hard_limit: Some(1),
            custom_global_ceiling: None,
            privilege_escalation_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModSandboxQuotaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        },
    ]
}

#[test]
fn e2e_summary_stats_batch_aggregation_and_compliance_risk_detection() {
    let vm = ModSandboxQuotaDeltaPatchViewModel::new(make_batches(), make_entries());
    let snap = vm.snapshot();

    assert_eq!(
        snap.schema_version,
        MOD_SANDBOX_QUOTA_DELTA_VIEW_SCHEMA_VERSION
    );
    assert_eq!(snap.summary.total_batches, 2);
    assert_eq!(snap.summary.total_entries, 6);
    assert_eq!(snap.summary.matching_entries, 6);
    assert_eq!(
        snap.summary.overall_verdict,
        ModSandboxQuotaReviewVerdict::Blocked
    );
    assert_eq!(snap.summary.verdict_ready_count, 2);
    assert_eq!(snap.summary.verdict_warning_count, 1);
    assert_eq!(snap.summary.verdict_blocked_count, 3);
    assert_eq!(snap.summary.annotation_total, 1);

    // 按资源类别分组计数验证
    assert_eq!(snap.summary.category_cpu_budget_count, 1);
    assert_eq!(snap.summary.category_frame_slice_count, 1);
    assert_eq!(snap.summary.category_memory_bytes_count, 2);
    assert_eq!(snap.summary.category_file_handles_count, 1);
    assert_eq!(snap.summary.category_capability_switch_count, 1);
    assert_eq!(snap.summary.category_storage_bytes_count, 0);

    // 批次按 snapshot_seq 升序排列
    assert_eq!(snap.batches[0].batch_id, "sq-r1-season");
    assert!(snap.batches[0].base_digest_matched);
    assert_eq!(snap.batches[0].total_entries, 3);
    assert_eq!(
        snap.batches[0].verdict,
        ModSandboxQuotaReviewVerdict::ReadyWithWarnings
    );

    assert_eq!(snap.batches[1].batch_id, "sq-r2-hotfix");
    assert!(!snap.batches[1].base_digest_matched);
    assert_eq!(snap.batches[1].total_entries, 3);
    assert_eq!(
        snap.batches[1].verdict,
        ModSandboxQuotaReviewVerdict::Blocked
    );

    // 差异汇总
    assert_eq!(snap.diff_summary.add_quota_count, 1);
    assert_eq!(snap.diff_summary.adjust_limit_count, 2);
    assert_eq!(snap.diff_summary.adjust_thresholds_count, 1);
    assert_eq!(snap.diff_summary.unlock_policy_count, 1);
    assert_eq!(snap.diff_summary.remove_override_count, 1);
    assert_eq!(snap.diff_summary.ceiling_breach_count, 1);
    assert_eq!(snap.diff_summary.locked_policy_touched_count, 1);
    assert_eq!(snap.diff_summary.rollback_ready_count, 1);
    assert_eq!(snap.diff_summary.diff_digest_blake3.len(), 64);

    let by_id: BTreeMap<&str, _> = snap
        .items
        .iter()
        .map(|i| (i.entry_id.as_str(), i))
        .collect();

    assert_eq!(by_id["quota.cpu.combat"].hard_delta, 2_000);
    assert_eq!(by_id["quota.cpu.combat"].escalation_bps, 2_000);
    assert!(by_id["quota.cpu.combat"].approve_allowed);

    // +100% 扩容触发 Warning
    assert_eq!(by_id["quota.mem.ui_hud"].escalation_bps, 10_000);
    assert!(
        by_id["quota.mem.ui_hud"]
            .risk_flags
            .iter()
            .any(|r| r.kind == ModSandboxQuotaRiskKind::HighRiskEscalation
                && r.severity == ModSandboxQuotaRiskSeverity::Warning)
    );

    // 超全局硬上限 + 高危扩容 + 基线漂移
    let breach = by_id["quota.mem.ceiling_breach"];
    assert!(!breach.approve_allowed);
    assert!(
        breach
            .risk_flags
            .iter()
            .any(|r| r.kind == ModSandboxQuotaRiskKind::HardCeilingExceeded)
    );
    assert!(
        breach
            .risk_flags
            .iter()
            .any(|r| r.kind == ModSandboxQuotaRiskKind::BaseDigestMismatch)
    );

    // ImmutableCore 解锁篡改 + 软上限高于硬上限
    let core_locked = by_id["quota.frame.core_locked"];
    assert!(!core_locked.approve_allowed);
    assert!(
        core_locked
            .risk_flags
            .iter()
            .any(|r| r.kind == ModSandboxQuotaRiskKind::LockedPolicyTampering)
    );
    assert!(
        core_locked
            .risk_flags
            .iter()
            .any(|r| r.kind == ModSandboxQuotaRiskKind::InvalidZeroOrBounds)
    );

    // 未授权开启高危能力开关
    let cap_esc = by_id["quota.cap.net_escalation"];
    assert!(!cap_esc.approve_allowed);
    assert!(
        cap_esc
            .risk_flags
            .iter()
            .any(|r| r.code == "E_QUOTA_CAPABILITY_ESCALATION")
    );
}

#[test]
fn e2e_order_invariance_multidim_filtering_sorting_and_pagination() {
    let mut batches_rev = make_batches();
    batches_rev.reverse();
    let mut entries_rev = make_entries();
    entries_rev.reverse();

    let vm_a = ModSandboxQuotaDeltaPatchViewModel::new(make_batches(), make_entries());
    let vm_b = ModSandboxQuotaDeltaPatchViewModel::new(batches_rev, entries_rev);
    let snap_a = vm_a.snapshot();
    let snap_b = vm_b.snapshot();

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(snap_a.view_digest_blake3, snap_b.view_digest_blake3);
    assert_eq!(
        format_mod_sandbox_quota_delta_patch_view_json(&snap_a),
        format_mod_sandbox_quota_delta_patch_view_json(&snap_b)
    );
    assert_eq!(
        format_mod_sandbox_quota_delta_patch_view_ron(&snap_a),
        format_mod_sandbox_quota_delta_patch_view_ron(&snap_b)
    );

    // 多维筛选：批次 + Mod ID + 资源类别 + 风险级别 + 关键词
    let mut vm = vm_a;
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::SetFilter {
        filter: ModSandboxQuotaDeltaFilter {
            batch_id: Some("sq-r1-season".to_owned()),
            mod_id: Some("MOD.UI_HUD".to_owned()),
            category: Some(ModSandboxQuotaCategory::MemoryBytes),
            op_kind: Some(ModSandboxQuotaDeltaOpKind::AdjustSoftHardThresholds),
            lock_policy: Some(ModSandboxQuotaLockPolicy::Unlocked),
            review_status: Some(ModSandboxQuotaReviewStatus::Pending),
            min_risk_severity: Some(ModSandboxQuotaRiskSeverity::Warning),
            risks_only: true,
            rollback_capable_only: false,
            keyword: "MemoryBytes".to_owned(),
        },
    })
    .expect("set filter");
    let filtered = vm.snapshot();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].entry_id, "quota.mem.ui_hud");

    // 仅可回滚筛选
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::SetFilter {
        filter: ModSandboxQuotaDeltaFilter {
            rollback_capable_only: true,
            ..ModSandboxQuotaDeltaFilter::default()
        },
    })
    .expect("rollback filter");
    assert_eq!(vm.snapshot().items.len(), 1);
    assert_eq!(vm.snapshot().items[0].entry_id, "quota.cpu.combat");

    // 重置筛选 + 稳定排序 + 确定性分页
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::ResetFilter)
        .expect("reset");
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::SetSortOrder {
        sort_order: ModSandboxQuotaSortOrder::IdAsc,
    })
    .expect("sort id asc");
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::SetPagination {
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
        vec!["quota.frame.core_locked", "quota.handles.audio"]
    );

    assert!(matches!(
        vm.dispatch(ModSandboxQuotaDeltaPatchAction::SetPagination {
            page_index: 0,
            page_size: 0,
        }),
        Err(ModSandboxQuotaDeltaPatchError::InvalidPagination { page_size: 0 })
    ));
}

#[test]
fn e2e_blocking_approve_gate_single_and_batch_two_phase_decisions() {
    let mut vm = ModSandboxQuotaDeltaPatchViewModel::new(make_batches(), make_entries());

    // 1. Blocking 风险条目严格拦截 Approve
    assert!(matches!(
        vm.dispatch(ModSandboxQuotaDeltaPatchAction::PreviewDecision {
            entry_id: "quota.mem.ceiling_breach".to_owned(),
            target: ModSandboxQuotaDecisionTarget::Approve,
            reason: Some("尝试强行放行".to_owned()),
        }),
        Err(ModSandboxQuotaDeltaPatchError::ApproveBlocked { .. })
    ));

    // 2. Blocking 风险条目允许执行 RequestRevision（退回修改），并校验两阶段令牌
    let prev_rev = vm
        .dispatch(ModSandboxQuotaDeltaPatchAction::PreviewDecision {
            entry_id: "quota.mem.ceiling_breach".to_owned(),
            target: ModSandboxQuotaDecisionTarget::RequestRevision,
            reason: Some("请将内存上限降至 4GiB 以内并同步最新基线".to_owned()),
        })
        .expect("preview revision");
    assert_eq!(prev_rev.phase, ModSandboxQuotaReviewPhase::Previewed);

    let tok_rev = vm
        .dispatch(ModSandboxQuotaDeltaPatchAction::RequestConfirmation)
        .expect("request token")
        .confirmation_token
        .expect("token");

    assert!(matches!(
        vm.dispatch(ModSandboxQuotaDeltaPatchAction::ConfirmDecision {
            confirmation_token: "f".repeat(64),
        }),
        Err(ModSandboxQuotaDeltaPatchError::InvalidConfirmationToken { .. })
    ));

    let conf_rev = vm
        .dispatch(ModSandboxQuotaDeltaPatchAction::ConfirmDecision {
            confirmation_token: tok_rev,
        })
        .expect("confirm revision");
    assert_eq!(
        conf_rev.phase,
        ModSandboxQuotaReviewPhase::RevisionRequested
    );
    assert!(matches!(
        conf_rev.emitted_intent,
        Some(ModSandboxQuotaDeltaPatchIntent::CommitDecision {
            decision: ModSandboxQuotaDecisionTarget::RequestRevision,
            ..
        })
    ));

    // 3. 批量决策：包含 Blocking 条目时整批拦截 Approve
    assert!(matches!(
        vm.dispatch(ModSandboxQuotaDeltaPatchAction::PreviewBatchDecision {
            entry_ids: vec![
                "quota.mem.ui_hud".to_owned(),
                "quota.frame.core_locked".to_owned(),
            ],
            target: ModSandboxQuotaDecisionTarget::Approve,
            reason: None,
        }),
        Err(ModSandboxQuotaDeltaPatchError::ApproveBlocked { .. })
    ));

    // 4. 批量 Approve 无 Blocking 风险的条目，验证批量令牌顺序无关性
    let safe_ids = vec![
        "quota.handles.audio".to_owned(),
        "quota.mem.ui_hud".to_owned(),
    ];
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::PreviewBatchDecision {
        entry_ids: safe_ids.clone(),
        target: ModSandboxQuotaDecisionTarget::Approve,
        reason: Some("批复首日配额微调".to_owned()),
    })
    .expect("preview batch");

    let tok_batch = vm
        .dispatch(ModSandboxQuotaDeltaPatchAction::RequestBatchConfirmation)
        .expect("request batch token")
        .batch_confirmation_token
        .expect("batch token");

    let mut rev_ids = safe_ids.clone();
    rev_ids.reverse();
    let state_digest = vm.state_digest_blake3();
    assert_eq!(
        compute_mod_sandbox_quota_delta_batch_token(
            &safe_ids,
            ModSandboxQuotaDecisionTarget::Approve,
            &state_digest
        ),
        compute_mod_sandbox_quota_delta_batch_token(
            &rev_ids,
            ModSandboxQuotaDecisionTarget::Approve,
            &state_digest
        )
    );
    let _ = compute_mod_sandbox_quota_delta_decision_token(
        "quota.mem.ui_hud",
        &vm.snapshot().items[0].item_digest_blake3,
        ModSandboxQuotaDecisionTarget::Approve,
        &state_digest,
    );

    let conf_batch = vm
        .dispatch(ModSandboxQuotaDeltaPatchAction::ConfirmBatchDecision {
            confirmation_token: tok_batch,
        })
        .expect("confirm batch");
    assert_eq!(conf_batch.batch_phase, ModSandboxQuotaReviewPhase::Approved);

    // 5. 已应用条目支持 Rollback，回滚后禁止重复回滚
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::PreviewDecision {
        entry_id: "quota.cpu.combat".to_owned(),
        target: ModSandboxQuotaDecisionTarget::Rollback,
        reason: Some("回滚战斗脚本 CPU 配额".to_owned()),
    })
    .expect("preview rollback");
    let tok_rb = vm
        .dispatch(ModSandboxQuotaDeltaPatchAction::RequestConfirmation)
        .expect("req rb")
        .confirmation_token
        .expect("rb token");
    let conf_rb = vm
        .dispatch(ModSandboxQuotaDeltaPatchAction::ConfirmDecision {
            confirmation_token: tok_rb,
        })
        .expect("confirm rb");
    assert_eq!(conf_rb.phase, ModSandboxQuotaReviewPhase::RolledBack);

    assert!(matches!(
        vm.dispatch(ModSandboxQuotaDeltaPatchAction::PreviewDecision {
            entry_id: "quota.cpu.combat".to_owned(),
            target: ModSandboxQuotaDecisionTarget::Rollback,
            reason: None,
        }),
        Err(ModSandboxQuotaDeltaPatchError::RollbackNotAvailable { .. })
    ));

    let final_snap = vm.snapshot();
    assert_eq!(final_snap.summary.revision_requested_count, 1);
    assert_eq!(final_snap.summary.approved_count, 2);
    assert_eq!(final_snap.summary.rolled_back_count, 1);
    assert_eq!(vm.drain_pending_intents().len(), 3);
}

#[test]
fn e2e_annotations_crud_buffer_reuse_export_and_strict_roundtrip() {
    let mut vm = ModSandboxQuotaDeltaPatchViewModel::new(make_batches(), make_entries());

    // 批注 CRUD
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::UpsertAnnotation {
        entry_id: "quota.mem.ui_hud".to_owned(),
        annotation: ModSandboxQuotaDeltaAnnotationInput {
            annotation_id: "ann-mem-1".to_owned(),
            author: "qa-bot".to_owned(),
            logical_tick: 50,
            body: "初审：内存翻倍需压测".to_owned(),
            linked_risk_code: Some("W_QUOTA_ESCALATION_REVIEW".to_owned()),
        },
    })
    .expect("insert annotation");

    vm.dispatch(ModSandboxQuotaDeltaPatchAction::UpsertAnnotation {
        entry_id: "quota.mem.ui_hud".to_owned(),
        annotation: ModSandboxQuotaDeltaAnnotationInput {
            annotation_id: "ann-mem-1".to_owned(),
            author: "qa-lead".to_owned(),
            logical_tick: 55,
            body: "复审：压测峰值 180MiB，可放行".to_owned(),
            linked_risk_code: Some("W_QUOTA_ESCALATION_REVIEW".to_owned()),
        },
    })
    .expect("update annotation");

    vm.dispatch(ModSandboxQuotaDeltaPatchAction::SelectEntry {
        entry_id: Some("quota.mem.ui_hud".to_owned()),
    })
    .expect("select");

    let snap = vm.snapshot();
    assert_eq!(snap.summary.annotation_total, 2);
    let detail = snap.selected_detail.as_ref().expect("selected detail");
    assert_eq!(detail.annotations.len(), 1);
    assert_eq!(detail.annotations[0].author, "qa-lead");

    // 缓冲复用导出与全新导出逐字节一致且为规范 LF
    let json_fresh = format_mod_sandbox_quota_delta_patch_view_json(&snap);
    let mut json_buf = String::from("dirty-json");
    format_mod_sandbox_quota_delta_patch_view_json_into(&snap, &mut json_buf);
    assert_eq!(json_fresh, json_buf);
    assert!(json_buf.ends_with('\n') && !json_buf.contains('\r'));

    let ron_fresh = format_mod_sandbox_quota_delta_patch_view_ron(&snap);
    let mut ron_buf = String::from("dirty-ron");
    format_mod_sandbox_quota_delta_patch_view_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron_fresh, ron_buf);
    assert!(ron_buf.ends_with('\n') && !ron_buf.contains('\r'));

    let summary_fresh = format_mod_sandbox_quota_delta_patch_summary(&snap);
    let mut summary_buf = String::from("dirty-summary");
    format_mod_sandbox_quota_delta_patch_summary_into(&snap, &mut summary_buf);
    assert_eq!(summary_fresh, summary_buf);
    assert!(summary_fresh.contains("ModSandboxQuotaDeltaPatchView v1"));

    // 严格 JSON / RON 往返校验
    assert_eq!(
        parse_mod_sandbox_quota_delta_patch_view_json_strict(&json_fresh).expect("json rt"),
        snap
    );
    assert_eq!(
        parse_mod_sandbox_quota_delta_patch_view_ron_strict(&ron_fresh).expect("ron rt"),
        snap
    );

    // 拒绝未知字段、重复字段、缺失字段、不支持版本与摘要篡改
    let bad_unknown = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue_field\":true",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_view_json_strict(&bad_unknown),
        Err(ModSandboxQuotaDeltaPatchCodecError::UnknownField { .. })
    ));

    let bad_unknown_ron =
        ron_fresh.replacen("schema_version:1", "schema_version:1,rogue_field:true", 1);
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_view_ron_strict(&bad_unknown_ron),
        Err(ModSandboxQuotaDeltaPatchCodecError::UnknownField { .. })
    ));

    let bad_dup = json_fresh.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_view_json_strict(&bad_dup),
        Err(ModSandboxQuotaDeltaPatchCodecError::DuplicateField { .. })
    ));

    let bad_missing = json_fresh.replacen("\"view_revision\":3,", "", 1);
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_view_json_strict(&bad_missing),
        Err(ModSandboxQuotaDeltaPatchCodecError::MissingField { .. })
    ));

    let bad_ver = json_fresh.replacen("\"schema_version\":1", "\"schema_version\":99", 1);
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_view_json_strict(&bad_ver),
        Err(
            ModSandboxQuotaDeltaPatchCodecError::UnsupportedSchemaVersion {
                found: 99,
                expected: 1
            }
        )
    ));

    let mut tampered = snap.view_digest_blake3.clone();
    let flip = if tampered.starts_with('a') { "b" } else { "a" };
    tampered.replace_range(0..1, flip);
    let bad_digest_json = json_fresh.replace(&snap.view_digest_blake3, &tampered);
    assert!(matches!(
        parse_mod_sandbox_quota_delta_patch_view_json_strict(&bad_digest_json),
        Err(ModSandboxQuotaDeltaPatchCodecError::DigestMismatch { .. })
    ));

    // 删除批注
    vm.dispatch(ModSandboxQuotaDeltaPatchAction::RemoveAnnotation {
        entry_id: "quota.mem.ui_hud".to_owned(),
        annotation_id: "ann-mem-1".to_owned(),
    })
    .expect("remove annotation");
    assert_eq!(vm.snapshot().summary.annotation_total, 1);
}
