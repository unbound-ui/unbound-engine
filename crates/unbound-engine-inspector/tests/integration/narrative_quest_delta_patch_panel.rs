use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::narrative_quest_delta_patch::{
    NarrativeQuestDeltaPreflightOptions, NarrativeQuestSetSnapshot, QuestGraphRecord,
    QuestObjective, QuestProtectionPolicy, QuestStage, QuestStageKind, QuestTransition,
    plan_narrative_quest_delta_with_rollback,
};
use unbound_engine_inspector::{
    NarrativeQuestAuditFindingInput, NarrativeQuestDeltaAuditStatusView,
    NarrativeQuestDeltaEntryInput, NarrativeQuestDeltaEntrySortOrder,
    NarrativeQuestDeltaOpKindView, NarrativeQuestDeltaPatchAlertKind,
    NarrativeQuestDeltaPatchFilter, NarrativeQuestDeltaPatchHealthStatus,
    NarrativeQuestDeltaPatchPanel, NarrativeQuestDeltaPatchPanelInput,
    NarrativeQuestDeltaPatchPanelSnapshot, NarrativeQuestDeltaPatchSeverity,
    NarrativeQuestDeltaPatchSnapshotInput, NarrativeQuestDeltaPatchSortOrder,
    NarrativeQuestDeltaPatchVersionDiff, NarrativeQuestDeltaQuarantineInput,
    NarrativeQuestDeltaRecoveryInput, NarrativeQuestDeltaRecoverySourceView,
    NarrativeQuestDeltaRiskTransitionKind, NarrativeQuestDeltaRollbackReadiness,
    NarrativeQuestDeltaValidationReport, NarrativeQuestPolicyViolationLevel,
    NarrativeQuestProtectedDeltaOpView, NarrativeQuestProtectedPolicyDeltaInput,
    NarrativeQuestProtectionPolicyView, NarrativeQuestStageDeltaInput, NarrativeQuestStageKindView,
    diff_narrative_quest_delta_patch_snapshots, simulate_apply_and_rollback,
};

fn make_quest(
    quest_id: &str,
    protection: QuestProtectionPolicy,
    milestone_protected: bool,
) -> QuestGraphRecord {
    let mut stages = BTreeMap::new();
    stages.insert(
        "st_intro".to_owned(),
        QuestStage {
            stage_id: "st_intro".to_owned(),
            kind: QuestStageKind::Start,
            title_loc_key: format!("quest.{quest_id}.intro.title"),
            journal_loc_key: format!("quest.{quest_id}.intro.journal"),
            objectives: vec![QuestObjective {
                objective_id: "obj_meet_npc".to_owned(),
                label_loc_key: format!("quest.{quest_id}.obj_meet_npc"),
                required_count: 1,
                optional: false,
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
            }],
            transitions: vec![QuestTransition {
                transition_id: "tr_enter_trial".to_owned(),
                target_stage_id: "st_trial".to_owned(),
                priority: 10,
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                reward_tags: BTreeSet::new(),
            }],
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        },
    );
    stages.insert(
        "st_trial".to_owned(),
        QuestStage {
            stage_id: "st_trial".to_owned(),
            kind: QuestStageKind::Checkpoint,
            title_loc_key: format!("quest.{quest_id}.trial.title"),
            journal_loc_key: format!("quest.{quest_id}.trial.journal"),
            objectives: vec![QuestObjective {
                objective_id: "obj_clear_trial".to_owned(),
                label_loc_key: format!("quest.{quest_id}.obj_clear_trial"),
                required_count: 2,
                optional: false,
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
            }],
            transitions: vec![QuestTransition {
                transition_id: "tr_complete".to_owned(),
                target_stage_id: "st_complete".to_owned(),
                priority: 1,
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                reward_tags: BTreeSet::new(),
            }],
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: milestone_protected,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        },
    );
    stages.insert(
        "st_complete".to_owned(),
        QuestStage {
            stage_id: "st_complete".to_owned(),
            kind: QuestStageKind::Completed,
            title_loc_key: format!("quest.{quest_id}.complete.title"),
            journal_loc_key: format!("quest.{quest_id}.complete.journal"),
            objectives: Vec::new(),
            transitions: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        },
    );

    let mut protected_stage_ids = BTreeSet::new();
    if milestone_protected {
        protected_stage_ids.insert("st_trial".to_owned());
    }

    QuestGraphRecord {
        quest_id: quest_id.to_owned(),
        title_loc_key: format!("quest.{quest_id}.title"),
        summary_loc_key: format!("quest.{quest_id}.summary"),
        protection,
        entry_stage_id: "st_intro".to_owned(),
        protected_stage_ids,
        prerequisite_quest_ids: BTreeSet::new(),
        reward_tags: BTreeSet::new(),
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
        stages,
    }
}

fn make_snapshot_input(
    patch_id: &str,
    sequence: u64,
    base_rev: u64,
    target_rev: u64,
    prev_hex: Option<&str>,
    entries: Vec<NarrativeQuestDeltaEntryInput>,
) -> NarrativeQuestDeltaPatchSnapshotInput {
    let digest = format!("{sequence:064x}");
    NarrativeQuestDeltaPatchSnapshotInput {
        patch_id: patch_id.to_owned(),
        sequence,
        schema_version: 1,
        workspace_id: "ws-quest-integration".to_owned(),
        base_revision: base_rev,
        target_revision: target_rev,
        base_snapshot_blake3_hex: format!("{base_rev:064x}"),
        target_snapshot_blake3_hex: format!("{target_rev:064x}"),
        previous_snapshot_blake3_hex: prev_hex.map(str::to_owned),
        declared_payload_blake3_hex: digest.clone(),
        computed_payload_blake3_hex: Some(digest.clone()),
        declared_content_blake3_hex: digest.clone(),
        computed_content_blake3_hex: Some(digest),
        author: "narrative_lead".to_owned(),
        reason: format!("patch {patch_id}"),
        default_locale_changed: false,
        default_locale_before: None,
        default_locale_after: None,
        audit_status: NarrativeQuestDeltaAuditStatusView::Clean,
        rollback_readiness: NarrativeQuestDeltaRollbackReadiness::Ready,
        rollback_digest_blake3_hex: Some(format!("{:064x}", sequence + 100)),
        approval_notes: BTreeSet::new(),
        quest_entries: entries,
        protected_policy_deltas: Vec::new(),
        audit_findings: Vec::new(),
    }
}

#[test]
fn integration_normal_flow_filtering_sorting_and_exports() {
    let base = NarrativeQuestSetSnapshot::builder("ws-quest-int", 1)
        .default_locale("zh-CN")
        .quest(make_quest(
            "q_main_01",
            QuestProtectionPolicy::MainlineCore,
            true,
        ))
        .quest(make_quest(
            "q_side_01",
            QuestProtectionPolicy::Standard,
            false,
        ))
        .protected_mainline_quest("q_main_01")
        .build()
        .expect("baseline");

    let target = NarrativeQuestSetSnapshot::builder("ws-quest-int", 2)
        .default_locale("zh-CN")
        .quest(make_quest(
            "q_main_01",
            QuestProtectionPolicy::MainlineCore,
            true,
        ))
        .quest(make_quest(
            "q_side_01",
            QuestProtectionPolicy::Standard,
            false,
        ))
        .quest(make_quest(
            "q_side_02",
            QuestProtectionPolicy::Standard,
            false,
        ))
        .quest(make_quest(
            "q_side_03",
            QuestProtectionPolicy::Standard,
            false,
        ))
        .protected_mainline_quest("q_main_01")
        .build()
        .expect("target");

    let (patch, rollback) = plan_narrative_quest_delta_with_rollback(&base, &target).expect("plan");
    let panel = NarrativeQuestDeltaPatchPanel::from_assets_patch(
        "patch-int-001",
        1,
        "designer",
        "新增两条支线任务",
        &base,
        &patch,
        Some(&rollback),
        &NarrativeQuestDeltaPreflightOptions::default(),
    );

    assert_eq!(
        panel.summary().health_status,
        NarrativeQuestDeltaPatchHealthStatus::Healthy
    );
    assert_eq!(panel.summary().total_quest_entries, 2);
    assert_eq!(panel.summary().added_quest_entries, 2);
    assert_eq!(panel.summary().clean_snapshot_ratio_bps, 10_000);
    assert_eq!(panel.summary().rollback_ready_ratio_bps, 10_000);

    // 按 stage_id / objective_id / transition_id / op_kind 筛选
    let filtered = panel.filter_entries(&NarrativeQuestDeltaPatchFilter {
        quest_id_contains: Some("q_side_03".to_owned()),
        stage_id: Some("st_trial".to_owned()),
        objective_id: Some("obj_clear_trial".to_owned()),
        transition_id: Some("tr_complete".to_owned()),
        op_kind: Some(NarrativeQuestDeltaOpKindView::Add),
        ..Default::default()
    });
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].quest_id, "q_side_03");

    // 导出 RON / JSON 与一键诊断摘要 / 独立校验报告
    let summary_text = panel.one_click_diagnostic_summary();
    assert!(summary_text.contains("health=Healthy"));
    assert!(summary_text.contains(&panel.snapshot().panel_digest_blake3_hex));

    let ron_text = panel.snapshot().to_canonical_ron().expect("ron");
    assert!(!ron_text.contains('\r'));
    let roundtrip = NarrativeQuestDeltaPatchPanelSnapshot::from_ron_str(&ron_text).expect("decode");
    assert_eq!(&roundtrip, panel.snapshot());

    let report = panel.export_validation_report();
    assert!(report.passed);
    let report_ron = report.to_canonical_ron().expect("report ron");
    let decoded_report =
        NarrativeQuestDeltaValidationReport::from_ron_str(&report_ron).expect("report decode");
    assert_eq!(decoded_report, report);
}

#[test]
fn integration_protected_mainline_milestone_and_integrity_gates() {
    let mut bad_stage_dangling = BTreeSet::new();
    bad_stage_dangling.insert("st_missing_target".to_owned());

    let mut removed_milestones = BTreeSet::new();
    removed_milestones.insert("st_trial".to_owned());

    let mut dangling_prereqs = BTreeSet::new();
    dangling_prereqs.insert("q_ghost_prereq".to_owned());

    let mut snap = make_snapshot_input(
        "patch-gate-block",
        1,
        5,
        4, // 修订号回退
        None,
        vec![NarrativeQuestDeltaEntryInput {
            quest_id: "q_main_core".to_owned(),
            op: NarrativeQuestDeltaOpKindView::Update,
            before_protection: Some(NarrativeQuestProtectionPolicyView::MainlineCore),
            after_protection: Some(NarrativeQuestProtectionPolicyView::Standard), // 保护降级
            protected_mainline: true,
            approved: false,
            removed_protected_stage_ids: removed_milestones,
            dangling_prerequisite_quest_ids: dangling_prereqs,
            has_topology_violation: true,
            stages: vec![NarrativeQuestStageDeltaInput {
                stage_id: "st_complete".to_owned(),
                before_kind: Some(NarrativeQuestStageKindView::Completed),
                after_kind: Some(NarrativeQuestStageKindView::Active), // 终态退回非终态
                protected_milestone: true,
                protected_milestone_mutated: true,
                objective_ids: BTreeSet::new(),
                transition_ids: BTreeSet::from(["tr_bad".to_owned()]),
                dangling_target_stage_ids: bad_stage_dangling,
            }],
            before_stage_count: 3,
            after_stage_count: 2,
        }],
    );
    snap.schema_version = 0; // Schema 纪元回退
    snap.computed_payload_blake3_hex = Some("f".repeat(64)); // 载荷摘要篡改
    snap.computed_content_blake3_hex = Some("e".repeat(64)); // 内容摘要篡改
    snap.protected_policy_deltas
        .push(NarrativeQuestProtectedPolicyDeltaInput {
            quest_id: "q_main_core".to_owned(),
            op: NarrativeQuestProtectedDeltaOpView::Remove,
            approved: false,
        });
    snap.audit_findings.push(NarrativeQuestAuditFindingInput {
        code: "DanglingStageTransition".to_owned(),
        severity: NarrativeQuestDeltaPatchSeverity::Critical,
        policy_violation: NarrativeQuestPolicyViolationLevel::Blocking,
        target_key: Some("q_main_core".to_owned()),
        message: "悬空阶段引用".to_owned(),
    });

    let panel = NarrativeQuestDeltaPatchPanel::from_input(&NarrativeQuestDeltaPatchPanelInput {
        expected_workspace_id: Some("ws-quest-integration".to_owned()),
        expected_baseline_digest_hex: Some("a".repeat(64)), // 基线漂移
        expected_schema_version: Some(1),
        active_snapshot: Some(snap),
        history_snapshots: Vec::new(),
        recovery: Some(NarrativeQuestDeltaRecoveryInput {
            source: NarrativeQuestDeltaRecoverySourceView::Backup,
            cleaned_temp_files: 1,
            quarantined_file_count: 1,
            pruned_quarantine_files: 0,
        }),
        quarantine_records: vec![NarrativeQuestDeltaQuarantineInput {
            file_name: "active_narrative_quest_delta_patch.ron.corrupt".to_owned(),
            byte_len: 1024,
        }],
    });

    assert_eq!(
        panel.summary().health_status,
        NarrativeQuestDeltaPatchHealthStatus::Critical
    );
    let kinds: BTreeSet<NarrativeQuestDeltaPatchAlertKind> =
        panel.alerts().iter().map(|a| a.kind).collect();
    for expected in [
        NarrativeQuestDeltaPatchAlertKind::BaselineDigestDrift,
        NarrativeQuestDeltaPatchAlertKind::PayloadDigestTampered,
        NarrativeQuestDeltaPatchAlertKind::ContentDigestTampered,
        NarrativeQuestDeltaPatchAlertKind::RevisionRegression,
        NarrativeQuestDeltaPatchAlertKind::SchemaEpochRegression,
        NarrativeQuestDeltaPatchAlertKind::ProtectedMainlineMutationDenied,
        NarrativeQuestDeltaPatchAlertKind::ProtectedMilestoneMutationDenied,
        NarrativeQuestDeltaPatchAlertKind::ProtectedMainlinePolicyMutationDenied,
        NarrativeQuestDeltaPatchAlertKind::DanglingPrerequisiteOrStageRef,
        NarrativeQuestDeltaPatchAlertKind::QuestGraphTopologyViolation,
        NarrativeQuestDeltaPatchAlertKind::IllegalQuestStateRegression,
        NarrativeQuestDeltaPatchAlertKind::SafeRecoverFallbackActive,
        NarrativeQuestDeltaPatchAlertKind::QuarantinedCorruptArtifact,
        NarrativeQuestDeltaPatchAlertKind::AuditFindingBlocking,
    ] {
        assert!(
            kinds.contains(&expected),
            "missing expected alert {expected:?}"
        );
    }

    let report = panel.export_validation_report();
    assert!(!report.passed);
    assert_eq!(report.quarantine_artifact_count, 1);

    // 策略与受保护筛选
    let blocked_entries = panel.filter_entries(&NarrativeQuestDeltaPatchFilter {
        only_protected_mainline: true,
        only_protected_milestone: true,
        only_unapproved_protected: true,
        min_severity: Some(NarrativeQuestDeltaPatchSeverity::Critical),
        min_policy_violation: Some(NarrativeQuestPolicyViolationLevel::Blocking),
        entry_sort_order: NarrativeQuestDeltaEntrySortOrder::PolicyViolationDesc,
        ..Default::default()
    });
    assert_eq!(blocked_entries.len(), 1);
    assert_eq!(blocked_entries[0].quest_id, "q_main_core");
}

#[test]
fn integration_cross_version_diff_and_risk_transitions() {
    let snap_v1 = make_snapshot_input(
        "patch-v1",
        1,
        1,
        2,
        None,
        vec![NarrativeQuestDeltaEntryInput {
            quest_id: "q_side_01".to_owned(),
            op: NarrativeQuestDeltaOpKindView::Add,
            before_protection: None,
            after_protection: Some(NarrativeQuestProtectionPolicyView::Standard),
            protected_mainline: false,
            approved: true,
            removed_protected_stage_ids: BTreeSet::new(),
            dangling_prerequisite_quest_ids: BTreeSet::new(),
            has_topology_violation: false,
            stages: Vec::new(),
            before_stage_count: 0,
            after_stage_count: 3,
        }],
    );

    let snap_v2 = make_snapshot_input(
        "patch-v2",
        2,
        2,
        3,
        Some(&snap_v1.declared_content_blake3_hex),
        vec![
            NarrativeQuestDeltaEntryInput {
                quest_id: "q_side_01".to_owned(),
                op: NarrativeQuestDeltaOpKindView::Update,
                before_protection: Some(NarrativeQuestProtectionPolicyView::Standard),
                after_protection: Some(NarrativeQuestProtectionPolicyView::Standard),
                protected_mainline: false,
                approved: true,
                removed_protected_stage_ids: BTreeSet::new(),
                dangling_prerequisite_quest_ids: BTreeSet::new(),
                has_topology_violation: false,
                stages: Vec::new(),
                before_stage_count: 3,
                after_stage_count: 4,
            },
            NarrativeQuestDeltaEntryInput {
                quest_id: "q_main_01".to_owned(),
                op: NarrativeQuestDeltaOpKindView::Remove,
                before_protection: Some(NarrativeQuestProtectionPolicyView::MainlineCore),
                after_protection: None,
                protected_mainline: true,
                approved: false,
                removed_protected_stage_ids: BTreeSet::from(["st_trial".to_owned()]),
                dangling_prerequisite_quest_ids: BTreeSet::new(),
                has_topology_violation: false,
                stages: Vec::new(),
                before_stage_count: 3,
                after_stage_count: 0,
            },
        ],
    );

    let panel_v1 = NarrativeQuestDeltaPatchPanel::from_input(&NarrativeQuestDeltaPatchPanelInput {
        active_snapshot: Some(snap_v1.clone()),
        ..Default::default()
    });
    let panel_v2 = NarrativeQuestDeltaPatchPanel::from_input(&NarrativeQuestDeltaPatchPanelInput {
        active_snapshot: Some(snap_v2.clone()),
        ..Default::default()
    });

    let diff = diff_narrative_quest_delta_patch_snapshots(panel_v1.snapshot(), panel_v2.snapshot())
        .expect("cross-version diff");
    assert_eq!(diff.from_sequence, 1);
    assert_eq!(diff.to_sequence, 2);
    assert!(!diff.version_or_epoch_regressed);
    assert!(!diff.chain_continuity_broken);
    assert_eq!(
        diff.overall_risk_transition,
        NarrativeQuestDeltaRiskTransitionKind::Escalated
    );
    assert!(diff.critical_alert_delta > 0);
    assert_eq!(diff.quest_diffs.len(), 2);
    diff.verify_integrity().expect("diff digest valid");

    let diff_json = diff.to_pretty_json().expect("diff json");
    let decoded_diff =
        NarrativeQuestDeltaPatchVersionDiff::from_json_str(&diff_json).expect("decode");
    assert_eq!(decoded_diff, diff);

    // 篡改差异报告必须被拒绝
    let mut tampered_diff = diff;
    tampered_diff.critical_alert_delta = 0;
    assert!(tampered_diff.verify_integrity().is_err());

    // 相邻历史序列差异
    let combined = NarrativeQuestDeltaPatchPanel::from_input(&NarrativeQuestDeltaPatchPanelInput {
        active_snapshot: Some(snap_v2),
        history_snapshots: vec![snap_v1],
        ..Default::default()
    });
    let adjacent = combined.diff_adjacent_history().expect("adjacent diffs");
    assert_eq!(adjacent.len(), 1);
    assert_eq!(adjacent[0].from_sequence, 1);
    assert_eq!(adjacent[0].to_sequence, 2);

    // 快照排序
    let sorted_snaps = combined.filter_snapshots(&NarrativeQuestDeltaPatchFilter {
        snapshot_sort_order: NarrativeQuestDeltaPatchSortOrder::SeverityDesc,
        ..Default::default()
    });
    assert_eq!(sorted_snaps.len(), 2);
    assert_eq!(sorted_snaps[0].patch_id, "patch-v2");
}

#[test]
fn integration_permutation_invariance_and_zero_side_effect_simulation() {
    let e_a = NarrativeQuestDeltaEntryInput {
        quest_id: "q_alpha".to_owned(),
        op: NarrativeQuestDeltaOpKindView::Add,
        before_protection: None,
        after_protection: Some(NarrativeQuestProtectionPolicyView::Standard),
        protected_mainline: false,
        approved: true,
        removed_protected_stage_ids: BTreeSet::new(),
        dangling_prerequisite_quest_ids: BTreeSet::new(),
        has_topology_violation: false,
        stages: Vec::new(),
        before_stage_count: 0,
        after_stage_count: 2,
    };
    let e_b = NarrativeQuestDeltaEntryInput {
        quest_id: "q_beta".to_owned(),
        op: NarrativeQuestDeltaOpKindView::Update,
        before_protection: Some(NarrativeQuestProtectionPolicyView::Standard),
        after_protection: Some(NarrativeQuestProtectionPolicyView::Standard),
        protected_mainline: false,
        approved: true,
        removed_protected_stage_ids: BTreeSet::new(),
        dangling_prerequisite_quest_ids: BTreeSet::new(),
        has_topology_violation: false,
        stages: Vec::new(),
        before_stage_count: 2,
        after_stage_count: 3,
    };

    let s1_a = make_snapshot_input("patch-1", 1, 1, 2, None, vec![e_a.clone(), e_b.clone()]);
    let s1_b = make_snapshot_input("patch-1", 1, 1, 2, None, vec![e_b, e_a]);
    let s2 = make_snapshot_input(
        "patch-2",
        2,
        2,
        3,
        Some(&s1_a.declared_content_blake3_hex),
        Vec::new(),
    );

    let q1 = NarrativeQuestDeltaQuarantineInput {
        file_name: "a.corrupt".to_owned(),
        byte_len: 128,
    };
    let q2 = NarrativeQuestDeltaQuarantineInput {
        file_name: "z.corrupt".to_owned(),
        byte_len: 256,
    };

    let panel_a = NarrativeQuestDeltaPatchPanel::from_input(&NarrativeQuestDeltaPatchPanelInput {
        active_snapshot: Some(s2.clone()),
        history_snapshots: vec![s1_a],
        quarantine_records: vec![q1.clone(), q2.clone()],
        ..Default::default()
    });
    let panel_b = NarrativeQuestDeltaPatchPanel::from_input(&NarrativeQuestDeltaPatchPanelInput {
        active_snapshot: Some(s2),
        history_snapshots: vec![s1_b],
        quarantine_records: vec![q2, q1],
        ..Default::default()
    });

    assert_eq!(panel_a.snapshot(), panel_b.snapshot());
    assert_eq!(
        panel_a.snapshot().panel_digest_blake3_hex,
        panel_b.snapshot().panel_digest_blake3_hex
    );
    assert_eq!(
        panel_a.snapshot().to_canonical_ron().expect("ron a"),
        panel_b.snapshot().to_canonical_ron().expect("ron b")
    );

    // 零副作用应用与回滚预演：未授权被拒 + 审批放行后闭环通过
    let base = NarrativeQuestSetSnapshot::builder("ws-sim", 1)
        .default_locale("zh-CN")
        .quest(make_quest(
            "q_main_01",
            QuestProtectionPolicy::MainlineCore,
            true,
        ))
        .protected_mainline_quest("q_main_01")
        .build()
        .expect("base");
    let mut updated_main = make_quest("q_main_01", QuestProtectionPolicy::MainlineCore, true);
    updated_main.summary_loc_key = "quest.q_main_01.summary.v2".to_owned();
    let target = NarrativeQuestSetSnapshot::builder("ws-sim", 2)
        .default_locale("zh-CN")
        .quest(updated_main)
        .protected_mainline_quest("q_main_01")
        .build()
        .expect("target");
    let (patch, _) = plan_narrative_quest_delta_with_rollback(&base, &target).expect("plan");

    let blocked_sim = simulate_apply_and_rollback(
        &base,
        &patch,
        &NarrativeQuestDeltaPreflightOptions::default(),
    );
    assert!(!blocked_sim.apply_succeeded);
    assert!(blocked_sim.zero_side_effect_verified);
    assert!(
        blocked_sim
            .diagnostic_codes
            .contains("LockedQuestMutationDenied")
    );

    let mut approved_opts = NarrativeQuestDeltaPreflightOptions::default();
    approved_opts
        .approved_locked_quest_ids
        .insert("q_main_01".to_owned());
    let approved_sim = simulate_apply_and_rollback(&base, &patch, &approved_opts);
    assert!(approved_sim.apply_succeeded);
    assert!(approved_sim.rollback_succeeded);
    assert!(approved_sim.roundtrip_digest_matched);
    assert!(approved_sim.zero_side_effect_verified);
    approved_sim.verify_integrity().expect("sim digest valid");
}
