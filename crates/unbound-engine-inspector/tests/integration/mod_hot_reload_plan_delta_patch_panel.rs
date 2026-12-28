use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::mod_hot_reload_plan_delta_patch::{
    MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION, ModHotReloadCheckpointPolicy,
    ModHotReloadExecutionStrategy, ModHotReloadMountEdge, ModHotReloadPlanDeltaPreflightOptions,
    ModHotReloadPlanSnapshot, ModHotReloadPlanSnapshotBuilder, ModHotReloadStagePhase,
    ModHotReloadStageSpec, ModHotReloadStepKind, ModHotReloadStepSpec,
    plan_mod_hot_reload_plan_delta,
};
use unbound_engine_assets::mod_manifest::ModId;
use unbound_engine_inspector::{
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_BPS_SCALE,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_SCHEMA_VERSION, ModHotReloadExecutionStrategyView,
    ModHotReloadPlanDeltaConflictKindView, ModHotReloadPlanDeltaEntryScopeView,
    ModHotReloadPlanDeltaEntrySortOrder, ModHotReloadPlanDeltaOpKindView,
    ModHotReloadPlanDeltaPatchAlertKind, ModHotReloadPlanDeltaPatchFilter,
    ModHotReloadPlanDeltaPatchHealthStatus, ModHotReloadPlanDeltaPatchPanel,
    ModHotReloadPlanDeltaPatchPanelInput, ModHotReloadPlanDeltaPatchQuarantineInput,
    ModHotReloadPlanDeltaPatchRecoveryInput, ModHotReloadPlanDeltaPatchRecoverySourceView,
    ModHotReloadPlanDeltaPatchSeverity, ModHotReloadPlanDeltaPatchSnapshotInput,
    ModHotReloadPlanDeltaPatchSortOrder, ModHotReloadPlanDeltaPreflightVerdictView,
    ModHotReloadPlanDeltaRiskTransitionKind, ModHotReloadPlanDeltaRollbackReadiness,
    inspect_mod_hot_reload_plan_patch_conflicts,
    simulate_mod_hot_reload_plan_delta_apply_and_rollback,
    upstream_mod_hot_reload_plan_delta_schema_version,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn mod_id(id: &str) -> ModId {
    ModId::parse(id).expect("valid mod id")
}

fn build_step(
    step_id: &str,
    stage_id: &str,
    mod_name: &str,
    kind: ModHotReloadStepKind,
    strategy: ModHotReloadExecutionStrategy,
) -> ModHotReloadStepSpec {
    ModHotReloadStepSpec {
        step_id: step_id.to_owned(),
        stage_id: stage_id.to_owned(),
        mod_id: mod_id(mod_name),
        kind,
        strategy,
        depends_on_steps: BTreeSet::new(),
        asset_paths: BTreeSet::from(["assets/config/weapons.ron".to_owned()]),
        rollback_checkpoint_required: true,
        protected: false,
        tags: BTreeSet::from(["gameplay".to_owned()]),
        metadata: BTreeMap::new(),
    }
}

fn build_baseline_snapshot(
    revision: u64,
    strategy: ModHotReloadExecutionStrategy,
    include_extra_stage: bool,
    require_atomic: bool,
) -> ModHotReloadPlanSnapshot {
    let mut stage_core_steps = BTreeMap::new();
    stage_core_steps.insert(
        "step_core_verify".to_owned(),
        ModHotReloadStepSpec {
            protected: true,
            ..build_step(
                "step_core_verify",
                "stage_core",
                "core.base",
                ModHotReloadStepKind::VerifyCheckpoint,
                ModHotReloadExecutionStrategy::HotSwap,
            )
        },
    );

    let stage_core = ModHotReloadStageSpec {
        stage_id: "stage_core".to_owned(),
        phase: ModHotReloadStagePhase::PreValidate,
        order_index: 0,
        strategy: ModHotReloadExecutionStrategy::HotSwap,
        atomic_checkpoint_barrier: true,
        protected: true,
        steps: stage_core_steps,
        tags: BTreeSet::from(["core".to_owned()]),
        metadata: BTreeMap::new(),
    };

    let mut stage_gameplay_steps = BTreeMap::new();
    stage_gameplay_steps.insert(
        "step_weapons_reload".to_owned(),
        build_step(
            "step_weapons_reload",
            "stage_gameplay",
            "mod.weapons",
            ModHotReloadStepKind::ReloadConfigPatch,
            ModHotReloadExecutionStrategy::HotSwap,
        ),
    );
    let stage_gameplay = ModHotReloadStageSpec {
        stage_id: "stage_gameplay".to_owned(),
        phase: ModHotReloadStagePhase::AssetInvalidate,
        order_index: 1,
        strategy: ModHotReloadExecutionStrategy::HotSwap,
        atomic_checkpoint_barrier: true,
        protected: false,
        steps: stage_gameplay_steps,
        tags: BTreeSet::from(["gameplay".to_owned()]),
        metadata: BTreeMap::new(),
    };

    let mut builder = ModHotReloadPlanSnapshotBuilder::new(
        "ws_survival",
        "plan_main",
        revision,
        strategy,
        ModHotReloadCheckpointPolicy {
            require_atomic_checkpoint: require_atomic,
            baseline_load_plan_digest_hex: hex64('1'),
            baseline_overlay_digest_hex: hex64('2'),
            expected_checkpoint_digest_hex: Some(hex64('3')),
            guarded_mod_ids: BTreeSet::from([mod_id("core.base")]),
            rollback_asset_digests: BTreeMap::from([(
                "assets/config/weapons.ron".to_owned(),
                hex64('4'),
            )]),
        },
    )
    .with_protected_mod(mod_id("core.base"))
    .with_protected_stage("stage_core")
    .with_stage(stage_core)
    .with_stage(stage_gameplay)
    .with_mount_edge(ModHotReloadMountEdge {
        edge_id: "edge_weapons_core".to_owned(),
        source_mod_id: mod_id("mod.weapons"),
        target_mod_id: mod_id("core.base"),
        mount_id: "mount_weapons".to_owned(),
        asset_path: "assets/config/weapons.ron".to_owned(),
        hard_dependency: true,
    });

    if include_extra_stage {
        let mut stage_audio_steps = BTreeMap::new();
        stage_audio_steps.insert(
            "step_audio_rebind".to_owned(),
            build_step(
                "step_audio_rebind",
                "stage_audio",
                "mod.audio",
                ModHotReloadStepKind::RebindDependents,
                ModHotReloadExecutionStrategy::StageRestart,
            ),
        );
        builder = builder.with_stage(ModHotReloadStageSpec {
            stage_id: "stage_audio".to_owned(),
            phase: ModHotReloadStagePhase::ScriptRebind,
            order_index: 2,
            strategy: ModHotReloadExecutionStrategy::StageRestart,
            atomic_checkpoint_barrier: true,
            protected: false,
            steps: stage_audio_steps,
            tags: BTreeSet::from(["audio".to_owned()]),
            metadata: BTreeMap::new(),
        });
    }

    builder.build().expect("valid baseline snapshot")
}

#[test]
fn assets_patch_bridge_simulation_and_exports_work_end_to_end() {
    assert_eq!(
        upstream_mod_hot_reload_plan_delta_schema_version(),
        MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
    );
    assert_eq!(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_SCHEMA_VERSION, 1);

    let baseline = build_baseline_snapshot(1, ModHotReloadExecutionStrategy::HotSwap, false, true);
    let target =
        build_baseline_snapshot(2, ModHotReloadExecutionStrategy::StageRestart, true, true);
    let patch = plan_mod_hot_reload_plan_delta(&baseline, &target).expect("plan delta");
    let options = ModHotReloadPlanDeltaPreflightOptions::default();

    let sim = simulate_mod_hot_reload_plan_delta_apply_and_rollback(&baseline, &patch, &options);
    assert!(sim.preflight_passed);
    assert!(sim.forward_apply_succeeded);
    assert_eq!(sim.applied_revision, Some(2));
    assert!(sim.rollback_plan_built);
    assert!(sim.rollback_apply_succeeded);
    assert!(sim.rollback_restored_baseline_digest);
    assert_eq!(
        sim.rollback_readiness,
        ModHotReloadPlanDeltaRollbackReadiness::Ready
    );
    assert_eq!(sim.severity, ModHotReloadPlanDeltaPatchSeverity::Ok);

    let panel = ModHotReloadPlanDeltaPatchPanel::from_assets_patch(
        "patch_add_audio_stage",
        1,
        "designer_a",
        "add audio stage",
        &baseline,
        &patch,
        &options,
    );
    let snap = panel.snapshot();
    assert!(snap.verify_state_hash());
    assert_eq!(snap.summary.total_patches, 1);
    assert_eq!(snap.summary.approved_count, 1);
    assert_eq!(
        snap.summary.approved_ratio_bps,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(
        snap.summary.health_status,
        ModHotReloadPlanDeltaPatchHealthStatus::Healthy
    );
    assert_eq!(snap.patches[0].stages_added, 1);
    assert!(snap.patches[0].content_digest_verified);

    let report = panel.export_validation_report();
    assert!(report.verify_report_digest());
    assert!(report.passed);
    assert!(report.to_text_summary().contains("health=healthy"));

    let mut json_buf = String::new();
    let mut ron_buf = String::new();
    let mut md_buf = String::new();
    panel.export_json_into(&mut json_buf).expect("json export");
    panel.export_ron_into(&mut ron_buf).expect("ron export");
    panel.export_markdown_into(&mut md_buf);
    assert!(!json_buf.contains('\r'));
    assert!(!ron_buf.contains('\r'));
    assert!(md_buf.contains("patch_add_audio_stage"));
    assert!(
        panel
            .one_click_diagnostic_summary()
            .contains("health=healthy")
    );
}

#[test]
fn concurrent_conflict_detection_cold_restart_downgrade_and_filtering_pagination() {
    let baseline = build_baseline_snapshot(
        1,
        ModHotReloadExecutionStrategy::ColdRestartRequired,
        false,
        true,
    );
    let target_left =
        build_baseline_snapshot(2, ModHotReloadExecutionStrategy::HotSwap, true, true);
    let target_right =
        build_baseline_snapshot(2, ModHotReloadExecutionStrategy::StageRestart, true, false);

    let left_patch = plan_mod_hot_reload_plan_delta(&baseline, &target_left).expect("left patch");
    let right_patch =
        plan_mod_hot_reload_plan_delta(&baseline, &target_right).expect("right patch");

    let conflicts = inspect_mod_hot_reload_plan_patch_conflicts(&left_patch, &right_patch);
    assert!(!conflicts.is_empty());
    assert!(
        conflicts
            .iter()
            .any(|c| { c.kind == ModHotReloadPlanDeltaConflictKindView::StrategyConflict })
    );

    let options = ModHotReloadPlanDeltaPreflightOptions::default();
    let mut panel = ModHotReloadPlanDeltaPatchPanel::from_assets_patch_pair_with_conflicts(
        "patch_left_downgrade",
        "patch_right_atomic_relax",
        "mod_team",
        "concurrent experiment",
        &baseline,
        &left_patch,
        &right_patch,
        &options,
    );
    let snap = panel.snapshot();
    assert!(snap.verify_state_hash());
    assert_eq!(snap.summary.total_patches, 2);
    assert_eq!(snap.summary.patches_with_conflicts, 2);
    assert_eq!(snap.summary.cold_restart_downgrade_count, 2);
    assert_eq!(snap.summary.atomic_checkpoint_relaxed_count, 1);
    assert_eq!(
        snap.summary.health_status,
        ModHotReloadPlanDeltaPatchHealthStatus::Critical
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| { a.kind == ModHotReloadPlanDeltaPatchAlertKind::ColdRestartDowngrade })
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| { a.kind == ModHotReloadPlanDeltaPatchAlertKind::ConflictDetected })
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| { a.kind == ModHotReloadPlanDeltaPatchAlertKind::AtomicCheckpointDisabled })
    );

    // 过滤：仅查看包含策略变更的补丁并按风险排序分页
    panel.set_filter(ModHotReloadPlanDeltaPatchFilter {
        scope: Some(ModHotReloadPlanDeltaEntryScopeView::Strategy),
        op_kind: Some(ModHotReloadPlanDeltaOpKindView::Update),
        only_with_conflicts: true,
        only_cold_restart_downgrade: true,
        only_rollback_blocked: true,
        patch_sort: ModHotReloadPlanDeltaPatchSortOrder::RiskDesc,
        entry_sort: ModHotReloadPlanDeltaEntrySortOrder::RiskDesc,
        page_index: 0,
        page_size: Some(1),
        ..Default::default()
    });
    assert_eq!(panel.snapshot().pagination.total_matched_patches, 2);
    assert_eq!(panel.snapshot().pagination.total_pages, 2);
    assert_eq!(panel.snapshot().patches.len(), 1);
    assert_eq!(panel.snapshot().patches[0].changes.len(), 1);
    assert_eq!(
        panel.snapshot().patches[0].changes[0].scope,
        ModHotReloadPlanDeltaEntryScopeView::Strategy
    );

    let diff = panel.compare_sequences(1, 2).expect("diff seq 1->2");
    assert!(diff.verify_diff_digest());
    assert!(
        diff.risk_transitions.iter().any(|t| {
            t.kind == ModHotReloadPlanDeltaRiskTransitionKind::AtomicCheckpointRelaxed
        })
    );
}

#[test]
fn recovery_quarantine_and_verdict_filters_surface_expected_alerts() {
    let baseline = build_baseline_snapshot(1, ModHotReloadExecutionStrategy::HotSwap, false, true);
    let target =
        build_baseline_snapshot(2, ModHotReloadExecutionStrategy::StageRestart, true, true);
    let patch = plan_mod_hot_reload_plan_delta(&baseline, &target).expect("plan delta");
    let options = ModHotReloadPlanDeltaPreflightOptions::default();

    let s1 = ModHotReloadPlanDeltaPatchSnapshotInput::from_assets_patch(
        "patch_recovered",
        1,
        "ops_bot",
        "recovered patch",
        &baseline,
        &patch,
        &options,
    );
    let mut panel =
        ModHotReloadPlanDeltaPatchPanel::from_input(&ModHotReloadPlanDeltaPatchPanelInput {
            active_sequence: Some(1),
            snapshots: vec![s1],
            recovery: Some(ModHotReloadPlanDeltaPatchRecoveryInput {
                restored_from: Some(ModHotReloadPlanDeltaPatchRecoverySourceView::Backup),
                active_sequence: Some(1),
                removed_temp_files: vec!["active.ron.tmp".to_owned()],
                cleaned_backups: vec![],
                quarantined_files: vec![ModHotReloadPlanDeltaPatchQuarantineInput {
                    file_name: "corrupt_001.ron.corrupt".to_owned(),
                    reason: "invalid checksum".to_owned(),
                }],
                pruned_quarantine_files: vec![],
            }),
            extra_quarantine_files: vec![],
        });
    assert!(panel.snapshot().verify_state_hash());
    assert_eq!(panel.snapshot().summary.quarantine_count, 1);
    assert_eq!(
        panel.snapshot().summary.health_status,
        ModHotReloadPlanDeltaPatchHealthStatus::Critical
    );
    assert!(
        panel
            .snapshot()
            .alerts
            .iter()
            .any(|a| { a.kind == ModHotReloadPlanDeltaPatchAlertKind::RecoveryFallback })
    );
    assert!(
        panel
            .snapshot()
            .alerts
            .iter()
            .any(|a| { a.kind == ModHotReloadPlanDeltaPatchAlertKind::QuarantinePresent })
    );

    panel.set_filter(ModHotReloadPlanDeltaPatchFilter {
        verdict: Some(ModHotReloadPlanDeltaPreflightVerdictView::Approved),
        patch_id_contains: Some("recovered".to_owned()),
        ..Default::default()
    });
    assert_eq!(panel.snapshot().patches.len(), 1);
    assert_eq!(
        panel.snapshot().patches[0].changes[0]
            .before_summary
            .as_deref(),
        Some(ModHotReloadExecutionStrategyView::HotSwap.as_str())
    );
}
