use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BACKUP_SUFFIX,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX,
    ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanCheckpointPolicy,
    ModHotReloadPlanDeltaApprovalOptions, ModHotReloadPlanDeltaPatchDiffKind,
    ModHotReloadPlanDeltaPatchFaultInjection, ModHotReloadPlanDeltaPatchRecoverySource,
    ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStore,
    ModHotReloadPlanDeltaPatchStoreConfig, ModHotReloadPlanDeltaPatchStoreError,
    ModHotReloadPlanDeltaPreflightVerdict, ModHotReloadPlanExecutionStrategy,
    ModHotReloadPlanMountEdge, ModHotReloadPlanStagePhase, ModHotReloadPlanStageSpec,
    ModHotReloadPlanStepKind, ModHotReloadPlanStepSpec,
    apply_mod_hot_reload_plan_delta_patch_to_baseline,
    apply_mod_hot_reload_plan_delta_patch_to_baseline_with_options,
    diff_mod_hot_reload_plan_delta_patch_snapshots,
    parse_mod_hot_reload_plan_delta_patch_json_bytes,
    parse_mod_hot_reload_plan_delta_patch_json_str,
    parse_mod_hot_reload_plan_delta_patch_ron_bytes, parse_mod_hot_reload_plan_delta_patch_ron_str,
    to_canonical_mod_hot_reload_plan_delta_patch_json,
    to_canonical_mod_hot_reload_plan_delta_patch_json_into,
    to_canonical_mod_hot_reload_plan_delta_patch_ron,
    to_canonical_mod_hot_reload_plan_delta_patch_ron_into,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn sample_step(
    ids: (&str, &str, &str),
    kind: ModHotReloadPlanStepKind,
    strategy: ModHotReloadPlanExecutionStrategy,
    assets: &[&str],
    deps: &[&str],
    protected: bool,
) -> ModHotReloadPlanStepSpec {
    let (step_id, stage_id, mod_id) = ids;
    ModHotReloadPlanStepSpec {
        step_id: String::from(step_id),
        stage_id: String::from(stage_id),
        mod_id: String::from(mod_id),
        kind,
        strategy,
        depends_on_steps: deps.iter().map(|s| String::from(*s)).collect(),
        asset_paths: assets.iter().map(|s| String::from(*s)).collect(),
        rollback_checkpoint_required: true,
        protected,
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    }
}

fn sample_stage(
    stage_id: &str,
    phase: ModHotReloadPlanStagePhase,
    order_index: u32,
    strategy: ModHotReloadPlanExecutionStrategy,
    protected: bool,
    steps: Vec<ModHotReloadPlanStepSpec>,
) -> ModHotReloadPlanStageSpec {
    let mut step_map = BTreeMap::new();
    for step in steps {
        step_map.insert(step.step_id.clone(), step);
    }
    ModHotReloadPlanStageSpec {
        stage_id: String::from(stage_id),
        phase,
        order_index,
        strategy,
        atomic_checkpoint_barrier: true,
        protected,
        steps: step_map,
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    }
}

fn sample_baseline() -> ModHotReloadPlanBaselineSnapshot {
    let mut stages = BTreeMap::new();
    stages.insert(
        String::from("stage_core_prevalidate"),
        sample_stage(
            "stage_core_prevalidate",
            ModHotReloadPlanStagePhase::PreValidate,
            0,
            ModHotReloadPlanExecutionStrategy::StageRestart,
            true,
            vec![sample_step(
                ("step_core_verify", "stage_core_prevalidate", "core_runtime"),
                ModHotReloadPlanStepKind::VerifyCheckpoint,
                ModHotReloadPlanExecutionStrategy::StageRestart,
                &["mods/core/manifest.ron"],
                &[],
                true,
            )],
        ),
    );
    stages.insert(
        String::from("stage_content_reload"),
        sample_stage(
            "stage_content_reload",
            ModHotReloadPlanStagePhase::AssetInvalidate,
            1,
            ModHotReloadPlanExecutionStrategy::HotSwap,
            false,
            vec![sample_step(
                ("step_quest_assets", "stage_content_reload", "mod_quests"),
                ModHotReloadPlanStepKind::InvalidateAssets,
                ModHotReloadPlanExecutionStrategy::HotSwap,
                &["mods/quests/dialogues.ron"],
                &["step_core_verify"],
                false,
            )],
        ),
    );

    let mut mount_edges = BTreeMap::new();
    mount_edges.insert(
        String::from("edge_quests_core"),
        ModHotReloadPlanMountEdge {
            edge_id: String::from("edge_quests_core"),
            source_mod_id: String::from("mod_quests"),
            target_mod_id: String::from("core_runtime"),
            mount_id: String::from("vfs_quests_overlay"),
            asset_path: String::from("mods/quests/dialogues.ron"),
            hard_dependency: true,
        },
    );

    let mut guarded_mod_ids = BTreeSet::new();
    guarded_mod_ids.insert(String::from("core_runtime"));

    let mut rollback_asset_digests = BTreeMap::new();
    rollback_asset_digests.insert(String::from("mods/core/manifest.ron"), hex64('a'));

    let mut protected_mod_ids = BTreeSet::new();
    protected_mod_ids.insert(String::from("core_runtime"));

    let mut protected_stage_ids = BTreeSet::new();
    protected_stage_ids.insert(String::from("stage_core_prevalidate"));

    ModHotReloadPlanBaselineSnapshot {
        workspace_id: String::from("ws_mod_sandbox_01"),
        plan_id: String::from("hot_reload_plan_main"),
        revision: 1,
        effective_strategy: ModHotReloadPlanExecutionStrategy::HotSwap,
        stages,
        mount_edges,
        checkpoint_policy: ModHotReloadPlanCheckpointPolicy {
            require_atomic_checkpoint: true,
            baseline_load_plan_digest_hex: hex64('b'),
            baseline_overlay_digest_hex: hex64('c'),
            expected_checkpoint_digest_hex: Some(hex64('d')),
            guarded_mod_ids,
            rollback_asset_digests,
        },
        protected_mod_ids,
        protected_stage_ids,
    }
}

fn build_from_pair(
    patch_id: &str,
    sequence: u64,
    prev_audit_hash: Option<&str>,
    base: &ModHotReloadPlanBaselineSnapshot,
    target: &ModHotReloadPlanBaselineSnapshot,
) -> ModHotReloadPlanDeltaPatchSnapshot {
    let Ok(snap) = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
        patch_id,
        sequence,
        "persist_integration_tester",
        format!("integration patch {patch_id}"),
        prev_audit_hash.map(String::from),
        base,
        target,
        BTreeMap::new(),
    ) else {
        panic!("snapshot {patch_id} must build");
    };
    snap
}

#[test]
fn end_to_end_lifecycle_diff_rollback_replay_and_audit_chain() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create temp dir");
    };
    let Ok(store) = ModHotReloadPlanDeltaPatchStore::open(temp_dir.path()) else {
        panic!("open store failed");
    };
    let base_v0 = sample_baseline();

    // v1: add a new non-protected UI reload stage + mount edge
    let mut target_v1 = base_v0.clone();
    target_v1.revision = 2;
    target_v1.stages.insert(
        String::from("stage_ui_theme_reload"),
        sample_stage(
            "stage_ui_theme_reload",
            ModHotReloadPlanStagePhase::ModRemount,
            2,
            ModHotReloadPlanExecutionStrategy::HotSwap,
            false,
            vec![sample_step(
                ("step_ui_skin", "stage_ui_theme_reload", "mod_ui_skin"),
                ModHotReloadPlanStepKind::RemountModLayer,
                ModHotReloadPlanExecutionStrategy::HotSwap,
                &["mods/ui/skin.ron"],
                &["step_core_verify"],
                false,
            )],
        ),
    );
    target_v1.mount_edges.insert(
        String::from("edge_ui_core"),
        ModHotReloadPlanMountEdge {
            edge_id: String::from("edge_ui_core"),
            source_mod_id: String::from("mod_ui_skin"),
            target_mod_id: String::from("core_runtime"),
            mount_id: String::from("vfs_ui_skin"),
            asset_path: String::from("mods/ui/skin.ron"),
            hard_dependency: false,
        },
    );

    let snap_v1 = build_from_pair(
        "hrp_patch_001",
        1,
        Some(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX),
        &base_v0,
        &target_v1,
    );
    assert_eq!(
        snap_v1.preflight_audit.verdict,
        ModHotReloadPlanDeltaPreflightVerdict::Approved
    );
    let Ok(save1) = store.save_snapshot(&snap_v1) else {
        panic!("save v1 failed");
    };
    assert_eq!(save1.saved_sequence, 1);
    assert_eq!(save1.patch_id, "hrp_patch_001");
    assert!(!save1.archived_previous);

    // Apply v1 onto base_v0 -> must equal target_v1
    let Ok(applied_v1) = apply_mod_hot_reload_plan_delta_patch_to_baseline(&base_v0, &snap_v1)
    else {
        panic!("apply v1 to baseline failed");
    };
    assert_eq!(applied_v1, target_v1);

    // v2: escalate effective_strategy to ColdRestartRequired and update checkpoint policy
    let mut target_v2 = target_v1.clone();
    target_v2.revision = 3;
    target_v2.effective_strategy = ModHotReloadPlanExecutionStrategy::ColdRestartRequired;
    target_v2
        .checkpoint_policy
        .rollback_asset_digests
        .insert(String::from("mods/ui/skin.ron"), hex64('e'));

    let snap_v2 = build_from_pair(
        "hrp_patch_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &target_v2,
    );
    let Ok(save2) = store.save_snapshot(&snap_v2) else {
        panic!("save v2 failed");
    };
    assert_eq!(save2.saved_sequence, 2);
    assert_eq!(save2.previous_sequence, Some(1));
    assert!(save2.archived_previous);

    // v3: update non-protected content stage metadata
    let mut target_v3 = target_v2.clone();
    target_v3.revision = 4;
    if let Some(content_stage) = target_v3.stages.get_mut("stage_content_reload") {
        content_stage.tags.insert(String::from("wave_2"));
    }
    let snap_v3 = build_from_pair(
        "hrp_patch_003",
        3,
        Some(&snap_v2.audit_hash),
        &target_v2,
        &target_v3,
    );
    let Ok(save3) = store.save_snapshot(&snap_v3) else {
        panic!("save v3 failed");
    };
    assert_eq!(save3.saved_sequence, 3);

    // Verify queries: history holds archived seq 1 & 2, active holds seq 3
    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].sequence, 1);
    assert_eq!(history[1].sequence, 2);

    let Ok(Some(loaded_hist_2)) = store.load_history_sequence(2) else {
        panic!("load_history_sequence(2) failed");
    };
    assert_eq!(loaded_hist_2, snap_v2);

    let Ok(Some(loaded_by_id_1)) = store.load_by_patch_id("hrp_patch_001") else {
        panic!("load_by_patch_id(hrp_patch_001) failed");
    };
    assert_eq!(loaded_by_id_1, snap_v1);

    let Ok(Some(loaded_by_id_3)) = store.load_by_patch_id("hrp_patch_003") else {
        panic!("load_by_patch_id(hrp_patch_003) failed");
    };
    assert_eq!(loaded_by_id_3, snap_v3);

    // Structured diff v1 -> v3
    let Ok(diff) = store.diff_sequences(1, 3) else {
        panic!("diff_sequences(1, 3) failed");
    };
    let Ok(direct_diff) = diff_mod_hot_reload_plan_delta_patch_snapshots(&snap_v1, &snap_v3) else {
        panic!("direct diff failed");
    };
    assert_eq!(diff, direct_diff);
    assert!(!diff.entries.is_empty());
    assert!(diff.entries.iter().any(|e| {
        matches!(
            e.kind,
            ModHotReloadPlanDeltaPatchDiffKind::Added
                | ModHotReloadPlanDeltaPatchDiffKind::Removed
                | ModHotReloadPlanDeltaPatchDiffKind::Modified
        )
    }));

    // Verify full audit chain (history + active)
    let Ok(chain_report) = store.verify_audit_chain() else {
        panic!("verify_audit_chain failed");
    };
    assert_eq!(chain_report.verified_sequences, vec![1, 2, 3]);
    assert_eq!(
        chain_report.head_audit_hash.as_deref(),
        Some(snap_v3.audit_hash.as_str())
    );

    // Replay full history + active onto initial baseline
    let Ok(replay_report) = store.replay_history_onto_baseline(
        &base_v0,
        None,
        &ModHotReloadPlanDeltaApprovalOptions::default(),
    ) else {
        panic!("replay_history_onto_baseline failed");
    };
    assert_eq!(replay_report.applied_sequences, vec![1, 2, 3]);
    assert_eq!(replay_report.initial_revision, 1);
    assert_eq!(replay_report.final_revision, 4);
    assert_eq!(replay_report.resulting_snapshot, target_v3);
    assert_eq!(replay_report.head_audit_hash, snap_v3.audit_hash);

    // Rollback by sequence to seq=1 -> produces seq=4
    let Ok(rb_seq) =
        store.rollback_to_sequence(1, "hrp_rb_to_seq1", "ops_rollback", "rollback to seq 1")
    else {
        panic!("rollback_to_sequence failed");
    };
    assert_eq!(rb_seq.restored_from_sequence, 1);
    assert_eq!(rb_seq.new_sequence, 4);

    // Rollback by patch_id to hrp_patch_002 -> produces seq=5
    let Ok(rb_id) = store.rollback_to_patch_id(
        "hrp_patch_002",
        "hrp_rb_to_p2",
        "ops_rollback",
        "rollback to patch 002",
    ) else {
        panic!("rollback_to_patch_id failed");
    };
    assert_eq!(rb_id.restored_from_patch_id, "hrp_patch_002");
    assert_eq!(rb_id.new_sequence, 5);

    let Ok(Some(active_after_rb)) = store.load_active() else {
        panic!("load_active after rollback failed");
    };
    assert_eq!(active_after_rb.sequence, 5);
    assert_eq!(active_after_rb.strategy_delta, snap_v2.strategy_delta);

    let Ok(chain_after_rb) = store.verify_audit_chain() else {
        panic!("verify_audit_chain after rollback failed");
    };
    assert_eq!(chain_after_rb.verified_sequences, vec![1, 2, 3, 4, 5]);
}

#[test]
fn protected_zone_gate_rejects_with_zero_side_effects_and_allows_approved() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create temp dir");
    };
    let Ok(store) = ModHotReloadPlanDeltaPatchStore::open(temp_dir.path()) else {
        panic!("open store failed");
    };
    let mut base_v0 = sample_baseline();
    base_v0.effective_strategy = ModHotReloadPlanExecutionStrategy::ColdRestartRequired;

    // Seed valid v1 (non-protected stage tweak)
    let mut target_v1 = base_v0.clone();
    target_v1.revision = 2;
    if let Some(s) = target_v1.stages.get_mut("stage_content_reload") {
        s.tags.insert(String::from("seeded"));
    }
    let snap_v1 = build_from_pair(
        "hrp_seed_001",
        1,
        Some(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX),
        &base_v0,
        &target_v1,
    );
    assert!(store.save_snapshot(&snap_v1).is_ok());

    // 1) Remove protected stage without approval token -> blocked
    let mut unauth_stage_target = target_v1.clone();
    unauth_stage_target.revision = 3;
    unauth_stage_target.stages.remove("stage_core_prevalidate");
    if let Some(s) = unauth_stage_target.stages.get_mut("stage_content_reload")
        && let Some(step) = s.steps.get_mut("step_quest_assets")
    {
        step.depends_on_steps.clear();
    }
    let unauth_stage_patch = build_from_pair(
        "hrp_unauth_stage_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &unauth_stage_target,
    );
    assert_eq!(
        unauth_stage_patch.preflight_audit.verdict,
        ModHotReloadPlanDeltaPreflightVerdict::Blocked
    );
    assert!(matches!(
        store.save_snapshot(&unauth_stage_patch),
        Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected { .. })
    ));

    // 2) Downgrade ColdRestartRequired -> HotSwap without approval token -> blocked
    let mut unauth_downgrade_target = target_v1.clone();
    unauth_downgrade_target.revision = 3;
    unauth_downgrade_target.effective_strategy = ModHotReloadPlanExecutionStrategy::HotSwap;
    let unauth_downgrade_patch = build_from_pair(
        "hrp_unauth_downgrade_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &unauth_downgrade_target,
    );
    assert!(matches!(
        store.save_snapshot(&unauth_downgrade_patch),
        Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected { .. })
    ));
    assert!(matches!(
        apply_mod_hot_reload_plan_delta_patch_to_baseline(&target_v1, &unauth_downgrade_patch),
        Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected { .. })
    ));

    // 3) Remove protected core mod without approval token -> blocked
    let mut unauth_core_mod_target = target_v1.clone();
    unauth_core_mod_target.revision = 3;
    unauth_core_mod_target
        .protected_mod_ids
        .remove("core_runtime");
    let unauth_core_mod_patch = build_from_pair(
        "hrp_unauth_coremod_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &unauth_core_mod_target,
    );
    assert!(matches!(
        store.save_snapshot(&unauth_core_mod_patch),
        Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected { .. })
    ));

    // 4) Disable require_atomic_checkpoint without approval token -> blocked
    let mut unauth_ckpt_target = target_v1.clone();
    unauth_ckpt_target.revision = 3;
    unauth_ckpt_target
        .checkpoint_policy
        .require_atomic_checkpoint = false;
    let unauth_ckpt_patch = build_from_pair(
        "hrp_unauth_ckpt_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &unauth_ckpt_target,
    );
    assert!(matches!(
        store.save_snapshot(&unauth_ckpt_patch),
        Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected { .. })
    ));

    // Verify ZERO side effects on disk after all 4 rejected saves
    let Ok(Some(active_still_v1)) = store.load_active() else {
        panic!("active must remain v1");
    };
    assert_eq!(active_still_v1, snap_v1);
    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    assert!(history.is_empty());

    // Now supply explicit approval token -> succeeds for downgrade + checkpoint relaxation
    let mut approved_target = target_v1.clone();
    approved_target.revision = 3;
    approved_target.effective_strategy = ModHotReloadPlanExecutionStrategy::HotSwap;
    approved_target.checkpoint_policy.require_atomic_checkpoint = false;
    let approved_patch = build_from_pair(
        "hrp_approved_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &approved_target,
    );
    let approved_opts = ModHotReloadPlanDeltaApprovalOptions::default()
        .with_approval_token("APPR-HOTRELOAD-2026-SIG-9918");
    assert!(
        store
            .save_snapshot_with_options(&approved_patch, &approved_opts)
            .is_ok()
    );

    let Ok(applied) = apply_mod_hot_reload_plan_delta_patch_to_baseline_with_options(
        &target_v1,
        &approved_patch,
        &approved_opts,
    ) else {
        panic!("approved apply must succeed");
    };
    assert_eq!(
        applied.effective_strategy,
        ModHotReloadPlanExecutionStrategy::HotSwap
    );
    assert!(!applied.checkpoint_policy.require_atomic_checkpoint);
}

#[test]
fn monotonic_sequence_duplicate_patch_id_and_bounded_history_pruning() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create temp dir");
    };
    let config = ModHotReloadPlanDeltaPatchStoreConfig {
        max_history: 3,
        max_quarantine: 2,
        max_payload_bytes: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    };
    let Ok(store) = ModHotReloadPlanDeltaPatchStore::open_with_config(temp_dir.path(), config)
    else {
        panic!("open_with_config failed");
    };

    let mut current_base = sample_baseline();
    let mut prev_hash = String::from(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);

    for seq in 1..=5_u64 {
        let mut next_base = current_base.clone();
        next_base.revision = seq + 1;
        if let Some(s) = next_base.stages.get_mut("stage_content_reload") {
            s.tags.insert(format!("ring_{seq}"));
        }
        let snap = build_from_pair(
            &format!("hrp_ring_{seq:03}"),
            seq,
            Some(&prev_hash),
            &current_base,
            &next_base,
        );
        let Ok(report) = store.save_snapshot(&snap) else {
            panic!("save seq {seq} failed");
        };
        assert_eq!(report.saved_sequence, seq);
        prev_hash = snap.audit_hash;
        current_base = next_base;
    }

    // Non-monotonic sequence rejected
    let mut next_base = current_base.clone();
    next_base.revision = 10;
    if let Some(s) = next_base.stages.get_mut("stage_content_reload") {
        s.tags.insert(String::from("stale_seq"));
    }
    let stale_seq = build_from_pair(
        "hrp_stale_seq",
        5,
        Some(&prev_hash),
        &current_base,
        &next_base,
    );
    assert!(matches!(
        store.save_snapshot(&stale_seq),
        Err(ModHotReloadPlanDeltaPatchStoreError::NonMonotonicSequence { .. })
    ));

    // Duplicate patch_id rejected (matches active hrp_ring_005)
    let dup_id = build_from_pair(
        "hrp_ring_005",
        6,
        Some(&prev_hash),
        &current_base,
        &next_base,
    );
    assert!(matches!(
        store.save_snapshot(&dup_id),
        Err(ModHotReloadPlanDeltaPatchStoreError::DuplicatePatchId { .. })
    ));

    // History ring bounded to 3 archived sequences (2, 3, 4; active is 5)
    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    let seqs: Vec<u64> = history.iter().map(|s| s.sequence).collect();
    assert_eq!(seqs, vec![2, 3, 4]);
}

#[test]
fn fault_injection_strict_backup_recovery_and_bounded_quarantine() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create temp dir");
    };
    let config = ModHotReloadPlanDeltaPatchStoreConfig {
        max_history: 4,
        max_quarantine: 2,
        max_payload_bytes: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES,
    };
    let Ok(store) = ModHotReloadPlanDeltaPatchStore::open_with_config(temp_dir.path(), config)
    else {
        panic!("open_with_config failed");
    };
    let base_v0 = sample_baseline();

    // Empty store returns snapshot = None on safe load
    let Ok(empty_outcome) = store.load_active_safe() else {
        panic!("load_active_safe on empty store failed");
    };
    assert!(empty_outcome.snapshot.is_none());
    assert!(empty_outcome.source.is_none());

    let mut target_v1 = base_v0.clone();
    target_v1.revision = 2;
    if let Some(s) = target_v1.stages.get_mut("stage_content_reload") {
        s.tags.insert(String::from("fi_1"));
    }
    let snap_v1 = build_from_pair(
        "hrp_fi_001",
        1,
        Some(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX),
        &base_v0,
        &target_v1,
    );
    assert!(store.save_snapshot(&snap_v1).is_ok());

    let mut target_v2 = target_v1.clone();
    target_v2.revision = 3;
    if let Some(s) = target_v2.stages.get_mut("stage_content_reload") {
        s.tags.insert(String::from("fi_2"));
    }
    let snap_v2 = build_from_pair(
        "hrp_fi_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &target_v2,
    );

    // Test pre-commit & rollback fault injection modes preserve active v1
    for fault in [
        ModHotReloadPlanDeltaPatchFaultInjection::FailBeforeWrite,
        ModHotReloadPlanDeltaPatchFaultInjection::FailAfterTempSync,
        ModHotReloadPlanDeltaPatchFaultInjection::FailDuringBackupSwap,
        ModHotReloadPlanDeltaPatchFaultInjection::FailReadbackVerify,
    ] {
        let res = store.save_snapshot_with_fault(&snap_v2, fault);
        assert!(
            res.is_err(),
            "fault {fault:?} must fail save_snapshot_with_fault"
        );
        let Ok(Some(active)) = store.load_active() else {
            panic!("active must stay v1 after fault {fault:?}");
        };
        assert_eq!(active, snap_v1);
    }

    // Save v2 cleanly so history has v1 and active has v2
    assert!(store.save_snapshot(&snap_v2).is_ok());

    // SimulateHalfWriteCrash on v3 -> active corrupted, .bak holds v2
    let mut target_v3 = target_v2.clone();
    target_v3.revision = 4;
    if let Some(s) = target_v3.stages.get_mut("stage_content_reload") {
        s.tags.insert(String::from("fi_3"));
    }
    let snap_v3 = build_from_pair(
        "hrp_fi_003",
        3,
        Some(&snap_v2.audit_hash),
        &target_v2,
        &target_v3,
    );
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap_v3,
            ModHotReloadPlanDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(ModHotReloadPlanDeltaPatchStoreError::CrashSimulated { .. })
    ));

    // Strict backup recovery restores v2
    let Ok(strict_doc) = store.recover_from_backup_strict() else {
        panic!("recover_from_backup_strict failed");
    };
    assert_eq!(strict_doc, snap_v2);
    let Ok(Some(active_after_strict)) = store.load_active() else {
        panic!("load_active after strict recovery failed");
    };
    assert_eq!(active_after_strict, snap_v2);

    // Corrupt both active and .bak, leave stale .tmp -> recover falls back to history (v1)
    let active_path = store
        .root_dir()
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = store.root_dir().join(format!(
        "{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME}{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BACKUP_SUFFIX}"
    ));
    let tmp_path = store.root_dir().join(format!(
        "{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME}{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX}"
    ));
    assert!(fs::write(&active_path, b"corrupt_active_1").is_ok());
    assert!(fs::write(&backup_path, b"corrupt_backup_1").is_ok());
    assert!(fs::write(&tmp_path, b"stale_tmp").is_ok());

    let Ok(rec_report) = store.recover() else {
        panic!("recover from history failed");
    };
    assert_eq!(
        rec_report.restored_from,
        Some(ModHotReloadPlanDeltaPatchRecoverySource::History)
    );
    assert_eq!(rec_report.active_sequence, Some(1));
    assert!(!rec_report.removed_temp_files.is_empty());
    assert!(!tmp_path.exists());

    // Trigger additional quarantines to verify bounded quarantine eviction (max_quarantine = 2)
    for round in 0..3_u8 {
        assert!(fs::write(&active_path, format!("corrupt_round_{round}")).is_ok());
        let Ok(safe_out) = store.load_active_safe() else {
            panic!("load_active_safe round {round} failed");
        };
        assert_eq!(
            safe_out.source,
            Some(ModHotReloadPlanDeltaPatchRecoverySource::History)
        );
        assert!(safe_out.snapshot.is_some());
    }

    let Ok(quarantine_files) = store.list_quarantine() else {
        panic!("list_quarantine failed");
    };
    assert!(quarantine_files.len() <= 2);
}

#[test]
fn audit_chain_tamper_detection_and_canonical_ron_json_roundtrip() {
    let Ok(temp_dir) = TempDir::new() else {
        panic!("failed to create temp dir");
    };
    let Ok(store) = ModHotReloadPlanDeltaPatchStore::open(temp_dir.path()) else {
        panic!("open store failed");
    };
    let base_v0 = sample_baseline();
    let mut target_v1 = base_v0.clone();
    target_v1.revision = 2;
    if let Some(s) = target_v1.stages.get_mut("stage_content_reload") {
        s.tags.insert(String::from("codec_v1"));
    }
    let snap_v1 = build_from_pair(
        "hrp_codec_001",
        1,
        Some(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX),
        &base_v0,
        &target_v1,
    );
    assert!(store.save_snapshot(&snap_v1).is_ok());

    let mut target_v2 = target_v1.clone();
    target_v2.revision = 3;
    if let Some(s) = target_v2.stages.get_mut("stage_content_reload") {
        s.tags.insert(String::from("codec_v2"));
    }
    let snap_v2 = build_from_pair(
        "hrp_codec_002",
        2,
        Some(&snap_v1.audit_hash),
        &target_v1,
        &target_v2,
    );
    assert!(store.save_snapshot(&snap_v2).is_ok());

    // Canonical RON roundtrip + buffer reuse + LF-only check
    let Ok(ron_a) = to_canonical_mod_hot_reload_plan_delta_patch_ron(&snap_v1) else {
        panic!("to_canonical_ron failed");
    };
    assert!(!ron_a.contains('\r'));
    let mut ron_buf = String::from("stale_prefix");
    assert!(to_canonical_mod_hot_reload_plan_delta_patch_ron_into(&snap_v1, &mut ron_buf).is_ok());
    assert_eq!(ron_a, ron_buf);

    let Ok(from_ron_str) = parse_mod_hot_reload_plan_delta_patch_ron_str(&ron_a, "test.ron") else {
        panic!("parse_ron_str failed");
    };
    let Ok(from_ron_bytes) =
        parse_mod_hot_reload_plan_delta_patch_ron_bytes(ron_a.as_bytes(), "test.ron")
    else {
        panic!("parse_ron_bytes failed");
    };
    assert_eq!(from_ron_str, snap_v1);
    assert_eq!(from_ron_bytes, snap_v1);

    // Deterministic JSON roundtrip + buffer reuse + dual-run bit-identical
    let Ok(json_a) = to_canonical_mod_hot_reload_plan_delta_patch_json(&snap_v1) else {
        panic!("to_canonical_json failed");
    };
    let mut json_buf = String::from("stale_json");
    assert!(
        to_canonical_mod_hot_reload_plan_delta_patch_json_into(&snap_v1, &mut json_buf).is_ok()
    );
    assert_eq!(json_a, json_buf);

    let Ok(from_json_str) = parse_mod_hot_reload_plan_delta_patch_json_str(&json_a, "test.json")
    else {
        panic!("parse_json_str failed");
    };
    let Ok(from_json_bytes) =
        parse_mod_hot_reload_plan_delta_patch_json_bytes(json_a.as_bytes(), "test.json")
    else {
        panic!("parse_json_bytes failed");
    };
    assert_eq!(from_json_str, snap_v1);
    assert_eq!(from_json_bytes, snap_v1);

    // Adversarial inputs: invalid UTF-8, float in JSON, duplicate keys, tampered digest
    assert!(parse_mod_hot_reload_plan_delta_patch_ron_bytes(&[0xff, 0xfe], "bad.ron").is_err());
    assert!(parse_mod_hot_reload_plan_delta_patch_json_bytes(&[0xff, 0xfe], "bad.json").is_err());
    assert!(
        parse_mod_hot_reload_plan_delta_patch_json_str(r#"{"schema_version": 1.5}"#, "float.json")
            .is_err()
    );
    assert!(
        parse_mod_hot_reload_plan_delta_patch_json_str(
            r#"{"schema_version": 1, "schema_version": 1}"#,
            "dup.json"
        )
        .is_err()
    );

    let tampered_ron = ron_a.replacen(&snap_v1.content_blake3_hex, &"0".repeat(64), 1);
    assert!(matches!(
        parse_mod_hot_reload_plan_delta_patch_ron_str(&tampered_ron, "tampered.ron"),
        Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    // Tamper history file on disk -> verify_audit_chain detects integrity mismatch
    let history_file = store
        .root_dir()
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME)
        .join("seq_00000000000000000001.ron");
    assert!(fs::write(&history_file, tampered_ron.as_bytes()).is_ok());
    assert!(matches!(
        store.verify_audit_chain(),
        Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}
