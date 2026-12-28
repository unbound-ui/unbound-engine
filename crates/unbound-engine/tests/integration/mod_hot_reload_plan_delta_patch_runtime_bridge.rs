use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::PieParticipant;
use unbound_engine::{
    ModHotReloadPlanDeltaAuditGatePolicy, ModHotReloadPlanDeltaBridgeError,
    ModHotReloadPlanDeltaGateVerdict, ModHotReloadPlanDeltaHotSwapFault,
    ModHotReloadPlanDeltaPatchRuntimeBridge, ModHotReloadPlanDeltaPersistRequest,
    ModHotReloadPlanDeltaRuntimePolicy, ModHotReloadPlanDeltaRuntimeSnapshot,
    ModHotReloadPlanDeltaStoreLoadMode,
};
use unbound_engine_assets::ModId;
use unbound_engine_assets::mod_hot_reload_plan_delta_patch::{
    ModHotReloadCheckpointPolicy, ModHotReloadExecutionStrategy, ModHotReloadMountEdge,
    ModHotReloadPlanSnapshot, ModHotReloadStagePhase, ModHotReloadStageSpec, ModHotReloadStepKind,
    ModHotReloadStepSpec, plan_mod_hot_reload_plan_delta,
};
use unbound_engine_persist::mod_hot_reload_plan_delta_patch_store::{
    ModHotReloadPlanDeltaPatchFaultInjection, ModHotReloadPlanDeltaPatchStore,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "unbound_engine_mod_hot_reload_plan_delta_bridge_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp store dir");
        Self { path }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn digest_hex(fill: char) -> String {
    std::iter::repeat_n(fill, 64).collect()
}

fn build_plan_snapshot(
    revision: u64,
    effective_strategy: ModHotReloadExecutionStrategy,
    require_atomic_checkpoint: bool,
    gameplay_asset: &str,
    core_asset: &str,
) -> ModHotReloadPlanSnapshot {
    let mut core_assets = BTreeSet::new();
    core_assets.insert(core_asset.to_string());
    let core_step = ModHotReloadStepSpec {
        step_id: String::from("step_core_remount"),
        stage_id: String::from("stage_core"),
        mod_id: mod_id("core.base"),
        kind: ModHotReloadStepKind::RemountModLayer,
        strategy: ModHotReloadExecutionStrategy::HotSwap,
        depends_on_steps: BTreeSet::new(),
        asset_paths: core_assets,
        rollback_checkpoint_required: true,
        protected: true,
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    };

    let mut core_steps = BTreeMap::new();
    core_steps.insert(core_step.step_id.clone(), core_step);
    let stage_core = ModHotReloadStageSpec {
        stage_id: String::from("stage_core"),
        phase: ModHotReloadStagePhase::ModRemount,
        order_index: 1,
        strategy: ModHotReloadExecutionStrategy::HotSwap,
        atomic_checkpoint_barrier: true,
        protected: true,
        steps: core_steps,
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    };

    let mut gp_deps = BTreeSet::new();
    gp_deps.insert(String::from("step_core_remount"));
    let mut gp_assets = BTreeSet::new();
    gp_assets.insert(gameplay_asset.to_string());
    let gp_step = ModHotReloadStepSpec {
        step_id: String::from("step_gameplay_patch"),
        stage_id: String::from("stage_gameplay"),
        mod_id: mod_id("mod.gameplay"),
        kind: ModHotReloadStepKind::ReloadConfigPatch,
        strategy: ModHotReloadExecutionStrategy::HotSwap,
        depends_on_steps: gp_deps,
        asset_paths: gp_assets,
        rollback_checkpoint_required: false,
        protected: false,
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    };

    let mut gp_steps = BTreeMap::new();
    gp_steps.insert(gp_step.step_id.clone(), gp_step);
    let stage_gameplay = ModHotReloadStageSpec {
        stage_id: String::from("stage_gameplay"),
        phase: ModHotReloadStagePhase::ScriptRebind,
        order_index: 2,
        strategy: ModHotReloadExecutionStrategy::HotSwap,
        atomic_checkpoint_barrier: false,
        protected: false,
        steps: gp_steps,
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    };

    let mut guarded_mods = BTreeSet::new();
    guarded_mods.insert(mod_id("core.base"));
    let mut rollback_assets = BTreeMap::new();
    rollback_assets.insert(String::from("assets/core/base.ron"), digest_hex('a'));
    let cp_policy = ModHotReloadCheckpointPolicy {
        require_atomic_checkpoint,
        baseline_load_plan_digest_hex: digest_hex('1'),
        baseline_overlay_digest_hex: digest_hex('2'),
        expected_checkpoint_digest_hex: Some(digest_hex('3')),
        guarded_mod_ids: guarded_mods,
        rollback_asset_digests: rollback_assets,
    };

    ModHotReloadPlanSnapshot::builder(
        "ws.integration.hotreload",
        "plan.runtime",
        revision,
        effective_strategy,
        cp_policy,
    )
    .with_stage(stage_core)
    .with_stage(stage_gameplay)
    .with_mount_edge(ModHotReloadMountEdge {
        edge_id: String::from("edge_gp_core"),
        source_mod_id: mod_id("mod.gameplay"),
        target_mod_id: mod_id("core.base"),
        mount_id: String::from("mnt_gameplay"),
        asset_path: String::from("assets/gameplay/config.ron"),
        hard_dependency: true,
    })
    .with_protected_mod(mod_id("core.base"))
    .with_protected_stage("stage_core")
    .build()
    .expect("valid plan snapshot")
}

#[test]
fn integration_hot_swap_persist_store_load_strict_and_safe_recover() {
    let dir = TempStoreDir::new("load");
    let store = ModHotReloadPlanDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_plan_snapshot(
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v1.ron",
        "assets/core/v1.ron",
    );
    let v2 = build_plan_snapshot(
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v2.ron",
        "assets/core/v1.ron",
    );
    let v3 = build_plan_snapshot(
        3,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v3.ron",
        "assets/core/v1.ron",
    );

    let mut writer = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init writer bridge");

    writer.advance_logical_tick(1);
    let req1 = ModHotReloadPlanDeltaPersistRequest::new("hr_patch_v2", 1, "designer", "gp v2");
    let out1 = writer
        .hot_swap_to_target_snapshot(
            &v2,
            Some(&store),
            Some(&req1),
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect("commit v2");
    assert!(out1.persisted);
    assert_eq!(out1.persisted_sequence, Some(1));
    assert_eq!(out1.active_revision, 2);

    writer.advance_logical_tick(1);
    let req2 = ModHotReloadPlanDeltaPersistRequest::new("hr_patch_v3", 2, "designer", "gp v3");
    let out2 = writer
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&store),
            Some(&req2),
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect("commit v3");
    assert!(out2.persisted);
    assert_eq!(out2.persisted_sequence, Some(2));
    assert_eq!(out2.active_revision, 3);

    // 严格模式加载干净活跃文件
    let mut reader_strict = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init strict reader");
    let strict_load = reader_strict
        .load_from_store(&store, ModHotReloadPlanDeltaStoreLoadMode::Strict)
        .expect("strict load should succeed");
    assert!(!strict_load.recovered);
    assert_eq!(strict_load.loaded_sequence, Some(2));
    assert_eq!(reader_strict.active_snapshot().revision, 3);
    assert_eq!(
        reader_strict.active_snapshot().snapshot_digest_hex(),
        v3.snapshot_digest_hex()
    );

    // 破坏活跃文件：Strict 报错，SafeRecover 自动隔离并恢复
    fs::write(store.active_path(), "CORRUPTED_RON_PAYLOAD{{{").expect("corrupt active");

    let mut reader_fail = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init failing strict reader");
    assert!(
        reader_fail
            .load_from_store(&store, ModHotReloadPlanDeltaStoreLoadMode::Strict)
            .is_err(),
        "strict load must fail on corrupted active file"
    );

    let mut reader_recover = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base,
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init recover reader");
    let rec = reader_recover
        .load_from_store(&store, ModHotReloadPlanDeltaStoreLoadMode::SafeRecover)
        .expect("safe recover should succeed");
    assert!(rec.recovered);
    assert!(rec.quarantined_file_count >= 1);
    assert!(rec.recovery_source.is_some());
    assert!(reader_recover.active_snapshot().revision >= 2);
}

#[test]
fn integration_four_stage_fault_injection_zero_memory_and_disk_pollution() {
    let dir = TempStoreDir::new("fault");
    let store = ModHotReloadPlanDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_plan_snapshot(
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v1.ron",
        "assets/core/v1.ron",
    );
    let v2 = build_plan_snapshot(
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v2.ron",
        "assets/core/v1.ron",
    );

    let mut bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");

    let stages = [
        ModHotReloadPlanDeltaHotSwapFault::FailBeforeApply,
        ModHotReloadPlanDeltaHotSwapFault::FailAfterApplyBeforePersist,
        ModHotReloadPlanDeltaHotSwapFault::FailDuringStorePersist(
            ModHotReloadPlanDeltaPatchFaultInjection::FailAfterTempSync,
        ),
        ModHotReloadPlanDeltaHotSwapFault::FailBeforeCommit,
    ];

    for (idx, fault) in stages.iter().enumerate() {
        let patch_id = format!("fault_patch_{idx}");
        let req = ModHotReloadPlanDeltaPersistRequest::new(&patch_id, 1, "qa", "fault test");
        let res = bridge.hot_swap_to_target_snapshot(&v2, Some(&store), Some(&req), *fault);
        assert!(res.is_err(), "fault stage {fault:?} must fail");
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_hex(),
            base.snapshot_digest_hex()
        );
        assert_eq!(bridge.rollback_depth(), 0);
        assert!(store.load_active().expect("load active").is_none());
    }
}

#[test]
fn integration_protected_zone_cold_restart_downgrade_and_token_gate() {
    let base = build_plan_snapshot(
        1,
        ModHotReloadExecutionStrategy::ColdRestartRequired,
        true,
        "assets/gameplay/v1.ron",
        "assets/core/v1.ron",
    );
    let protected_and_downgraded = build_plan_snapshot(
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        false,
        "assets/gameplay/v1.ron",
        "assets/core/v2.ron",
    );

    // 1. StrictApprovedOnly 直接阻断
    let strict_policy = ModHotReloadPlanDeltaRuntimePolicy {
        audit_gate_policy: ModHotReloadPlanDeltaAuditGatePolicy::StrictApprovedOnly,
        ..ModHotReloadPlanDeltaRuntimePolicy::default()
    };
    let mut strict_bridge =
        ModHotReloadPlanDeltaPatchRuntimeBridge::new(base.clone(), strict_policy).expect("strict");
    let preview = strict_bridge
        .preview_target_snapshot(&protected_and_downgraded, None)
        .expect("preview");
    assert_eq!(
        preview.gate.verdict,
        ModHotReloadPlanDeltaGateVerdict::Blocked
    );
    assert!(preview.gate.touches_protected_mod);
    assert!(preview.gate.touches_protected_stage);
    assert!(preview.gate.downgrades_cold_restart);
    assert!(preview.gate.weakens_atomic_checkpoint);

    let err = strict_bridge
        .hot_swap_to_target_snapshot(
            &protected_and_downgraded,
            None,
            None,
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect_err("strict gate must block");
    assert!(matches!(
        err,
        ModHotReloadPlanDeltaBridgeError::GateBlocked(_)
    ));
    assert_eq!(strict_bridge.active_snapshot().revision, 1);

    // 2. AllowWarningWithPolicy + 授权 + 审批令牌
    let token_policy = ModHotReloadPlanDeltaRuntimePolicy {
        allow_protected_mutation: true,
        allow_cold_restart_downgrade: true,
        required_approval_token: Some(String::from("MOD-HOTRELOAD-TOKEN-293")),
        ..ModHotReloadPlanDeltaRuntimePolicy::default()
    };

    let mut token_bridge =
        ModHotReloadPlanDeltaPatchRuntimeBridge::new(base.clone(), token_policy).expect("token");

    // 缺少令牌 -> 拒绝且零副作用
    let err_missing = token_bridge
        .hot_swap_to_target_snapshot(
            &protected_and_downgraded,
            None,
            None,
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect_err("missing token must fail");
    assert!(matches!(
        err_missing,
        ModHotReloadPlanDeltaBridgeError::GateApprovalRequired(ref d) if d.approval_token_rejected
    ));
    assert_eq!(token_bridge.active_snapshot().revision, 1);

    // 携带正确令牌并持久化 -> 放行
    let dir = TempStoreDir::new("token");
    let store = ModHotReloadPlanDeltaPatchStore::open(dir.path()).expect("open store");
    let req = ModHotReloadPlanDeltaPersistRequest::new(
        "patch_core_approved",
        1,
        "lead",
        "approved cold-restart downgrade",
    )
    .with_approval_token("MOD-HOTRELOAD-TOKEN-293");
    let ok = token_bridge
        .hot_swap_to_target_snapshot(
            &protected_and_downgraded,
            Some(&store),
            Some(&req),
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect("approved swap should succeed");
    assert_eq!(ok.gate.verdict, ModHotReloadPlanDeltaGateVerdict::Allow);
    assert_eq!(ok.active_revision, 2);
    assert!(ok.persisted);
    assert_eq!(ok.persisted_sequence, Some(1));
}

#[test]
fn integration_dag_dangling_dependency_rejected_zero_side_effects() {
    let base = build_plan_snapshot(
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v1.ron",
        "assets/core/v1.ron",
    );
    let v2 = build_plan_snapshot(
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v2.ron",
        "assets/core/v1.ron",
    );

    let mut bad_patch = plan_mod_hot_reload_plan_delta(&base, &v2).expect("plan patch");
    // 注入悬空依赖并重算补丁自身摘要（目标快照校验/预检将拦截悬空依赖）
    for delta in &mut bad_patch.stage_deltas {
        if delta.stage_id == "stage_gameplay"
            && let Some(after) = &mut delta.after
            && let Some(step) = after.steps.get_mut("step_gameplay_patch")
        {
            step.depends_on_steps
                .insert(String::from("step_nonexistent_dep"));
        }
    }
    bad_patch.recompute_stats_and_digests();

    let mut bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");
    let err = bridge
        .apply_asset_patch(
            &bad_patch,
            None,
            None,
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect_err("dangling dependency must be rejected");
    assert!(matches!(
        err,
        ModHotReloadPlanDeltaBridgeError::GateBlocked(_)
            | ModHotReloadPlanDeltaBridgeError::AssetDelta(_)
    ));
    assert_eq!(bridge.active_snapshot().revision, 1);
    assert_eq!(
        bridge.active_snapshot().snapshot_digest_hex(),
        base.snapshot_digest_hex()
    );
}

#[test]
fn integration_pie_session_multi_round_zero_leak_and_persistence_guard() {
    let dir = TempStoreDir::new("pie");
    let store = ModHotReloadPlanDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_plan_snapshot(
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v1.ron",
        "assets/core/v1.ron",
    );
    let pie_edit = build_plan_snapshot(
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/pie_temp.ron",
        "assets/core/v1.ron",
    );

    let mut bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");

    for round in 0..3_u64 {
        let pre_hash = bridge.enter_pie_session().expect("enter pie");
        assert!(bridge.is_pie_active());

        // PIE 期间禁止落盘
        let req = ModHotReloadPlanDeltaPersistRequest::new("pie_disk_blocked", 1, "ed", "blocked");
        let err = bridge
            .hot_swap_to_target_snapshot(
                &pie_edit,
                Some(&store),
                Some(&req),
                ModHotReloadPlanDeltaHotSwapFault::None,
            )
            .expect_err("PIE must block persistence");
        assert_eq!(err, ModHotReloadPlanDeltaBridgeError::PiePersistenceBlocked);

        // PIE 期间允许纯内存热切换试玩
        bridge.advance_logical_tick(round + 5);
        bridge
            .hot_swap_to_target_snapshot(
                &pie_edit,
                None,
                None,
                ModHotReloadPlanDeltaHotSwapFault::None,
            )
            .expect("in-memory PIE hot swap");
        assert_eq!(bridge.active_snapshot().revision, 2);
        assert_ne!(bridge.state_hash(), pre_hash);

        let post_hash = bridge.exit_pie_session().expect("exit pie");
        assert!(!bridge.is_pie_active());
        assert_eq!(post_hash, pre_hash);
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_hex(),
            base.snapshot_digest_hex()
        );
    }

    assert!(store.load_active().expect("load active").is_none());
}

#[test]
fn integration_store_rollback_and_history_replay_determinism() {
    let dir = TempStoreDir::new("rollback");
    let store = ModHotReloadPlanDeltaPatchStore::open(dir.path()).expect("open store");

    let base = build_plan_snapshot(
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v1.ron",
        "assets/core/v1.ron",
    );
    let v2 = build_plan_snapshot(
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v2.ron",
        "assets/core/v1.ron",
    );
    let v3 = build_plan_snapshot(
        3,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v3.ron",
        "assets/core/v1.ron",
    );

    let mut bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");

    let req1 = ModHotReloadPlanDeltaPersistRequest::new("patch_seq_1", 1, "dev", "step 1");
    bridge
        .hot_swap_to_target_snapshot(
            &v2,
            Some(&store),
            Some(&req1),
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect("commit seq 1");

    let req2 = ModHotReloadPlanDeltaPersistRequest::new("patch_seq_2", 2, "dev", "step 2");
    bridge
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&store),
            Some(&req2),
            ModHotReloadPlanDeltaHotSwapFault::None,
        )
        .expect("commit seq 2");

    // 另一桥接实例重放历史应获得与 v3 一致状态
    let mut replay_bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init replay bridge");
    let replay_out = replay_bridge
        .replay_store_history(&store, None)
        .expect("replay history");
    assert_eq!(replay_out.replayed_patches, 2);
    assert_eq!(replay_bridge.active_snapshot().revision, 3);
    assert_eq!(
        replay_bridge.active_snapshot().snapshot_digest_hex(),
        v3.snapshot_digest_hex()
    );

    // 持久化回滚到 patch_seq_1
    let rb = bridge
        .rollback_to_store_patch_id(
            &store,
            "patch_seq_1",
            "patch_rb_to_1",
            "dev",
            "rollback",
            None,
        )
        .expect("rollback to patch_seq_1");
    assert_eq!(rb.restored_sequence, Some(1));
    assert_eq!(rb.restored_revision, 2);
    assert_eq!(rb.restored_digest_hex, v2.snapshot_digest_hex());
    assert_eq!(rb.persisted_new_sequence, Some(3));
}

#[test]
fn integration_snapshot_ron_json_into_buffer_reuse_and_summary() {
    let base = build_plan_snapshot(
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v1.ron",
        "assets/core/v1.ron",
    );
    let v2 = build_plan_snapshot(
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        "assets/gameplay/v2.ron",
        "assets/core/v1.ron",
    );

    let mut bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
        base,
        ModHotReloadPlanDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");
    bridge.advance_logical_tick(7);
    bridge
        .hot_swap_to_target_snapshot(&v2, None, None, ModHotReloadPlanDeltaHotSwapFault::None)
        .expect("hot swap");

    let summary = bridge.status_summary();
    assert_eq!(summary.workspace_id, "ws.integration.hotreload");
    assert_eq!(summary.plan_id, "plan.runtime");
    assert_eq!(summary.active_revision, 2);
    assert_eq!(summary.stage_count, 2);
    assert_eq!(summary.step_count, 2);
    assert_eq!(summary.mount_edge_count, 1);
    assert_eq!(summary.protected_mod_count, 1);
    assert_eq!(summary.protected_stage_count, 1);
    assert!(summary.require_atomic_checkpoint);
    assert_eq!(summary.rollback_depth, 1);

    let snap = bridge.capture_runtime_snapshot();
    assert!(snap.verify_self_digest());

    let mut buf = String::with_capacity(4096);
    snap.to_canonical_ron_into(&mut buf);
    assert!(!buf.contains("\r\n"));
    let parsed_ron = ModHotReloadPlanDeltaRuntimeSnapshot::from_ron_str(&buf).expect("parse ron");
    assert_eq!(parsed_ron, snap);

    snap.to_deterministic_json_into(&mut buf, false);
    assert!(!buf.contains("\r\n"));
    let parsed_json =
        ModHotReloadPlanDeltaRuntimeSnapshot::from_json_str(&buf).expect("parse json");
    assert_eq!(parsed_json, snap);
}
