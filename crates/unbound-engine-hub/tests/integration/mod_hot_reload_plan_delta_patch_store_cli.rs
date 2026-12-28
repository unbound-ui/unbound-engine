use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME, ModHotReloadPlanBaselineSnapshot,
    ModHotReloadPlanCheckpointPolicy, ModHotReloadPlanDeltaOpKind,
    ModHotReloadPlanDeltaPatchBuildParams, ModHotReloadPlanDeltaPatchSnapshot,
    ModHotReloadPlanExecutionStrategy, ModHotReloadPlanMountEdge, ModHotReloadPlanStageDelta,
    ModHotReloadPlanStagePhase, ModHotReloadPlanStageSpec, ModHotReloadPlanStepKind,
    ModHotReloadPlanStepSpec, mod_hot_reload_plan_delta_patch_history_file_name, run_hub_args,
    save_mod_hot_reload_plan_delta_patch_snapshot,
    serialize_mod_hot_reload_plan_baseline_to_canonical_ron,
};

use super::{TempDir, parse_json};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_step(
    step_id: &str,
    stage_id: &str,
    mod_id: &str,
    strategy: ModHotReloadPlanExecutionStrategy,
    protected: bool,
) -> ModHotReloadPlanStepSpec {
    ModHotReloadPlanStepSpec {
        step_id: step_id.to_owned(),
        stage_id: stage_id.to_owned(),
        mod_id: mod_id.to_owned(),
        kind: ModHotReloadPlanStepKind::ReloadConfigPatch,
        strategy,
        depends_on_steps: BTreeSet::new(),
        asset_paths: BTreeSet::from([String::from("mods/gameplay/config.ron")]),
        rollback_checkpoint_required: true,
        protected,
        tags: BTreeSet::from([String::from("hot-reload")]),
        metadata: BTreeMap::from([(String::from("tier"), String::from("gameplay"))]),
    }
}

fn make_baseline() -> ModHotReloadPlanBaselineSnapshot {
    let mut gp_steps = BTreeMap::new();
    let s1 = make_step(
        "step_invalidate",
        "stage_gameplay",
        "gameplay.balance",
        ModHotReloadPlanExecutionStrategy::HotSwap,
        false,
    );
    let mut s2 = make_step(
        "step_rebind",
        "stage_gameplay",
        "gameplay.balance",
        ModHotReloadPlanExecutionStrategy::HotSwap,
        false,
    );
    s2.depends_on_steps.insert(String::from("step_invalidate"));
    gp_steps.insert(s1.step_id.clone(), s1);
    gp_steps.insert(s2.step_id.clone(), s2);

    let gp_stage = ModHotReloadPlanStageSpec {
        stage_id: String::from("stage_gameplay"),
        phase: ModHotReloadPlanStagePhase::ModRemount,
        order_index: 1,
        strategy: ModHotReloadPlanExecutionStrategy::HotSwap,
        atomic_checkpoint_barrier: true,
        protected: false,
        steps: gp_steps,
        tags: BTreeSet::from([String::from("gameplay")]),
        metadata: BTreeMap::new(),
    };

    let core_step = make_step(
        "step_core_barrier",
        "stage_core",
        "core.kernel",
        ModHotReloadPlanExecutionStrategy::ColdRestartRequired,
        true,
    );
    let core_stage = ModHotReloadPlanStageSpec {
        stage_id: String::from("stage_core"),
        phase: ModHotReloadPlanStagePhase::PreValidate,
        order_index: 0,
        strategy: ModHotReloadPlanExecutionStrategy::ColdRestartRequired,
        atomic_checkpoint_barrier: true,
        protected: true,
        steps: BTreeMap::from([(core_step.step_id.clone(), core_step)]),
        tags: BTreeSet::from([String::from("core")]),
        metadata: BTreeMap::new(),
    };

    let edge = ModHotReloadPlanMountEdge {
        edge_id: String::from("edge_gp_core"),
        source_mod_id: String::from("gameplay.balance"),
        target_mod_id: String::from("core.kernel"),
        mount_id: String::from("mount_gameplay"),
        asset_path: String::from("mods/gameplay/config.ron"),
        hard_dependency: true,
    };

    ModHotReloadPlanBaselineSnapshot {
        workspace_id: String::from("ws_mod_hot_reload"),
        plan_id: String::from("plan_main_v1"),
        revision: 1,
        effective_strategy: ModHotReloadPlanExecutionStrategy::ColdRestartRequired,
        stages: BTreeMap::from([
            (gp_stage.stage_id.clone(), gp_stage),
            (core_stage.stage_id.clone(), core_stage),
        ]),
        mount_edges: BTreeMap::from([(edge.edge_id.clone(), edge)]),
        checkpoint_policy: ModHotReloadPlanCheckpointPolicy {
            require_atomic_checkpoint: true,
            baseline_load_plan_digest_hex: hex64('a'),
            baseline_overlay_digest_hex: hex64('b'),
            expected_checkpoint_digest_hex: Some(hex64('c')),
            guarded_mod_ids: BTreeSet::from([String::from("core.kernel")]),
            rollback_asset_digests: BTreeMap::from([(
                String::from("mods/gameplay/config.ron"),
                hex64('d'),
            )]),
        },
        protected_mod_ids: BTreeSet::from([String::from("core.kernel")]),
        protected_stage_ids: BTreeSet::from([String::from("stage_core")]),
    }
}

fn seed_two_patch_store(
    store_dir: &Path,
) -> (
    ModHotReloadPlanBaselineSnapshot,
    ModHotReloadPlanDeltaPatchSnapshot,
    ModHotReloadPlanDeltaPatchSnapshot,
) {
    let base1 = make_baseline();
    let mut base2 = base1.clone();
    base2.revision = 2;
    if let Some(st) = base2.stages.get_mut("stage_gameplay") {
        st.tags.insert(String::from("rev2"));
    }
    let p1 = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
        "patch-001",
        1,
        "ops-bot",
        "gameplay tag update",
        None,
        &base1,
        &base2,
        BTreeMap::new(),
    )
    .expect("build p1");

    let mut base3 = base2.clone();
    base3.revision = 3;
    if let Some(st) = base3.stages.get_mut("stage_gameplay") {
        st.order_index = 2;
    }
    let p2 = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
        "patch-002",
        2,
        "ops-bot",
        "gameplay order bump",
        Some(p1.audit_hash.clone()),
        &base2,
        &base3,
        BTreeMap::new(),
    )
    .expect("build p2");

    save_mod_hot_reload_plan_delta_patch_snapshot(store_dir, &p1).expect("save p1");
    save_mod_hot_reload_plan_delta_patch_snapshot(store_dir, &p2).expect("save p2");
    (base1, p1, p2)
}

#[test]
fn inspect_verify_diff_audit_replay_rollback_quarantine_end_to_end_and_deterministic() {
    let dir = TempDir::new("mod_hot_reload_e2e");
    let store_dir = dir.path().join("store");
    let (base1, p1, p2) = seed_two_patch_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();

    // 1. inspect in text/json/ron + atomic LF --out
    let out_json_path = dir.path().join("reports/inspect.json");
    let out_json_str = out_json_path.to_string_lossy().into_owned();
    let inspect_a = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "inspect",
        &store_str,
        "--json",
        "--out",
        &out_json_str,
    ])
    .expect("inspect --json should pass");
    let inspect_b = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "inspect",
        "--store",
        &store_str,
        "--format",
        "json",
    ])
    .expect("second inspect --json should pass");
    assert_eq!(inspect_a, inspect_b);
    let written = fs::read_to_string(&out_json_path).expect("read --out file");
    assert!(!written.contains("\r\n"), "--out must use LF line endings");
    assert!(written.ends_with('\n'));
    assert_eq!(written.trim_end(), inspect_a);

    let parsed = parse_json(&inspect_a);
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("active_status").and_then(|v| v.as_str().ok()),
        Some("valid")
    );
    assert_eq!(
        map.get("history_count").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        map.get("audit_chain_valid").and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let inspect_ron = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "inspect",
        &store_str,
        "--ron",
    ])
    .expect("inspect --ron should pass");
    assert!(inspect_ron.contains("action: \"inspect\""));

    // 2. verify (--strict)
    let verify_out = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
        "--json",
    ])
    .expect("verify --strict should pass");
    let vmap = parse_json(&verify_out);
    assert_eq!(
        vmap.as_object()
            .ok()
            .and_then(|o| o.get("passed"))
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    // 3. diff (clean + --fail-on-change gate -> 157)
    let diff_out = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff should pass");
    assert!(diff_out.contains("diff_blake3_hex"));

    let diff_gate_err = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-change",
        "--json",
    ])
    .expect_err("diff --fail-on-change must fail with 157");
    assert_eq!(
        diff_gate_err.exit_code(),
        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // 4. audit + replay with baseline RON
    let baseline_path = dir.path().join("baseline.ron");
    fs::write(
        &baseline_path,
        serialize_mod_hot_reload_plan_baseline_to_canonical_ron(&base1).expect("serialize base1"),
    )
    .expect("write baseline");
    let baseline_str = baseline_path.to_string_lossy().into_owned();

    let audit_out = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "audit",
        &store_str,
        "--seq",
        "1",
        "--baseline",
        &baseline_str,
        "--require-clean",
        "--json",
    ])
    .expect("clean patch audit should pass");
    let amap = parse_json(&audit_out);
    assert_eq!(
        amap.as_object()
            .ok()
            .and_then(|o| o.get("dag_valid"))
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let replay_out = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "replay",
        &store_str,
        "--baseline",
        &baseline_str,
        "--json",
    ])
    .expect("replay with baseline should pass");
    let rmap = parse_json(&replay_out);
    let robj = rmap.as_object().expect("replay obj");
    assert_eq!(
        robj.get("final_revision").and_then(|v| v.as_u64().ok()),
        Some(3)
    );
    assert_eq!(
        robj.get("final_audit_hash").and_then(|v| v.as_str().ok()),
        Some(p2.audit_hash.as_str())
    );

    // 5. rollback (--dry-run then real by --patch-id)
    let rb_dry = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "rollback",
        &store_str,
        "--seq",
        "1",
        "--dry-run",
        "--json",
    ])
    .expect("rollback dry-run should pass");
    assert!(rb_dry.contains("\"applied\": false"));

    let rb_real = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "rollback",
        &store_str,
        "--patch-id",
        &p1.patch_id,
        "--json",
    ])
    .expect("rollback by patch-id should pass");
    assert!(rb_real.contains("\"applied\": true"));
    assert!(rb_real.contains("\"target_sequence\": 1"));

    // 6. quarantine (--recover + --clean-tmp + --prune)
    let active_path = store_dir.join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME);
    fs::write(&active_path, "CORRUPT_NOT_RON").expect("corrupt active");
    let tmp_junk = store_dir.join("stale.tmp");
    fs::write(&tmp_junk, "junk").expect("write stale tmp");

    let q_out = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "quarantine",
        &store_str,
        "--recover",
        "--clean-tmp",
        "--prune",
        "--max-history",
        "1",
        "--json",
    ])
    .expect("quarantine recover+clean+prune should pass");
    let qmap = parse_json(&q_out);
    let qobj = qmap.as_object().expect("q obj");
    assert!(
        qobj.get("recovered_active_from")
            .and_then(|v| v.as_str().ok())
            .is_some()
    );
    assert!(!tmp_junk.exists(), "stale .tmp should be cleaned");
    assert!(
        store_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join(format!(
                "{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME}.corrupt"
            ))
            .is_file()
    );
}

#[test]
fn exclusive_exit_codes_156_157_158_via_binary_and_policy_gates() {
    let dir = TempDir::new("mod_hot_reload_codes");
    let store_dir = dir.path().join("store");
    let (base1, p1, _p2) = seed_two_patch_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // --- 158: missing store / invalid format ---
    let out_158 = Command::new(bin)
        .args([
            "mod-hot-reload-plan-delta-patch-store",
            "inspect",
            &dir.path().join("nonexistent").to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        out_158.status.code(),
        Some(i32::from(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );

    // --- 156: tampered audit_hash / content_blake3_hex ---
    let h2_path = store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(mod_hot_reload_plan_delta_patch_history_file_name(2));
    let original_h2 = fs::read_to_string(&h2_path).expect("read h2");
    let tampered_h2 = original_h2.replace("gameplay order bump", "tampered reason");
    fs::write(&h2_path, &tampered_h2).expect("write tampered h2");

    let out_156 = Command::new(bin)
        .args([
            "mod-hot-reload-plan-delta-patch-store",
            "verify",
            &store_str,
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        out_156.status.code(),
        Some(i32::from(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED
        ))
    );
    fs::write(&h2_path, &original_h2).expect("restore h2");

    // --- 157: ColdRestartRequired downgrade + require_atomic_checkpoint downgrade + protected core mod ---
    let policy_store = dir.path().join("policy_store");
    let mut target_bad = base1.clone();
    target_bad.revision = 2;
    target_bad.effective_strategy = ModHotReloadPlanExecutionStrategy::HotSwap;
    target_bad.checkpoint_policy.require_atomic_checkpoint = false;
    if let Some(core_stage) = target_bad.stages.get_mut("stage_core") {
        core_stage.tags.insert(String::from("mutated"));
    }
    let bad_patch = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
        "patch-risky",
        1,
        "ops",
        "risky downgrade & protected mutation",
        None,
        &base1,
        &target_bad,
        BTreeMap::new(),
    )
    .expect("build risky patch");
    save_mod_hot_reload_plan_delta_patch_snapshot(&policy_store, &bad_patch)
        .expect("save risky patch");
    let policy_store_str = policy_store.to_string_lossy().into_owned();

    // Without approval token -> 157
    let out_157 = Command::new(bin)
        .args([
            "mod-hot-reload-plan-delta-patch-store",
            "audit",
            &policy_store_str,
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        out_157.status.code(),
        Some(i32::from(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );

    // With approval token matching required-approval-token -> 0
    let out_ok = Command::new(bin)
        .args([
            "mod-hot-reload-plan-delta-patch-store",
            "audit",
            &policy_store_str,
            "--allow-protected-mutation",
            "--allow-cold-restart-downgrade",
            "--approval-token",
            "ops-approved-2026",
            "--required-approval-token",
            "ops-approved-2026",
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "approved audit should pass, stdout={}",
        String::from_utf8_lossy(&out_ok.stdout)
    );

    // --- 157: DAG cycle detection in audit ---
    let dag_store = dir.path().join("dag_store");
    let mut step_x = make_step(
        "step_x",
        "stage_cycle",
        "gameplay.balance",
        ModHotReloadPlanExecutionStrategy::HotSwap,
        false,
    );
    step_x.depends_on_steps.insert(String::from("step_y"));
    let mut step_y = make_step(
        "step_y",
        "stage_cycle",
        "gameplay.balance",
        ModHotReloadPlanExecutionStrategy::HotSwap,
        false,
    );
    step_y.depends_on_steps.insert(String::from("step_x"));
    let cycle_stage = ModHotReloadPlanStageSpec {
        stage_id: String::from("stage_cycle"),
        phase: ModHotReloadPlanStagePhase::ScriptRebind,
        order_index: 5,
        strategy: ModHotReloadPlanExecutionStrategy::HotSwap,
        atomic_checkpoint_barrier: true,
        protected: false,
        steps: BTreeMap::from([
            (step_x.step_id.clone(), step_x),
            (step_y.step_id.clone(), step_y),
        ]),
        tags: BTreeSet::new(),
        metadata: BTreeMap::new(),
    };
    let dag_patch =
        ModHotReloadPlanDeltaPatchSnapshot::build(ModHotReloadPlanDeltaPatchBuildParams {
            patch_id: String::from("patch-dag-cycle"),
            sequence: 1,
            workspace_id: base1.workspace_id.clone(),
            plan_id: base1.plan_id.clone(),
            base_revision: 1,
            target_revision: 2,
            base_snapshot_blake3_hex: base1.compute_digest_hex().expect("base digest"),
            target_snapshot_blake3_hex: hex64('f'),
            prev_audit_hash: None,
            author: String::from("ops"),
            reason: String::from("inject dag cycle"),
            protected_mod_ids: base1.protected_mod_ids.clone(),
            protected_stage_ids: base1.protected_stage_ids.clone(),
            strategy_delta: None,
            checkpoint_policy_delta: None,
            stage_deltas: BTreeMap::from([(
                String::from("stage_cycle"),
                ModHotReloadPlanStageDelta {
                    stage_id: String::from("stage_cycle"),
                    kind: ModHotReloadPlanDeltaOpKind::Add,
                    before: None,
                    after: Some(cycle_stage),
                },
            )]),
            mount_edge_deltas: BTreeMap::new(),
            protected_mod_deltas: BTreeMap::new(),
            protected_stage_deltas: BTreeMap::new(),
            approval_notes: BTreeMap::new(),
        })
        .expect("build dag cycle patch");
    save_mod_hot_reload_plan_delta_patch_snapshot(&dag_store, &dag_patch).expect("save dag patch");

    let dag_err = run_hub_args([
        "mod-hot-reload-plan-delta-patch-store",
        "audit",
        &dag_store.to_string_lossy(),
        "--json",
    ])
    .expect_err("audit must reject DAG cycle with 157");
    assert_eq!(
        dag_err.exit_code(),
        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );
    assert!(matches!(
        dag_err,
        HubError::ModHotReloadPlanDeltaPatchStoreAuditViolation { .. }
    ));
    let _ = p1;
}
