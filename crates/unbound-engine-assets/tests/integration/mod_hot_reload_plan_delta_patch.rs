use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    MOD_RESOLVE_PLAN_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MemoryMount,
    ModChangeEvent, ModHotReloadCheckpointPolicy, ModHotReloadExecutionStrategy,
    ModHotReloadMountEdge, ModHotReloadPlanConflictKind, ModHotReloadPlanDeltaDiagnosticCode,
    ModHotReloadPlanDeltaError, ModHotReloadPlanDeltaPatch, ModHotReloadPlanDeltaPreflightOptions,
    ModHotReloadPlanDeltaRollbackPlan, ModHotReloadPlanSnapshot, ModHotReloadStagePhase,
    ModHotReloadStageSpec, ModHotReloadStepKind, ModHotReloadStepSpec, ModId, ModLoadPlan,
    ModLoadPlanEntry, ModSemVer, VirtualMountStack, apply_mod_hot_reload_plan_delta,
    apply_mod_hot_reload_plan_delta_cloned, apply_mod_hot_reload_plan_delta_rollback,
    apply_mod_hot_reload_plan_delta_rollback_cloned, apply_mod_hot_reload_plan_delta_with_options,
    audit_virtual_mount_stack, build_mod_hot_reload_plan_rollback_plan,
    detect_mod_hot_reload_plan_patch_conflicts, diagnose_mod_hot_reload_plan_delta,
    plan_mod_hot_reload, plan_mod_hot_reload_plan_delta,
    plan_mod_hot_reload_plan_delta_with_rollback, preflight_mod_hot_reload_plan_delta,
    preflight_mod_hot_reload_plan_delta_with_options, verify_mod_hot_reload_plan_delta,
};

fn digest_hex(seed: &str) -> String {
    let hash = blake3::hash(seed.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in hash.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw.to_owned()).expect("valid mod id")
}

fn checkpoint_policy(seed: &str, require_atomic: bool) -> ModHotReloadCheckpointPolicy {
    ModHotReloadCheckpointPolicy {
        require_atomic_checkpoint: require_atomic,
        baseline_load_plan_digest_hex: digest_hex(&format!("load:{seed}")),
        baseline_overlay_digest_hex: digest_hex(&format!("overlay:{seed}")),
        expected_checkpoint_digest_hex: Some(digest_hex(&format!("ckpt:{seed}"))),
        guarded_mod_ids: BTreeSet::from([mod_id("engine-core")]),
        rollback_asset_digests: BTreeMap::from([(
            "textures/hero.png".to_owned(),
            digest_hex(&format!("hero:{seed}")),
        )]),
    }
}

fn make_step(
    step_id: &str,
    stage_id: &str,
    owner: &str,
    kind: ModHotReloadStepKind,
    strategy: ModHotReloadExecutionStrategy,
    deps: &[&str],
    protected: bool,
) -> ModHotReloadStepSpec {
    ModHotReloadStepSpec {
        step_id: step_id.to_owned(),
        stage_id: stage_id.to_owned(),
        mod_id: mod_id(owner),
        kind,
        strategy,
        depends_on_steps: deps.iter().map(|d| (*d).to_owned()).collect(),
        asset_paths: BTreeSet::from([format!("assets/{owner}/bundle.ron")]),
        rollback_checkpoint_required: true,
        protected,
        tags: BTreeSet::from(["e2e".to_owned()]),
        metadata: BTreeMap::from([("tier".to_owned(), "prod".to_owned())]),
    }
}

fn make_stage(
    stage_id: &str,
    phase: ModHotReloadStagePhase,
    order_index: u32,
    strategy: ModHotReloadExecutionStrategy,
    atomic_checkpoint_barrier: bool,
    protected: bool,
    steps: Vec<ModHotReloadStepSpec>,
) -> ModHotReloadStageSpec {
    let mut step_map = BTreeMap::new();
    for s in steps {
        step_map.insert(s.step_id.clone(), s);
    }
    ModHotReloadStageSpec {
        stage_id: stage_id.to_owned(),
        phase,
        order_index,
        strategy,
        atomic_checkpoint_barrier,
        protected,
        steps: step_map,
        tags: BTreeSet::from(["reload".to_owned()]),
        metadata: BTreeMap::from([("phase".to_owned(), phase.as_str().to_owned())]),
    }
}

#[test]
fn end_to_end_plan_verify_apply_audit_replay_codec_and_rollback() {
    let core_stage = make_stage(
        "stage_pre_validate",
        ModHotReloadStagePhase::PreValidate,
        0,
        ModHotReloadExecutionStrategy::StageRestart,
        true,
        true,
        vec![make_step(
            "step_core_verify",
            "stage_pre_validate",
            "engine-core",
            ModHotReloadStepKind::VerifyCheckpoint,
            ModHotReloadExecutionStrategy::StageRestart,
            &[],
            true,
        )],
    );

    let base = ModHotReloadPlanSnapshot::builder(
        "cluster-prod-01",
        "hot-reload-main",
        10,
        ModHotReloadExecutionStrategy::StageRestart,
        checkpoint_policy("rev10", true),
    )
    .with_stage(core_stage.clone())
    .with_protected_mod(mod_id("engine-core"))
    .with_protected_stage("stage_pre_validate")
    .build()
    .expect("build base");

    let remount_stage = make_stage(
        "stage_remount",
        ModHotReloadStagePhase::ModRemount,
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        false,
        vec![make_step(
            "step_hud_remount",
            "stage_remount",
            "tactical-hud",
            ModHotReloadStepKind::RemountModLayer,
            ModHotReloadExecutionStrategy::HotSwap,
            &["step_core_verify"],
            false,
        )],
    );
    let edge = ModHotReloadMountEdge {
        edge_id: "edge_core_hud".to_owned(),
        source_mod_id: mod_id("engine-core"),
        target_mod_id: mod_id("tactical-hud"),
        mount_id: "mod:tactical-hud".to_owned(),
        asset_path: "assets/tactical-hud/bundle.ron".to_owned(),
        hard_dependency: true,
    };

    let target = ModHotReloadPlanSnapshot::builder(
        "cluster-prod-01",
        "hot-reload-main",
        11,
        ModHotReloadExecutionStrategy::StageRestart,
        checkpoint_policy("rev11", true),
    )
    .with_stage(core_stage)
    .with_stage(remount_stage)
    .with_mount_edge(edge)
    .with_protected_mod(mod_id("engine-core"))
    .with_protected_stage("stage_pre_validate")
    .build()
    .expect("build target");

    let (patch, rollback) =
        plan_mod_hot_reload_plan_delta_with_rollback(&base, &target).expect("plan with rollback");
    assert_eq!(patch.stats.stages_added, 1);
    assert_eq!(patch.stats.mount_edges_added, 1);
    assert!(patch.stats.checkpoint_policy_changed);

    // Offline verification & diagnostics pass cleanly.
    let verify = verify_mod_hot_reload_plan_delta(&base, &patch);
    assert!(verify.valid);
    assert!(!verify.idempotent_replay);
    assert_eq!(verify.diagnostic_summary.error_count, 0);

    let diag = diagnose_mod_hot_reload_plan_delta(&base, &patch);
    assert!(diag.passed);

    // Canonical LF RON & strict deterministic JSON round-trip with buffer reuse.
    let mut scratch = String::from("dirty\r\nbuffer");
    base.to_canonical_ron_into(&mut scratch).expect("base ron");
    assert!(scratch.ends_with('\n') && !scratch.contains('\r'));
    assert_eq!(
        ModHotReloadPlanSnapshot::from_ron_str(&scratch).expect("base ron rt"),
        base
    );

    base.to_deterministic_json_into(&mut scratch)
        .expect("base json");
    assert_eq!(
        ModHotReloadPlanSnapshot::from_json_str(&scratch).expect("base json rt"),
        base
    );

    patch
        .to_canonical_ron_into(&mut scratch)
        .expect("patch ron");
    assert_eq!(
        ModHotReloadPlanDeltaPatch::from_ron_str(&scratch).expect("patch ron rt"),
        patch
    );

    patch
        .to_deterministic_json_into(&mut scratch)
        .expect("patch json");
    assert_eq!(
        ModHotReloadPlanDeltaPatch::from_json_str(&scratch).expect("patch json rt"),
        patch
    );

    rollback
        .to_canonical_ron_into(&mut scratch)
        .expect("rollback ron");
    assert_eq!(
        ModHotReloadPlanDeltaRollbackPlan::from_ron_str(&scratch).expect("rollback ron rt"),
        rollback
    );

    rollback
        .to_deterministic_json_into(&mut scratch)
        .expect("rollback json");
    assert_eq!(
        ModHotReloadPlanDeltaRollbackPlan::from_json_str(&scratch).expect("rollback json rt"),
        rollback
    );

    // Cloned apply & audit summary verification.
    let (applied, outcome) = apply_mod_hot_reload_plan_delta_cloned(&base, &patch).expect("apply");
    assert_eq!(applied, target);
    assert_eq!(outcome.audit_summary.total_stages, 2);
    assert_eq!(outcome.audit_summary.protected_stage_count, 1);
    assert_eq!(outcome.audit_summary.total_steps, 2);
    assert_eq!(outcome.audit_summary.protected_step_count, 1);
    assert_eq!(outcome.audit_summary.total_step_dependency_edges, 1);
    assert_eq!(outcome.audit_summary.total_mount_edges, 1);

    // Idempotent replay on already-applied snapshot.
    let replay_verify = verify_mod_hot_reload_plan_delta(&applied, &patch);
    assert!(replay_verify.valid);
    assert!(replay_verify.idempotent_replay);

    // Cloned rollback restores exact base snapshot.
    let (restored, rb_outcome) =
        apply_mod_hot_reload_plan_delta_rollback_cloned(&applied, &rollback).expect("rollback");
    assert_eq!(restored, base);
    assert_eq!(rb_outcome.new_revision, 10);
}

#[test]
fn bridge_from_mod_hot_reload_plan_preserves_dependency_graph_and_strategy() {
    let mut load_plan = ModLoadPlan {
        schema_version: MOD_RESOLVE_PLAN_SCHEMA_VERSION,
        entries: vec![
            ModLoadPlanEntry {
                index: 0,
                id: mod_id("core_lib"),
                version: ModSemVer::new(1, 0, 0),
                priority: MOUNT_PRIORITY_MOD,
                depends_on: Vec::new(),
                ordered_after: Vec::new(),
            },
            ModLoadPlanEntry {
                index: 1,
                id: mod_id("leaf_weapons"),
                version: ModSemVer::new(1, 0, 0),
                priority: MOUNT_PRIORITY_MOD + 1,
                depends_on: vec![mod_id("core_lib")],
                ordered_after: Vec::new(),
            },
        ],
        applied_hard_edges: 1,
        applied_soft_edges: 0,
        dropped_soft_edges: 0,
        plan_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    load_plan.plan_digest_blake3 = load_plan.compute_digest_blake3_into(&mut scratch);

    let mut stack = VirtualMountStack::new();
    let mut base_mount = MemoryMount::new();
    base_mount
        .insert("textures/hero.png", b"base-hero".to_vec())
        .expect("insert base");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_mount)
        .expect("mount base");

    let mut core_mount = MemoryMount::new();
    core_mount
        .insert("textures/hero.png", b"core-hero".to_vec())
        .expect("insert core");
    stack
        .mount_memory("mod:core_lib", MOUNT_PRIORITY_MOD, core_mount)
        .expect("mount core");

    let mut leaf_mount = MemoryMount::new();
    leaf_mount
        .insert("textures/sword.png", b"leaf-sword".to_vec())
        .expect("insert leaf");
    stack
        .mount_memory("mod:leaf_weapons", MOUNT_PRIORITY_MOD + 1, leaf_mount)
        .expect("mount leaf");

    let overlay = audit_virtual_mount_stack(&stack).expect("audit overlay");

    // 1. Upstream change -> CascadeReload -> bridged as StageRestart with mount edge & step dep.
    let cascade_event = ModChangeEvent::asset_file(mod_id("core_lib"), "textures/hero.png");
    let cascade_plan = plan_mod_hot_reload(&load_plan, &overlay, &[cascade_event]);
    let snap_v1 = ModHotReloadPlanSnapshot::from_hot_reload_plan(
        "bridge-ws",
        "bridge-plan",
        1,
        &cascade_plan,
    )
    .expect("bridge cascade plan");

    assert_eq!(
        snap_v1.effective_strategy,
        ModHotReloadExecutionStrategy::StageRestart
    );
    let summary_v1 = snap_v1.audit_summary();
    assert_eq!(summary_v1.total_stages, 1);
    assert_eq!(summary_v1.total_steps, 2);
    assert_eq!(summary_v1.total_step_dependency_edges, 1);
    assert_eq!(summary_v1.total_mount_edges, 1);
    assert_eq!(summary_v1.total_rollback_assets, 2);

    // 2. Topology change -> ColdRestartRequired -> delta from snap_v1 to snap_v2 succeeds cleanly.
    let cold_event =
        ModChangeEvent::manifest_topology(mod_id("core_lib"), "major version bump 1.0 -> 2.0");
    let cold_plan = plan_mod_hot_reload(&load_plan, &overlay, &[cold_event]);
    let snap_v2 =
        ModHotReloadPlanSnapshot::from_hot_reload_plan("bridge-ws", "bridge-plan", 2, &cold_plan)
            .expect("bridge cold plan");
    assert_eq!(
        snap_v2.effective_strategy,
        ModHotReloadExecutionStrategy::ColdRestartRequired
    );

    let patch = plan_mod_hot_reload_plan_delta(&snap_v1, &snap_v2).expect("plan bridged delta");
    let mut working = snap_v1.clone();
    apply_mod_hot_reload_plan_delta(&mut working, &patch).expect("apply bridged upgrade");
    assert_eq!(working, snap_v2);
}

#[test]
fn safety_gates_enforce_drift_tamper_protected_sets_cold_restart_and_atomic_checkpoint() {
    let core_stage = make_stage(
        "stage_core_guard",
        ModHotReloadStagePhase::PreValidate,
        0,
        ModHotReloadExecutionStrategy::ColdRestartRequired,
        true,
        true,
        vec![make_step(
            "step_core_guard",
            "stage_core_guard",
            "engine-core",
            ModHotReloadStepKind::ColdRestartBarrier,
            ModHotReloadExecutionStrategy::ColdRestartRequired,
            &[],
            true,
        )],
    );

    let base = ModHotReloadPlanSnapshot::builder(
        "gate-ws",
        "gate-plan",
        1,
        ModHotReloadExecutionStrategy::ColdRestartRequired,
        checkpoint_policy("g1", true),
    )
    .with_stage(core_stage)
    .with_protected_mod(mod_id("engine-core"))
    .with_protected_stage("stage_core_guard")
    .build()
    .expect("base");

    // 1. Baseline drift detection.
    let drifted = ModHotReloadPlanSnapshot::builder(
        "gate-ws",
        "gate-plan",
        1,
        ModHotReloadExecutionStrategy::ColdRestartRequired,
        checkpoint_policy("drifted", true),
    )
    .with_protected_mod(mod_id("engine-core"))
    .with_protected_stage("stage_core_guard")
    .build()
    .expect("drifted");

    let target_strip = ModHotReloadPlanSnapshot::builder(
        "gate-ws",
        "gate-plan",
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        checkpoint_policy("g2", false),
    )
    .build()
    .expect("target_strip");

    let patch_strip = plan_mod_hot_reload_plan_delta(&base, &target_strip).expect("plan strip");

    let drift_report = preflight_mod_hot_reload_plan_delta(&drifted, &patch_strip);
    assert!(!drift_report.passed);
    assert!(
        drift_report
            .diagnostics
            .iter()
            .any(|d| d.code == ModHotReloadPlanDeltaDiagnosticCode::BaselineDigestDrift)
    );

    // 2. Unauthorized removal of protected stage, protected mod, cold restart downgrade, and atomic checkpoint disable.
    let mut working = base.clone();
    let err = apply_mod_hot_reload_plan_delta(&mut working, &patch_strip)
        .expect_err("must reject unauthorized privileged mutations");
    assert_eq!(working, base, "zero side effects on rejection");
    match err {
        ModHotReloadPlanDeltaError::PreflightRejected { report } => {
            for expected_code in [
                ModHotReloadPlanDeltaDiagnosticCode::ColdRestartDowngradeDenied,
                ModHotReloadPlanDeltaDiagnosticCode::AtomicCheckpointPolicyViolation,
                ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageMutationDenied,
                ModHotReloadPlanDeltaDiagnosticCode::ProtectedModMutationDenied,
                ModHotReloadPlanDeltaDiagnosticCode::ProtectedModSetRemovalDenied,
                ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageSetRemovalDenied,
            ] {
                assert!(
                    report.diagnostics.iter().any(|d| d.code == expected_code),
                    "expected diagnostic {expected_code:?}, got {:?}",
                    report.diagnostics
                );
            }
        }
        other => panic!("unexpected error: {other}"),
    }

    // 3. Invalid short approval token is rejected.
    let bad_opts = ModHotReloadPlanDeltaPreflightOptions {
        allow_protected_downgrade_or_removal: true,
        allow_cold_restart_downgrade: true,
        approval_token: Some("bad".to_owned()),
        ..ModHotReloadPlanDeltaPreflightOptions::default()
    };
    let bad_tok = preflight_mod_hot_reload_plan_delta_with_options(&base, &patch_strip, &bad_opts);
    assert!(!bad_tok.passed);
    assert!(
        bad_tok
            .diagnostics
            .iter()
            .any(|d| d.code == ModHotReloadPlanDeltaDiagnosticCode::InvalidApprovalToken)
    );

    // 4. Valid approval token with explicit flags authorizes merge and rollback restores exact base.
    let good_opts = ModHotReloadPlanDeltaPreflightOptions {
        allow_protected_downgrade_or_removal: true,
        allow_cold_restart_downgrade: true,
        approval_token: Some("SEC-APPROVAL-2026-042".to_owned()),
        ..ModHotReloadPlanDeltaPreflightOptions::default()
    };
    apply_mod_hot_reload_plan_delta_with_options(&mut working, &patch_strip, &good_opts)
        .expect("approved strip succeeds");
    assert_eq!(working, target_strip);

    let rollback = build_mod_hot_reload_plan_rollback_plan(&base, &patch_strip).expect("rb");
    apply_mod_hot_reload_plan_delta_rollback(&mut working, &rollback).expect("apply rb");
    assert_eq!(working, base);

    // 5. Outer envelope digest tampering.
    let mut tampered = patch_strip.clone();
    tampered.patch_digest_blake3[31] ^= 0x01;
    let env_report = preflight_mod_hot_reload_plan_delta(&base, &tampered);
    assert!(!env_report.passed);
    assert!(
        env_report
            .diagnostics
            .iter()
            .any(|d| d.code == ModHotReloadPlanDeltaDiagnosticCode::PatchDigestTampered)
    );
}

#[test]
fn concurrent_conflict_detection_covers_disjoint_and_conflicting_patches() {
    let stage_a = make_stage(
        "stage_alpha",
        ModHotReloadStagePhase::AssetInvalidate,
        0,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        false,
        vec![make_step(
            "step_alpha",
            "stage_alpha",
            "alpha-mod",
            ModHotReloadStepKind::InvalidateAssets,
            ModHotReloadExecutionStrategy::HotSwap,
            &[],
            false,
        )],
    );
    let stage_b = make_stage(
        "stage_beta",
        ModHotReloadStagePhase::ModRemount,
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        true,
        false,
        vec![make_step(
            "step_beta",
            "stage_beta",
            "beta-mod",
            ModHotReloadStepKind::RemountModLayer,
            ModHotReloadExecutionStrategy::HotSwap,
            &[],
            false,
        )],
    );

    let base = ModHotReloadPlanSnapshot::builder(
        "conflict-ws",
        "conflict-plan",
        1,
        ModHotReloadExecutionStrategy::HotSwap,
        checkpoint_policy("c1", true),
    )
    .with_stage(stage_a.clone())
    .with_stage(stage_b.clone())
    .build()
    .expect("base");

    // Disjoint patches: left updates stage_alpha, right updates stage_beta -> zero conflicts.
    let mut stage_a_v2 = stage_a.clone();
    stage_a_v2.order_index = 10;
    let left_disjoint = ModHotReloadPlanSnapshot::builder(
        "conflict-ws",
        "conflict-plan",
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        checkpoint_policy("c1", true),
    )
    .with_stage(stage_a_v2.clone())
    .with_stage(stage_b.clone())
    .build()
    .expect("left_disjoint");

    let mut stage_b_v2 = stage_b.clone();
    stage_b_v2.order_index = 20;
    let right_disjoint = ModHotReloadPlanSnapshot::builder(
        "conflict-ws",
        "conflict-plan",
        2,
        ModHotReloadExecutionStrategy::HotSwap,
        checkpoint_policy("c1", true),
    )
    .with_stage(stage_a.clone())
    .with_stage(stage_b_v2)
    .build()
    .expect("right_disjoint");

    let p_left = plan_mod_hot_reload_plan_delta(&base, &left_disjoint).expect("p_left");
    let p_right = plan_mod_hot_reload_plan_delta(&base, &right_disjoint).expect("p_right");
    let disjoint_report =
        detect_mod_hot_reload_plan_patch_conflicts(&p_left, &p_right).expect("disjoint");
    assert!(!disjoint_report.has_conflicts);
    assert!(disjoint_report.conflicts.is_empty());

    // Conflicting patches: strategy + checkpoint_policy + stage_alpha concurrent mutation.
    let mut stage_a_v3 = stage_a;
    stage_a_v3.order_index = 99;
    let left_conflict = ModHotReloadPlanSnapshot::builder(
        "conflict-ws",
        "conflict-plan",
        2,
        ModHotReloadExecutionStrategy::StageRestart,
        checkpoint_policy("c-left", true),
    )
    .with_stage(stage_a_v2)
    .with_stage(stage_b.clone())
    .build()
    .expect("left_conflict");

    let right_conflict = ModHotReloadPlanSnapshot::builder(
        "conflict-ws",
        "conflict-plan",
        2,
        ModHotReloadExecutionStrategy::ColdRestartRequired,
        checkpoint_policy("c-right", true),
    )
    .with_stage(stage_a_v3)
    .with_stage(stage_b)
    .build()
    .expect("right_conflict");

    let pl = plan_mod_hot_reload_plan_delta(&base, &left_conflict).expect("pl");
    let pr = plan_mod_hot_reload_plan_delta(&base, &right_conflict).expect("pr");
    let report = detect_mod_hot_reload_plan_patch_conflicts(&pl, &pr).expect("detect");
    assert!(report.has_conflicts);
    assert!(
        report
            .conflicts
            .iter()
            .any(|c| c.kind == ModHotReloadPlanConflictKind::StrategyConflict)
    );
    assert!(
        report
            .conflicts
            .iter()
            .any(|c| c.kind == ModHotReloadPlanConflictKind::CheckpointPolicyConflict)
    );
    assert!(report.conflicts.iter().any(|c| {
        c.kind == ModHotReloadPlanConflictKind::StageConcurrentMutation
            && c.subject == "stage_alpha"
    }));
}
