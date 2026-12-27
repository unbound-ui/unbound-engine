use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::{
    ModDependency, ModDependencyLockSnapshot, ModId, ModLoadOrder, ModLockPatchDiagnosticCode,
    ModLockfileModInput, ModSemVer, plan_mod_dependency_lock_patch,
};
use unbound_engine::core::{PieParticipant, hash_to_hex};
use unbound_engine::persist::{
    ModDependencyLockEntry, ModDependencyLockPatchFaultInjection, ModDependencyLockPatchSnapshot,
    ModDependencyLockPatchStore, ModDependencyPatchOpKind, ModDependencyPatchOperation,
    ModDependencyRiskLevel, ModDependencyUpgradeAudit, ModDependencyUpgradeVerdict,
};
use unbound_engine::{
    MOD_DEPENDENCY_LOCK_BRIDGE_PARTICIPANT_NAME, ModDependencyLockDiagnosticCode,
    ModDependencyLockEventKind, ModDependencyLockHotSwapFault, ModDependencyLockRuntimeBridge,
    ModDependencyLockRuntimeBridgeError, ModDependencyLockRuntimePolicy,
    ModDependencyLockRuntimeSnapshot, ModDependencyLockStoreLoadMode, ModDependencyLockTxKind,
    ModDependencyLockTxStatus, ModDependencyLockUpgradeGatePolicy,
};

static NEXT_TEMP_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(label: &str) -> PathBuf {
    let id = NEXT_TEMP_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_engine_mod_dep_lock_bridge_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn hex_of(byte: u8) -> String {
    hash_to_hex(&[byte; 32])
}

fn build_lock_snapshot_ordered(
    mods: &[(&str, &str, u8, usize)],
    deps: &[(&str, &str, &str)],
    conflicts: &[(&str, &str)],
) -> ModDependencyLockSnapshot {
    let mut builder = ModDependencyLockSnapshot::builder();
    for (id, ver, digest_byte, load_order) in mods {
        builder = builder.add_mod(
            ModLockfileModInput::new(
                ModId::parse(*id).expect("valid mod id"),
                ModSemVer::parse(ver).expect("valid semver"),
                *load_order,
            )
            .with_manifest_blake3([*digest_byte; 32]),
        );
    }
    for (owner, dep_id, req) in deps {
        builder = builder.add_dependency(
            ModId::parse(*owner).expect("owner id"),
            ModId::parse(*dep_id).expect("dep id"),
            ModDependency {
                version_req: (*req).to_owned(),
                optional: false,
                order: ModLoadOrder::LoadAfter,
            },
        );
    }
    for (owner, target) in conflicts {
        builder = builder.add_conflict(
            ModId::parse(*owner).expect("owner id"),
            ModId::parse(*target).expect("target id"),
        );
    }
    builder.build().expect("valid lock snapshot")
}

fn build_lock_snapshot(
    mods: &[(&str, &str, u8)],
    deps: &[(&str, &str, &str)],
    conflicts: &[(&str, &str)],
) -> ModDependencyLockSnapshot {
    let ordered: Vec<(&str, &str, u8, usize)> = mods
        .iter()
        .enumerate()
        .map(|(idx, (id, ver, digest_byte))| (*id, *ver, *digest_byte, idx))
        .collect();
    build_lock_snapshot_ordered(&ordered, deps, conflicts)
}

fn build_store_snapshot(
    seq: u64,
    patch_id: &str,
    baseline_mods: &[(&str, &str, u8, bool)],
    ops: Vec<ModDependencyPatchOperation>,
    verdict: ModDependencyUpgradeVerdict,
) -> ModDependencyLockPatchSnapshot {
    let mut baseline = Vec::with_capacity(baseline_mods.len());
    for (id, ver, digest_byte, pinned) in baseline_mods {
        baseline.push(ModDependencyLockEntry {
            mod_id: (*id).to_owned(),
            version: (*ver).to_owned(),
            artifact_blake3_hex: hex_of(*digest_byte),
            pinned: *pinned,
            required_by: BTreeSet::new(),
        });
    }
    let audit = ModDependencyUpgradeAudit::from_operations(
        "integration-auditor",
        seq,
        verdict,
        &ops,
        vec![],
    )
    .expect("valid upgrade audit");
    ModDependencyLockPatchSnapshot::new(seq, patch_id, "1.0.0", hex_of(0x90), baseline, ops, audit)
        .expect("valid store patch snapshot")
}

#[test]
fn store_load_safe_recovery_persist_and_rollback_e2e() {
    let root = unique_temp_dir("store_e2e");
    let store = ModDependencyLockPatchStore::new(&root);

    let snap1 = build_store_snapshot(
        1,
        "patch-init-001",
        &[("core_lib", "1.0.0", 0x11, true)],
        vec![ModDependencyPatchOperation {
            mod_id: String::from("combat_mod"),
            op_kind: ModDependencyPatchOpKind::Add,
            from_version: None,
            to_version: Some(String::from("1.0.0")),
            from_artifact_blake3_hex: None,
            to_artifact_blake3_hex: Some(hex_of(0x21)),
            risk_level: ModDependencyRiskLevel::Compatible,
            rationale: String::from("install combat mod"),
        }],
        ModDependencyUpgradeVerdict::Approve,
    );
    store.save_snapshot(&snap1).expect("save snap1");

    let snap2 = build_store_snapshot(
        2,
        "patch-upgrade-002",
        &[
            ("core_lib", "1.0.0", 0x11, true),
            ("combat_mod", "1.0.0", 0x21, false),
        ],
        vec![ModDependencyPatchOperation {
            mod_id: String::from("combat_mod"),
            op_kind: ModDependencyPatchOpKind::Upgrade,
            from_version: Some(String::from("1.0.0")),
            to_version: Some(String::from("1.3.0")),
            from_artifact_blake3_hex: Some(hex_of(0x21)),
            to_artifact_blake3_hex: Some(hex_of(0x23)),
            risk_level: ModDependencyRiskLevel::MinorUpgrade,
            rationale: String::from("upgrade combat mod"),
        }],
        ModDependencyUpgradeVerdict::ApproveWithWarnings,
    );
    store.save_snapshot(&snap2).expect("save snap2");

    // Corrupt active file on disk to verify SafeRecover vs Strict mode
    let active_path = store.active_snapshot_path();
    std::fs::write(&active_path, "CORRUPTED_RON_PAYLOAD{{{").expect("corrupt active");

    let strict_err = ModDependencyLockRuntimeBridge::from_store(
        &store,
        ModDependencyLockRuntimePolicy::default()
            .with_store_load_mode(ModDependencyLockStoreLoadMode::Strict),
    )
    .expect_err("strict load must fail on corrupted active file");
    assert!(matches!(
        strict_err,
        ModDependencyLockRuntimeBridgeError::Store(_)
    ));

    let (mut bridge, load_outcome) = ModDependencyLockRuntimeBridge::from_store(
        &store,
        ModDependencyLockRuntimePolicy::default()
            .with_store_load_mode(ModDependencyLockStoreLoadMode::SafeRecover),
    )
    .expect("safe recover must restore active snapshot from backup/history");
    assert_eq!(load_outcome.status, ModDependencyLockTxStatus::Committed);
    assert!(load_outcome.recovery_report.is_some());
    assert_eq!(bridge.stats().store_loads, 1);
    assert_eq!(bridge.stats().store_recoveries, 1);
    assert!(bridge.is_mod_active("core_lib"));
    assert!(bridge.is_mod_active("combat_mod"));
    assert_eq!(
        bridge.active_store_snapshot().map(|s| s.snapshot_seq),
        Some(2)
    );

    // Fault injection during persist must roll back without mutating active runtime state
    let snap3 = build_store_snapshot(
        3,
        "patch-add-audio-003",
        &[
            ("core_lib", "1.0.0", 0x11, true),
            ("combat_mod", "1.3.0", 0x23, false),
        ],
        vec![ModDependencyPatchOperation {
            mod_id: String::from("audio_fx"),
            op_kind: ModDependencyPatchOpKind::Add,
            from_version: None,
            to_version: Some(String::from("1.0.0")),
            from_artifact_blake3_hex: None,
            to_artifact_blake3_hex: Some(hex_of(0x31)),
            risk_level: ModDependencyRiskLevel::Compatible,
            rationale: String::from("add audio fx"),
        }],
        ModDependencyUpgradeVerdict::Approve,
    );
    let active_digest_before_fault = bridge.active_lock_snapshot().snapshot_digest_hex();
    let fault_err = bridge
        .persist_and_apply_store_patch(
            &store,
            snap3.clone(),
            ModDependencyLockHotSwapFault::FailDuringStorePersist(
                ModDependencyLockPatchFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("injected store fault must fail");
    assert!(matches!(
        fault_err,
        ModDependencyLockRuntimeBridgeError::Store(_)
    ));
    assert_eq!(
        bridge.active_lock_snapshot().snapshot_digest_hex(),
        active_digest_before_fault
    );
    assert!(!bridge.is_mod_active("audio_fx"));
    assert_eq!(bridge.stats().fault_rollbacks, 1);

    // Clean persist + apply succeeds
    let ok3 = bridge
        .persist_and_apply_store_patch(&store, snap3, ModDependencyLockHotSwapFault::None)
        .expect("clean persist and apply");
    assert_eq!(ok3.status, ModDependencyLockTxStatus::Committed);
    assert!(bridge.is_mod_active("audio_fx"));
    assert_eq!(
        bridge.active_store_snapshot().map(|s| s.patch_id.as_str()),
        Some("patch-add-audio-003")
    );

    // Rollback store + runtime by patch_id back to patch-init-001
    let rb = bridge
        .rollback_to_store_patch_id(
            &store,
            "patch-init-001",
            ModDependencyLockHotSwapFault::None,
        )
        .expect("rollback to patch-init-001");
    assert_eq!(rb.kind, ModDependencyLockTxKind::RollbackToStorePatchId);
    assert_eq!(rb.status, ModDependencyLockTxStatus::Committed);
    assert!(!bridge.is_mod_active("audio_fx"));
    assert_eq!(
        bridge
            .active_store_entries()
            .get("combat_mod")
            .map(|e| e.version.as_str()),
        Some("1.0.0")
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hot_swap_intercepts_conflicts_cycles_version_violations_and_tampered_patches() {
    let base = build_lock_snapshot(&[("core_lib", "1.0.0", 0x11)], &[], &[]);
    let mut bridge = ModDependencyLockRuntimeBridge::new(
        base.clone(),
        ModDependencyLockRuntimePolicy::default(),
    )
    .expect("bootstrap");

    // 1. Mutual conflict
    let conflict_target = build_lock_snapshot(
        &[
            ("core_lib", "1.0.0", 0x11),
            ("mod_a", "1.0.0", 0x21),
            ("mod_b", "1.0.0", 0x22),
        ],
        &[],
        &[("mod_a", "mod_b")],
    );
    let err = bridge
        .apply_target_snapshot(&conflict_target, 1)
        .expect_err("mutual conflict must be intercepted");
    assert!(matches!(
        err,
        ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected {
            code: ModLockPatchDiagnosticCode::MutualConflict,
            ..
        }
    ));
    assert_eq!(bridge.active_lock_snapshot(), &base);

    // 2. Dependency cycle
    let cycle_target = build_lock_snapshot(
        &[
            ("core_lib", "1.0.0", 0x11),
            ("mod_a", "1.0.0", 0x21),
            ("mod_b", "1.0.0", 0x22),
        ],
        &[("mod_a", "mod_b", ">=1.0.0"), ("mod_b", "mod_a", ">=1.0.0")],
        &[],
    );
    let err = bridge
        .apply_target_snapshot(&cycle_target, 2)
        .expect_err("dependency cycle must be intercepted");
    assert!(matches!(
        err,
        ModDependencyLockRuntimeBridgeError::HotSwapPreflightRejected {
            code: ModLockPatchDiagnosticCode::DependencyCycle,
            ..
        }
    ));
    assert_eq!(bridge.active_lock_snapshot(), &base);

    // 3. Tampered patch digest
    let valid_target = build_lock_snapshot(
        &[("core_lib", "1.1.0", 0x12), ("mod_a", "1.0.0", 0x21)],
        &[("mod_a", "core_lib", ">=1.0.0")],
        &[],
    );
    let mut tampered_patch =
        plan_mod_dependency_lock_patch(&base, &valid_target, 3).expect("plan patch");
    tampered_patch.logical_patch_version = 999;
    let err = bridge
        .apply_lock_patch(&tampered_patch)
        .expect_err("tampered patch must be rejected");
    assert!(matches!(
        err,
        ModDependencyLockRuntimeBridgeError::TamperedSnapshot { .. }
    ));
    assert_eq!(bridge.active_lock_snapshot(), &base);

    // 4. Blocked risk operation in store patch
    let blocked_store_snap = build_store_snapshot(
        1,
        "patch-blocked-001",
        &[("core_lib", "1.0.0", 0x11, true)],
        vec![ModDependencyPatchOperation {
            mod_id: String::from("unsafe_mod"),
            op_kind: ModDependencyPatchOpKind::Add,
            from_version: None,
            to_version: Some(String::from("1.0.0")),
            from_artifact_blake3_hex: None,
            to_artifact_blake3_hex: Some(hex_of(0x77)),
            risk_level: ModDependencyRiskLevel::Blocked,
            rationale: String::from("incompatible ABI"),
        }],
        ModDependencyUpgradeVerdict::Reject,
    );
    let err = bridge
        .apply_store_patch_snapshot(blocked_store_snap, ModDependencyLockHotSwapFault::None)
        .expect_err("rejected audit verdict must be intercepted");
    assert!(matches!(
        err,
        ModDependencyLockRuntimeBridgeError::AuditVerdictRejected { .. }
    ));

    // Verify diagnostics captured all rejection codes
    let diag_codes: BTreeSet<ModDependencyLockDiagnosticCode> =
        bridge.diagnostics().iter().map(|d| d.code).collect();
    assert!(diag_codes.contains(&ModDependencyLockDiagnosticCode::DependencyConflict));
    assert!(diag_codes.contains(&ModDependencyLockDiagnosticCode::DependencyCycle));
    assert!(diag_codes.contains(&ModDependencyLockDiagnosticCode::TamperDetected));
    assert!(diag_codes.contains(&ModDependencyLockDiagnosticCode::AuditVerdictRejected));

    // 5. Valid target succeeds cleanly after all rejections
    let ok = bridge
        .apply_target_snapshot(&valid_target, 4)
        .expect("valid target should commit");
    assert_eq!(ok.status, ModDependencyLockTxStatus::Committed);
    assert_eq!(bridge.active_lock_snapshot(), &valid_target);
}

#[test]
fn pie_isolation_blocks_store_writes_and_restores_across_multiple_rounds() {
    let root = unique_temp_dir("pie_isolation");
    let store = ModDependencyLockPatchStore::new(&root);

    let base = build_lock_snapshot(&[("core_lib", "1.0.0", 0x11)], &[], &[]);
    let mut bridge = ModDependencyLockRuntimeBridge::new(
        base.clone(),
        ModDependencyLockRuntimePolicy::default()
            .with_upgrade_gate_policy(ModDependencyLockUpgradeGatePolicy::AllowWarnings),
    )
    .expect("bootstrap");

    assert_eq!(
        bridge.participant_name(),
        MOD_DEPENDENCY_LOCK_BRIDGE_PARTICIPANT_NAME
    );

    let baseline_hash = bridge.state_hash();
    let baseline_snapshot = bridge.capture_snapshot();

    // Round 1: explicit enter_pie_session -> mutate -> store write blocked -> exit_pie_session
    bridge.enter_pie_session().expect("enter PIE");
    assert!(bridge.is_pie_session_active());
    assert!(matches!(
        bridge.enter_pie_session(),
        Err(ModDependencyLockRuntimeBridgeError::PieSessionAlreadyActive)
    ));

    let pie_target = build_lock_snapshot(
        &[("core_lib", "1.2.0", 0x12), ("pie_temp_mod", "0.9.0", 0x44)],
        &[],
        &[],
    );
    bridge
        .apply_target_snapshot(&pie_target, 1)
        .expect("in-memory PIE hot-swap allowed");
    assert!(bridge.is_mod_active("pie_temp_mod"));

    let store_snap = build_store_snapshot(
        1,
        "patch-blocked-in-pie",
        &[("core_lib", "1.0.0", 0x11, true)],
        vec![ModDependencyPatchOperation {
            mod_id: String::from("pie_leaked_mod"),
            op_kind: ModDependencyPatchOpKind::Add,
            from_version: None,
            to_version: Some(String::from("1.0.0")),
            from_artifact_blake3_hex: None,
            to_artifact_blake3_hex: Some(hex_of(0x55)),
            risk_level: ModDependencyRiskLevel::Compatible,
            rationale: String::from("should not persist during PIE"),
        }],
        ModDependencyUpgradeVerdict::Approve,
    );
    let blocked = bridge
        .persist_and_apply_store_patch(&store, store_snap, ModDependencyLockHotSwapFault::None)
        .expect_err("store writes must be blocked during PIE");
    assert!(matches!(
        blocked,
        ModDependencyLockRuntimeBridgeError::StoreWriteBlockedInPie { .. }
    ));
    assert!(store.load_active().expect("load active").is_none());

    bridge.exit_pie_session().expect("exit PIE");
    assert!(!bridge.is_pie_session_active());
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert_eq!(bridge.capture_snapshot(), baseline_snapshot);

    // Round 2: PieParticipant trait lifecycle (capture -> mutate -> reset -> mutate -> restore)
    bridge.capture_pie_snapshot();
    bridge
        .apply_target_snapshot(&pie_target, 2)
        .expect("mutate in PIE round 2");
    assert!(bridge.is_mod_active("pie_temp_mod"));

    bridge.reset_pie_state();
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert!(!bridge.is_mod_active("pie_temp_mod"));

    bridge
        .apply_target_snapshot(&pie_target, 3)
        .expect("mutate again after reset");
    bridge.restore_pie_snapshot();
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert_eq!(bridge.capture_snapshot(), baseline_snapshot);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn deterministic_snapshot_export_is_insertion_order_invariant() {
    let base_a = build_lock_snapshot_ordered(
        &[
            ("alpha_mod", "1.0.0", 0x11, 0),
            ("beta_mod", "2.0.0", 0x22, 1),
        ],
        &[("beta_mod", "alpha_mod", ">=1.0.0")],
        &[],
    );
    let base_b = build_lock_snapshot_ordered(
        &[
            ("beta_mod", "2.0.0", 0x22, 1),
            ("alpha_mod", "1.0.0", 0x11, 0),
        ],
        &[("beta_mod", "alpha_mod", ">=1.0.0")],
        &[],
    );

    let target_a = build_lock_snapshot_ordered(
        &[
            ("alpha_mod", "1.1.0", 0x13, 0),
            ("beta_mod", "2.0.0", 0x22, 1),
            ("gamma_mod", "1.0.0", 0x33, 2),
        ],
        &[
            ("beta_mod", "alpha_mod", ">=1.0.0"),
            ("gamma_mod", "alpha_mod", ">=1.1.0"),
        ],
        &[],
    );
    let target_b = build_lock_snapshot_ordered(
        &[
            ("gamma_mod", "1.0.0", 0x33, 2),
            ("alpha_mod", "1.1.0", 0x13, 0),
            ("beta_mod", "2.0.0", 0x22, 1),
        ],
        &[
            ("gamma_mod", "alpha_mod", ">=1.1.0"),
            ("beta_mod", "alpha_mod", ">=1.0.0"),
        ],
        &[],
    );

    let mut bridge_a =
        ModDependencyLockRuntimeBridge::new(base_a, ModDependencyLockRuntimePolicy::default())
            .expect("bridge a");
    let mut bridge_b =
        ModDependencyLockRuntimeBridge::new(base_b, ModDependencyLockRuntimePolicy::default())
            .expect("bridge b");

    bridge_a
        .apply_target_snapshot(&target_a, 1)
        .expect("hot-swap a");
    bridge_b
        .apply_target_snapshot(&target_b, 1)
        .expect("hot-swap b");

    let snap_a = bridge_a.capture_snapshot();
    let snap_b = bridge_b.capture_snapshot();
    assert_eq!(snap_a.state_digest_blake3, snap_b.state_digest_blake3);
    assert_eq!(snap_a.snapshot_digest_blake3, snap_b.snapshot_digest_blake3);
    assert_eq!(snap_a.to_canonical_ron(), snap_b.to_canonical_ron());
    assert_eq!(
        snap_a.to_deterministic_json(true),
        snap_b.to_deterministic_json(true)
    );
    assert_eq!(
        snap_a.to_deterministic_json(false),
        snap_b.to_deterministic_json(false)
    );

    // Roundtrip both formats and verify event trail
    let rt_ron =
        ModDependencyLockRuntimeSnapshot::from_ron_str(&snap_a.to_canonical_ron()).expect("ron");
    let rt_json =
        ModDependencyLockRuntimeSnapshot::from_json_str(&snap_a.to_deterministic_json(false))
            .expect("json");
    assert_eq!(rt_ron, snap_a);
    assert_eq!(rt_json, snap_a);
    assert!(
        snap_a
            .events
            .iter()
            .any(|e| e.kind == ModDependencyLockEventKind::HotSwapCommitted)
    );
}
