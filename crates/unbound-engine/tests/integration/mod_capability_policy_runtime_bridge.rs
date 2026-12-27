use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::{
    ModCapabilityPolicyEntry, ModCapabilityPolicyManifest, ModHostApiCapability, ModId,
    ModPolicyPatchDiagnosticCode, ModScriptBudgetPolicy, plan_mod_capability_policy_patch,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::{
    ModCapabilityApprovalStatus, ModCapabilityBlockingFinding, ModCapabilityHostApi,
    ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyPatchFaultInjection,
    ModCapabilityPolicyPatchOp, ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStore,
    ModCapabilityPreflightAudit, ModCapabilityRiskLevel, ModCapabilityScriptBudget,
};
use unbound_engine::{
    MOD_CAPABILITY_POLICY_BRIDGE_PARTICIPANT_NAME, ModCapabilityPolicyApprovalGatePolicy,
    ModCapabilityPolicyDiagnosticCode, ModCapabilityPolicyEventKind,
    ModCapabilityPolicyHotSwapFault, ModCapabilityPolicyRuntimeBridge,
    ModCapabilityPolicyRuntimeBridgeError, ModCapabilityPolicyRuntimePolicy,
    ModCapabilityPolicyRuntimeSnapshot, ModCapabilityPolicyStoreLoadMode,
    ModCapabilityPolicyTxKind, ModCapabilityPolicyTxStatus,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(tag: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!(
            "unbound_engine_mod_cap_policy_bridge_{tag}_{pid}_{id}"
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_entry(
    mod_id: &str,
    read_scopes: &[&str],
    write_scopes: &[&str],
    domains: &[&str],
    caps: &[ModHostApiCapability],
) -> ModCapabilityPolicyEntry {
    let mut entry = ModCapabilityPolicyEntry::new(
        ModId::parse(mod_id).expect("valid mod id"),
        ModScriptBudgetPolicy::default(),
    );
    for s in read_scopes {
        entry.fs_read_scopes.insert((*s).to_owned());
    }
    for s in write_scopes {
        entry.fs_write_scopes.insert((*s).to_owned());
    }
    for d in domains {
        entry.network_domain_allowlist.insert((*d).to_owned());
    }
    for c in caps {
        entry.host_capabilities.insert(*c);
    }
    entry
}

fn make_manifest(entries: Vec<ModCapabilityPolicyEntry>) -> ModCapabilityPolicyManifest {
    ModCapabilityPolicyManifest::builder()
        .add_entries(entries)
        .build()
        .expect("valid manifest")
}

fn make_baseline_entry(
    mod_id: &str,
    read_scopes: &[&str],
    caps: &[ModCapabilityHostApi],
) -> ModCapabilityPolicyBaselineEntry {
    let mut entry =
        ModCapabilityPolicyBaselineEntry::new(mod_id, ModCapabilityScriptBudget::default());
    for s in read_scopes {
        entry.fs_read_scopes.insert((*s).to_owned());
    }
    for c in caps {
        entry.host_capabilities.insert(*c);
    }
    entry
}

fn build_add_store_snapshot(
    seq: u64,
    patch_id: &str,
    baseline: BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
    added: ModCapabilityPolicyBaselineEntry,
    risk: ModCapabilityRiskLevel,
    approval: ModCapabilityApprovalStatus,
    blocking_findings: Vec<ModCapabilityBlockingFinding>,
) -> ModCapabilityPolicyPatchSnapshot {
    let mut base_builder = ModCapabilityPolicyManifest::builder();
    for b in baseline.values() {
        let mut e = ModCapabilityPolicyEntry::new(
            ModId::parse(&b.mod_id).expect("valid mod id"),
            ModScriptBudgetPolicy {
                max_ops_per_tick: b.script_budget.max_ops_per_tick,
                max_heap_bytes: b.script_budget.max_heap_bytes,
                max_frame_budget_us: b.script_budget.max_frame_budget_us,
                max_call_depth: b.script_budget.max_call_depth,
            },
        );
        e.fs_read_scopes = b.fs_read_scopes.clone();
        e.fs_write_scopes = b.fs_write_scopes.clone();
        e.network_domain_allowlist = b.network_domain_allowlist.clone();
        for c in &b.host_capabilities {
            e.host_capabilities.insert(map_host_api(*c));
        }
        base_builder = base_builder.add_entry(e);
    }
    let base_manifest = base_builder.build().expect("valid base manifest");

    let mut target_map = baseline.clone();
    target_map.insert(added.mod_id.clone(), added.clone());
    let mut target_builder = ModCapabilityPolicyManifest::builder();
    for t in target_map.values() {
        let mut e = ModCapabilityPolicyEntry::new(
            ModId::parse(&t.mod_id).expect("valid mod id"),
            ModScriptBudgetPolicy {
                max_ops_per_tick: t.script_budget.max_ops_per_tick,
                max_heap_bytes: t.script_budget.max_heap_bytes,
                max_frame_budget_us: t.script_budget.max_frame_budget_us,
                max_call_depth: t.script_budget.max_call_depth,
            },
        );
        e.fs_read_scopes = t.fs_read_scopes.clone();
        e.fs_write_scopes = t.fs_write_scopes.clone();
        e.network_domain_allowlist = t.network_domain_allowlist.clone();
        for c in &t.host_capabilities {
            e.host_capabilities.insert(map_host_api(*c));
        }
        target_builder = target_builder.add_entry(e);
    }
    let target_manifest = target_builder.build().expect("valid target manifest");

    let dangerous: BTreeSet<ModCapabilityHostApi> = added
        .host_capabilities
        .iter()
        .copied()
        .filter(|c| c.is_dangerous())
        .collect();
    let mut approved_grants = BTreeMap::new();
    if !dangerous.is_empty() && approval == ModCapabilityApprovalStatus::ApprovedWithDangerousGrant
    {
        approved_grants.insert(added.mod_id.clone(), dangerous.clone());
    }

    let audit = ModCapabilityPreflightAudit {
        auditor_id: String::from("integration-auditor"),
        audit_epoch: seq,
        overall_risk: risk,
        approval_status: approval,
        approved_dangerous_grants: approved_grants,
        blocking_findings: blocking_findings.clone(),
        warnings: Vec::new(),
        mods_added: 1,
        mods_removed: 0,
        mods_modified: 0,
        dangerous_grant_count: dangerous.len() as u32,
        blocking_count: blocking_findings.len() as u32,
    };

    ModCapabilityPolicyPatchSnapshot::new(
        seq,
        seq,
        patch_id,
        base_manifest.manifest_digest_hex(),
        target_manifest.manifest_digest_hex(),
        baseline,
        vec![ModCapabilityPolicyPatchOp::add(
            added,
            "integration test add",
        )],
        audit,
    )
    .expect("valid snapshot")
}

fn map_host_api(api: ModCapabilityHostApi) -> ModHostApiCapability {
    match api {
        ModCapabilityHostApi::ReadVfsAssets => ModHostApiCapability::ReadVfsAssets,
        ModCapabilityHostApi::ReadConfigOverlay => ModHostApiCapability::ReadConfigOverlay,
        ModCapabilityHostApi::EmitGameplayEvents => ModHostApiCapability::EmitGameplayEvents,
        ModCapabilityHostApi::QueryDeterministicTime => {
            ModHostApiCapability::QueryDeterministicTime
        }
        ModCapabilityHostApi::QueryWorldSnapshot => ModHostApiCapability::QueryWorldSnapshot,
        ModCapabilityHostApi::PersistModSaveData => ModHostApiCapability::PersistModSaveData,
        ModCapabilityHostApi::DispatchAudioCue => ModHostApiCapability::DispatchAudioCue,
        ModCapabilityHostApi::RegisterUiWidget => ModHostApiCapability::RegisterUiWidget,
        ModCapabilityHostApi::WriteVfsWorkspace => ModHostApiCapability::WriteVfsWorkspace,
        ModCapabilityHostApi::OutboundNetworkHttp => ModHostApiCapability::OutboundNetworkHttp,
        ModCapabilityHostApi::LoadWasmModule => ModHostApiCapability::LoadWasmModule,
        ModCapabilityHostApi::LoadNativePlugin => ModHostApiCapability::LoadNativePlugin,
        ModCapabilityHostApi::CrossModIpc => ModHostApiCapability::CrossModIpc,
        ModCapabilityHostApi::InspectEngineTelemetry => {
            ModHostApiCapability::InspectEngineTelemetry
        }
    }
}

#[test]
fn store_strict_vs_safe_recover_corrupted_active_snapshot() {
    let dir = TempStoreDir::new("recover");
    let store = ModCapabilityPolicyPatchStore::new(dir.path());

    let e1 = make_baseline_entry(
        "mod.core",
        &["assets/core"],
        &[ModCapabilityHostApi::ReadVfsAssets],
    );
    let snap1 = build_add_store_snapshot(
        1,
        "patch-core-v1",
        BTreeMap::new(),
        e1.clone(),
        ModCapabilityRiskLevel::Low,
        ModCapabilityApprovalStatus::Approved,
        vec![],
    );
    store.save_snapshot(&snap1).expect("save snap1");

    let mut base2 = BTreeMap::new();
    base2.insert(e1.mod_id.clone(), e1);
    let e2 = make_baseline_entry(
        "mod.audio",
        &["assets/audio"],
        &[ModCapabilityHostApi::DispatchAudioCue],
    );
    let snap2 = build_add_store_snapshot(
        2,
        "patch-audio-v2",
        base2,
        e2,
        ModCapabilityRiskLevel::Low,
        ModCapabilityApprovalStatus::Approved,
        vec![],
    );
    store.save_snapshot(&snap2).expect("save snap2");

    // 破坏活跃快照文件以测试 Strict 与 SafeRecover 行为差异。
    fs::write(store.active_snapshot_path(), "<<<CORRUPTED_RON_PAYLOAD>>>")
        .expect("corrupt active file");

    let strict_err = ModCapabilityPolicyRuntimeBridge::from_store(
        &store,
        ModCapabilityPolicyRuntimePolicy::default()
            .with_store_load_mode(ModCapabilityPolicyStoreLoadMode::Strict),
    )
    .expect_err("strict mode must fail on corrupted active snapshot");
    assert!(matches!(
        strict_err,
        ModCapabilityPolicyRuntimeBridgeError::Store(_)
    ));

    let (bridge, outcome) = ModCapabilityPolicyRuntimeBridge::from_store(
        &store,
        ModCapabilityPolicyRuntimePolicy::default()
            .with_store_load_mode(ModCapabilityPolicyStoreLoadMode::SafeRecover),
    )
    .expect("safe recover must quarantine corruption and restore valid snapshot");

    assert_eq!(outcome.status, ModCapabilityPolicyTxStatus::Committed);
    assert!(outcome.recovery_report.is_some());
    assert!(bridge.is_mod_active("mod.core"));
    assert_eq!(bridge.stats().store_recoveries, 1);
    assert_eq!(bridge.stats().store_loads, 1);
    assert!(
        bridge
            .events()
            .iter()
            .any(|e| e.kind == ModCapabilityPolicyEventKind::StoreRecoveredOnLoad)
    );
}

#[test]
fn persist_and_apply_fault_injection_and_store_sequence_or_patch_id_rollback() {
    let dir = TempStoreDir::new("rollback");
    let store = ModCapabilityPolicyPatchStore::new(dir.path());

    let mut bridge = ModCapabilityPolicyRuntimeBridge::empty(
        ModCapabilityPolicyRuntimePolicy::default().with_approved_dangerous_capability(
            "mod.net",
            ModHostApiCapability::OutboundNetworkHttp,
        ),
    )
    .expect("empty bridge");

    let e1 = make_baseline_entry(
        "mod.ui",
        &["assets/ui"],
        &[ModCapabilityHostApi::RegisterUiWidget],
    );
    let snap1 = build_add_store_snapshot(
        1,
        "patch-ui-001",
        BTreeMap::new(),
        e1.clone(),
        ModCapabilityRiskLevel::Low,
        ModCapabilityApprovalStatus::Approved,
        vec![],
    );
    let out1 = bridge
        .persist_and_apply_store_snapshot(&store, snap1, ModCapabilityPolicyHotSwapFault::None)
        .expect("persist snap1");
    assert_eq!(out1.status, ModCapabilityPolicyTxStatus::Committed);
    assert_eq!(out1.store_snapshot_seq, Some(1));
    assert!(bridge.is_mod_active("mod.ui"));

    let mut base2 = BTreeMap::new();
    base2.insert(e1.mod_id.clone(), e1.clone());
    let e2 = make_baseline_entry(
        "mod.net",
        &["assets/net"],
        &[
            ModCapabilityHostApi::ReadVfsAssets,
            ModCapabilityHostApi::OutboundNetworkHttp,
        ],
    );
    let snap2 = build_add_store_snapshot(
        2,
        "patch-net-002",
        base2.clone(),
        e2.clone(),
        ModCapabilityRiskLevel::Elevated,
        ModCapabilityApprovalStatus::ApprovedWithDangerousGrant,
        vec![],
    );

    // 注入存储落盘前故障，验证运行时状态零污染。
    let pre_fault_manifest = bridge.active_manifest().clone();
    let fault_err = bridge
        .persist_and_apply_store_snapshot(
            &store,
            snap2.clone(),
            ModCapabilityPolicyHotSwapFault::FailDuringStorePersist(
                ModCapabilityPolicyPatchFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("store persist fault must roll back");
    assert!(matches!(
        fault_err,
        ModCapabilityPolicyRuntimeBridgeError::Store(_)
    ));
    assert_eq!(bridge.active_manifest(), &pre_fault_manifest);
    assert!(!bridge.is_mod_active("mod.net"));
    assert_eq!(bridge.stats().fault_rollbacks, 1);

    // 正常持久化并应用 snap2。
    let out2 = bridge
        .persist_and_apply_store_snapshot(&store, snap2, ModCapabilityPolicyHotSwapFault::None)
        .expect("persist snap2");
    assert_eq!(out2.status, ModCapabilityPolicyTxStatus::Committed);
    assert_eq!(out2.dangerous_grant_count, 1);
    assert!(bridge.has_host_capability("mod.net", ModHostApiCapability::OutboundNetworkHttp));

    // 按存储序号回滚至 seq=1。
    let rb_seq = bridge
        .rollback_to_store_sequence(&store, 1, ModCapabilityPolicyHotSwapFault::None)
        .expect("rollback to seq 1");
    assert_eq!(
        rb_seq.kind,
        ModCapabilityPolicyTxKind::RollbackToStoreSequence
    );
    assert_eq!(rb_seq.status, ModCapabilityPolicyTxStatus::Committed);
    assert!(bridge.is_mod_active("mod.ui"));
    assert!(!bridge.is_mod_active("mod.net"));
    assert_eq!(bridge.active_dangerous_grant_count(), 0);

    // 再按 patch_id 回滚回 patch-net-002。
    let rb_id = bridge
        .rollback_to_store_patch_id(
            &store,
            "patch-net-002",
            ModCapabilityPolicyHotSwapFault::None,
        )
        .expect("rollback to patch_id");
    assert_eq!(
        rb_id.kind,
        ModCapabilityPolicyTxKind::RollbackToStorePatchId
    );
    assert_eq!(rb_id.status, ModCapabilityPolicyTxStatus::Committed);
    assert!(bridge.is_mod_active("mod.net"));
    assert_eq!(bridge.active_dangerous_grant_count(), 1);
}

#[test]
fn pie_session_blocks_store_writes_and_restores_bit_exact_hash_via_trait() {
    let dir = TempStoreDir::new("pie");
    let store = ModCapabilityPolicyPatchStore::new(dir.path());

    let base = make_manifest(vec![make_entry(
        "mod.world",
        &["assets/world"],
        &[],
        &[],
        &[ModHostApiCapability::QueryWorldSnapshot],
    )]);
    let mut bridge = ModCapabilityPolicyRuntimeBridge::new(
        base.clone(),
        ModCapabilityPolicyRuntimePolicy::default(),
    )
    .expect("bootstrap");

    assert_eq!(
        bridge.participant_name(),
        MOD_CAPABILITY_POLICY_BRIDGE_PARTICIPANT_NAME
    );
    let baseline_hash = bridge.state_hash();

    bridge.enter_pie_session().expect("enter pie");
    assert!(bridge.is_pie_session_active());

    // PIE 期间尝试持久化写入应被默认策略拦截。
    let snap = build_add_store_snapshot(
        1,
        "patch-pie-blocked",
        BTreeMap::new(),
        make_baseline_entry(
            "mod.pie",
            &["assets/pie"],
            &[ModCapabilityHostApi::ReadVfsAssets],
        ),
        ModCapabilityRiskLevel::Low,
        ModCapabilityApprovalStatus::Approved,
        vec![],
    );
    let blocked = bridge
        .persist_and_apply_store_snapshot(&store, snap, ModCapabilityPolicyHotSwapFault::None)
        .expect_err("store write must be blocked during PIE");
    assert!(matches!(
        blocked,
        ModCapabilityPolicyRuntimeBridgeError::StoreWriteBlockedInPie { .. }
    ));
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.code == ModCapabilityPolicyDiagnosticCode::PieStoreWriteBlocked)
    );

    // 内存内热切换在 PIE 期间允许执行，随后 reset_pie_state 与 exit_pie_session 位级还原。
    let pie_manifest = make_manifest(vec![
        make_entry(
            "mod.world",
            &["assets/world"],
            &[],
            &[],
            &[ModHostApiCapability::QueryWorldSnapshot],
        ),
        make_entry(
            "mod.ephemeral",
            &["assets/ephemeral"],
            &[],
            &["cdn.example.com"],
            &[ModHostApiCapability::ReadConfigOverlay],
        ),
    ]);
    let patch = plan_mod_capability_policy_patch(&base, &pie_manifest, 1).expect("plan patch");
    let tx = bridge.apply_policy_patch(&patch).expect("apply in PIE");
    assert_eq!(tx.status, ModCapabilityPolicyTxStatus::Committed);
    assert!(bridge.is_mod_active("mod.ephemeral"));

    // 再应用一次相同清单应触发 NoOp（验证 NoOp 路径）。
    let noop_tx = bridge
        .apply_target_manifest(&pie_manifest, 2)
        .expect("noop target");
    assert_eq!(noop_tx.status, ModCapabilityPolicyTxStatus::NoOp);

    // reset_pie_state 保留会话但状态回退至进入 PIE 时刻。
    bridge.reset_pie_state();
    assert!(bridge.is_pie_session_active());
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert!(!bridge.is_mod_active("mod.ephemeral"));

    // exit_pie_session 退出会话并保持位级一致。
    bridge.exit_pie_session().expect("exit pie");
    assert!(!bridge.is_pie_session_active());
    assert_eq!(bridge.state_hash(), baseline_hash);
    assert_eq!(bridge.active_manifest(), &base);
}

#[test]
fn audit_gates_and_snapshot_deterministic_ron_json_roundtrip() {
    let mut bridge =
        ModCapabilityPolicyRuntimeBridge::empty(ModCapabilityPolicyRuntimePolicy::default())
            .expect("empty");

    // 1. 阻断级风险与阻断级发现必须被拦截。
    let finding = ModCapabilityBlockingFinding {
        code: String::from("UNAPPROVED_NATIVE_PLUGIN"),
        mod_id: Some(String::from("mod.bad")),
        field: String::from("host_capabilities"),
        detail: String::from("native plugin capability requires manual security sign-off"),
    };
    let snap_with_finding = build_add_store_snapshot(
        1,
        "patch-blocking-01",
        BTreeMap::new(),
        make_baseline_entry(
            "mod.bad",
            &["assets/bad"],
            &[ModCapabilityHostApi::ReadVfsAssets],
        ),
        ModCapabilityRiskLevel::Blocked,
        ModCapabilityApprovalStatus::Rejected,
        vec![finding],
    );
    let err = bridge
        .apply_store_snapshot(
            snap_with_finding.clone(),
            ModCapabilityPolicyHotSwapFault::None,
        )
        .expect_err("blocked/rejected snapshot must be rejected by default policy");
    assert!(matches!(
        err,
        ModCapabilityPolicyRuntimeBridgeError::BlockedRiskRejected { .. }
            | ModCapabilityPolicyRuntimeBridgeError::BlockingFindingRejected { .. }
            | ModCapabilityPolicyRuntimeBridgeError::ApprovalStatusRejected { .. }
    ));

    let mut finding_bridge = ModCapabilityPolicyRuntimeBridge::empty(
        ModCapabilityPolicyRuntimePolicy::default()
            .with_approval_gate_policy(ModCapabilityPolicyApprovalGatePolicy::AllowAllValidated)
            .with_reject_blocked_risk(false),
    )
    .expect("empty finding bridge");
    let err = finding_bridge
        .apply_store_snapshot(snap_with_finding, ModCapabilityPolicyHotSwapFault::None)
        .expect_err("blocking findings must be rejected");
    assert!(matches!(
        err,
        ModCapabilityPolicyRuntimeBridgeError::BlockingFindingRejected {
            blocking_count: 1,
            ..
        }
    ));

    // 2. 未在运行时策略批准的危险宿主能力必须被 preflight 拦截。
    let snap_unapproved_danger = build_add_store_snapshot(
        2,
        "patch-danger-02",
        BTreeMap::new(),
        make_baseline_entry(
            "mod.native",
            &["assets/native"],
            &[ModCapabilityHostApi::LoadNativePlugin],
        ),
        ModCapabilityRiskLevel::High,
        ModCapabilityApprovalStatus::ApprovedWithDangerousGrant,
        vec![],
    );
    let err = bridge
        .apply_store_snapshot(
            snap_unapproved_danger,
            ModCapabilityPolicyHotSwapFault::None,
        )
        .expect_err("unapproved dangerous host capability must be rejected");
    assert!(matches!(
        err,
        ModCapabilityPolicyRuntimeBridgeError::HotSwapPreflightRejected {
            code: ModPolicyPatchDiagnosticCode::UnapprovedDangerousCapabilityElevation,
            ..
        }
    ));

    // 3. 导出快照并验证 RON / JSON（pretty + compact）往返与缓冲区复用确定性。
    let snap = bridge.capture_snapshot();
    assert!(snap.verify_self_digest());
    assert!(snap.diagnostics.len() >= 2);

    let ron_a = snap.to_canonical_ron();
    let mut ron_buf = String::from("dirty");
    snap.to_canonical_ron_into(&mut ron_buf);
    assert_eq!(ron_a, ron_buf);
    assert!(!ron_a.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyRuntimeSnapshot::from_ron_str(&ron_a).expect("ron roundtrip"),
        snap
    );

    let json_pretty = snap.to_deterministic_json(true);
    let json_compact = snap.to_deterministic_json(false);
    let mut json_buf = String::from("dirty");
    snap.to_deterministic_json_into(&mut json_buf, false);
    assert_eq!(json_compact, json_buf);
    assert_eq!(
        ModCapabilityPolicyRuntimeSnapshot::from_json_str(&json_pretty).expect("pretty json"),
        snap
    );
    assert_eq!(
        ModCapabilityPolicyRuntimeSnapshot::from_json_str(&json_compact).expect("compact json"),
        snap
    );
}
