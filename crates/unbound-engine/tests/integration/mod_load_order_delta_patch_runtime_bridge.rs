use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::mod_load_order_delta_patch::{
    ModLoadOrderEntry, ModLoadOrderManifest, ModLoadOrderPinPolicy, ModOverrideConflictPolicy,
    plan_mod_load_order_delta,
};
use unbound_engine::assets::mod_manifest::ModId;
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::mod_load_order_delta_patch_store::{
    ModLoadOrderApprovalVerdict, ModLoadOrderDeltaOp, ModLoadOrderDeltaPatchFaultInjection,
    ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStore,
    ModLoadOrderEntry as StoreModLoadOrderEntry, ModLoadOrderPreflightAudit, ModLoadOrderRiskLevel,
};
use unbound_engine::{
    MOD_LOAD_ORDER_DELTA_BRIDGE_PARTICIPANT_NAME, ModLoadOrderDeltaPatchRuntimeBridge,
    ModLoadOrderDiagnosticCode, ModLoadOrderEventKind, ModLoadOrderGateVerdict,
    ModLoadOrderHotSwapFault, ModLoadOrderRuntimePolicy, ModLoadOrderRuntimeSnapshot,
    ModLoadOrderStoreLoadMode, ModLoadOrderTxKind, ModLoadOrderTxStatus,
};

static INTEGRATION_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_store_dir(tag: &str) -> PathBuf {
    let seq = INTEGRATION_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_engine_it_mod_load_order_bridge_{tag}_{}_{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp store dir");
    dir
}

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid ModId")
}

fn build_baseline_manifest() -> ModLoadOrderManifest {
    let core = ModLoadOrderEntry::new(
        mod_id("core.base"),
        0,
        true,
        ModLoadOrderPinPolicy::CoreBaseLocked,
        ModOverrideConflictPolicy::StrictFail,
        [],
        [],
        "engine core base",
    )
    .expect("core entry");
    let ui = ModLoadOrderEntry::new(
        mod_id("mod.ui_base"),
        10,
        true,
        ModLoadOrderPinPolicy::PinnedOrder,
        ModOverrideConflictPolicy::LastWins,
        [],
        [mod_id("core.base")],
        "pinned ui base",
    )
    .expect("ui entry");
    let dlc = ModLoadOrderEntry::new(
        mod_id("mod.dlc_story"),
        20,
        true,
        ModLoadOrderPinPolicy::Unpinned,
        ModOverrideConflictPolicy::LastWins,
        [],
        [mod_id("core.base")],
        "story dlc",
    )
    .expect("dlc entry");
    ModLoadOrderManifest::builder()
        .with_profile_id("integration_campaign")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
        .add_entries([core, ui, dlc])
        .build()
        .expect("baseline manifest")
}

#[allow(clippy::too_many_arguments)]
fn build_store_snapshot(
    seq: u64,
    patch_id: &str,
    base_hex: &str,
    target_hex: &str,
    baseline: BTreeMap<String, StoreModLoadOrderEntry>,
    ops: Vec<ModLoadOrderDeltaOp>,
    approved_domains: BTreeSet<String>,
    verdict: ModLoadOrderApprovalVerdict,
) -> ModLoadOrderDeltaPatchSnapshot {
    let audit = ModLoadOrderPreflightAudit::from_operations(
        "release.bot",
        seq,
        &ops,
        approved_domains,
        Vec::new(),
        Vec::new(),
        verdict,
    )
    .expect("preflight audit");
    ModLoadOrderDeltaPatchSnapshot::new(
        seq, seq, patch_id, base_hex, target_hex, baseline, ops, audit,
    )
    .expect("valid store snapshot")
}

fn base_store_entries() -> BTreeMap<String, StoreModLoadOrderEntry> {
    let mut map = BTreeMap::new();
    map.insert(
        String::from("core.base"),
        StoreModLoadOrderEntry::new("core.base", 0, true, true),
    );
    map.insert(
        String::from("mod.ui_base"),
        StoreModLoadOrderEntry::new("mod.ui_base", 10, true, false),
    );
    map
}

#[test]
fn end_to_end_store_persist_fault_injection_and_deterministic_sequence_and_patch_id_rollback() {
    let dir = fresh_store_dir("persist_rollback");
    let store = ModLoadOrderDeltaPatchStore::new(&dir);

    let mut bridge = ModLoadOrderDeltaPatchRuntimeBridge::empty(
        ModLoadOrderRuntimePolicy::default().with_require_store_base_order_match(true),
    )
    .expect("empty bridge");

    // 1. 持久化并应用 seq=1（patch-alpha）
    let snap1 = build_store_snapshot(
        1,
        "patch-alpha",
        &"1".repeat(64),
        &"2".repeat(64),
        base_store_entries(),
        vec![ModLoadOrderDeltaOp::insert(
            StoreModLoadOrderEntry::new("mod.weather", 20, true, false),
            "add weather mod",
        )],
        BTreeSet::new(),
        ModLoadOrderApprovalVerdict::Approved,
    );
    let out1 = bridge
        .persist_and_apply_store_snapshot(&store, &snap1)
        .expect("persist seq=1");
    assert_eq!(out1.status, ModLoadOrderTxStatus::Committed);
    assert_eq!(out1.store_snapshot_seq, Some(1));
    assert_eq!(
        bridge.resolved_enabled_load_order(),
        vec![
            mod_id("core.base"),
            mod_id("mod.ui_base"),
            mod_id("mod.weather")
        ]
    );

    // 2. 构造 seq=2（patch-beta），先注入持久层写入故障验证零污染
    let baseline2 = snap1.preview_resulting_load_order().expect("resulting 1");
    let snap2 = build_store_snapshot(
        2,
        "patch-beta",
        &"2".repeat(64),
        &"3".repeat(64),
        baseline2,
        vec![ModLoadOrderDeltaOp::insert(
            StoreModLoadOrderEntry::new("mod.economy", 30, true, false),
            "add economy mod",
        )],
        BTreeSet::new(),
        ModLoadOrderApprovalVerdict::Approved,
    );
    let active_manifest_before_fault = bridge.active_manifest().clone();
    let gen_before_fault = bridge.runtime_generation();
    let fault_err = bridge
        .persist_and_apply_store_snapshot_with_fault(
            &store,
            &snap2,
            ModLoadOrderHotSwapFault::FailDuringStorePersist(
                ModLoadOrderDeltaPatchFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("must fail during store persist");
    assert_eq!(fault_err.error_code(), "MOD_LOAD_ORDER_BRIDGE_STORE");
    // 内存与持久层均未被 seq=2 污染
    assert_eq!(bridge.active_manifest(), &active_manifest_before_fault);
    assert_eq!(bridge.runtime_generation(), gen_before_fault);
    assert_eq!(
        store
            .load_active()
            .expect("load active")
            .expect("some active")
            .snapshot_seq,
        1
    );

    // 3. 正常持久化 seq=2 与 seq=3（patch-gamma）
    bridge
        .persist_and_apply_store_snapshot(&store, &snap2)
        .expect("persist seq=2");
    let baseline3 = snap2.preview_resulting_load_order().expect("resulting 2");
    let snap3 = build_store_snapshot(
        3,
        "patch-gamma",
        &"3".repeat(64),
        &"4".repeat(64),
        baseline3,
        vec![ModLoadOrderDeltaOp::insert(
            StoreModLoadOrderEntry::new("mod.quests", 40, true, false),
            "add quests mod",
        )],
        BTreeSet::new(),
        ModLoadOrderApprovalVerdict::Approved,
    );
    bridge
        .persist_and_apply_store_snapshot(&store, &snap3)
        .expect("persist seq=3");
    assert_eq!(
        bridge.resolved_enabled_load_order(),
        vec![
            mod_id("core.base"),
            mod_id("mod.ui_base"),
            mod_id("mod.weather"),
            mod_id("mod.economy"),
            mod_id("mod.quests"),
        ]
    );

    // 4. 按历史序号回滚至 seq=2
    let rb_seq = bridge
        .rollback_to_store_sequence(&store, 2)
        .expect("rollback to seq=2");
    assert_eq!(rb_seq.kind, ModLoadOrderTxKind::RollbackToStoreSequence);
    assert_eq!(rb_seq.status, ModLoadOrderTxStatus::RolledBack);
    assert_eq!(
        rb_seq
            .store_rollback_report
            .as_ref()
            .map(|r| r.restored_seq),
        Some(2)
    );
    assert_eq!(
        bridge.resolved_enabled_load_order(),
        vec![
            mod_id("core.base"),
            mod_id("mod.ui_base"),
            mod_id("mod.weather"),
            mod_id("mod.economy"),
        ]
    );

    // 5. 按 patch_id 回滚至 patch-alpha（seq=1）
    let rb_patch = bridge
        .rollback_to_store_patch_id(&store, "patch-alpha")
        .expect("rollback to patch-alpha");
    assert_eq!(rb_patch.kind, ModLoadOrderTxKind::RollbackToStorePatchId);
    assert_eq!(
        rb_patch
            .store_rollback_report
            .as_ref()
            .map(|r| r.restored_patch_id.as_str()),
        Some("patch-alpha")
    );
    assert_eq!(
        bridge.resolved_enabled_load_order(),
        vec![
            mod_id("core.base"),
            mod_id("mod.ui_base"),
            mod_id("mod.weather")
        ]
    );

    // 6. 新实例通过 Strict 模式重新加载应与当前顺序完全一致
    let (reloaded, _) = ModLoadOrderDeltaPatchRuntimeBridge::from_store(
        &store,
        ModLoadOrderRuntimePolicy::default()
            .with_store_load_mode(ModLoadOrderStoreLoadMode::Strict),
    )
    .expect("strict reload");
    assert_eq!(
        reloaded.resolved_enabled_load_order(),
        bridge.resolved_enabled_load_order()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protected_core_mod_and_override_domain_approval_gates() {
    let base = build_baseline_manifest();

    // 尝试重排核心锁定 Mod（core.base 0 -> 5）
    let mut target_builder = ModLoadOrderManifest::builder()
        .with_profile_id("integration_campaign")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins);
    target_builder = target_builder
        .add_entry(
            ModLoadOrderEntry::new(
                mod_id("core.base"),
                5,
                true,
                ModLoadOrderPinPolicy::CoreBaseLocked,
                ModOverrideConflictPolicy::StrictFail,
                [],
                [],
                "engine core base",
            )
            .expect("core shifted"),
        )
        .add_entry(
            ModLoadOrderEntry::new(
                mod_id("mod.ui_base"),
                10,
                true,
                ModLoadOrderPinPolicy::PinnedOrder,
                ModOverrideConflictPolicy::LastWins,
                [],
                [mod_id("core.base")],
                "pinned ui base",
            )
            .expect("ui"),
        )
        .add_entry(
            ModLoadOrderEntry::new(
                mod_id("mod.dlc_story"),
                20,
                true,
                ModLoadOrderPinPolicy::Unpinned,
                ModOverrideConflictPolicy::LastWins,
                [],
                [mod_id("core.base")],
                "story dlc",
            )
            .expect("dlc"),
        );
    let target = target_builder.build().expect("target manifest");
    let patch = plan_mod_load_order_delta(&base, &target, 1).expect("plan protected reorder");

    // 默认策略阻断未审批核心 Mod 重排
    let mut bridge = ModLoadOrderDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModLoadOrderRuntimePolicy::default(),
    )
    .expect("bridge");
    let diag = bridge.diagnose_delta_patch(&patch);
    assert!(diag.has_errors());
    let err = bridge
        .apply_delta_patch(&patch)
        .expect_err("unapproved core reorder must fail");
    assert_eq!(
        err.error_code(),
        "MOD_LOAD_ORDER_BRIDGE_PATCH_DIAGNOSTIC_BLOCKED"
    );
    assert_eq!(bridge.active_manifest(), &base);

    // 显式批准 core.base 后放行
    let approved_policy = ModLoadOrderRuntimePolicy::default()
        .with_approved_protected_mods([mod_id("core.base")])
        .with_protected_mutation_flags(true, false);
    bridge
        .update_policy(approved_policy)
        .expect("update policy");
    let ok = bridge
        .apply_delta_patch(&patch)
        .expect("approved core reorder succeeds");
    assert_eq!(ok.status, ModLoadOrderTxStatus::Committed);
    assert_eq!(
        bridge
            .active_mod_entry(&mod_id("core.base"))
            .expect("core")
            .priority_slot,
        5
    );

    // 持久化快照覆盖域白名单门禁测试
    let mut override_domains = BTreeSet::new();
    override_domains.insert(String::from("gameplay.combat"));
    let conflict_snap = build_store_snapshot(
        1,
        "patch-override",
        &"a".repeat(64),
        &"b".repeat(64),
        base_store_entries(),
        vec![ModLoadOrderDeltaOp::conflict_override(
            "mod.ui_base",
            "gameplay.combat",
            "override combat domain",
        )],
        override_domains,
        ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride,
    );

    let domain_strict_bridge = ModLoadOrderDeltaPatchRuntimeBridge::empty(
        ModLoadOrderRuntimePolicy::default().with_approved_override_domains(["ui.hud"]),
    )
    .expect("domain strict bridge");
    let report = domain_strict_bridge.preflight_store_snapshot(&conflict_snap);
    assert_eq!(report.verdict, ModLoadOrderGateVerdict::ApprovalRequired);
    assert!(
        report
            .unapproved_override_domains
            .contains("gameplay.combat")
    );
    assert_ne!(report.risk_level, ModLoadOrderRiskLevel::Blocked);

    let mut domain_allowed_bridge = ModLoadOrderDeltaPatchRuntimeBridge::empty(
        ModLoadOrderRuntimePolicy::default().with_approved_override_domains(["gameplay.combat"]),
    )
    .expect("domain allowed bridge");
    let allowed_report = domain_allowed_bridge.preflight_store_snapshot(&conflict_snap);
    assert_eq!(allowed_report.verdict, ModLoadOrderGateVerdict::Allowed);
    domain_allowed_bridge
        .apply_store_snapshot(&conflict_snap)
        .expect("approved override domain succeeds");
}

#[test]
fn pie_isolation_blocks_store_writes_and_bit_exact_restores_across_rounds() {
    let dir = fresh_store_dir("pie_isolation");
    let store = ModLoadOrderDeltaPatchStore::new(&dir);
    let base = build_baseline_manifest();

    let mut bridge = ModLoadOrderDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModLoadOrderRuntimePolicy::default(),
    )
    .expect("bridge");
    assert_eq!(
        bridge.participant_name(),
        MOD_LOAD_ORDER_DELTA_BRIDGE_PARTICIPANT_NAME
    );

    let host_hash = bridge.state_hash();
    let host_snapshot = bridge.capture_snapshot();

    // 连续两轮 PIE 会话：验证 PIE 内禁止落盘、允许内存沙箱试运行与 reset，退出后位级一致
    for round in 1..=2 {
        bridge.enter_pie_session();
        assert!(bridge.is_pie_session_active());

        let mut pie_baseline = BTreeMap::new();
        pie_baseline.insert(
            String::from("core.base"),
            StoreModLoadOrderEntry::new("core.base", 0, true, true),
        );
        pie_baseline.insert(
            String::from("mod.ui_base"),
            StoreModLoadOrderEntry::new("mod.ui_base", 10, true, true),
        );
        pie_baseline.insert(
            String::from("mod.dlc_story"),
            StoreModLoadOrderEntry::new("mod.dlc_story", 20, true, false),
        );
        let pie_snap = build_store_snapshot(
            round,
            &format!("pie-round-{round}"),
            &"1".repeat(64),
            &"2".repeat(64),
            pie_baseline,
            vec![ModLoadOrderDeltaOp::insert(
                StoreModLoadOrderEntry::new("mod.pie_sandbox", 50, true, false),
                "sandbox only",
            )],
            BTreeSet::new(),
            ModLoadOrderApprovalVerdict::Approved,
        );

        // PIE 中禁止写盘
        let blocked = bridge
            .persist_and_apply_store_snapshot(&store, &pie_snap)
            .expect_err("store write blocked during PIE");
        assert_eq!(
            blocked.error_code(),
            "MOD_LOAD_ORDER_BRIDGE_PIE_STORE_WRITE_BLOCKED"
        );
        assert!(
            bridge
                .diagnostics()
                .iter()
                .any(|d| d.code == ModLoadOrderDiagnosticCode::PieStoreWriteBlocked)
        );
        assert!(store.load_active().expect("load active").is_none());

        // PIE 内存沙箱热切换成功，随后 reset_pie_state 回到进入时状态
        bridge
            .apply_store_snapshot(&pie_snap)
            .expect("in-memory pie apply succeeds");
        assert!(
            bridge
                .active_mod_entry(&mod_id("mod.pie_sandbox"))
                .is_some()
        );

        bridge.reset_pie_state();
        assert_eq!(bridge.active_manifest(), &base);
        assert!(
            bridge
                .events()
                .iter()
                .any(|e| e.kind == ModLoadOrderEventKind::PieReset)
        );

        // 退出 PIE 位级还原宿主状态（零事件/诊断/事务/统计泄露）
        bridge.exit_pie_session();
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), host_hash);
        assert_eq!(bridge.capture_snapshot(), host_snapshot);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn safe_recover_restores_from_history_and_snapshot_ron_json_rejects_tamper() {
    let dir = fresh_store_dir("safe_recover_history");
    let store = ModLoadOrderDeltaPatchStore::new(&dir);

    let snap1 = build_store_snapshot(
        1,
        "patch-history-1",
        &"1".repeat(64),
        &"2".repeat(64),
        base_store_entries(),
        vec![ModLoadOrderDeltaOp::insert(
            StoreModLoadOrderEntry::new("mod.audio_hd", 25, true, false),
            "hd audio",
        )],
        BTreeSet::new(),
        ModLoadOrderApprovalVerdict::Approved,
    );
    store.save_snapshot(&snap1).expect("save snap1");

    // 破坏激活主文件与 .bak，但保留 history 环，验证 SafeRecover 自动从历史环自愈
    std::fs::write(store.active_snapshot_path(), b"broken_ron_payload").expect("corrupt active");
    let _ = std::fs::remove_file(store.active_backup_path());

    let (bridge, outcome) = ModLoadOrderDeltaPatchRuntimeBridge::from_store(
        &store,
        ModLoadOrderRuntimePolicy::default()
            .with_store_load_mode(ModLoadOrderStoreLoadMode::SafeRecover),
    )
    .expect("safe recover from history");
    assert_eq!(outcome.status, ModLoadOrderTxStatus::Recovered);
    assert_eq!(bridge.stats().store_recoveries, 1);
    assert_eq!(bridge.stats().store_degradations, 0);
    assert!(bridge.active_mod_entry(&mod_id("mod.audio_hd")).is_some());

    // RON / JSON 确定性往返 + 缓冲复用 + 篡改检测
    let snapshot = bridge.capture_snapshot();
    let mut scratch = String::with_capacity(4096);
    snapshot.to_canonical_ron_into(&mut scratch);
    assert!(!scratch.contains('\r'));
    let ron_ok = ModLoadOrderRuntimeSnapshot::from_ron_str(&scratch).expect("ron roundtrip");
    assert_eq!(ron_ok, snapshot);

    let tampered_ron = scratch.replace("patch-history-1", "patch-history-9");
    let ron_err = ModLoadOrderRuntimeSnapshot::from_ron_str(&tampered_ron)
        .expect_err("tampered ron must fail digest");
    assert_eq!(
        ron_err.error_code(),
        "MOD_LOAD_ORDER_BRIDGE_SNAPSHOT_DIGEST_MISMATCH"
    );

    snapshot.to_deterministic_json_into(&mut scratch, false);
    assert!(!scratch.contains('\r'));
    let json_ok = ModLoadOrderRuntimeSnapshot::from_json_str(&scratch).expect("json roundtrip");
    assert_eq!(json_ok, snapshot);

    let tampered_json = scratch.replace("patch-history-1", "patch-history-9");
    let json_err = ModLoadOrderRuntimeSnapshot::from_json_str(&tampered_json)
        .expect_err("tampered json must fail digest");
    assert_eq!(
        json_err.error_code(),
        "MOD_LOAD_ORDER_BRIDGE_SNAPSHOT_DIGEST_MISMATCH"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
