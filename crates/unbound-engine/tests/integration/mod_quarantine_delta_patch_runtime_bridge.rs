use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::ModId;
use unbound_engine::assets::mod_quarantine_delta_patch::{
    ModBlocklistEnforcement, ModBlocklistEntry, ModBlocklistScope, ModQuarantineEntry,
    ModQuarantineReasonKind, ModQuarantineSeverity, ModQuarantineSnapshot, ModQuarantineStatus,
    plan_mod_quarantine_delta,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::mod_quarantine_delta_patch_store::{
    ModQuarantineDeltaPatchFaultInjection, ModQuarantineDeltaPatchRecoverySource,
    ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStore,
};
use unbound_engine::prelude::{
    MOD_QUARANTINE_DELTA_BRIDGE_PARTICIPANT_NAME, MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION,
    ModQuarantineDeltaAuditGatePolicy, ModQuarantineDeltaBridgeError, ModQuarantineDeltaEventKind,
    ModQuarantineDeltaGateVerdict, ModQuarantineDeltaHotSwapFault,
    ModQuarantineDeltaPatchRuntimeBridge, ModQuarantineDeltaPersistRequest,
    ModQuarantineDeltaRuntimeDiagnosticCode, ModQuarantineDeltaRuntimePolicy,
    ModQuarantineDeltaRuntimeSnapshot, ModQuarantineDeltaStoreLoadMode, ModQuarantineDeltaTxStatus,
};

static INTEG_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let id = INTEG_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ue_mod_quarantine_bridge_integ_{}_{}_{}",
        std::process::id(),
        id,
        tag
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create integration temp dir");
    dir
}

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn build_baseline_snapshot() -> ModQuarantineSnapshot {
    let locked_entry = ModQuarantineEntry::new(
        "q-locked-sandbox",
        mod_id("rogue.sandbox"),
        ModQuarantineSeverity::Critical,
        ModQuarantineReasonKind::SandboxViolation,
        "attempted unauthorized host syscall",
        "sec-ops",
    )
    .with_status(ModQuarantineStatus::Active)
    .with_locked(true)
    .with_affected_version("1.0.0")
    .with_tag("security");

    let permanent_rule = ModBlocklistEntry::new(
        "blk-perm-trojan",
        ModBlocklistScope::ModId,
        "rogue.trojan",
        ModBlocklistEnforcement::HardRevoke,
        "confirmed trojan package",
        "sec-ops",
    )
    .with_permanent(true)
    .with_tag("malware");

    ModQuarantineSnapshot::builder("ws-quarantine-integ", 1)
        .policy_epoch(1)
        .quarantine_entry(locked_entry)
        .blocklist_entry(permanent_rule)
        .protected_rule_id("blk-perm-trojan")
        .build()
        .expect("valid baseline snapshot")
}

fn build_snapshot_with_extra_entries(
    revision: u64,
    policy_epoch: u64,
    extra_entries: &[(&str, &str, ModQuarantineStatus)],
    extra_rules: &[(&str, &str, ModBlocklistEnforcement)],
) -> ModQuarantineSnapshot {
    let mut builder = ModQuarantineSnapshot::builder("ws-quarantine-integ", revision)
        .policy_epoch(policy_epoch)
        .quarantine_entry(
            ModQuarantineEntry::new(
                "q-locked-sandbox",
                mod_id("rogue.sandbox"),
                ModQuarantineSeverity::Critical,
                ModQuarantineReasonKind::SandboxViolation,
                "attempted unauthorized host syscall",
                "sec-ops",
            )
            .with_status(ModQuarantineStatus::Active)
            .with_locked(true)
            .with_affected_version("1.0.0")
            .with_tag("security"),
        )
        .blocklist_entry(
            ModBlocklistEntry::new(
                "blk-perm-trojan",
                ModBlocklistScope::ModId,
                "rogue.trojan",
                ModBlocklistEnforcement::HardRevoke,
                "confirmed trojan package",
                "sec-ops",
            )
            .with_permanent(true)
            .with_tag("malware"),
        )
        .protected_rule_id("blk-perm-trojan");

    for (entry_id, m_id, status) in extra_entries {
        builder = builder.quarantine_entry(
            ModQuarantineEntry::new(
                *entry_id,
                mod_id(m_id),
                ModQuarantineSeverity::High,
                ModQuarantineReasonKind::CrashLoop,
                "automated triage isolation",
                "triage-bot",
            )
            .with_status(*status),
        );
    }

    for (rule_id, target_mod, enforcement) in extra_rules {
        builder = builder.blocklist_entry(ModBlocklistEntry::new(
            *rule_id,
            ModBlocklistScope::ModId,
            *target_mod,
            *enforcement,
            "triage blocklist enforcement",
            "triage-bot",
        ));
    }

    builder.build().expect("valid extended snapshot")
}

#[test]
fn integration_dual_preview_hot_swap_store_rollback_and_replay() {
    let dir = temp_store_dir("full_lifecycle");
    let store = ModQuarantineDeltaPatchStore::open(&dir).expect("open store");
    let base = build_baseline_snapshot();
    let mut bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModQuarantineDeltaRuntimePolicy::default(),
    )
    .expect("init bridge");
    bridge.advance_logical_tick(10);

    // 1. 预览并热切换应用第 1 个增量补丁（隔离 community.alpha）
    let snap_r2 = build_snapshot_with_extra_entries(
        2,
        1,
        &[("q-alpha", "community.alpha", ModQuarantineStatus::Active)],
        &[],
    );
    let patch_1 = plan_mod_quarantine_delta(&base, &snap_r2).expect("plan patch 1");
    let preview_1 = bridge.preview_asset_patch(&patch_1).expect("preview 1");
    assert!(preview_1.gate_decision.is_allowed());
    assert_eq!(preview_1.projected_active_quarantine_count, Some(2));
    assert_eq!(bridge.active_asset_snapshot().revision, 1);

    let req_1 = ModQuarantineDeltaPersistRequest::new(
        &store,
        "patch-q-seq-1",
        1,
        "ops-bot",
        "isolate community.alpha",
    )
    .with_approval_note("ticket", "SEC-101");
    let out_1 = bridge
        .apply_asset_patch(&patch_1, Some(&req_1), ModQuarantineDeltaHotSwapFault::None)
        .expect("apply patch 1");
    assert_eq!(out_1.tx.status, ModQuarantineDeltaTxStatus::Committed);
    assert_eq!(bridge.active_store_sequence(), Some(1));
    assert!(bridge.is_mod_quarantined(&mod_id("community.alpha")));

    // 2. 热切换应用第 2 个增量补丁（追加 community.beta 与封禁规则）
    bridge.advance_logical_tick(5);
    let snap_r3 = build_snapshot_with_extra_entries(
        3,
        2,
        &[
            ("q-alpha", "community.alpha", ModQuarantineStatus::Active),
            ("q-beta", "community.beta", ModQuarantineStatus::Active),
        ],
        &[(
            "blk-beta",
            "community.beta",
            ModBlocklistEnforcement::BlockLoad,
        )],
    );
    let req_2 = ModQuarantineDeltaPersistRequest::new(
        &store,
        "patch-q-seq-2",
        2,
        "ops-bot",
        "isolate and block community.beta",
    );
    let out_2 = bridge
        .hot_swap_to_target_snapshot(&snap_r3, Some(&req_2), ModQuarantineDeltaHotSwapFault::None)
        .expect("apply patch 2");
    assert_eq!(out_2.tx.status, ModQuarantineDeltaTxStatus::Committed);
    assert_eq!(bridge.active_store_sequence(), Some(2));
    assert!(bridge.is_mod_blocked(&mod_id("community.beta")));
    assert_eq!(bridge.rollback_depth(), 2);

    // 3. 本地逆补丁栈单步回滚（仅内存）回到 rev 2
    let local_rb = bridge
        .rollback_last_transaction(None, ModQuarantineDeltaHotSwapFault::None)
        .expect("local rollback");
    assert_eq!(local_rb.tx.status, ModQuarantineDeltaTxStatus::RolledBack);
    assert_eq!(bridge.active_asset_snapshot().revision, 2);
    assert!(!bridge.is_mod_blocked(&mod_id("community.beta")));
    assert!(bridge.is_mod_quarantined(&mod_id("community.alpha")));

    // 4. 按持久化 sequence=1 确定性回滚（磁盘写入 seq=3）
    let seq_rb = bridge
        .rollback_to_store_sequence(&store, 1, "patch-rb-seq-1", "ops-lead", "revert to seq 1")
        .expect("rollback to seq 1");
    assert_eq!(seq_rb.target_store_sequence, Some(1));
    assert_eq!(bridge.active_store_sequence(), Some(3));
    assert_eq!(bridge.active_asset_snapshot().revision, 2);
    assert!(bridge.is_mod_quarantined(&mod_id("community.alpha")));

    // 5. 按持久化 patch_id="patch-q-seq-2" 确定性回滚（磁盘写入 seq=4）
    let pid_rb = bridge
        .rollback_to_store_patch_id(
            &store,
            "patch-q-seq-2",
            "patch-rb-pid-2",
            "ops-lead",
            "restore patch-q-seq-2",
        )
        .expect("rollback to patch_id");
    assert_eq!(pid_rb.target_patch_id.as_deref(), Some("patch-q-seq-2"));
    assert_eq!(bridge.active_store_sequence(), Some(4));
    assert_eq!(bridge.active_asset_snapshot().revision, 3);
    assert!(bridge.is_mod_blocked(&mod_id("community.beta")));

    // 6. 新建干净桥接器并回放历史链（截止 seq=1 与全量回放）
    let mut replay_bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModQuarantineDeltaRuntimePolicy::default(),
    )
    .expect("init replay bridge");
    let replay_partial = replay_bridge
        .replay_store_history(&store, Some(1))
        .expect("partial replay up to seq 1");
    assert_eq!(
        replay_partial.store_replay_report.applied_sequences,
        vec![1]
    );
    assert_eq!(replay_bridge.active_asset_snapshot().revision, 2);
    assert!(replay_bridge.is_mod_quarantined(&mod_id("community.alpha")));
    assert!(!replay_bridge.is_mod_blocked(&mod_id("community.beta")));

    // 7. 持久化快照预览与直接应用（双源）
    let active_store_snap = store
        .load_active()
        .expect("load active")
        .expect("active snapshot exists");
    let mut store_bridge =
        ModQuarantineDeltaPatchRuntimeBridge::new(base, ModQuarantineDeltaRuntimePolicy::default())
            .expect("init store bridge");
    let store_preview = store_bridge
        .preview_store_snapshot(&active_store_snap)
        .expect("preview store snapshot");
    assert!(store_preview.gate_decision.is_allowed());
    assert_eq!(store_preview.projected_policy_epoch, Some(2));

    let store_apply = store_bridge
        .apply_store_snapshot(
            &active_store_snap,
            None,
            ModQuarantineDeltaHotSwapFault::None,
        )
        .expect("apply store snapshot");
    assert_eq!(
        store_apply.tx.status,
        ModQuarantineDeltaTxStatus::CommittedInMemoryOnly
    );
    assert!(store_bridge.is_mod_blocked(&mod_id("community.beta")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_strict_vs_safe_recover_store_loading_and_corruption_handling() {
    let dir = temp_store_dir("strict_vs_safe");
    let store = ModQuarantineDeltaPatchStore::open(&dir).expect("open store");
    let base = build_baseline_snapshot();

    // 写入 seq=1 与 seq=2（seq=1 自动进入 history，active 为 seq=2）
    let mut writer = ModQuarantineDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModQuarantineDeltaRuntimePolicy::default(),
    )
    .expect("init writer");
    let snap_r2 = build_snapshot_with_extra_entries(
        2,
        1,
        &[("q-one", "community.one", ModQuarantineStatus::Active)],
        &[],
    );
    let req_1 = ModQuarantineDeltaPersistRequest::new(&store, "patch-load-1", 1, "qa", "v1");
    writer
        .hot_swap_to_target_snapshot(&snap_r2, Some(&req_1), ModQuarantineDeltaHotSwapFault::None)
        .expect("write seq 1");

    let snap_r3 = build_snapshot_with_extra_entries(
        3,
        1,
        &[
            ("q-one", "community.one", ModQuarantineStatus::Active),
            ("q-two", "community.two", ModQuarantineStatus::Active),
        ],
        &[],
    );
    let req_2 = ModQuarantineDeltaPersistRequest::new(&store, "patch-load-2", 2, "qa", "v2");
    writer
        .hot_swap_to_target_snapshot(&snap_r3, Some(&req_2), ModQuarantineDeltaHotSwapFault::None)
        .expect("write seq 2");

    // 破坏 active.ron，但保留 history 中的 seq=1
    fs::write(store.active_path(), "<<<CORRUPTED_RON_DATA>>>").expect("corrupt active");

    // 1. Strict 模式直接报错且零副作用
    let mut strict_bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModQuarantineDeltaRuntimePolicy::default(),
    )
    .expect("init strict");
    let pre_strict = strict_bridge.runtime_state_digest_blake3();
    let strict_err = strict_bridge
        .load_from_store(&store, ModQuarantineDeltaStoreLoadMode::Strict)
        .expect_err("strict mode must fail on corrupted active");
    assert!(matches!(
        strict_err,
        ModQuarantineDeltaBridgeError::StoreError {
            operation: "load_active",
            ..
        }
    ));
    assert_eq!(strict_bridge.runtime_state_digest_blake3(), pre_strict);

    // 2. SafeRecover 模式自动隔离损坏文件并从历史环恢复 seq=1
    let mut safe_bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModQuarantineDeltaRuntimePolicy::default(),
    )
    .expect("init safe");
    let safe_out = safe_bridge
        .load_from_store(&store, ModQuarantineDeltaStoreLoadMode::SafeRecover)
        .expect("safe recover must succeed");
    assert!(!safe_out.degraded_to_baseline);
    assert_eq!(safe_out.loaded_snapshot_seq, Some(1));
    assert_eq!(
        safe_out.recovery_source,
        Some(ModQuarantineDeltaPatchRecoverySource::History)
    );
    assert!(safe_out.quarantined_count >= 1);
    assert!(safe_bridge.is_mod_quarantined(&mod_id("community.one")));
    assert!(
        safe_bridge
            .diagnostics()
            .iter()
            .any(|d| { d.code == ModQuarantineDeltaRuntimeDiagnosticCode::StoreRecovered })
    );

    // 3. 破坏全部 active、backup 与 history -> SafeRecover 干净降级回初始基线
    fs::write(store.active_path(), "CORRUPT_ALL").expect("corrupt active");
    let _ = fs::remove_dir_all(store.history_dir());
    let mut degrade_bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModQuarantineDeltaRuntimePolicy::default(),
    )
    .expect("init degrade");
    let degrade_out = degrade_bridge
        .load_from_store(&store, ModQuarantineDeltaStoreLoadMode::SafeRecover)
        .expect("safe recover degrade");
    assert!(degrade_out.degraded_to_baseline);
    assert_eq!(degrade_out.loaded_snapshot_seq, None);
    assert_eq!(
        degrade_bridge
            .active_asset_snapshot()
            .snapshot_digest_blake3,
        base.snapshot_digest_blake3
    );
    assert!(
        degrade_bridge
            .events()
            .iter()
            .any(|e| { e.kind == ModQuarantineDeltaEventKind::DegradedToBaseline })
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn integration_security_gates_digest_verification_and_approval_tokens() {
    let base = build_baseline_snapshot();
    let mut policy = ModQuarantineDeltaRuntimePolicy::default();
    policy
        .protected_core_mod_ids
        .insert(String::from("core.kernel"));
    policy.audit_gate_policy = ModQuarantineDeltaAuditGatePolicy::StrictApprovedOnly;
    let mut bridge =
        ModQuarantineDeltaPatchRuntimeBridge::new(base.clone(), policy.clone()).expect("init");
    let pre_digest = bridge.runtime_state_digest_blake3();

    // 1. 篡改资产层双层 BLAKE3 摘要 -> DigestMismatch 零副作用
    let snap_r2 = build_snapshot_with_extra_entries(
        2,
        1,
        &[("q-good", "community.good", ModQuarantineStatus::Active)],
        &[],
    );
    let mut tampered_patch = plan_mod_quarantine_delta(&base, &snap_r2).expect("plan");
    tampered_patch.payload_digest_blake3[0] ^= 0xFF;
    let d_err = bridge
        .apply_asset_patch(&tampered_patch, None, ModQuarantineDeltaHotSwapFault::None)
        .expect_err("tampered payload digest must fail");
    assert!(matches!(
        d_err,
        ModQuarantineDeltaBridgeError::DigestMismatch {
            subject: "asset_patch.payload_digest_blake3",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

    // 2. 放宽永久封禁规则（HardRevoke -> WarnOnly）-> ApprovalRequired 零副作用
    let relaxed_rule_snap = ModQuarantineSnapshot::builder("ws-quarantine-integ", 2)
        .policy_epoch(1)
        .quarantine_entry(
            ModQuarantineEntry::new(
                "q-locked-sandbox",
                mod_id("rogue.sandbox"),
                ModQuarantineSeverity::Critical,
                ModQuarantineReasonKind::SandboxViolation,
                "attempted unauthorized host syscall",
                "sec-ops",
            )
            .with_status(ModQuarantineStatus::Active)
            .with_locked(true)
            .with_affected_version("1.0.0")
            .with_tag("security"),
        )
        .blocklist_entry(
            ModBlocklistEntry::new(
                "blk-perm-trojan",
                ModBlocklistScope::ModId,
                "rogue.trojan",
                ModBlocklistEnforcement::WarnOnly,
                "relaxed",
                "sec-ops",
            )
            .with_permanent(true)
            .with_tag("malware"),
        )
        .protected_rule_id("blk-perm-trojan")
        .build()
        .expect("relaxed rule snapshot");
    let relax_err = bridge
        .hot_swap_to_target_snapshot(
            &relaxed_rule_snap,
            None,
            ModQuarantineDeltaHotSwapFault::None,
        )
        .expect_err("permanent rule relaxation must require approval");
    match relax_err {
        ModQuarantineDeltaBridgeError::ApprovalRequired(dec) => {
            assert_eq!(dec.verdict, ModQuarantineDeltaGateVerdict::ApprovalRequired);
            assert!(dec.permanent_rules_relaxed.contains("blk-perm-trojan"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

    // 3. 受保护规则集合变更 -> ApprovalRequired 零副作用
    let protected_change_snap = ModQuarantineSnapshot::builder("ws-quarantine-integ", 2)
        .policy_epoch(1)
        .quarantine_entry(
            ModQuarantineEntry::new(
                "q-locked-sandbox",
                mod_id("rogue.sandbox"),
                ModQuarantineSeverity::Critical,
                ModQuarantineReasonKind::SandboxViolation,
                "attempted unauthorized host syscall",
                "sec-ops",
            )
            .with_status(ModQuarantineStatus::Active)
            .with_locked(true)
            .with_affected_version("1.0.0")
            .with_tag("security"),
        )
        .blocklist_entry(
            ModBlocklistEntry::new(
                "blk-perm-trojan",
                ModBlocklistScope::ModId,
                "rogue.trojan",
                ModBlocklistEnforcement::HardRevoke,
                "confirmed trojan package",
                "sec-ops",
            )
            .with_permanent(true)
            .with_tag("malware"),
        )
        .build()
        .expect("protected change snapshot");
    let prot_err = bridge
        .hot_swap_to_target_snapshot(
            &protected_change_snap,
            None,
            ModQuarantineDeltaHotSwapFault::None,
        )
        .expect_err("protected rule policy change must require approval");
    match prot_err {
        ModQuarantineDeltaBridgeError::ApprovalRequired(dec) => {
            assert!(
                dec.protected_rule_policy_changes
                    .contains("blk-perm-trojan")
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

    // 4. 误封禁核心 Mod（ModId 作用域 BlockLoad）-> ApprovalRequired 零副作用
    let core_block_snap = build_snapshot_with_extra_entries(
        2,
        1,
        &[],
        &[(
            "blk-core-oops",
            "core.kernel",
            ModBlocklistEnforcement::BlockLoad,
        )],
    );
    let core_err = bridge
        .hot_swap_to_target_snapshot(&core_block_snap, None, ModQuarantineDeltaHotSwapFault::None)
        .expect_err("core mod block must require approval");
    match core_err {
        ModQuarantineDeltaBridgeError::ApprovalRequired(dec) => {
            assert!(dec.core_mods_quarantined.contains("core.kernel"));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

    // 5. 篡改持久化快照双层摘要 -> DigestMismatch 零副作用
    let mut store_snap = ModQuarantineDeltaPatchSnapshot::from_baselines(
        "patch-store-tamper",
        1,
        "qa",
        "tamper test",
        None,
        bridge.active_store_baseline(),
        bridge.active_store_baseline(),
        BTreeMap::new(),
    )
    .expect("build store snap");
    store_snap.content_blake3_hex = "0".repeat(64);
    let store_err = bridge
        .apply_store_snapshot(&store_snap, None, ModQuarantineDeltaHotSwapFault::None)
        .expect_err("tampered store content digest must fail");
    assert!(matches!(
        store_err,
        ModQuarantineDeltaBridgeError::DigestMismatch {
            subject: "store_snapshot.content_blake3_hex",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

    // 6. 授予对应审批令牌后放行永久封禁规则放宽
    policy
        .approved_permanent_rule_ids
        .insert(String::from("blk-perm-trojan"));
    bridge.set_policy(policy).expect("update policy");
    let ok = bridge
        .hot_swap_to_target_snapshot(
            &relaxed_rule_snap,
            None,
            ModQuarantineDeltaHotSwapFault::None,
        )
        .expect("approved permanent rule relaxation succeeds");
    assert_eq!(
        ok.tx.status,
        ModQuarantineDeltaTxStatus::CommittedInMemoryOnly
    );
    assert!(!bridge.is_mod_blocked(&mod_id("rogue.trojan")));
}

#[test]
fn integration_fault_injection_pie_isolation_and_codec_roundtrip() {
    let dir = temp_store_dir("fault_pie_codec");
    let store = ModQuarantineDeltaPatchStore::open(&dir).expect("open store");
    let base = build_baseline_snapshot();
    let mut bridge =
        ModQuarantineDeltaPatchRuntimeBridge::new(base, ModQuarantineDeltaRuntimePolicy::default())
            .expect("init");
    assert_eq!(
        bridge.participant_name(),
        MOD_QUARANTINE_DELTA_BRIDGE_PARTICIPANT_NAME
    );

    // 故障注入全阶段零污染
    let snap_r2 = build_snapshot_with_extra_entries(
        2,
        1,
        &[("q-f1", "community.f1", ModQuarantineStatus::Active)],
        &[],
    );
    let req = ModQuarantineDeltaPersistRequest::new(&store, "patch-f1", 1, "qa", "fault test");
    let before_fault_hash = bridge.state_hash();
    for fault in [
        ModQuarantineDeltaHotSwapFault::BeforeApply,
        ModQuarantineDeltaHotSwapFault::AfterApplyBeforePersist,
        ModQuarantineDeltaHotSwapFault::BeforeCommit,
        ModQuarantineDeltaHotSwapFault::DuringStorePersist(
            ModQuarantineDeltaPatchFaultInjection::FailDuringReplaceRollback,
        ),
    ] {
        let err = bridge
            .hot_swap_to_target_snapshot(&snap_r2, Some(&req), fault)
            .expect_err("fault must abort");
        assert!(matches!(
            err,
            ModQuarantineDeltaBridgeError::FaultInjected { .. }
        ));
        assert_eq!(bridge.state_hash(), before_fault_hash);
        assert!(store.load_active().expect("load active").is_none());
    }

    // 正常提交一笔，然后进入 PIE 隔离会话
    bridge.advance_logical_tick(100);
    bridge
        .hot_swap_to_target_snapshot(&snap_r2, Some(&req), ModQuarantineDeltaHotSwapFault::None)
        .expect("commit r2");
    let host_hash = bridge.enter_pie_session().expect("enter PIE");
    assert_eq!(
        bridge
            .capture_runtime_snapshot()
            .runtime_state_digest_hex
            .len(),
        64
    );

    let snap_r3 = build_snapshot_with_extra_entries(
        3,
        1,
        &[
            ("q-f1", "community.f1", ModQuarantineStatus::Active),
            ("q-pie", "community.pie", ModQuarantineStatus::Active),
        ],
        &[],
    );
    let pie_req =
        ModQuarantineDeltaPersistRequest::new(&store, "patch-pie-blocked", 2, "qa", "pie");
    assert_eq!(
        bridge
            .hot_swap_to_target_snapshot(
                &snap_r3,
                Some(&pie_req),
                ModQuarantineDeltaHotSwapFault::None
            )
            .expect_err("PIE blocks disk write"),
        ModQuarantineDeltaBridgeError::PiePersistenceBlocked
    );
    assert_eq!(store.list_history().expect("history").len(), 0);

    // PIE 内存试运行 + 重置 + 退出逐比特恢复
    bridge
        .hot_swap_to_target_snapshot(&snap_r3, None, ModQuarantineDeltaHotSwapFault::None)
        .expect("PIE in-memory trial");
    assert!(bridge.is_mod_quarantined(&mod_id("community.pie")));
    bridge.reset_pie_state();
    assert!(!bridge.is_mod_quarantined(&mod_id("community.pie")));
    let restored_hash = bridge.exit_pie_session().expect("exit PIE");
    assert_eq!(restored_hash, host_hash);
    assert_eq!(bridge.state_hash(), host_hash);

    // 规范化 RON / JSON 编解码与防篡改
    let runtime_snap = bridge.capture_runtime_snapshot();
    assert_eq!(
        runtime_snap.schema_version,
        MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION
    );
    let summary = bridge.status_summary();
    assert_eq!(summary.revision, 2);
    assert_eq!(summary.active_quarantine_entries, 2);
    assert_eq!(summary.active_store_sequence, Some(1));

    let mut ron_buf = String::new();
    runtime_snap.to_canonical_ron_into(&mut ron_buf);
    assert!(!ron_buf.contains("\r\n"));
    let decoded_ron =
        ModQuarantineDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("decode ron");
    assert_eq!(decoded_ron, runtime_snap);

    let mut json_buf = String::new();
    runtime_snap.to_deterministic_json_into(&mut json_buf, false);
    let decoded_json =
        ModQuarantineDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("decode json");
    assert_eq!(decoded_json, runtime_snap);

    // Schema 版本不匹配拒绝
    let bad_schema_ron = ron_buf.replacen("schema_version: 1,", "schema_version: 99,", 1);
    assert!(matches!(
        ModQuarantineDeltaRuntimeSnapshot::from_ron_str(&bad_schema_ron),
        Err(ModQuarantineDeltaBridgeError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99
        })
    ));

    let _ = fs::remove_dir_all(&dir);
}
