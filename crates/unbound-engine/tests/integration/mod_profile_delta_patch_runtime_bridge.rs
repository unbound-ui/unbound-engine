//! Mod 配置档案增量补丁运行时热切换与 PIE 隔离桥接器集成测试（Spec #293）。

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::mod_profile_delta_patch_runtime_bridge::{
    MOD_PROFILE_DELTA_BRIDGE_PARTICIPANT_NAME, ModProfileDeltaAuditGatePolicy,
    ModProfileDeltaBridgeError, ModProfileDeltaEventKind, ModProfileDeltaGateVerdict,
    ModProfileDeltaHotSwapFault, ModProfileDeltaPatchRuntimeBridge, ModProfileDeltaPersistRequest,
    ModProfileDeltaRuntimeDiagnosticCode, ModProfileDeltaRuntimePolicy,
    ModProfileDeltaRuntimeSnapshot, ModProfileDeltaStoreLoadMode, ModProfileDeltaTxStatus,
};
use unbound_engine_assets::ModId;
use unbound_engine_assets::mod_profile_delta_patch::{
    ModProfileModEntry, ModProfileProtectionPolicy, ModProfileRecord, ModProfileSetSnapshot,
    plan_mod_profile_delta,
};
use unbound_engine_core::PieParticipant;
use unbound_engine_persist::mod_profile_delta_patch_store::{
    ModProfileDeltaPatchFaultInjection, ModProfileDeltaPatchRecoverySource,
    ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStore,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "unbound_engine_mod_profile_delta_bridge_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp store dir");
        Self { path }
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_baseline_snapshot(revision: u64) -> ModProfileSetSnapshot {
    let core_id = ModId::parse("core_framework").expect("core id");
    let ui_id = ModId::parse("ui_hud").expect("ui id");
    let audio_id = ModId::parse("audio_pack").expect("audio id");

    let default_profile = ModProfileRecord::new("default", "Default Profile")
        .with_description("System default profile")
        .with_protection(ModProfileProtectionPolicy::SystemDefault)
        .with_tag("system")
        .with_mod(ModProfileModEntry::new(
            core_id.clone(),
            true,
            true,
            0,
            "1.0.0",
        ))
        .with_mod(ModProfileModEntry::new(
            ui_id.clone(),
            true,
            false,
            10,
            "1.0.0",
        ));

    let locked_profile = ModProfileRecord::new("tournament", "Tournament Locked Profile")
        .with_description("Locked competitive ruleset")
        .with_protection(ModProfileProtectionPolicy::Locked)
        .with_mod(ModProfileModEntry::new(
            core_id.clone(),
            true,
            true,
            0,
            "1.0.0",
        ));

    let custom_profile = ModProfileRecord::new("custom_play", "Custom Play")
        .with_description("Standard mutable profile")
        .with_protection(ModProfileProtectionPolicy::Standard)
        .with_mod(ModProfileModEntry::new(
            core_id.clone(),
            true,
            true,
            0,
            "1.0.0",
        ))
        .with_mod(ModProfileModEntry::new(ui_id, true, false, 10, "1.0.0"))
        .with_mod(ModProfileModEntry::new(audio_id, false, false, 20, "1.0.0"));

    ModProfileSetSnapshot::builder("ws-mod-profile-int", revision)
        .default_profile_id("default")
        .active_profile_id("custom_play")
        .profile(default_profile)
        .profile(locked_profile)
        .profile(custom_profile)
        .core_mod(core_id)
        .build()
        .expect("build baseline snapshot")
}

fn build_custom_v2_snapshot() -> ModProfileSetSnapshot {
    let base = build_baseline_snapshot(1);
    let core_id = ModId::parse("core_framework").expect("core id");
    let ui_id = ModId::parse("ui_hud").expect("ui id");
    let audio_id = ModId::parse("audio_pack").expect("audio id");
    let quest_id = ModId::parse("quest_expansion").expect("quest id");

    let custom_v2 = ModProfileRecord::new("custom_play", "Custom Play v2")
        .with_description("Standard mutable profile with audio and quest")
        .with_protection(ModProfileProtectionPolicy::Standard)
        .with_mod(ModProfileModEntry::new(
            core_id.clone(),
            true,
            true,
            0,
            "1.0.0",
        ))
        .with_mod(ModProfileModEntry::new(ui_id, true, false, 10, "1.2.0"))
        .with_mod(ModProfileModEntry::new(audio_id, true, false, 20, "1.0.0"))
        .with_mod(ModProfileModEntry::new(quest_id, true, false, 30, "2.0.0"));

    ModProfileSetSnapshot::builder("ws-mod-profile-int", 2)
        .default_profile_id("default")
        .active_profile_id("custom_play")
        .profile(base.profiles.get("default").expect("default").clone())
        .profile(base.profiles.get("tournament").expect("tournament").clone())
        .profile(custom_v2)
        .core_mod(core_id)
        .build()
        .expect("build v2 snapshot")
}

fn build_custom_v3_snapshot() -> ModProfileSetSnapshot {
    let v2 = build_custom_v2_snapshot();
    let core_id = ModId::parse("core_framework").expect("core id");
    let ui_id = ModId::parse("ui_hud").expect("ui id");
    let combat_id = ModId::parse("combat_rebalance").expect("combat id");

    let hardcore_profile = ModProfileRecord::new("hardcore", "Hardcore Profile")
        .with_description("Hardcore custom profile")
        .with_protection(ModProfileProtectionPolicy::Standard)
        .with_mod(ModProfileModEntry::new(
            core_id.clone(),
            true,
            true,
            0,
            "1.0.0",
        ))
        .with_mod(ModProfileModEntry::new(ui_id, true, false, 10, "1.2.0"))
        .with_mod(ModProfileModEntry::new(combat_id, true, false, 15, "1.0.0"));

    ModProfileSetSnapshot::builder("ws-mod-profile-int", 3)
        .default_profile_id("default")
        .active_profile_id("hardcore")
        .profile(v2.profiles.get("default").expect("default").clone())
        .profile(v2.profiles.get("tournament").expect("tournament").clone())
        .profile(v2.profiles.get("custom_play").expect("custom_play").clone())
        .profile(hardcore_profile)
        .core_mod(core_id)
        .build()
        .expect("build v3 snapshot")
}

#[test]
fn integration_preview_hot_swap_persist_and_rollback_by_sequence_and_patch_id() {
    let dir = TempStoreDir::new("hotswap_rollback");
    let store = ModProfileDeltaPatchStore::open(&dir.path).expect("open store");

    let base = build_baseline_snapshot(1);
    let mut bridge = ModProfileDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModProfileDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");
    bridge.advance_logical_tick(10);

    let v2 = build_custom_v2_snapshot();
    let (patch_v2, preview_v2) = bridge
        .preview_target_snapshot(&v2)
        .expect("dry-run preview v2");
    assert!(preview_v2.gate_decision.is_allowed());
    assert!(!preview_v2.would_be_no_op);
    assert_eq!(
        preview_v2.projected_snapshot_digest_hex.as_deref(),
        Some(v2.snapshot_digest_hex().as_str())
    );
    assert_eq!(bridge.active_asset_snapshot().revision, 1);

    let req1 = ModProfileDeltaPersistRequest::new(
        &store,
        "patch-v2",
        1,
        "engine-qa",
        "enable audio and quest expansion",
    );
    let out1 = bridge
        .apply_asset_patch(&patch_v2, Some(&req1), ModProfileDeltaHotSwapFault::None)
        .expect("hot-swap v2");
    assert_eq!(out1.tx.status, ModProfileDeltaTxStatus::Committed);
    assert_eq!(bridge.active_store_sequence(), Some(1));
    assert_eq!(bridge.active_patch_id(), Some("patch-v2"));
    assert_eq!(bridge.active_asset_snapshot().revision, 2);

    let v3 = build_custom_v3_snapshot();
    let req2 = ModProfileDeltaPersistRequest::new(
        &store,
        "patch-v3",
        2,
        "engine-qa",
        "add hardcore profile and switch active",
    );
    bridge.advance_logical_tick(5);
    let out2 = bridge
        .hot_swap_to_target_snapshot(&v3, Some(&req2), ModProfileDeltaHotSwapFault::None)
        .expect("hot-swap v3");
    assert_eq!(out2.tx.status, ModProfileDeltaTxStatus::Committed);
    assert_eq!(bridge.active_store_sequence(), Some(2));
    assert_eq!(bridge.status_summary().active_profile_id, "hardcore");

    // Local inverse-patch rollback steps back to v2 without touching store
    let local_rb = bridge
        .rollback_last_transaction()
        .expect("local inverse rollback");
    assert_eq!(local_rb.tx.status, ModProfileDeltaTxStatus::RolledBack);
    assert_eq!(
        bridge.active_asset_snapshot().snapshot_digest_blake3,
        v2.snapshot_digest_blake3
    );

    // Roll back store + runtime to sequence 1 ("patch-v2") -> generates seq 3 in store
    let seq_rb = bridge
        .rollback_to_store_sequence(&store, 1, "rb-to-seq1", "engine-qa", "rollback to seq 1")
        .expect("rollback to store sequence 1");
    assert_eq!(seq_rb.target_store_sequence, Some(1));
    assert_eq!(bridge.active_store_sequence(), Some(3));
    assert_eq!(
        bridge.active_asset_snapshot().snapshot_digest_blake3,
        v2.snapshot_digest_blake3
    );

    // Roll back store + runtime to patch_id "patch-v3" -> generates seq 4 in store
    let pid_rb = bridge
        .rollback_to_store_patch_id(
            &store,
            "patch-v3",
            "rb-to-v3",
            "engine-qa",
            "restore v3 by patch_id",
        )
        .expect("rollback to patch-v3");
    assert_eq!(pid_rb.target_patch_id.as_deref(), Some("patch-v3"));
    assert_eq!(bridge.active_store_sequence(), Some(4));
    assert_eq!(
        bridge.active_asset_snapshot().snapshot_digest_blake3,
        v3.snapshot_digest_blake3
    );

    // Fresh bridge loads active state cleanly in Strict mode
    let mut reader =
        ModProfileDeltaPatchRuntimeBridge::new(base, ModProfileDeltaRuntimePolicy::default())
            .expect("create reader bridge");
    let loaded = reader
        .load_from_store(&store, ModProfileDeltaStoreLoadMode::Strict)
        .expect("strict load");
    assert_eq!(loaded.loaded_snapshot_seq, Some(4));
    assert!(!loaded.degraded_to_baseline);
    assert_eq!(
        reader.active_asset_snapshot().snapshot_digest_blake3,
        v3.snapshot_digest_blake3
    );
}

#[test]
fn integration_fault_injection_zero_pollution_rollback() {
    let dir = TempStoreDir::new("fault_injection");
    let store = ModProfileDeltaPatchStore::open(&dir.path).expect("open store");

    let base = build_baseline_snapshot(1);
    let v2 = build_custom_v2_snapshot();
    let v3 = build_custom_v3_snapshot();

    let mut bridge =
        ModProfileDeltaPatchRuntimeBridge::new(base, ModProfileDeltaRuntimePolicy::default())
            .expect("create bridge");

    // First valid commit at seq 1
    let req1 = ModProfileDeltaPersistRequest::new(&store, "patch-v2", 1, "qa", "v2 commit");
    bridge
        .hot_swap_to_target_snapshot(&v2, Some(&req1), ModProfileDeltaHotSwapFault::None)
        .expect("commit v2");

    let pre_state_hash = bridge.runtime_state_digest_blake3();
    let pre_snapshot = bridge.capture_runtime_snapshot();
    let pre_active_on_disk = store.load_active().expect("load active").expect("some");

    // 1. FailBeforeCommit -> zero pollution in memory & store
    let req2 = ModProfileDeltaPersistRequest::new(&store, "patch-v3-f1", 2, "qa", "fail before");
    let err1 = bridge
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&req2),
            ModProfileDeltaHotSwapFault::FailBeforeCommit,
        )
        .expect_err("must fail before commit");
    assert!(matches!(
        err1,
        ModProfileDeltaBridgeError::FaultInjected {
            stage: "before_commit",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_state_hash);
    assert_eq!(bridge.capture_runtime_snapshot(), pre_snapshot);
    assert_eq!(
        store.load_active().expect("load active").expect("some"),
        pre_active_on_disk
    );

    // 2. FailDuringStorePersist(FailBeforeReplace) -> zero pollution in memory & store
    let req3 = ModProfileDeltaPersistRequest::new(&store, "patch-v3-f2", 2, "qa", "fail persist");
    let err2 = bridge
        .hot_swap_to_target_snapshot(
            &v3,
            Some(&req3),
            ModProfileDeltaHotSwapFault::FailDuringStorePersist(
                ModProfileDeltaPatchFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("must fail during store persist");
    assert!(matches!(
        err2,
        ModProfileDeltaBridgeError::FaultInjected {
            stage: "store_persist",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_state_hash);
    assert_eq!(bridge.capture_runtime_snapshot(), pre_snapshot);
    assert_eq!(
        store.load_active().expect("load active").expect("some"),
        pre_active_on_disk
    );
}

#[test]
fn integration_strict_vs_safe_recover_corruption_and_degradation() {
    let dir = TempStoreDir::new("strict_vs_safe");
    let store = ModProfileDeltaPatchStore::open(&dir.path).expect("open store");

    let base = build_baseline_snapshot(1);
    let v2 = build_custom_v2_snapshot();
    let v3 = build_custom_v3_snapshot();

    let mut writer = ModProfileDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModProfileDeltaRuntimePolicy::default(),
    )
    .expect("create writer");
    let req1 = ModProfileDeltaPersistRequest::new(&store, "patch-v2", 1, "qa", "v2");
    writer
        .hot_swap_to_target_snapshot(&v2, Some(&req1), ModProfileDeltaHotSwapFault::None)
        .expect("save seq 1");
    let req2 = ModProfileDeltaPersistRequest::new(&store, "patch-v3", 2, "qa", "v3");
    writer
        .hot_swap_to_target_snapshot(&v3, Some(&req2), ModProfileDeltaHotSwapFault::None)
        .expect("save seq 2");

    // Corrupt active file; backup (.bak) still holds seq 1 ("patch-v2")
    fs::write(store.active_path(), "<<<CORRUPTED_RON>>>").expect("corrupt active");

    // Strict mode fails immediately
    let mut strict_bridge = ModProfileDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModProfileDeltaRuntimePolicy::default(),
    )
    .expect("strict bridge");
    assert!(matches!(
        strict_bridge.load_from_store(&store, ModProfileDeltaStoreLoadMode::Strict),
        Err(ModProfileDeltaBridgeError::StoreError { .. })
    ));

    // SafeRecover recovers from .bak (or history) and records recovery diagnostic
    let mut safe_bridge = ModProfileDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModProfileDeltaRuntimePolicy::default(),
    )
    .expect("safe bridge");
    let recovered = safe_bridge
        .load_from_store(&store, ModProfileDeltaStoreLoadMode::SafeRecover)
        .expect("safe recover");
    assert!(!recovered.degraded_to_baseline);
    assert_eq!(recovered.loaded_snapshot_seq, Some(1));
    assert!(matches!(
        recovered.recovery_source,
        Some(
            ModProfileDeltaPatchRecoverySource::Backup
                | ModProfileDeltaPatchRecoverySource::History
        )
    ));
    assert!(recovered.quarantined_count >= 1);
    assert_eq!(
        safe_bridge.active_asset_snapshot().snapshot_digest_blake3,
        v2.snapshot_digest_blake3
    );

    // Corrupt active + backup + history -> SafeRecover degrades cleanly to initial baseline
    fs::write(store.active_path(), "BROKEN_ACTIVE").expect("corrupt active");
    if store.active_backup_path().exists() {
        fs::write(store.active_backup_path(), "BROKEN_BAK").expect("corrupt bak");
    }
    if store.history_dir().exists() {
        for entry in fs::read_dir(store.history_dir()).expect("read history dir") {
            let entry = entry.expect("dir entry");
            if entry.path().is_file() {
                fs::write(entry.path(), "BROKEN_HIST").expect("corrupt history file");
            }
        }
    }

    let mut degraded_bridge = ModProfileDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModProfileDeltaRuntimePolicy::default(),
    )
    .expect("degraded bridge");
    let degraded = degraded_bridge
        .load_from_store(&store, ModProfileDeltaStoreLoadMode::SafeRecover)
        .expect("safe recover degrade");
    assert!(degraded.degraded_to_baseline);
    assert_eq!(degraded.loaded_snapshot_seq, None);
    assert_eq!(
        degraded_bridge
            .active_asset_snapshot()
            .snapshot_digest_blake3,
        base.snapshot_digest_blake3
    );
    assert!(degraded_bridge.diagnostics().iter().any(|d| {
        d.code == ModProfileDeltaRuntimeDiagnosticCode::StoreCorruptDegradedToBaseline
    }));
    assert!(
        degraded_bridge
            .events()
            .iter()
            .any(|e| e.kind == ModProfileDeltaEventKind::DegradedToBaseline)
    );
}

#[test]
fn integration_protected_profile_core_mod_gate_and_dual_digest_tamper_detection() {
    let base = build_baseline_snapshot(1);
    let mut bridge = ModProfileDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModProfileDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");

    let core_id = ModId::parse("core_framework").expect("core id");
    let extra_core = ModId::parse("anti_cheat_core").expect("extra core");

    // Mutate Locked profile ("tournament"), disable core mod in it, and add a new core_mod_id
    let mutated_locked = ModProfileRecord::new("tournament", "Tournament Unlocked")
        .with_protection(ModProfileProtectionPolicy::Locked)
        .with_mod(ModProfileModEntry::new(
            core_id.clone(),
            false,
            true,
            0,
            "1.0.0",
        ));

    let risky_target = ModProfileSetSnapshot::builder("ws-mod-profile-int", 2)
        .default_profile_id("default")
        .active_profile_id("custom_play")
        .profile(base.profiles.get("default").expect("default").clone())
        .profile(mutated_locked)
        .profile(base.profiles.get("custom_play").expect("custom").clone())
        .core_mod(core_id)
        .core_mod(extra_core)
        .build()
        .expect("build risky target");

    let patch = plan_mod_profile_delta(&base, &risky_target).expect("plan risky patch");
    let decision = bridge
        .evaluate_asset_patch_gate(&patch)
        .expect("evaluate gate");
    assert_eq!(
        decision.verdict,
        ModProfileDeltaGateVerdict::ApprovalRequired
    );
    assert!(decision.protected_profiles_touched.contains("tournament"));
    assert!(decision.core_mods_touched.contains("core_framework"));
    assert!(decision.core_mod_policy_changes.contains("anti_cheat_core"));

    assert!(matches!(
        bridge.apply_asset_patch(&patch, None, ModProfileDeltaHotSwapFault::None),
        Err(ModProfileDeltaBridgeError::ApprovalRequired(_))
    ));

    // Tampered asset patch self-digest must fail with DigestMismatch / AssetDeltaError
    let mut tampered_patch = patch.clone();
    tampered_patch.patch_digest_blake3[0] ^= 0xff;
    assert!(bridge.evaluate_asset_patch_gate(&tampered_patch).is_err());

    // Tampered store snapshot payload/content BLAKE3 must fail with DigestMismatch
    let mut store_snap = ModProfileDeltaPatchSnapshot::from_baselines(
        "store-snap-1",
        1,
        "qa",
        "test tamper",
        None,
        bridge.active_store_baseline(),
        bridge.active_store_baseline(),
        BTreeMap::new(),
    )
    .expect("build store snap");
    store_snap.payload_blake3_hex = "0".repeat(64);
    assert!(matches!(
        bridge.evaluate_store_snapshot_gate(&store_snap),
        Err(ModProfileDeltaBridgeError::DigestMismatch {
            subject: "store snapshot payload_blake3_hex",
            ..
        })
    ));

    // Approve all three gates and apply cleanly
    let mut policy = bridge.policy().clone();
    policy.audit_gate_policy = ModProfileDeltaAuditGatePolicy::AllowAllValidated;
    policy
        .approved_locked_profile_ids
        .insert(String::from("tournament"));
    policy
        .approved_core_mod_ids
        .insert(String::from("core_framework"));
    policy.allow_core_mod_policy_change = true;
    bridge.set_policy(policy).expect("set approved policy");

    let applied = bridge
        .apply_asset_patch(&patch, None, ModProfileDeltaHotSwapFault::None)
        .expect("approved risky patch succeeds");
    assert!(applied.gate_decision.is_allowed());
    assert_eq!(bridge.active_asset_snapshot().revision, 2);
}

#[test]
fn integration_pie_isolation_blocks_persistence_and_restores_bit_exact() {
    let dir = TempStoreDir::new("pie_isolation");
    let store = ModProfileDeltaPatchStore::open(&dir.path).expect("open store");

    let base = build_baseline_snapshot(1);
    let v2 = build_custom_v2_snapshot();
    let v3 = build_custom_v3_snapshot();

    let mut bridge =
        ModProfileDeltaPatchRuntimeBridge::new(base, ModProfileDeltaRuntimePolicy::default())
            .expect("create bridge");
    assert_eq!(
        bridge.participant_name(),
        MOD_PROFILE_DELTA_BRIDGE_PARTICIPANT_NAME
    );

    let req1 = ModProfileDeltaPersistRequest::new(&store, "host-v2", 1, "editor", "host commit");
    bridge
        .hot_swap_to_target_snapshot(&v2, Some(&req1), ModProfileDeltaHotSwapFault::None)
        .expect("host commit v2");
    bridge.advance_logical_tick(100);

    let host_hash = bridge.state_hash();
    let host_snap = bridge.capture_runtime_snapshot();
    let host_ron = host_snap.to_canonical_ron();
    let host_json = host_snap.to_deterministic_json(true);

    // Enter PIE
    let pre_pie = bridge.enter_pie_session().expect("enter PIE");
    assert_eq!(pre_pie, host_hash);
    assert!(bridge.is_in_pie_session());

    // Persistence writes are blocked during PIE
    let blocked_req = ModProfileDeltaPersistRequest::new(&store, "pie-v3", 2, "pie", "blocked");
    assert!(matches!(
        bridge.hot_swap_to_target_snapshot(
            &v3,
            Some(&blocked_req),
            ModProfileDeltaHotSwapFault::None
        ),
        Err(ModProfileDeltaBridgeError::PiePersistenceBlocked)
    ));
    assert!(matches!(
        bridge.rollback_to_store_sequence(&store, 1, "pie-rb", "pie", "blocked"),
        Err(ModProfileDeltaBridgeError::PiePersistenceBlocked)
    ));

    // In-memory PIE trial hot-swap works and mutates PIE state only
    bridge
        .hot_swap_to_target_snapshot(&v3, None, ModProfileDeltaHotSwapFault::None)
        .expect("in-memory PIE trial hot-swap");
    assert_eq!(bridge.status_summary().active_profile_id, "hardcore");
    assert_ne!(bridge.state_hash(), host_hash);

    // Reset PIE state returns to host profile while remaining in PIE
    bridge.reset_pie_state();
    assert!(bridge.is_in_pie_session());
    assert_eq!(bridge.status_summary().active_profile_id, "custom_play");

    // Exit PIE restores bit-exact host state with zero event/diagnostic/tx leakage
    let restored = bridge.exit_pie_session().expect("exit PIE");
    assert!(!bridge.is_in_pie_session());
    assert_eq!(restored, host_hash);
    let after_snap = bridge.capture_runtime_snapshot();
    assert_eq!(after_snap, host_snap);
    assert_eq!(after_snap.to_canonical_ron(), host_ron);
    assert_eq!(after_snap.to_deterministic_json(true), host_json);

    // On-disk store remained completely untouched during PIE
    let disk_active = store.load_active().expect("load active").expect("some");
    assert_eq!(disk_active.sequence, 1);
    assert_eq!(disk_active.patch_id, "host-v2");
}

#[test]
fn integration_canonical_ron_and_deterministic_json_roundtrip_and_history_replay() {
    let dir = TempStoreDir::new("ron_json_replay");
    let store = ModProfileDeltaPatchStore::open(&dir.path).expect("open store");

    let base = build_baseline_snapshot(1);
    let v2 = build_custom_v2_snapshot();
    let v3 = build_custom_v3_snapshot();

    let mut bridge = ModProfileDeltaPatchRuntimeBridge::new(
        base.clone(),
        ModProfileDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");

    // Save incremental chain (base -> v2 at seq 1, v2 -> v3 at seq 2) directly into store
    let base_store = bridge.active_store_baseline().clone();
    bridge
        .hot_swap_to_target_snapshot(&v2, None, ModProfileDeltaHotSwapFault::None)
        .expect("mem v2");
    let v2_store = bridge.active_store_baseline().clone();
    bridge
        .hot_swap_to_target_snapshot(&v3, None, ModProfileDeltaHotSwapFault::None)
        .expect("mem v3");
    let v3_store = bridge.active_store_baseline().clone();

    let s1 = ModProfileDeltaPatchSnapshot::from_baselines(
        "inc-1",
        1,
        "qa",
        "step 1",
        None,
        &base_store,
        &v2_store,
        BTreeMap::new(),
    )
    .expect("s1");
    let r1 = store.save_snapshot(&s1).expect("save s1");
    let s2 = ModProfileDeltaPatchSnapshot::from_baselines(
        "inc-2",
        2,
        "qa",
        "step 2",
        Some(r1.content_blake3_hex),
        &v2_store,
        &v3_store,
        BTreeMap::new(),
    )
    .expect("s2");
    store.save_snapshot(&s2).expect("save s2");

    let mut replayer =
        ModProfileDeltaPatchRuntimeBridge::new(base, ModProfileDeltaRuntimePolicy::default())
            .expect("create replayer");
    let replay_out = replayer
        .replay_store_history(&store, None)
        .expect("replay history");
    assert_eq!(replay_out.store_replay_report.applied_sequences, vec![1, 2]);
    assert_eq!(
        replayer.active_asset_snapshot().snapshot_digest_blake3,
        v3.snapshot_digest_blake3
    );

    // Canonical LF RON & deterministic JSON roundtrip with dirty buffer reuse
    let snap = replayer.capture_runtime_snapshot();
    let mut ron_buf = String::from("PREEXISTING_GARBAGE_RON");
    snap.to_canonical_ron_into(&mut ron_buf);
    assert!(!ron_buf.contains('\r'));
    assert!(ron_buf.ends_with('\n'));
    assert_eq!(
        ModProfileDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("RON roundtrip"),
        snap
    );

    let mut json_buf = String::from("PREEXISTING_GARBAGE_JSON");
    snap.to_deterministic_json_into(&mut json_buf, false);
    assert!(!json_buf.contains('\r'));
    assert!(json_buf.ends_with('\n'));
    assert_eq!(
        ModProfileDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("JSON compact roundtrip"),
        snap
    );
}
