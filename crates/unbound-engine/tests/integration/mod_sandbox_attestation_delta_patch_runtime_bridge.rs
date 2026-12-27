use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::ModId;
use unbound_engine::assets::mod_sandbox_attestation_delta_patch::{
    ModSandboxAttestationRecord, ModSandboxRevocationEntry, ModSandboxRevocationKey,
    ModSandboxRevocationSeverity, ModSandboxRevocationTargetKind, ModSandboxSignaturePolicy,
    ModSandboxTrustAnchor, ModSandboxTrustBaselineSnapshot, ModSandboxTrustTier,
    plan_mod_sandbox_attestation_delta,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::mod_sandbox_attestation_delta_patch_store::{
    ModSandboxAttestationDeltaAuditStatus, ModSandboxAttestationDeltaLockPolicy,
    ModSandboxAttestationDeltaOpKind, ModSandboxAttestationDeltaPatchBuildParams,
    ModSandboxAttestationDeltaPatchFaultInjection, ModSandboxAttestationDeltaPatchRecoverySource,
    ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStore,
    ModSandboxAttestationDeltaPreflightAudit, ModSandboxAttestationDeltaRecord,
    ModSandboxAttestationDeltaRecordDelta, ModSandboxAttestationDeltaSignaturePolicy,
    ModSandboxAttestationDeltaTrustTier,
};
use unbound_engine::prelude::{
    MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_PARTICIPANT_NAME, ModSandboxAttestationAuditGatePolicy,
    ModSandboxAttestationBridgeError, ModSandboxAttestationDeltaPatchRuntimeBridge,
    ModSandboxAttestationDeltaRuntimePolicy, ModSandboxAttestationDeltaRuntimeSnapshot,
    ModSandboxAttestationDiagnosticCode, ModSandboxAttestationEventKind,
    ModSandboxAttestationGateVerdict, ModSandboxAttestationHotSwapFault,
    ModSandboxAttestationStoreLoadMode, ModSandboxAttestationTxStatus,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!(
            "unbound_mod_sandbox_attestation_bridge_{prefix}_{pid}_{id}"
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

fn digest_byte(b: u8) -> [u8; 32] {
    [b; 32]
}

fn digest_hex(b: u8) -> String {
    unbound_engine::core::hash_to_hex(&[b; 32])
}

fn make_anchor(
    anchor_id: &str,
    issuer_id: &str,
    tier: ModSandboxTrustTier,
    sig: ModSandboxSignaturePolicy,
    protected_core: bool,
    seed: u8,
) -> ModSandboxTrustAnchor {
    let mut prefixes = BTreeSet::new();
    prefixes.insert(String::from("core."));
    prefixes.insert(String::from("community."));
    ModSandboxTrustAnchor {
        anchor_id: anchor_id.to_owned(),
        issuer_id: issuer_id.to_owned(),
        public_key_digest_blake3: digest_byte(seed),
        trust_tier: tier,
        signature_policy: sig,
        max_chain_depth: 3,
        protected_core,
        allowed_mod_prefixes: prefixes,
    }
}

fn make_attestation(
    mod_id: &str,
    issuer_id: &str,
    anchor_id: &str,
    tier: ModSandboxTrustTier,
    sig: ModSandboxSignaturePolicy,
    protected_core: bool,
    seed: u8,
) -> ModSandboxAttestationRecord {
    ModSandboxAttestationRecord {
        mod_id: ModId::parse(mod_id).expect("valid mod id"),
        issuer_id: issuer_id.to_owned(),
        anchor_id: anchor_id.to_owned(),
        attestation_digest_blake3: digest_byte(seed),
        package_digest_blake3: digest_byte(seed.wrapping_add(1)),
        policy_digest_blake3: digest_byte(seed.wrapping_add(2)),
        issued_epoch: 100,
        valid_until_epoch: 1000,
        trust_tier: tier,
        signature_policy: sig,
        protected_core,
    }
}

fn build_baseline_asset() -> ModSandboxTrustBaselineSnapshot {
    ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("sandbox-trust-main")
        .with_baseline_sequence(1)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchor(make_anchor(
            "anchor.core",
            "issuer.unbound",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
            0x11,
        ))
        .add_trust_anchor(make_anchor(
            "anchor.community",
            "issuer.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x22,
        ))
        .add_attestation_record(make_attestation(
            "core.sandbox",
            "issuer.unbound",
            "anchor.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
            0x31,
        ))
        .add_attestation_record(make_attestation(
            "community.weather",
            "issuer.community",
            "anchor.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x41,
        ))
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.bad_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Critical,
                revoked_at_epoch: 120,
                reason: String::from("confirmed sandbox escape exploit"),
            },
        )
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.legacy_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Advisory,
                revoked_at_epoch: 125,
                reason: String::from("deprecated manifest schema"),
            },
        )
        .build()
        .expect("valid baseline asset snapshot")
}

fn build_v2_asset() -> ModSandboxTrustBaselineSnapshot {
    ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("sandbox-trust-main")
        .with_baseline_sequence(2)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchor(make_anchor(
            "anchor.core",
            "issuer.unbound",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
            0x11,
        ))
        .add_trust_anchor(make_anchor(
            "anchor.community",
            "issuer.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x22,
        ))
        .add_attestation_record(make_attestation(
            "core.sandbox",
            "issuer.unbound",
            "anchor.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
            0x31,
        ))
        .add_attestation_record(make_attestation(
            "community.weather",
            "issuer.community",
            "anchor.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x41,
        ))
        .add_attestation_record(make_attestation(
            "community.biome",
            "issuer.community",
            "anchor.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x51,
        ))
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.bad_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Critical,
                revoked_at_epoch: 120,
                reason: String::from("confirmed sandbox escape exploit"),
            },
        )
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.legacy_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Advisory,
                revoked_at_epoch: 125,
                reason: String::from("deprecated manifest schema"),
            },
        )
        .build()
        .expect("valid v2 asset snapshot")
}

fn build_v3_asset() -> ModSandboxTrustBaselineSnapshot {
    ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("sandbox-trust-main")
        .with_baseline_sequence(3)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchor(make_anchor(
            "anchor.core",
            "issuer.unbound",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
            0x11,
        ))
        .add_trust_anchor(make_anchor(
            "anchor.community",
            "issuer.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x22,
        ))
        .add_attestation_record(make_attestation(
            "core.sandbox",
            "issuer.unbound",
            "anchor.core",
            ModSandboxTrustTier::CoreSystem,
            ModSandboxSignaturePolicy::HardwareRooted,
            true,
            0x31,
        ))
        .add_attestation_record(make_attestation(
            "community.weather",
            "issuer.community",
            "anchor.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x41,
        ))
        .add_attestation_record(make_attestation(
            "community.biome",
            "issuer.community",
            "anchor.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x51,
        ))
        .add_attestation_record(make_attestation(
            "community.audio",
            "issuer.community",
            "anchor.community",
            ModSandboxTrustTier::Verified,
            ModSandboxSignaturePolicy::Ed25519,
            false,
            0x61,
        ))
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.bad_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Critical,
                revoked_at_epoch: 120,
                reason: String::from("confirmed sandbox escape exploit"),
            },
        )
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.legacy_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Advisory,
                revoked_at_epoch: 125,
                reason: String::from("deprecated manifest schema"),
            },
        )
        .build()
        .expect("valid v3 asset snapshot")
}

#[test]
fn hot_swap_fault_injection_and_deterministic_rollbacks() {
    let tmp = TempStoreDir::new("hotswap_rb");
    let store = ModSandboxAttestationDeltaPatchStore::open(&tmp.path).expect("open store");
    let baseline = build_baseline_asset();
    let v2 = build_v2_asset();
    let v3 = build_v3_asset();

    let mut bridge = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline.clone(),
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");

    // 1. 空库加载：Strict 与 SafeRecover 均激活干净基线。
    let load_empty = bridge
        .load_from_store(&store, ModSandboxAttestationStoreLoadMode::Strict)
        .expect("load empty store strict");
    assert_eq!(load_empty.loaded_snapshot_seq, None);
    assert!(!load_empty.degraded_to_baseline);
    assert_eq!(
        load_empty.active_baseline_digest_hex,
        baseline.baseline_digest_hex()
    );

    // 2. 故障注入：FailBeforeCommit 保证内存与磁盘零污染。
    let pre_hash = bridge.runtime_state_digest_blake3();
    let err_before = bridge
        .hot_swap_to_target_baseline(
            &v2,
            1,
            Some((&store, "patch-v2", 1, "add biome")),
            ModSandboxAttestationHotSwapFault::FailBeforeCommit,
        )
        .expect_err("FailBeforeCommit must fail");
    assert!(matches!(
        err_before,
        ModSandboxAttestationBridgeError::FaultInjected {
            stage: "before_commit",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_hash);
    assert!(store.load_active().is_err());

    // 3. 故障注入：FailDuringStorePersist 保证内存与磁盘零污染。
    let err_persist = bridge
        .hot_swap_to_target_baseline(
            &v2,
            1,
            Some((&store, "patch-v2", 1, "add biome")),
            ModSandboxAttestationHotSwapFault::FailDuringStorePersist(
                ModSandboxAttestationDeltaPatchFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("FailDuringStorePersist must fail");
    assert!(matches!(
        err_persist,
        ModSandboxAttestationBridgeError::FaultInjected {
            stage: "store_persist",
            ..
        }
    ));
    assert_eq!(bridge.runtime_state_digest_blake3(), pre_hash);
    assert!(store.load_active().is_err());

    // 4. 正常热切换落盘 v2 (seq=1) 与 v3 (seq=2)。
    bridge.advance_logical_tick(10);
    let out_v2 = bridge
        .hot_swap_to_target_baseline(
            &v2,
            1,
            Some((&store, "patch-v2", 1, "add community.biome")),
            ModSandboxAttestationHotSwapFault::None,
        )
        .expect("hot-swap to v2");
    assert_eq!(out_v2.tx.status, ModSandboxAttestationTxStatus::Committed);
    assert!(out_v2.tx.persisted_to_store);
    assert_eq!(bridge.active_asset_baseline().baseline_sequence, 2);
    assert_eq!(bridge.active_patch_id(), Some("patch-v2"));
    assert_eq!(bridge.active_store_sequence(), Some(1));
    assert_eq!(bridge.rollback_depth(), 1);

    bridge.advance_logical_tick(10);
    let out_v3 = bridge
        .hot_swap_to_target_baseline(
            &v3,
            2,
            Some((&store, "patch-v3", 2, "add community.audio")),
            ModSandboxAttestationHotSwapFault::None,
        )
        .expect("hot-swap to v3");
    assert_eq!(out_v3.tx.status, ModSandboxAttestationTxStatus::Committed);
    assert_eq!(bridge.active_asset_baseline().baseline_sequence, 3);
    assert_eq!(bridge.active_patch_id(), Some("patch-v3"));
    assert_eq!(bridge.active_store_sequence(), Some(2));
    assert_eq!(bridge.rollback_depth(), 2);

    // 5. 本地逆补丁回滚（v3 -> v2）。
    let rb_local = bridge
        .rollback_last_transaction()
        .expect("rollback last tx locally");
    assert_eq!(
        rb_local.tx.status,
        ModSandboxAttestationTxStatus::RolledBack
    );
    assert_eq!(
        rb_local.restored_baseline_digest_hex,
        v2.baseline_digest_hex()
    );
    assert_eq!(bridge.active_asset_baseline().baseline_sequence, 2);
    assert_eq!(bridge.rollback_depth(), 1);

    // 6. 持久化按 seq 与按 patch_id 确定性回滚。
    let rb_seq2 = bridge
        .rollback_to_store_sequence(&store, 2)
        .expect("rollback to seq=2");
    assert_eq!(rb_seq2.target_store_sequence, Some(2));
    assert_eq!(
        rb_seq2.restored_baseline_digest_hex,
        v3.baseline_digest_hex()
    );
    assert_eq!(store.load_active().expect("active").sequence, 2);

    let rb_pid = bridge
        .rollback_to_store_patch_id(&store, "patch-v2")
        .expect("rollback to patch-v2");
    assert_eq!(rb_pid.target_patch_id.as_deref(), Some("patch-v2"));
    assert_eq!(
        rb_pid.restored_baseline_digest_hex,
        v2.baseline_digest_hex()
    );
    assert_eq!(store.load_active().expect("active").patch_id, "patch-v2");
}

#[test]
fn strict_and_safe_recover_corruption_and_baseline_degradation() {
    let tmp = TempStoreDir::new("recover");
    let store = ModSandboxAttestationDeltaPatchStore::open(&tmp.path).expect("open store");
    let baseline = build_baseline_asset();
    let v2 = build_v2_asset();
    let v3 = build_v3_asset();

    let mut writer = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline.clone(),
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("create writer");
    writer
        .hot_swap_to_target_baseline(
            &v2,
            1,
            Some((&store, "patch-v2", 1, "v2")),
            ModSandboxAttestationHotSwapFault::None,
        )
        .expect("save v2");
    writer
        .hot_swap_to_target_baseline(
            &v3,
            2,
            Some((&store, "patch-v3", 2, "v3")),
            ModSandboxAttestationHotSwapFault::None,
        )
        .expect("save v3");

    // 破坏活跃快照，保留 .bak。
    fs::write(store.active_path(), "{corrupt active payload").expect("corrupt active");

    // Strict 模式直接失败。
    let mut strict_bridge = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline.clone(),
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("strict bridge");
    assert!(matches!(
        strict_bridge.load_from_store(&store, ModSandboxAttestationStoreLoadMode::Strict),
        Err(ModSandboxAttestationBridgeError::StoreError { .. })
    ));

    // SafeRecover 从 .bak 自愈恢复到 v2 (seq=1) 并记录诊断与事件。
    let mut safe_bridge = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline.clone(),
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("safe bridge");
    let recovered = safe_bridge
        .load_from_store(&store, ModSandboxAttestationStoreLoadMode::SafeRecover)
        .expect("safe recover from bak");
    assert!(!recovered.degraded_to_baseline);
    assert_eq!(
        recovered.recovery_source,
        Some(ModSandboxAttestationDeltaPatchRecoverySource::Backup)
    );
    assert_eq!(recovered.loaded_snapshot_seq, Some(1));
    assert!(recovered.quarantined_count >= 1);
    assert!(
        safe_bridge
            .diagnostics()
            .iter()
            .any(|d| { d.code == ModSandboxAttestationDiagnosticCode::StoreRecoveredFromBackup })
    );
    assert!(
        safe_bridge
            .events()
            .iter()
            .any(|e| { e.kind == ModSandboxAttestationEventKind::RecoveredFromStore })
    );

    // 全部损坏（active + .bak + history）时，SafeRecover 干净降级到基线证明信任集。
    fs::write(store.active_path(), "corrupt-active").expect("corrupt active");
    fs::write(store.active_backup_path(), "corrupt-bak").expect("corrupt bak");
    if let Ok(entries) = fs::read_dir(store.history_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                fs::write(path, "corrupt-history").expect("corrupt history");
            }
        }
    }

    let mut degraded_bridge = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline.clone(),
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("degraded bridge");
    let degraded = degraded_bridge
        .load_from_store(&store, ModSandboxAttestationStoreLoadMode::SafeRecover)
        .expect("safe recover degrade to baseline");
    assert!(degraded.degraded_to_baseline);
    assert_eq!(degraded.loaded_snapshot_seq, None);
    assert_eq!(
        degraded.active_baseline_digest_hex,
        baseline.baseline_digest_hex()
    );
    assert!(degraded_bridge.diagnostics().iter().any(|d| {
        d.code == ModSandboxAttestationDiagnosticCode::StoreCorruptDegradedToBaseline
    }));
    assert!(
        degraded_bridge
            .events()
            .iter()
            .any(|e| { e.kind == ModSandboxAttestationEventKind::DegradedToBaseline })
    );
}

#[test]
fn dual_blake3_digest_and_approval_gate_verdicts() {
    let baseline = build_baseline_asset();
    let mut bridge = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline.clone(),
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");

    // 1. 篡改核心受保护 Mod 触发 ApprovalRequired。
    let mut mutated_core = make_attestation(
        "core.sandbox",
        "issuer.unbound",
        "anchor.core",
        ModSandboxTrustTier::CoreSystem,
        ModSandboxSignaturePolicy::HardwareRooted,
        true,
        0x99,
    );
    mutated_core.valid_until_epoch = 2000;
    let target_protected = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("sandbox-trust-main")
        .with_baseline_sequence(2)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchors(baseline.trust_anchors.values().cloned())
        .add_attestation_record(mutated_core)
        .add_attestation_record(
            baseline
                .attestation_records
                .get(&ModId::parse("community.weather").expect("mod"))
                .expect("weather")
                .clone(),
        )
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.bad_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Critical,
                revoked_at_epoch: 120,
                reason: String::from("confirmed sandbox escape exploit"),
            },
        )
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.legacy_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Advisory,
                revoked_at_epoch: 125,
                reason: String::from("deprecated manifest schema"),
            },
        )
        .build()
        .expect("target protected");
    let patch_protected =
        plan_mod_sandbox_attestation_delta(&baseline, &target_protected, 1).expect("plan");
    let decision_protected = bridge
        .evaluate_asset_patch_gate(&patch_protected)
        .expect("evaluate gate");
    assert_eq!(
        decision_protected.verdict,
        ModSandboxAttestationGateVerdict::ApprovalRequired
    );
    assert!(
        decision_protected
            .protected_mods_touched
            .contains("core.sandbox")
    );
    assert!(matches!(
        bridge.apply_asset_patch(
            &patch_protected,
            None,
            ModSandboxAttestationHotSwapFault::None
        ),
        Err(ModSandboxAttestationBridgeError::ApprovalRequired(_))
    ));

    // 加入审批白名单后放行。
    let mut approved_policy = bridge.policy().clone();
    approved_policy
        .approved_protected_mods
        .insert(String::from("core.sandbox"));
    bridge.set_policy(approved_policy).expect("set policy");
    let decision_approved = bridge
        .evaluate_asset_patch_gate(&patch_protected)
        .expect("evaluate approved");
    assert_eq!(
        decision_approved.verdict,
        ModSandboxAttestationGateVerdict::Allowed
    );

    // 2. 移除高危（Critical）撤销条目直接触发 Blocked。
    let target_remove_critical = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id("sandbox-trust-main")
        .with_baseline_sequence(2)
        .with_minimum_trust_tier(ModSandboxTrustTier::Community)
        .add_trust_anchors(baseline.trust_anchors.values().cloned())
        .add_attestation_records(baseline.attestation_records.values().cloned())
        .add_revocation(
            ModSandboxRevocationKey {
                kind: ModSandboxRevocationTargetKind::ModId,
                target: String::from("community.legacy_mod"),
            },
            ModSandboxRevocationEntry {
                severity: ModSandboxRevocationSeverity::Advisory,
                revoked_at_epoch: 125,
                reason: String::from("deprecated manifest schema"),
            },
        )
        .build()
        .expect("target remove critical");
    let patch_critical =
        plan_mod_sandbox_attestation_delta(&baseline, &target_remove_critical, 1).expect("plan");
    let decision_critical = bridge
        .evaluate_asset_patch_gate(&patch_critical)
        .expect("evaluate critical");
    assert_eq!(
        decision_critical.verdict,
        ModSandboxAttestationGateVerdict::Blocked
    );
    assert_eq!(decision_critical.high_risk_revocation_removals, 1);

    // 3. 持久化快照双层 BLAKE3 摘要篡改检测 + 审计状态门禁检测。
    let store_base = bridge.active_store_baseline().clone();
    let mut deltas = BTreeMap::new();
    deltas.insert(
        String::from("community.extra"),
        ModSandboxAttestationDeltaRecordDelta {
            mod_id: String::from("community.extra"),
            op: ModSandboxAttestationDeltaOpKind::Add,
            before_record: None,
            after_record: Some(ModSandboxAttestationDeltaRecord {
                mod_id: String::from("community.extra"),
                issuer_id: String::from("issuer.community"),
                anchor_id: String::from("anchor.community"),
                attestation_digest_blake3_hex: digest_hex(0x71),
                package_digest_blake3_hex: digest_hex(0x72),
                policy_digest_blake3_hex: digest_hex(0x73),
                issued_epoch: 100,
                valid_until_epoch: 900,
                trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
                signature_policy: ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
                lock_policy: ModSandboxAttestationDeltaLockPolicy::Unlocked,
                notes: String::new(),
            }),
            reason: String::from("add extra mod"),
        },
    );
    let mut store_snap = ModSandboxAttestationDeltaPatchSnapshot::build(
        ModSandboxAttestationDeltaPatchBuildParams {
            patch_id: String::from("store-snap-1"),
            sequence: 1,
            logical_timestamp_ticks: 42,
            base_baseline_id: store_base.baseline_id.clone(),
            base_baseline_sequence: store_base.sequence,
            base_baseline_blake3_hex: store_base.baseline_blake3_hex.clone(),
            base_minimum_trust_tier: store_base.minimum_trust_tier,
            target_baseline_sequence: store_base.sequence + 1,
            target_minimum_trust_tier: store_base.minimum_trust_tier,
            anchor_deltas: BTreeMap::new(),
            attestation_deltas: deltas,
            revocation_deltas: BTreeMap::new(),
            preflight_audit: ModSandboxAttestationDeltaPreflightAudit {
                status: ModSandboxAttestationDeltaAuditStatus::Warning,
                ..ModSandboxAttestationDeltaPreflightAudit::default()
            },
            notes: String::from("warning audit test"),
        },
    )
    .expect("build store snapshot");

    // StrictApprovedOnly 下 Warning 触发 ApprovalRequired。
    let strict_audit_policy = ModSandboxAttestationDeltaRuntimePolicy {
        audit_gate_policy: ModSandboxAttestationAuditGatePolicy::StrictApprovedOnly,
        ..ModSandboxAttestationDeltaRuntimePolicy::default()
    };
    bridge
        .set_policy(strict_audit_policy)
        .expect("set strict audit policy");
    let warning_decision = bridge
        .evaluate_store_snapshot_gate(&store_snap)
        .expect("evaluate warning snap");
    assert_eq!(
        warning_decision.verdict,
        ModSandboxAttestationGateVerdict::ApprovalRequired
    );

    // 篡改内层 payload_blake3_hex 立即触发 DigestMismatch。
    store_snap.payload_blake3_hex = digest_hex(0xEE);
    assert!(matches!(
        bridge.evaluate_store_snapshot_gate(&store_snap),
        Err(ModSandboxAttestationBridgeError::DigestMismatch {
            subject: "store snapshot payload_blake3_hex",
            ..
        })
    ));
}

#[test]
fn pie_participant_session_isolation_and_bit_exact_restore() {
    let tmp = TempStoreDir::new("pie");
    let store = ModSandboxAttestationDeltaPatchStore::open(&tmp.path).expect("open store");
    let baseline = build_baseline_asset();
    let v2 = build_v2_asset();
    let v3 = build_v3_asset();

    let mut bridge = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline.clone(),
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");
    bridge
        .hot_swap_to_target_baseline(
            &v2,
            1,
            Some((&store, "patch-v2", 1, "host v2")),
            ModSandboxAttestationHotSwapFault::None,
        )
        .expect("apply host v2");

    assert_eq!(
        bridge.participant_name(),
        MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_PARTICIPANT_NAME
    );
    let pre_pie_hash = bridge.state_hash();
    let pre_pie_history_len = bridge.history().len();
    let pre_pie_events_len = bridge.events().len();
    let pre_pie_diags_len = bridge.diagnostics().len();

    // 进入 PIE 会话。
    bridge.capture_pie_snapshot();
    assert!(bridge.is_in_pie_session());

    // PIE 期间写盘默认被阻断。
    let persist_err = bridge
        .hot_swap_to_target_baseline(
            &v3,
            2,
            Some((&store, "patch-v3-pie", 2, "must block")),
            ModSandboxAttestationHotSwapFault::None,
        )
        .expect_err("PIE store write must be blocked");
    assert!(matches!(
        persist_err,
        ModSandboxAttestationBridgeError::PiePersistenceBlocked
    ));
    assert_eq!(store.load_active().expect("active").patch_id, "patch-v2");

    // PIE 期间允许纯内存沙箱试运行热切换。
    let mem_out = bridge
        .hot_swap_to_target_baseline(&v3, 2, None, ModSandboxAttestationHotSwapFault::None)
        .expect("in-memory PIE trial hot-swap");
    assert_eq!(
        mem_out.tx.status,
        ModSandboxAttestationTxStatus::CommittedInMemoryOnly
    );
    assert!(mem_out.tx.in_pie_session);
    assert_eq!(bridge.active_asset_baseline().baseline_sequence, 3);
    assert_ne!(bridge.state_hash(), pre_pie_hash);

    // PIE 重置：恢复到宿主快照基线且仍处于 PIE 中。
    bridge.reset_pie_state();
    assert!(bridge.is_in_pie_session());
    assert_eq!(bridge.active_asset_baseline().baseline_sequence, 2);

    // 退出 PIE：位级还原宿主状态，零事件/诊断/事务泄露。
    bridge.restore_pie_snapshot();
    assert!(!bridge.is_in_pie_session());
    assert_eq!(bridge.state_hash(), pre_pie_hash);
    assert_eq!(bridge.history().len(), pre_pie_history_len);
    assert_eq!(bridge.events().len(), pre_pie_events_len);
    assert_eq!(bridge.diagnostics().len(), pre_pie_diags_len);
    assert_eq!(bridge.active_patch_id(), Some("patch-v2"));
}

#[test]
fn canonical_ron_and_json_roundtrip_buffer_reuse_and_tamper_rejection() {
    let baseline = build_baseline_asset();
    let v2 = build_v2_asset();
    let mut bridge = ModSandboxAttestationDeltaPatchRuntimeBridge::new(
        baseline,
        ModSandboxAttestationDeltaRuntimePolicy::default(),
    )
    .expect("create bridge");
    bridge.advance_logical_tick(77);
    bridge
        .hot_swap_to_target_baseline(&v2, 1, None, ModSandboxAttestationHotSwapFault::None)
        .expect("apply v2 in-memory");

    let snap = bridge.capture_runtime_snapshot();
    assert!(snap.verify_self_digest());

    // 1. 规范 LF RON 往返与 *_into 缓冲复用。
    let ron_a = snap.to_canonical_ron();
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));
    let mut ron_buf = String::from("stale-buffer-content");
    snap.to_canonical_ron_into(&mut ron_buf);
    assert_eq!(ron_buf, ron_a);
    let parsed_ron =
        ModSandboxAttestationDeltaRuntimeSnapshot::from_ron_str(&ron_a).expect("parse ron");
    assert_eq!(parsed_ron, snap);

    // 2. 确定性 JSON 往返（紧凑与美化）与 *_into 缓冲复用。
    let json_pretty = snap.to_deterministic_json(true);
    assert!(!json_pretty.contains('\r'));
    assert!(json_pretty.ends_with('\n'));
    let mut json_buf = String::from("stale-json");
    snap.to_deterministic_json_into(&mut json_buf, false);
    assert_eq!(json_buf, snap.to_deterministic_json(false));
    let parsed_json_pretty = ModSandboxAttestationDeltaRuntimeSnapshot::from_json_str(&json_pretty)
        .expect("parse pretty");
    let parsed_json_compact =
        ModSandboxAttestationDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("parse compact");
    assert_eq!(parsed_json_pretty, snap);
    assert_eq!(parsed_json_compact, snap);

    // 3. 未知字段拒绝。
    let bad_unknown_json = json_buf.replacen(
        "\"schema_version\":1,",
        "\"schema_version\":1,\"unknown_extra\":123,",
        1,
    );
    assert!(matches!(
        ModSandboxAttestationDeltaRuntimeSnapshot::from_json_str(&bad_unknown_json),
        Err(ModSandboxAttestationBridgeError::ParseError { format: "JSON", .. })
    ));

    let bad_unknown_ron = ron_a.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    unknown_extra: 123,",
        1,
    );
    assert!(matches!(
        ModSandboxAttestationDeltaRuntimeSnapshot::from_ron_str(&bad_unknown_ron),
        Err(ModSandboxAttestationBridgeError::ParseError { format: "RON", .. })
    ));

    // 4. 重复键拒绝。
    let dup_json = json_buf.replacen(
        "\"schema_version\":1,",
        "\"schema_version\":1,\"schema_version\":1,",
        1,
    );
    assert!(matches!(
        ModSandboxAttestationDeltaRuntimeSnapshot::from_json_str(&dup_json),
        Err(ModSandboxAttestationBridgeError::ParseError { format: "JSON", .. })
    ));

    let dup_ron = ron_a.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    schema_version: 1,",
        1,
    );
    assert!(matches!(
        ModSandboxAttestationDeltaRuntimeSnapshot::from_ron_str(&dup_ron),
        Err(ModSandboxAttestationBridgeError::ParseError { format: "RON", .. })
    ));

    // 5. 自摘要篡改检测。
    let tampered_json = json_buf.replacen("\"logical_tick\":77,", "\"logical_tick\":78,", 1);
    assert!(matches!(
        ModSandboxAttestationDeltaRuntimeSnapshot::from_json_str(&tampered_json),
        Err(ModSandboxAttestationBridgeError::TamperedSnapshot { .. })
    ));
}
