use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::mod_manifest::{ModId, ModSemVer};
use unbound_engine_assets::mod_manifest_lockfile_delta_patch::{
    ModLockfileAssetChecksum, ModLockfileCompatConstraint, ModLockfileDependencyRef,
    ModLockfileSignatureStatus, ModLockfileSourceKind, ModLockfileSourceRecord,
    ModManifestLockLevel, ModManifestLockfileDeltaPreflightOptions, ModManifestLockfileEntry,
    ModManifestLockfileSnapshot, plan_mod_manifest_lockfile_delta,
};
use unbound_engine_inspector::{
    MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE, ModLockfileProtectedModOpKindView,
    ModLockfileSignatureStatusView, ModManifestLockLevelView,
    ModManifestLockfileDeltaApprovalStatusView, ModManifestLockfileDeltaAuditStatusView,
    ModManifestLockfileDeltaEntrySortOrder, ModManifestLockfileDeltaOpKindView,
    ModManifestLockfileDeltaPatchAlertKind, ModManifestLockfileDeltaPatchFilter,
    ModManifestLockfileDeltaPatchHealthStatus, ModManifestLockfileDeltaPatchPanel,
    ModManifestLockfileDeltaPatchPanelInput, ModManifestLockfileDeltaPatchPanelSnapshot,
    ModManifestLockfileDeltaPatchSnapshotInput, ModManifestLockfileDeltaPatchSortOrder,
    ModManifestLockfileDeltaPatchVersionDiff, ModManifestLockfileDeltaRiskTransitionKind,
    ModManifestLockfileDeltaRollbackReadiness, ModManifestLockfileDeltaValidationReport,
    simulate_mod_manifest_lockfile_delta_apply_and_rollback,
};

fn hex_from_seed(seed: &str) -> String {
    let bytes = *blake3::hash(seed.as_bytes()).as_bytes();
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn make_assets_entry(
    id: &str,
    ver: (u32, u32, u32),
    load_order: u32,
    lock_level: ModManifestLockLevel,
    signature_status: ModLockfileSignatureStatus,
) -> ModManifestLockfileEntry {
    let mut assets = BTreeMap::new();
    assets.insert(
        format!("textures/{id}_albedo.png"),
        ModLockfileAssetChecksum::from_bytes(format!("pixel:{id}:{ver:?}").as_bytes()),
    );
    let (signer_fingerprint_hex, signature_blake3_hex) = match signature_status {
        ModLockfileSignatureStatus::TrustedSignature
        | ModLockfileSignatureStatus::PinnedKeySignature => (
            Some(hex_from_seed("signer-official")),
            Some(hex_from_seed(&format!("sig:{id}:{ver:?}"))),
        ),
        ModLockfileSignatureStatus::Unsigned | ModLockfileSignatureStatus::Revoked => (None, None),
    };
    ModManifestLockfileEntry {
        mod_id: ModId::parse(id.to_owned()).expect("valid mod id"),
        version: ModSemVer::new(ver.0, ver.1, ver.2),
        load_order,
        lock_level,
        manifest_blake3_hex: hex_from_seed(&format!("manifest:{id}:{ver:?}")),
        content_blake3_hex: hex_from_seed(&format!("content:{id}:{ver:?}")),
        assets,
        source: ModLockfileSourceRecord {
            source_kind: ModLockfileSourceKind::OfficialRegistry,
            source_uri: format!("https://mods.unbound.dev/pkg/{id}"),
            signature_status,
            signer_fingerprint_hex,
            signature_blake3_hex,
        },
        compat: ModLockfileCompatConstraint {
            min_engine_version: ModSemVer::new(0, 1, 0),
            max_engine_version: Some(ModSemVer::new(2, 0, 0)),
        },
        dependencies: Vec::new(),
        tags: BTreeSet::from([String::from("core")]),
        metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
    }
}

#[test]
fn empty_snapshot_and_validation_report_roundtrip() {
    let panel = ModManifestLockfileDeltaPatchPanel::from_input(
        &ModManifestLockfileDeltaPatchPanelInput::default(),
    );
    let snap = panel.snapshot();
    assert_eq!(snap.summary.total_snapshots, 0);
    assert_eq!(snap.summary.visible_snapshots, 0);
    assert_eq!(
        snap.summary.integrity_health_bps,
        MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == ModManifestLockfileDeltaPatchAlertKind::MissingActiveSnapshot)
    );

    let report = panel.export_validation_report();
    assert!(report.passed);
    report.verify_report_digest().expect("report digest ok");

    let mut buf = String::from("stale-buffer");
    report.to_canonical_ron_into(&mut buf).expect("ron");
    assert!(buf.ends_with('\n') && !buf.contains('\r'));
    let parsed_ron =
        ModManifestLockfileDeltaValidationReport::parse_ron_str(&buf).expect("parse ron");
    assert_eq!(parsed_ron, report);

    report.to_deterministic_json_into(&mut buf).expect("json");
    let parsed_json =
        ModManifestLockfileDeltaValidationReport::from_json_str(&buf).expect("parse json");
    assert_eq!(parsed_json, report);

    // 篡改报告字段后必须被摘要校验拦截。
    let tampered_json = buf.replace("\"passed\": true", "\"passed\": false");
    assert!(ModManifestLockfileDeltaValidationReport::from_json_str(&tampered_json).is_err());
}

#[test]
fn protected_gating_filtering_sorting_and_tamper_detection() {
    let core = make_assets_entry(
        "core-lib",
        (1, 0, 0),
        0,
        ModManifestLockLevel::Protected,
        ModLockfileSignatureStatus::PinnedKeySignature,
    );
    let net = make_assets_entry(
        "net-sync",
        (1, 2, 0),
        1,
        ModManifestLockLevel::Pinned,
        ModLockfileSignatureStatus::TrustedSignature,
    );
    let ui = make_assets_entry(
        "ui-pack",
        (0, 9, 0),
        2,
        ModManifestLockLevel::Standard,
        ModLockfileSignatureStatus::TrustedSignature,
    );

    let base = ModManifestLockfileSnapshot::builder("ws-integ", 1, ModSemVer::new(0, 5, 0))
        .with_entry(core.clone())
        .with_entry(net.clone())
        .with_entry(ui.clone())
        .with_protected_mod(core.mod_id.clone())
        .build()
        .expect("base");

    // 补丁 1：正常升级 ui-pack + 新增 audio-hd（审批免检）。
    let mut ui_v2 = make_assets_entry(
        "ui-pack",
        (1, 0, 0),
        2,
        ModManifestLockLevel::Standard,
        ModLockfileSignatureStatus::TrustedSignature,
    );
    ui_v2.dependencies.push(ModLockfileDependencyRef {
        mod_id: core.mod_id.clone(),
        min_version: ModSemVer::new(1, 0, 0),
        optional: false,
    });
    let audio = make_assets_entry(
        "audio-hd",
        (0, 5, 0),
        3,
        ModManifestLockLevel::Advisory,
        ModLockfileSignatureStatus::Unsigned,
    );
    let mid = ModManifestLockfileSnapshot::builder("ws-integ", 2, ModSemVer::new(0, 5, 0))
        .with_entry(core.clone())
        .with_entry(net.clone())
        .with_entry(ui_v2.clone())
        .with_entry(audio.clone())
        .with_protected_mod(core.mod_id.clone())
        .build()
        .expect("mid");

    let patch1 = plan_mod_manifest_lockfile_delta(&base, &mid).expect("patch1");

    // 补丁 2：降级 Protected core-lib、移除 Pinned net-sync、从 protected_mod_ids 移除 core-lib，
    // 且将 audio-hd 签名标记为 Revoked。
    let mut core_down = core.clone();
    core_down.lock_level = ModManifestLockLevel::Standard;
    let mut audio_revoked = audio.clone();
    audio_revoked.source.signature_status = ModLockfileSignatureStatus::Revoked;

    let target = ModManifestLockfileSnapshot::builder("ws-integ", 3, ModSemVer::new(0, 6, 0))
        .with_entry(core_down)
        .with_entry(ui_v2)
        .with_entry(audio_revoked)
        .build()
        .expect("target");

    let patch2 = plan_mod_manifest_lockfile_delta(&mid, &target).expect("patch2");

    let prot_set = BTreeSet::from([String::from("core-lib")]);
    let snap1 = ModManifestLockfileDeltaPatchSnapshotInput::from_assets_patch(
        "lockpatch-001",
        1,
        "release-bot",
        "upgrade ui-pack and add audio-hd",
        &patch1,
        prot_set.clone(),
        BTreeMap::new(),
    );
    let snap2 = ModManifestLockfileDeltaPatchSnapshotInput::from_assets_patch(
        "lockpatch-002",
        2,
        "release-bot",
        "downgrade core-lib and remove net-sync",
        &patch2,
        prot_set.clone(),
        BTreeMap::new(),
    );

    // 补丁 3：人为篡改 payload_digest_blake3，验证篡改告警与 RollbackUnavailable。
    let mut tampered_patch = patch1.clone();
    tampered_patch.payload_digest_blake3[0] ^= 0xff;
    let snap3 = ModManifestLockfileDeltaPatchSnapshotInput::from_assets_patch(
        "lockpatch-003-tampered",
        3,
        "attacker",
        "tampered payload",
        &tampered_patch,
        prot_set,
        BTreeMap::new(),
    );

    let mut panel =
        ModManifestLockfileDeltaPatchPanel::from_input(&ModManifestLockfileDeltaPatchPanelInput {
            active_snapshot: Some(snap2),
            history_snapshots: vec![snap1, snap3],
            quarantine_files: Vec::new(),
            recovery_report: None,
        });

    let full = panel.snapshot();
    assert_eq!(full.summary.total_snapshots, 3);
    assert_eq!(full.summary.tampered_snapshot_count, 1);
    assert_eq!(
        full.summary.health_status,
        ModManifestLockfileDeltaPatchHealthStatus::Critical
    );
    assert!(
        full.alerts
            .iter()
            .any(|a| a.kind == ModManifestLockfileDeltaPatchAlertKind::TamperedDigest)
    );
    assert!(
        full.alerts
            .iter()
            .any(|a| a.kind == ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryDowngrade)
    );
    assert!(
        full.alerts
            .iter()
            .any(|a| a.kind == ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryRemoval)
    );
    assert!(
        full.alerts
            .iter()
            .any(|a| a.kind == ModManifestLockfileDeltaPatchAlertKind::ProtectedModSetRemoval)
    );
    assert!(
        full.alerts
            .iter()
            .any(|a| a.kind == ModManifestLockfileDeltaPatchAlertKind::RevokedSignatureDetected)
    );

    // 多维过滤：仅保留 requires_approval_only + active_only。
    panel.set_filter(ModManifestLockfileDeltaPatchFilter {
        active_only: true,
        requires_approval_only: true,
        entry_sort: ModManifestLockfileDeltaEntrySortOrder::LockLevelDesc,
        ..ModManifestLockfileDeltaPatchFilter::default()
    });
    let filtered = panel.snapshot();
    assert_eq!(filtered.snapshots.len(), 1);
    assert_eq!(filtered.snapshots[0].patch_id, "lockpatch-002");
    assert_eq!(filtered.snapshots[0].entry_rows.len(), 2);
    assert_eq!(
        filtered.snapshots[0].approval_status,
        ModManifestLockfileDeltaApprovalStatusView::PendingApproval
    );
    assert_eq!(
        filtered.snapshots[0].rollback_readiness,
        ModManifestLockfileDeltaRollbackReadiness::RequiresApproval
    );

    // 过滤 tampered_only。
    panel.set_filter(ModManifestLockfileDeltaPatchFilter {
        tampered_only: true,
        snapshot_sort: ModManifestLockfileDeltaPatchSortOrder::PatchIdAsc,
        ..ModManifestLockfileDeltaPatchFilter::default()
    });
    assert_eq!(panel.snapshot().snapshots.len(), 1);
    assert_eq!(
        panel.snapshot().snapshots[0].patch_id,
        "lockpatch-003-tampered"
    );

    // 过滤 revoked signature。
    panel.set_filter(ModManifestLockfileDeltaPatchFilter {
        signature_statuses: BTreeSet::from([ModLockfileSignatureStatusView::Revoked]),
        ..ModManifestLockfileDeltaPatchFilter::default()
    });
    assert_eq!(panel.snapshot().snapshots.len(), 1);
    assert_eq!(
        panel.snapshot().snapshots[0].entry_rows[0].mod_id,
        "audio-hd"
    );

    // 跨序列对比（seq 1 -> seq 2）与 RON/JSON 往返。
    panel.reset_filter();
    let diff = panel.compare_sequences(1, 2).expect("compare seq 1 -> 2");
    assert_eq!(diff.from_sequence, 1);
    assert_eq!(diff.to_sequence, 2);
    assert!(
        diff.risk_transitions
            .iter()
            .any(|r| r.kind == ModManifestLockfileDeltaRiskTransitionKind::LockLevelDowngraded)
    );
    assert!(
        diff.risk_transitions
            .iter()
            .any(|r| r.kind == ModManifestLockfileDeltaRiskTransitionKind::ProtectedEntryRemoved)
    );
    assert!(
        diff.risk_transitions
            .iter()
            .any(|r| r.kind == ModManifestLockfileDeltaRiskTransitionKind::ProtectedModUnprotected)
    );
    assert!(
        diff.risk_transitions
            .iter()
            .any(|r| r.kind == ModManifestLockfileDeltaRiskTransitionKind::SignatureRevoked)
    );
    assert!(
        diff.risk_transitions
            .iter()
            .any(|r| r.kind == ModManifestLockfileDeltaRiskTransitionKind::EngineVersionShifted)
    );
    diff.verify_diff_digest().expect("diff digest ok");

    let mut diff_buf = String::new();
    diff.to_canonical_ron_into(&mut diff_buf).expect("diff ron");
    let diff_rt = ModManifestLockfileDeltaPatchVersionDiff::from_ron_str(&diff_buf).expect("rt");
    assert_eq!(diff_rt, diff);

    diff.to_deterministic_json_into(&mut diff_buf)
        .expect("diff json");
    let diff_json_rt =
        ModManifestLockfileDeltaPatchVersionDiff::from_json_str(&diff_buf).expect("json rt");
    assert_eq!(diff_json_rt, diff);

    // 面板 RON/JSON 往返与篡改/未知字段拒绝。
    let mut panel_buf = String::new();
    panel.export_ron_into(&mut panel_buf).expect("panel ron");
    let snap_rt =
        ModManifestLockfileDeltaPatchPanelSnapshot::from_ron_str(&panel_buf).expect("panel rt");
    assert_eq!(&snap_rt, panel.snapshot());

    let unknown_field_ron = panel_buf.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    injected_unknown: true,",
        1,
    );
    assert!(ModManifestLockfileDeltaPatchPanelSnapshot::from_ron_str(&unknown_field_ron).is_err());

    panel.export_json_into(&mut panel_buf).expect("panel json");
    let tampered_json = panel_buf.replace("\"visible_snapshots\": 3", "\"visible_snapshots\": 99");
    assert!(ModManifestLockfileDeltaPatchPanelSnapshot::from_json_str(&tampered_json).is_err());
}

#[test]
fn simulation_apply_rollback_and_tamper_detection_end_to_end() {
    let core = make_assets_entry(
        "core-lib",
        (1, 0, 0),
        0,
        ModManifestLockLevel::Protected,
        ModLockfileSignatureStatus::PinnedKeySignature,
    );
    let ui = make_assets_entry(
        "ui-pack",
        (1, 0, 0),
        1,
        ModManifestLockLevel::Standard,
        ModLockfileSignatureStatus::TrustedSignature,
    );

    let base = ModManifestLockfileSnapshot::builder("ws-sim", 1, ModSemVer::new(0, 5, 0))
        .with_entry(core.clone())
        .with_entry(ui)
        .with_protected_mod(core.mod_id.clone())
        .build()
        .expect("base");

    let target = ModManifestLockfileSnapshot::builder("ws-sim", 2, ModSemVer::new(0, 5, 0))
        .with_entry(core.clone())
        .with_entry(make_assets_entry(
            "ui-pack",
            (1, 1, 0),
            1,
            ModManifestLockLevel::Standard,
            ModLockfileSignatureStatus::TrustedSignature,
        ))
        .with_entry(make_assets_entry(
            "audio-hd",
            (0, 3, 0),
            2,
            ModManifestLockLevel::Advisory,
            ModLockfileSignatureStatus::TrustedSignature,
        ))
        .with_protected_mod(core.mod_id)
        .build()
        .expect("target");

    let patch = plan_mod_manifest_lockfile_delta(&base, &target).expect("patch");
    let sim = simulate_mod_manifest_lockfile_delta_apply_and_rollback(
        &base,
        &patch,
        &ModManifestLockfileDeltaPreflightOptions::default(),
    );
    assert!(sim.preflight_passed);
    assert!(sim.apply_succeeded);
    assert!(sim.idempotent_replay_verified);
    assert!(sim.rollback_succeeded);
    assert!(sim.rollback_roundtrip_verified);
    assert!(!sim.protected_gate_triggered);
    assert!(!sim.tamper_detected);
    assert_eq!(
        sim.simulated_target_digest_blake3_hex.as_deref(),
        Some(target.snapshot_digest_hex().as_str())
    );

    // 篡改补丁摘要后演练应明确标记 tamper_detected。
    let mut tampered = patch.clone();
    tampered.patch_digest_blake3[0] ^= 0xaa;
    let tampered_sim = ModManifestLockfileDeltaPatchPanel::simulate_apply_and_rollback(
        &base,
        &tampered,
        &ModManifestLockfileDeltaPreflightOptions::default(),
    );
    assert!(!tampered_sim.preflight_passed);
    assert!(!tampered_sim.apply_succeeded);
    assert!(tampered_sim.tamper_detected);

    // 直接使用 from_assets_patch 构造面板并验证摘要和一键诊断文本。
    let panel = ModManifestLockfileDeltaPatchPanel::from_assets_patch(
        "lockpatch-sim",
        1,
        "ci-bot",
        "routine update",
        &patch,
        BTreeSet::from([String::from("core-lib")]),
        BTreeMap::new(),
    );
    assert_eq!(
        panel.snapshot().summary.health_status,
        ModManifestLockfileDeltaPatchHealthStatus::Healthy
    );
    assert_eq!(
        panel.snapshot().summary.rollback_readiness,
        ModManifestLockfileDeltaRollbackReadiness::Ready
    );
    let diag = panel.snapshot().one_click_diagnostic_summary();
    assert!(diag.contains("health=Healthy"));
    assert!(diag.contains("rollback=Ready"));
    assert_eq!(
        panel.snapshot().snapshots[0].audit_status,
        ModManifestLockfileDeltaAuditStatusView::Approved
    );
    assert_eq!(
        panel.snapshot().snapshots[0].entry_rows[0].op,
        ModManifestLockfileDeltaOpKindView::Add
    );
    assert_eq!(
        panel.snapshot().snapshots[0].entry_rows[0].lock_level_after,
        Some(ModManifestLockLevelView::Advisory)
    );
    assert!(panel.snapshot().snapshots[0].protected_mod_rows.is_empty());
    let _ = ModLockfileProtectedModOpKindView::Add;
}

#[cfg(feature = "debug-overlay")]
#[test]
fn persist_store_readonly_bridge_and_safe_recovery_inspection() {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use unbound_engine_inspector::ModManifestLockfileDeltaPatchRecoverySourceView;
    use unbound_engine_persist::mod_manifest_lockfile_delta_patch_store::{
        ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaAssetChecksum,
        ModManifestLockfileDeltaCompatConstraint, ModManifestLockfileDeltaEntryRecord,
        ModManifestLockfileDeltaLockLevel, ModManifestLockfileDeltaPatchFaultInjection,
        ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaPatchStore,
        ModManifestLockfileDeltaSignatureStatus, ModManifestLockfileDeltaSourceKind,
        ModManifestLockfileDeltaSourceRecord,
    };

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "unbound_engine_inspector_{prefix}_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    let make_persist_entry =
        |mod_id: &str,
         version: &str,
         load_order: u32,
         lock_level: ModManifestLockfileDeltaLockLevel| {
            ModManifestLockfileDeltaEntryRecord::new(
                mod_id,
                version,
                load_order,
                lock_level,
                hex_from_seed(&format!("manifest:{mod_id}:{version}")),
                hex_from_seed(&format!("content:{mod_id}:{version}")),
                ModManifestLockfileDeltaSourceRecord {
                    source_kind: ModManifestLockfileDeltaSourceKind::OfficialRegistry,
                    source_uri: format!("https://mods.unbound.dev/pkg/{mod_id}"),
                    signature_status: ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
                    signer_fingerprint_hex: Some(hex_from_seed("signer")),
                    signature_blake3_hex: Some(hex_from_seed(&format!("sig:{mod_id}:{version}"))),
                },
                ModManifestLockfileDeltaCompatConstraint {
                    min_engine_version: String::from("0.1.0"),
                    max_engine_version: Some(String::from("2.0.0")),
                },
            )
            .expect("valid persist entry")
            .with_asset(
                format!("textures/{mod_id}.png"),
                ModManifestLockfileDeltaAssetChecksum::from_bytes(
                    format!("data:{mod_id}:{version}").as_bytes(),
                ),
            )
        };

    let dir = TempDirGuard::new("mod_lockfile_delta_bridge");
    let store = ModManifestLockfileDeltaPatchStore::open(dir.path()).expect("open store");

    let base = ModManifestLockfileBaselineSnapshot {
        workspace_id: String::from("ws.persist_bridge"),
        revision: 1,
        engine_version: String::from("0.5.0"),
        entries: BTreeMap::from([
            (
                String::from("core-lib"),
                make_persist_entry(
                    "core-lib",
                    "1.0.0",
                    0,
                    ModManifestLockfileDeltaLockLevel::Protected,
                ),
            ),
            (
                String::from("ui-pack"),
                make_persist_entry(
                    "ui-pack",
                    "0.9.0",
                    1,
                    ModManifestLockfileDeltaLockLevel::Standard,
                ),
            ),
        ]),
        protected_mod_ids: BTreeSet::from([String::from("core-lib")]),
    };

    let mut v2 = base.clone();
    v2.revision = 2;
    v2.entries.insert(
        String::from("audio-hd"),
        make_persist_entry(
            "audio-hd",
            "0.4.0",
            2,
            ModManifestLockfileDeltaLockLevel::Advisory,
        ),
    );
    let p1 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "lockpatch-persist-1",
        1,
        "bridge-tester",
        "add audio-hd",
        None,
        &base,
        &v2,
        BTreeMap::new(),
    )
    .expect("p1");
    store.save_snapshot(&p1).expect("save p1");

    let mut v3 = v2.clone();
    v3.revision = 3;
    v3.entries.remove("ui-pack");
    let p2 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
        "lockpatch-persist-2",
        2,
        "bridge-tester",
        "remove ui-pack",
        Some(p1.content_blake3_hex.clone()),
        &v2,
        &v3,
        BTreeMap::new(),
    )
    .expect("p2");

    // 注入半写崩溃并执行安全恢复，再通过无头检查面板只读桥接检查恢复与隔离记录。
    assert!(
        store
            .save_snapshot_with_fault(
                &p2,
                ModManifestLockfileDeltaPatchFaultInjection::SimulateHalfWriteCrash
            )
            .is_err()
    );
    let safe_load = store.load_active_safe().expect("safe load");
    assert_eq!(safe_load.snapshot.as_ref(), Some(&p1));

    let panel_with_rec =
        ModManifestLockfileDeltaPatchPanel::from_persist_store_with_recovery_readonly(
            &store,
            &safe_load.recovery,
        )
        .expect("readonly bridge with recovery");
    let snap = panel_with_rec.snapshot();
    assert_eq!(snap.summary.total_snapshots, 1);
    assert_eq!(snap.summary.active_sequence, Some(1));
    assert_eq!(
        snap.recovery_source,
        Some(ModManifestLockfileDeltaPatchRecoverySourceView::Backup)
    );
    assert_eq!(snap.quarantine_rows.len(), 1);
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == ModManifestLockfileDeltaPatchAlertKind::QuarantinedCorruptFile)
    );
    assert!(snap.alerts.iter().any(|a| {
        a.kind == ModManifestLockfileDeltaPatchAlertKind::RecoveryRestoredFromFallback
    }));

    // 再保存 p2 后验证只读桥接同时读取 active (seq 2) 与 history (seq 1)。
    store.save_snapshot(&p2).expect("save p2");
    let panel = ModManifestLockfileDeltaPatchPanel::from_persist_store_readonly(&store)
        .expect("readonly bridge");
    assert_eq!(panel.snapshot().summary.total_snapshots, 2);
    assert_eq!(panel.snapshot().summary.active_sequence, Some(2));
    assert!(panel.snapshot().snapshots[0].content_digest_verified);
    assert!(panel.snapshot().snapshots[1].content_digest_verified);
}
