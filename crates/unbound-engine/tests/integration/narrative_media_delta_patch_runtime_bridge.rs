use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::assets::{
    MountLayerOrigin, MountLayerTier, NarrativeLineSpec, NarrativeMediaBindingEntry,
    NarrativeMediaBundleManifest, SubtitleCue, plan_narrative_media_delta,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::persist::{
    NarrativeMediaDeltaAuditFinding, NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaLayerTier,
    NarrativeMediaDeltaOpKind as StoreDeltaOpKind, NarrativeMediaDeltaPatchFaultInjection,
    NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStore,
    NarrativeMediaDeltaPreflightAudit, NarrativeMediaLocaleCoverageDelta,
    NarrativeMediaVoiceoverTrackDelta,
};
use unbound_engine::{
    NARRATIVE_MEDIA_DELTA_BRIDGE_PARTICIPANT_NAME, NarrativeMediaDeltaAuditGatePolicy,
    NarrativeMediaDeltaDiagnosticCode, NarrativeMediaDeltaEventKind,
    NarrativeMediaDeltaHotSwapFault, NarrativeMediaDeltaPatchRuntimeBridge,
    NarrativeMediaDeltaRuntimePolicy, NarrativeMediaDeltaRuntimeSnapshot,
    NarrativeMediaDeltaStoreLoadMode, NarrativeMediaDeltaTxKind, NarrativeMediaDeltaTxStatus,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(tag: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            std::env::temp_dir().join(format!("unbound_engine_nmd_patch_bridge_{tag}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp store dir");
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

fn hex_digest(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn build_manifest(locales: &[&str]) -> NarrativeMediaBundleManifest {
    let mut builder = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_line(
            NarrativeLineSpec::new("line.ch1.intro", "scene.ch1", "sub.ch1.intro")
                .expect("valid line spec"),
        );

    for (idx, locale) in locales.iter().enumerate() {
        let audio_path = format!("audio/{locale}/ch1_intro.ogg");
        let digest_char = match idx {
            0 => 'a',
            1 => 'b',
            2 => 'c',
            _ => 'd',
        };
        let origin = if *locale == "en-US" {
            MountLayerOrigin {
                mount_id: String::from("base_narrative"),
                tier: MountLayerTier::Base,
                priority: 0,
            }
        } else {
            let p = 10 + idx as i32;
            MountLayerOrigin {
                mount_id: String::from("patch_l10n"),
                tier: MountLayerTier::Patch(p),
                priority: p,
            }
        };
        builder = builder.register_known_audio_asset(&audio_path).add_binding(
            NarrativeMediaBindingEntry::new(
                "line.ch1.intro",
                *locale,
                origin,
                Some(audio_path),
                Some(hex_digest(digest_char)),
                4096 + (idx as u64) * 512,
                1500 + (idx as u32) * 100,
                Some(format!("sub.ch1.intro.{locale}")),
                vec![SubtitleCue {
                    start_ms: 0,
                    end_ms: 1500,
                    subtitle_key: format!("sub.ch1.intro.{locale}"),
                }],
                Vec::new(),
            )
            .expect("valid binding"),
        );
    }

    builder.build().expect("valid manifest")
}

#[allow(clippy::too_many_arguments)]
fn build_store_snapshot(
    seq: u64,
    patch_id: &str,
    locale: &str,
    base_manifest: &NarrativeMediaBundleManifest,
    target_manifest: &NarrativeMediaBundleManifest,
    audit_status: NarrativeMediaDeltaAuditStatus,
    blocking_issues: Vec<NarrativeMediaDeltaAuditFinding>,
    warnings: Vec<String>,
) -> NarrativeMediaDeltaPatchSnapshot {
    let voiceovers = vec![NarrativeMediaVoiceoverTrackDelta {
        line_id: String::from("line.ch1.intro"),
        locale: locale.to_owned(),
        op_kind: StoreDeltaOpKind::Add,
        layer_tier: NarrativeMediaDeltaLayerTier::Patch,
        previous_audio_path: None,
        next_audio_path: Some(format!("audio/{locale}/ch1_intro.ogg")),
        previous_audio_blake3_hex: None,
        next_audio_blake3_hex: Some(hex_digest('b')),
        previous_byte_len: 0,
        next_byte_len: 4608,
        previous_duration_ms: 0,
        next_duration_ms: 1600,
        previous_lip_sync_cues: 0,
        next_lip_sync_cues: 0,
    }];
    let mut coverage = BTreeMap::new();
    coverage.insert(
        locale.to_owned(),
        NarrativeMediaLocaleCoverageDelta::new(locale, 1, 1, 1, 0, 4608, 0, hex_digest('e'))
            .expect("valid coverage"),
    );
    let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
        "integration-auditor",
        seq * 100,
        &voiceovers,
        &[],
        &[],
        &coverage,
        blocking_issues,
        warnings,
        audit_status,
    )
    .expect("valid preflight audit");
    NarrativeMediaDeltaPatchSnapshot::with_metadata(
        seq,
        seq,
        patch_id,
        &base_manifest.default_locale,
        &target_manifest.default_locale,
        base_manifest.manifest_digest_hex(),
        target_manifest.manifest_digest_hex(),
        voiceovers,
        Vec::new(),
        Vec::new(),
        coverage,
        audit,
        BTreeSet::from([String::from("spec-297")]),
        BTreeMap::from([(String::from("track"), String::from("engine"))]),
    )
    .expect("valid store snapshot")
}

#[test]
fn integration_strict_and_safe_recover_store_bootstrap_and_reload() {
    let dir = TempStoreDir::new("strict_safe_recover");
    let store = NarrativeMediaDeltaPatchStore::new(dir.path());
    let base = build_manifest(&["en-US"]);
    let target_zh = build_manifest(&["en-US", "zh-CN"]);
    let target_ja = build_manifest(&["en-US", "zh-CN", "ja-JP"]);

    let snap1 = build_store_snapshot(
        1,
        "l10n.zh_cn.v1",
        "zh-CN",
        &base,
        &target_zh,
        NarrativeMediaDeltaAuditStatus::Passed,
        Vec::new(),
        Vec::new(),
    );
    let snap2 = build_store_snapshot(
        2,
        "l10n.ja_jp.v2",
        "ja-JP",
        &target_zh,
        &target_ja,
        NarrativeMediaDeltaAuditStatus::Passed,
        Vec::new(),
        Vec::new(),
    );
    store.save_snapshot(&snap1).expect("save snap1");
    store.save_snapshot(&snap2).expect("save snap2");

    // Corrupt active file; Strict must fail while SafeRecover restores from backup/history.
    fs::write(store.active_snapshot_path(), "{{{corrupt_ron").expect("corrupt active");

    let err = NarrativeMediaDeltaPatchRuntimeBridge::from_store(
        &store,
        base.clone(),
        NarrativeMediaDeltaRuntimePolicy::default()
            .with_store_load_mode(NarrativeMediaDeltaStoreLoadMode::Strict),
    )
    .expect_err("strict load must reject corrupted active file");
    assert_eq!(err.error_code(), "NMD_BRIDGE_STORE");

    let (mut bridge, outcome) = NarrativeMediaDeltaPatchRuntimeBridge::from_store(
        &store,
        base,
        NarrativeMediaDeltaRuntimePolicy::default()
            .with_store_load_mode(NarrativeMediaDeltaStoreLoadMode::SafeRecover),
    )
    .expect("safe recover must restore");
    assert!(outcome.recovery_applied);
    assert_eq!(outcome.kind, NarrativeMediaDeltaTxKind::BootstrapFromStore);
    assert_eq!(outcome.status, NarrativeMediaDeltaTxStatus::Committed);
    assert_eq!(bridge.stats().store_recoveries, 1);
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.code == NarrativeMediaDeltaDiagnosticCode::StoreLoadRecovered)
    );

    // Reloading unchanged recovered store is a clean NoOp.
    let reload = bridge.load_from_store(&store).expect("reload store");
    assert_eq!(reload.status, NarrativeMediaDeltaTxStatus::NoOp);
}

#[test]
fn integration_dual_layer_blake3_and_audit_gate_policies() {
    let base = build_manifest(&["en-US"]);
    let target = build_manifest(&["en-US", "zh-CN"]);
    let mut bridge = NarrativeMediaDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeMediaDeltaRuntimePolicy::default()
            .with_audit_gate_policy(NarrativeMediaDeltaAuditGatePolicy::RequirePassed)
            .with_require_store_base_manifest_match(true),
    )
    .expect("bridge");

    // 1. Tamper content_blake3_hex -> rejected before state mutation.
    let mut tampered_envelope = build_store_snapshot(
        1,
        "l10n.tampered_env",
        "zh-CN",
        &base,
        &target,
        NarrativeMediaDeltaAuditStatus::Passed,
        Vec::new(),
        Vec::new(),
    );
    tampered_envelope.content_blake3_hex = hex_digest('0');
    let err = bridge
        .apply_store_snapshot(tampered_envelope, NarrativeMediaDeltaHotSwapFault::None)
        .expect_err("tampered content digest must fail");
    assert_eq!(err.error_code(), "NMD_BRIDGE_DUAL_LAYER_DIGEST_MISMATCH");

    // 2. Warning status blocked under RequirePassed, allowed after switching to AllowWarning.
    let warning_snap = build_store_snapshot(
        2,
        "l10n.warning.v1",
        "zh-CN",
        &base,
        &target,
        NarrativeMediaDeltaAuditStatus::Warning,
        Vec::new(),
        vec![String::from("lip-sync cue omitted for optional emote")],
    );
    let err = bridge
        .apply_store_snapshot(warning_snap.clone(), NarrativeMediaDeltaHotSwapFault::None)
        .expect_err("warning must be blocked under RequirePassed");
    assert_eq!(err.error_code(), "NMD_BRIDGE_AUDIT_GATE_BLOCKED");
    assert!(
        bridge
            .events()
            .iter()
            .any(|e| e.kind == NarrativeMediaDeltaEventKind::AuditGateBlocked)
    );

    bridge
        .update_policy(
            bridge
                .policy()
                .clone()
                .with_audit_gate_policy(NarrativeMediaDeltaAuditGatePolicy::AllowWarning),
        )
        .expect("update policy");
    let ok = bridge
        .apply_store_snapshot(warning_snap, NarrativeMediaDeltaHotSwapFault::None)
        .expect("warning allowed under AllowWarning");
    assert_eq!(ok.status, NarrativeMediaDeltaTxStatus::Committed);

    // 3. Blocking issue (audit_status == Failed) is still rejected under AllowWarning.
    let blocked_snap = build_store_snapshot(
        3,
        "l10n.blocking.v1",
        "zh-CN",
        &base,
        &target,
        NarrativeMediaDeltaAuditStatus::Failed,
        vec![NarrativeMediaDeltaAuditFinding {
            code: String::from("BROKEN_AUDIO_REF"),
            locale: Some(String::from("zh-CN")),
            target_id: String::from("line.ch1.intro"),
            detail: String::from("checksum mismatch"),
        }],
        Vec::new(),
    );
    let err = bridge
        .apply_store_snapshot(blocked_snap, NarrativeMediaDeltaHotSwapFault::None)
        .expect_err("blocking issue must fail");
    assert_eq!(err.error_code(), "NMD_BRIDGE_AUDIT_GATE_BLOCKED");
}

#[test]
fn integration_fault_injection_atomic_rollback_and_store_sequence_patch_id_rollback() {
    let dir = TempStoreDir::new("fault_and_rollback");
    let store = NarrativeMediaDeltaPatchStore::new(dir.path());
    let base = build_manifest(&["en-US"]);
    let target_zh = build_manifest(&["en-US", "zh-CN"]);
    let target_ja = build_manifest(&["en-US", "zh-CN", "ja-JP"]);

    let patch_zh = plan_narrative_media_delta(&base, &target_zh).expect("plan zh");
    let patch_ja = plan_narrative_media_delta(&target_zh, &target_ja).expect("plan ja");

    let snap1 = build_store_snapshot(
        1,
        "l10n.zh.v1",
        "zh-CN",
        &base,
        &target_zh,
        NarrativeMediaDeltaAuditStatus::Passed,
        Vec::new(),
        Vec::new(),
    );
    let snap2 = build_store_snapshot(
        2,
        "l10n.ja.v2",
        "ja-JP",
        &target_zh,
        &target_ja,
        NarrativeMediaDeltaAuditStatus::Passed,
        Vec::new(),
        Vec::new(),
    );

    let mut bridge = NarrativeMediaDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeMediaDeltaRuntimePolicy::default(),
    )
    .expect("bridge");

    // Fault during store persist must leave runtime bit-exact unchanged.
    let pre_fault_digest = bridge.state_digest_blake3();
    let fault_err = bridge
        .persist_and_apply_store_snapshot(
            &store,
            snap1.clone(),
            Some(&patch_zh),
            NarrativeMediaDeltaHotSwapFault::FailDuringStorePersist(
                NarrativeMediaDeltaPatchFaultInjection::FailBeforeReplace,
            ),
        )
        .expect_err("injected store fault must fail");
    assert_eq!(fault_err.error_code(), "NMD_BRIDGE_STORE");
    assert_eq!(bridge.state_digest_blake3(), pre_fault_digest);
    assert_eq!(bridge.active_manifest(), &base);

    // Clean persist & apply snap1 + patch_zh, then snap2 + patch_ja.
    let tx1 = bridge
        .persist_and_apply_store_snapshot(
            &store,
            snap1,
            Some(&patch_zh),
            NarrativeMediaDeltaHotSwapFault::None,
        )
        .expect("persist snap1");
    assert_eq!(tx1.status, NarrativeMediaDeltaTxStatus::Committed);
    assert_eq!(bridge.active_manifest(), &target_zh);

    let tx2 = bridge
        .persist_and_apply_store_snapshot(
            &store,
            snap2,
            Some(&patch_ja),
            NarrativeMediaDeltaHotSwapFault::None,
        )
        .expect("persist snap2");
    assert_eq!(tx2.status, NarrativeMediaDeltaTxStatus::Committed);
    assert_eq!(bridge.active_manifest(), &target_ja);

    // Rollback last transaction via inverse patch restores target_zh manifest & snap1.
    let rb_last = bridge
        .rollback_last_transaction()
        .expect("rollback last transaction");
    assert_eq!(rb_last.status, NarrativeMediaDeltaTxStatus::RolledBack);
    assert_eq!(bridge.active_manifest(), &target_zh);
    assert_eq!(
        bridge.active_store_snapshot().map(|s| s.snapshot_seq),
        Some(1)
    );

    // Rollback store by sequence (seq=2) and then by patch_id ("l10n.zh.v1").
    let rb_seq = bridge
        .rollback_to_store_sequence(&store, 2, NarrativeMediaDeltaHotSwapFault::None)
        .expect("rollback to seq 2");
    assert_eq!(rb_seq.store_seq, Some(2));
    assert_eq!(
        bridge.active_store_snapshot().map(|s| s.patch_id.as_str()),
        Some("l10n.ja.v2")
    );

    let rb_pid = bridge
        .rollback_to_store_patch_id(&store, "l10n.zh.v1", NarrativeMediaDeltaHotSwapFault::None)
        .expect("rollback to patch_id");
    assert_eq!(rb_pid.store_seq, Some(1));
    assert_eq!(
        bridge.active_store_snapshot().map(|s| s.patch_id.as_str()),
        Some("l10n.zh.v1")
    );
}

#[test]
fn integration_pie_isolation_and_pie_participant_trait_bit_exact_restore() {
    let dir = TempStoreDir::new("pie_isolation");
    let store = NarrativeMediaDeltaPatchStore::new(dir.path());
    let base = build_manifest(&["en-US"]);
    let target_zh = build_manifest(&["en-US", "zh-CN"]);
    let target_ja = build_manifest(&["en-US", "zh-CN", "ja-JP"]);
    let snap1 = build_store_snapshot(
        1,
        "l10n.zh.v1",
        "zh-CN",
        &base,
        &target_zh,
        NarrativeMediaDeltaAuditStatus::Passed,
        Vec::new(),
        Vec::new(),
    );

    let mut bridge = NarrativeMediaDeltaPatchRuntimeBridge::new(
        base.clone(),
        NarrativeMediaDeltaRuntimePolicy::default(),
    )
    .expect("bridge");
    assert_eq!(
        bridge.participant_name(),
        NARRATIVE_MEDIA_DELTA_BRIDGE_PARTICIPANT_NAME
    );
    bridge.apply_target_manifest(&target_zh).expect("apply zh");

    let host_digest = bridge.state_digest_blake3();
    let host_hash = bridge.state_hash();

    // 1. Direct PIE session enter -> trial hot-swap -> store write blocked -> exit restores bit-exact.
    bridge.enter_pie_session().expect("enter pie");
    bridge
        .apply_target_manifest(&target_ja)
        .expect("trial apply ja in pie");
    assert_eq!(bridge.active_manifest(), &target_ja);
    let write_err = bridge
        .persist_and_apply_store_snapshot(
            &store,
            snap1,
            None,
            NarrativeMediaDeltaHotSwapFault::None,
        )
        .expect_err("store write must be blocked during PIE");
    assert_eq!(
        write_err.error_code(),
        "NMD_BRIDGE_STORE_WRITE_BLOCKED_DURING_PIE"
    );

    bridge.exit_pie_session().expect("exit pie");
    assert_eq!(bridge.active_manifest(), &target_zh);
    assert_eq!(bridge.state_digest_blake3(), host_digest);
    assert_eq!(bridge.state_hash(), host_hash);

    // 2. PieParticipant capture -> mutate -> reset_pie_state -> mutate -> restore_pie_snapshot restores bit-exact state_hash and manifest.
    bridge.capture_pie_snapshot();
    assert!(bridge.is_pie_active());
    bridge
        .apply_target_manifest(&target_ja)
        .expect("apply ja under PieParticipant");
    assert_ne!(bridge.state_hash(), host_hash);
    bridge.reset_pie_state();
    assert_eq!(bridge.active_manifest(), &target_zh);
    assert!(bridge.is_pie_active());
    bridge
        .apply_target_manifest(&target_ja)
        .expect("apply ja again");
    bridge.restore_pie_snapshot();
    assert!(!bridge.is_pie_active());
    assert_eq!(bridge.active_manifest(), &target_zh);
    assert_eq!(bridge.state_digest_blake3(), host_digest);
    assert_eq!(bridge.state_hash(), host_hash);
}

#[test]
fn integration_canonical_ron_and_deterministic_json_roundtrip_and_tamper_detection() {
    let base = build_manifest(&["en-US"]);
    let target = build_manifest(&["en-US", "zh-CN"]);
    let mut bridge = NarrativeMediaDeltaPatchRuntimeBridge::new(
        base,
        NarrativeMediaDeltaRuntimePolicy::default(),
    )
    .expect("bridge");
    bridge.apply_target_manifest(&target).expect("apply target");

    let snapshot = bridge.capture_snapshot();
    assert!(snapshot.verify_self_digest());

    let mut ron_a = String::new();
    let mut ron_b = String::new();
    snapshot.to_canonical_ron_into(&mut ron_a);
    snapshot.to_canonical_ron_into(&mut ron_b);
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains('\r'));
    assert_eq!(
        NarrativeMediaDeltaRuntimeSnapshot::from_ron_str(&ron_a).expect("ron roundtrip"),
        snapshot
    );

    let mut json_pretty = String::new();
    let mut json_compact = String::new();
    snapshot.to_deterministic_json_into(&mut json_pretty, true);
    snapshot.to_deterministic_json_into(&mut json_compact, false);
    assert!(!json_pretty.contains('\r'));
    assert_eq!(
        NarrativeMediaDeltaRuntimeSnapshot::from_json_str(&json_pretty)
            .expect("pretty json roundtrip"),
        snapshot
    );
    assert_eq!(
        NarrativeMediaDeltaRuntimeSnapshot::from_json_str(&json_compact)
            .expect("compact json roundtrip"),
        snapshot
    );

    // Tamper logical_revision in JSON -> self-digest check must reject.
    let tampered_json = json_compact.replace("\"logical_revision\":1", "\"logical_revision\":99");
    let err = NarrativeMediaDeltaRuntimeSnapshot::from_json_str(&tampered_json)
        .expect_err("tampered snapshot must fail digest verification");
    assert_eq!(err.error_code(), "NMD_BRIDGE_SNAPSHOT_DIGEST_MISMATCH");
}
