use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION, NarrativeMediaAuditStatus,
    NarrativeMediaBundleAuditSummary, NarrativeMediaBundleFaultInjection,
    NarrativeMediaBundleRecoverySource, NarrativeMediaBundleSnapshot, NarrativeMediaBundleStore,
    NarrativeMediaBundleStoreConfig, NarrativeMediaBundleStoreError, NarrativeMediaDiffKind,
    NarrativeMediaEntrySummary, NarrativeMediaLayerTier, NarrativeMediaOrigin,
    diff_narrative_media_bundle_snapshots, parse_narrative_media_bundle_snapshot_json_bytes,
    parse_narrative_media_bundle_snapshot_json_str,
    parse_narrative_media_bundle_snapshot_ron_bytes, parse_narrative_media_bundle_snapshot_ron_str,
    to_canonical_narrative_media_bundle_snapshot_json,
    to_canonical_narrative_media_bundle_snapshot_json_into,
    to_canonical_narrative_media_bundle_snapshot_ron,
    to_canonical_narrative_media_bundle_snapshot_ron_into, validate_narrative_media_virtual_path,
};

fn digest_hex(payload: &[u8]) -> String {
    blake3::hash(payload).to_hex().to_string()
}

fn base_origin() -> NarrativeMediaOrigin {
    NarrativeMediaOrigin::new(NarrativeMediaLayerTier::Base, "base-game", 0)
        .expect("base origin must be valid")
}

fn patch_origin(id: &str, prio: i32) -> NarrativeMediaOrigin {
    NarrativeMediaOrigin::new(NarrativeMediaLayerTier::Patch, id, prio)
        .expect("patch origin must be valid")
}

fn mod_origin(id: &str, prio: i32) -> NarrativeMediaOrigin {
    NarrativeMediaOrigin::new(NarrativeMediaLayerTier::Mod, id, prio)
        .expect("mod origin must be valid")
}

#[allow(clippy::too_many_arguments)]
fn sample_entry(
    line_key: &str,
    scene_id: &str,
    locale: &str,
    origin: NarrativeMediaOrigin,
    audio_path: Option<&str>,
    seed: &[u8],
    byte_size: u64,
    duration_ms: u32,
    subtitle_key: Option<&str>,
    subtitle_cues: u32,
    lip_sync_cues: u32,
    audit_status: NarrativeMediaAuditStatus,
    conflict: bool,
) -> NarrativeMediaEntrySummary {
    let (vo_path, vo_hash, vo_bytes, vo_dur) = match audio_path {
        Some(path) => (
            Some(path.to_owned()),
            Some(digest_hex(seed)),
            byte_size,
            duration_ms,
        ),
        None => (None, None, 0, 0),
    };
    NarrativeMediaEntrySummary::new(
        line_key,
        scene_id,
        locale,
        origin,
        vo_path,
        vo_hash,
        vo_bytes,
        vo_dur,
        subtitle_key.map(str::to_owned),
        subtitle_cues,
        lip_sync_cues,
        audit_status,
        conflict,
    )
    .expect("sample entry must be valid")
}

fn build_snapshot(
    seq: u64,
    bundle_version: &str,
    include_ja: bool,
    override_zh_mod: bool,
    audit_summary: NarrativeMediaBundleAuditSummary,
) -> NarrativeMediaBundleSnapshot {
    let mut locales = vec![String::from("en-US"), String::from("zh-Hans")];
    if include_ja {
        locales.push(String::from("ja-JP"));
    }

    let mut entries = vec![
        sample_entry(
            "dialogue.intro.001",
            "scene.prologue",
            "en-US",
            base_origin(),
            Some("audio/vo/en-US/intro_001.ogg"),
            b"en-intro-001",
            48_000,
            2_400,
            Some("sub.intro.001"),
            2,
            18,
            NarrativeMediaAuditStatus::Passed,
            false,
        ),
        sample_entry(
            "dialogue.intro.002",
            "scene.prologue",
            "en-US",
            base_origin(),
            Some("audio/vo/en-US/intro_002.ogg"),
            b"en-intro-002",
            64_000,
            3_100,
            Some("sub.intro.002"),
            3,
            24,
            NarrativeMediaAuditStatus::Passed,
            false,
        ),
        sample_entry(
            "dialogue.intro.001",
            "scene.prologue",
            "zh-Hans",
            if override_zh_mod {
                mod_origin("mod.voice.cn-hd", 120)
            } else {
                base_origin()
            },
            Some(if override_zh_mod {
                "mods/cn-hd/audio/vo/zh-Hans/intro_001.ogg"
            } else {
                "audio/vo/zh-Hans/intro_001.ogg"
            }),
            if override_zh_mod {
                b"zh-intro-001-hd"
            } else {
                b"zh-intro-001"
            },
            if override_zh_mod { 96_000 } else { 52_000 },
            2_500,
            Some("sub.intro.001"),
            2,
            20,
            if override_zh_mod {
                NarrativeMediaAuditStatus::Warning
            } else {
                NarrativeMediaAuditStatus::Passed
            },
            override_zh_mod,
        ),
    ];

    if include_ja {
        entries.push(sample_entry(
            "dialogue.intro.001",
            "scene.prologue",
            "ja-JP",
            patch_origin("patch-2026-q4", 40),
            Some("audio/vo/ja-JP/intro_001.ogg"),
            b"ja-intro-001",
            54_000,
            2_600,
            Some("sub.intro.001"),
            2,
            22,
            NarrativeMediaAuditStatus::Passed,
            false,
        ));
    }

    let mut tags = BTreeSet::new();
    tags.insert(String::from("e5-narrative"));
    tags.insert(format!("seq-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("channel"), String::from("release"));
    metadata.insert(String::from("spec"), String::from("297"));

    NarrativeMediaBundleSnapshot::new(
        seq,
        bundle_version,
        "en-US",
        locales,
        entries,
        audit_summary,
        tags,
        metadata,
    )
    .expect("snapshot must build cleanly")
}

#[test]
fn atomic_save_load_roundtrip_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("tempdir");
    let store = NarrativeMediaBundleStore::new(temp.path().join("narrative_media_store"));

    assert!(store.load_active().expect("empty active load").is_none());
    assert!(store.list_history().expect("empty history").is_empty());

    let snap1 = build_snapshot(
        1,
        "1.0.0",
        false,
        false,
        NarrativeMediaBundleAuditSummary::default(),
    );
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.previous_active_seq, None);
    assert_eq!(report1.bundle_version, "1.0.0");
    assert_eq!(report1.retained_history_count, 1);
    assert!(report1.pruned_sequences.is_empty());

    let loaded1 = store
        .load_active()
        .expect("load active seq 1")
        .expect("active snapshot present");
    assert_eq!(loaded1, snap1);
    assert_eq!(
        loaded1.schema_version,
        NARRATIVE_MEDIA_BUNDLE_SNAPSHOT_SCHEMA_VERSION
    );

    let non_monotonic = build_snapshot(
        1,
        "1.0.1",
        false,
        false,
        NarrativeMediaBundleAuditSummary::default(),
    );
    assert!(matches!(
        store.save_snapshot(&non_monotonic),
        Err(NarrativeMediaBundleStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1,
        })
    ));

    let snap2 = build_snapshot(
        2,
        "1.1.0",
        true,
        false,
        NarrativeMediaBundleAuditSummary::default(),
    );
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            NarrativeMediaBundleFaultInjection::FailBeforeReplace
        ),
        Err(NarrativeMediaBundleStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active after FailBeforeReplace")
            .expect("must still be seq 1"),
        snap1
    );
    assert!(!store.history_snapshot_path(2).exists());

    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            NarrativeMediaBundleFaultInjection::FailDuringReplaceRollback
        ),
        Err(NarrativeMediaBundleStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active after FailDuringReplaceRollback")
            .expect("must still be seq 1"),
        snap1
    );
    assert!(!store.active_backup_path().exists());

    let report2 = store.save_snapshot(&snap2).expect("save seq 2");
    assert_eq!(report2.saved_seq, 2);
    assert_eq!(report2.previous_active_seq, Some(1));
    assert_eq!(report2.retained_history_count, 2);
    assert_eq!(
        store
            .load_active()
            .expect("load active seq 2")
            .expect("seq 2 active"),
        snap2
    );
}

#[test]
fn bounded_history_eviction_and_sequence_rollback_work_deterministically() {
    let temp = TempDir::new().expect("tempdir");
    let config = NarrativeMediaBundleStoreConfig {
        max_history: 3,
        max_quarantine_files: 4,
    };
    let store = NarrativeMediaBundleStore::with_config(temp.path().join("bounded_store"), config)
        .expect("valid store config");

    for seq in 1..=5_u64 {
        let snap = build_snapshot(
            seq,
            &format!("1.{seq}.0"),
            seq >= 3,
            seq >= 4,
            NarrativeMediaBundleAuditSummary::default(),
        );
        let report = store.save_snapshot(&snap).expect("save snapshot");
        if seq <= 3 {
            assert!(report.pruned_sequences.is_empty());
            assert_eq!(
                report.retained_history_count,
                usize::try_from(seq).unwrap_or(0)
            );
        } else {
            assert_eq!(report.pruned_sequences, vec![seq - 3]);
            assert_eq!(report.retained_history_count, 3);
        }
    }

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.snapshot_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);
    assert!(matches!(
        store.load_history_sequence(1),
        Err(NarrativeMediaBundleStoreError::SnapshotNotFound { sequence: 1 })
    ));
    assert!(matches!(
        store.load_history_sequence(2),
        Err(NarrativeMediaBundleStoreError::SnapshotNotFound { sequence: 2 })
    ));

    assert!(matches!(
        store.rollback_to_sequence_with_fault(
            3,
            NarrativeMediaBundleFaultInjection::FailDuringReplaceRollback
        ),
        Err(NarrativeMediaBundleStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active unchanged after failed rollback")
            .expect("active present")
            .snapshot_seq,
        5
    );

    let rb = store.rollback_to_sequence(3).expect("rollback to seq 3");
    assert_eq!(rb.previous_active_seq, Some(5));
    assert_eq!(rb.restored_seq, 3);
    assert_eq!(rb.bundle_version, "1.3.0");

    let active = store
        .load_active()
        .expect("active after rollback")
        .expect("active present");
    assert_eq!(active.snapshot_seq, 3);
    assert_eq!(active.bundle_version, "1.3.0");
    assert_eq!(active.content_blake3_hex, rb.content_blake3_hex);
}

#[test]
fn diff_snapshots_reports_entry_locale_coverage_and_audit_deltas() {
    let temp = TempDir::new().expect("tempdir");
    let store = NarrativeMediaBundleStore::new(temp.path().join("diff_store"));

    let audit_v1 = NarrativeMediaBundleAuditSummary {
        status: NarrativeMediaAuditStatus::Passed,
        info_count: 1,
        warning_count: 0,
        error_count: 0,
        orphan_audio_asset_count: 0,
        same_priority_conflict_count: 0,
        timecode_error_count: 0,
    };
    let audit_v2 = NarrativeMediaBundleAuditSummary {
        status: NarrativeMediaAuditStatus::Warning,
        info_count: 2,
        warning_count: 1,
        error_count: 0,
        orphan_audio_asset_count: 1,
        same_priority_conflict_count: 1,
        timecode_error_count: 0,
    };

    let snap1 = build_snapshot(1, "1.0.0", false, false, audit_v1);
    let snap2 = build_snapshot(2, "1.2.0", true, true, audit_v2);
    store.save_snapshot(&snap1).expect("save seq 1");
    store.save_snapshot(&snap2).expect("save seq 2");

    let diff_store = store.diff_sequences(1, 2).expect("diff seq 1 -> 2");
    let diff_direct = diff_narrative_media_bundle_snapshots(&snap1, &snap2).expect("direct diff");
    assert_eq!(diff_store, diff_direct);
    assert!(!diff_store.is_empty());
    assert!(diff_store.bundle_version_changed);
    assert_eq!(diff_store.from_bundle_version, "1.0.0");
    assert_eq!(diff_store.to_bundle_version, "1.2.0");
    assert!(diff_store.added_locales.contains("ja-JP"));
    assert!(diff_store.removed_locales.is_empty());
    assert_eq!(diff_store.added_count, 1);
    assert_eq!(diff_store.removed_count, 0);
    assert_eq!(diff_store.modified_count, 1);
    assert_eq!(diff_store.unchanged_count, 2);

    assert!(diff_store.entry_diffs.iter().any(|d| {
        d.line_key == "dialogue.intro.001"
            && d.locale_tag == "ja-JP"
            && d.kind == NarrativeMediaDiffKind::Added
    }));
    assert!(diff_store.entry_diffs.iter().any(|d| {
        d.line_key == "dialogue.intro.001"
            && d.locale_tag == "zh-Hans"
            && d.kind == NarrativeMediaDiffKind::Modified
    }));

    let ja_cov = diff_store
        .locale_coverage_diffs
        .get("ja-JP")
        .expect("ja-JP coverage diff");
    assert_eq!(ja_cov.before_voiceover_coverage_bps, 0);
    assert_eq!(ja_cov.after_voiceover_coverage_bps, 5_000);
    assert_eq!(ja_cov.voiceover_coverage_bps_delta, 5_000);
    assert_eq!(ja_cov.voiceover_bytes_delta, 54_000);

    let zh_cov = diff_store
        .locale_coverage_diffs
        .get("zh-Hans")
        .expect("zh-Hans coverage diff");
    assert_eq!(zh_cov.voiceover_bytes_delta, 44_000);
    assert_eq!(zh_cov.audit_warning_delta, 1);

    assert!(diff_store.audit_diff.status_changed);
    assert_eq!(
        diff_store.audit_diff.before_status,
        NarrativeMediaAuditStatus::Passed
    );
    assert_eq!(
        diff_store.audit_diff.after_status,
        NarrativeMediaAuditStatus::Warning
    );
    assert_eq!(diff_store.audit_diff.warning_delta, 1);
    assert_eq!(diff_store.audit_diff.orphan_audio_asset_delta, 1);
    assert_eq!(diff_store.audit_diff.same_priority_conflict_delta, 1);

    let self_diff = diff_narrative_media_bundle_snapshots(&snap1, &snap1).expect("self diff");
    assert!(self_diff.is_empty());
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    let temp = TempDir::new().expect("tempdir");
    let config = NarrativeMediaBundleStoreConfig {
        max_history: 8,
        max_quarantine_files: 2,
    };
    let store = NarrativeMediaBundleStore::with_config(temp.path().join("recovery_store"), config)
        .expect("valid config");

    let snap1 = build_snapshot(
        1,
        "1.0.0",
        false,
        false,
        NarrativeMediaBundleAuditSummary::default(),
    );
    let snap2 = build_snapshot(
        2,
        "1.1.0",
        true,
        false,
        NarrativeMediaBundleAuditSummary::default(),
    );
    let snap3 = build_snapshot(
        3,
        "1.2.0",
        true,
        true,
        NarrativeMediaBundleAuditSummary::default(),
    );
    store.save_snapshot(&snap1).expect("save seq 1");
    store.save_snapshot(&snap2).expect("save seq 2");

    // 1. 半写崩溃注入：留下半写激活文件、.bak 与 .tmp；安全加载应自动隔离半写文件、清理 .tmp 并从 .bak 恢复 seq 2
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap3,
            NarrativeMediaBundleFaultInjection::SimulateHalfWriteCrash
        ),
        Err(NarrativeMediaBundleStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    let safe1 = store.load_active_safe().expect("safe load after crash");
    let recovered1 = safe1.snapshot.expect("recovered snapshot from .bak");
    assert_eq!(recovered1, snap2);
    let report1 = safe1.recovery_report.expect("recovery report present");
    assert!(report1.had_repairs());
    assert_eq!(
        report1.active_recovery_source,
        NarrativeMediaBundleRecoverySource::BackupFile
    );
    assert!(!report1.removed_temp_files.is_empty());
    assert_eq!(report1.quarantined_files.len(), 1);

    // 2. 篡改激活快照的 bundle_version（破坏 BLAKE3 完整性），无 .bak 时应自动隔离并降级至最新有效历史（seq 3 已落盘）
    let active_text = fs::read_to_string(store.active_snapshot_path()).expect("read active");
    let tampered_text = active_text.replacen("1.1.0", "9.9.9", 1);
    assert_ne!(active_text, tampered_text);
    fs::write(store.active_snapshot_path(), tampered_text).expect("write tampered active");
    assert!(matches!(
        store.load_active(),
        Err(NarrativeMediaBundleStoreError::IntegrityMismatch { .. })
    ));

    let safe2 = store.load_active_safe().expect("safe load after tamper");
    let recovered2 = safe2.snapshot.expect("recovered from latest valid history");
    assert_eq!(recovered2.snapshot_seq, 3);
    let report2 = safe2.recovery_report.expect("recovery report 2");
    assert_eq!(
        report2.active_recovery_source,
        NarrativeMediaBundleRecoverySource::LatestValidHistory
    );
    assert_eq!(
        report2.quarantined_files[0].error_code,
        "NMB_INTEGRITY_MISMATCH"
    );

    // 3. 幂等二次 recover 不产生新修复
    let clean_report = store.recover().expect("idempotent recover");
    assert!(!clean_report.had_repairs());
    assert_eq!(
        clean_report.active_recovery_source,
        NarrativeMediaBundleRecoverySource::PrimaryIntact
    );

    // 4. 全部激活文件与全部历史文件损坏时，安全降级为空状态且隔离区受 max_quarantine_files=2 约束
    fs::write(store.active_snapshot_path(), b"corrupt-active").expect("corrupt active");
    for seq in 1..=3_u64 {
        let p = store.history_snapshot_path(seq);
        if p.exists() {
            fs::write(&p, format!("corrupt-history-{seq}")).expect("corrupt history");
        }
    }
    let safe3 = store.load_active_safe().expect("safe load total loss");
    assert!(safe3.snapshot.is_none());
    let report3 = safe3.recovery_report.expect("degraded recovery report");
    assert_eq!(
        report3.active_recovery_source,
        NarrativeMediaBundleRecoverySource::DegradedToEmpty
    );
    assert!(
        store
            .list_quarantined_files()
            .expect("list quarantine")
            .len()
            <= 2
    );
}

#[test]
fn cross_input_order_determinism_and_ron_json_into_buffer_reuse_are_byte_identical() {
    assert!(validate_narrative_media_virtual_path("audio/vo/en-US/line_01.ogg").is_ok());
    assert!(validate_narrative_media_virtual_path("../escape.ogg").is_err());
    assert!(validate_narrative_media_virtual_path("engine/internal.ogg").is_err());

    let e_a = sample_entry(
        "dialogue.boss.010",
        "scene.citadel",
        "en_us",
        base_origin(),
        Some("audio/vo/en-US/boss_010.ogg"),
        b"boss-010-en",
        72_000,
        3_500,
        Some("sub.boss.010"),
        4,
        32,
        NarrativeMediaAuditStatus::Passed,
        false,
    );
    let e_b = sample_entry(
        "dialogue.alpha.001",
        "scene.prologue",
        "zh_hans",
        mod_origin("mod.cn", 50),
        None,
        b"",
        0,
        0,
        Some("sub.alpha.001"),
        2,
        0,
        NarrativeMediaAuditStatus::Pending,
        false,
    );
    let e_c = sample_entry(
        "dialogue.alpha.001",
        "scene.prologue",
        "ja_jp",
        patch_origin("patch-1", 10),
        Some("audio/vo/ja-JP/alpha_001.ogg"),
        b"alpha-001-ja",
        41_000,
        1_900,
        Some("sub.alpha.001"),
        2,
        15,
        NarrativeMediaAuditStatus::Passed,
        false,
    );

    let mut tags_a = BTreeSet::new();
    tags_a.insert(String::from("b-tag"));
    tags_a.insert(String::from("a-tag"));
    let mut tags_b = BTreeSet::new();
    tags_b.insert(String::from("a-tag"));
    tags_b.insert(String::from("b-tag"));

    let mut meta_a = BTreeMap::new();
    meta_a.insert(String::from("z_key"), String::from("val_z"));
    meta_a.insert(String::from("a_key"), String::from("val_a"));
    let mut meta_b = BTreeMap::new();
    meta_b.insert(String::from("a_key"), String::from("val_a"));
    meta_b.insert(String::from("z_key"), String::from("val_z"));

    let snap_order_a = NarrativeMediaBundleSnapshot::new(
        7,
        "2.0.0",
        "en_us",
        vec![
            String::from("ja_jp"),
            String::from("zh_hans"),
            String::from("en_us"),
        ],
        vec![e_a.clone(), e_b.clone(), e_c.clone()],
        NarrativeMediaBundleAuditSummary::default(),
        tags_a,
        meta_a,
    )
    .expect("snapshot order A");

    let snap_order_b = NarrativeMediaBundleSnapshot::new(
        7,
        "2.0.0",
        "en-US",
        vec![
            String::from("en-US"),
            String::from("ja-JP"),
            String::from("zh-Hans"),
        ],
        vec![e_c, e_a, e_b],
        NarrativeMediaBundleAuditSummary::default(),
        tags_b,
        meta_b,
    )
    .expect("snapshot order B");

    assert_eq!(snap_order_a, snap_order_b);
    assert_eq!(
        snap_order_a.catalog_blake3_hex,
        snap_order_b.catalog_blake3_hex
    );
    assert_eq!(
        snap_order_a.content_blake3_hex,
        snap_order_b.content_blake3_hex
    );

    let ron_a = to_canonical_narrative_media_bundle_snapshot_ron(&snap_order_a).expect("ron A");
    let ron_b = to_canonical_narrative_media_bundle_snapshot_ron(&snap_order_b).expect("ron B");
    assert_eq!(ron_a.as_bytes(), ron_b.as_bytes());
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));

    let mut reusable_ron = String::from("DIRTY_PREFILLED_RON_BUFFER_THAT_MUST_BE_CLEARED");
    reusable_ron.reserve(4096);
    let ron_cap_before = reusable_ron.capacity();
    to_canonical_narrative_media_bundle_snapshot_ron_into(&snap_order_a, &mut reusable_ron)
        .expect("ron_into");
    assert_eq!(reusable_ron.as_bytes(), ron_a.as_bytes());
    assert_eq!(reusable_ron.capacity(), ron_cap_before);

    let parsed_ron_str =
        parse_narrative_media_bundle_snapshot_ron_str(&ron_a).expect("parse ron str");
    let parsed_ron_bytes =
        parse_narrative_media_bundle_snapshot_ron_bytes(ron_a.as_bytes(), "test.ron")
            .expect("parse ron bytes");
    assert_eq!(parsed_ron_str, snap_order_a);
    assert_eq!(parsed_ron_bytes, snap_order_a);

    let json_a = to_canonical_narrative_media_bundle_snapshot_json(&snap_order_a).expect("json A");
    let json_b = to_canonical_narrative_media_bundle_snapshot_json(&snap_order_b).expect("json B");
    assert_eq!(json_a.as_bytes(), json_b.as_bytes());
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));

    let mut reusable_json = String::from("DIRTY_PREFILLED_JSON_BUFFER_THAT_MUST_BE_CLEARED");
    reusable_json.reserve(4096);
    let json_cap_before = reusable_json.capacity();
    to_canonical_narrative_media_bundle_snapshot_json_into(&snap_order_a, &mut reusable_json)
        .expect("json_into");
    assert_eq!(reusable_json.as_bytes(), json_a.as_bytes());
    assert_eq!(reusable_json.capacity(), json_cap_before);

    let parsed_json_str =
        parse_narrative_media_bundle_snapshot_json_str(&json_a).expect("parse json str");
    let parsed_json_bytes =
        parse_narrative_media_bundle_snapshot_json_bytes(json_a.as_bytes(), "test.json")
            .expect("parse json bytes");
    assert_eq!(parsed_json_str, snap_order_a);
    assert_eq!(parsed_json_bytes, snap_order_a);
}
