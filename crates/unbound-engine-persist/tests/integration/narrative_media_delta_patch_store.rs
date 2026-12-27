use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION, NarrativeMediaAssetVariantDelta,
    NarrativeMediaDeltaAssetVariantKind, NarrativeMediaDeltaAuditFinding,
    NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaLayerTier, NarrativeMediaDeltaOpKind,
    NarrativeMediaDeltaPatchDiffKind, NarrativeMediaDeltaPatchFaultInjection,
    NarrativeMediaDeltaPatchRecoverySource, NarrativeMediaDeltaPatchSnapshot,
    NarrativeMediaDeltaPatchStore, NarrativeMediaDeltaPatchStoreConfig,
    NarrativeMediaDeltaPatchStoreError, NarrativeMediaDeltaPreflightAudit,
    NarrativeMediaLocaleCoverageDelta, NarrativeMediaSubtitleTrackDelta,
    NarrativeMediaVoiceoverTrackDelta, diff_narrative_media_delta_patch_snapshots,
    parse_narrative_media_delta_patch_snapshot_json_bytes,
    parse_narrative_media_delta_patch_snapshot_json_str,
    parse_narrative_media_delta_patch_snapshot_ron_bytes,
    parse_narrative_media_delta_patch_snapshot_ron_str,
    to_canonical_narrative_media_delta_patch_snapshot_json_into,
    to_canonical_narrative_media_delta_patch_snapshot_ron_into,
    validate_narrative_media_delta_patch_id, validate_narrative_media_delta_virtual_path,
};

fn digest_hex(seed: &[u8]) -> String {
    blake3::hash(seed).to_hex().to_string()
}

fn build_snapshot(
    seq: u64,
    include_ja_locale: bool,
    with_blocking_issue: bool,
) -> NarrativeMediaDeltaPatchSnapshot {
    let mut voiceover_deltas = vec![NarrativeMediaVoiceoverTrackDelta {
        line_id: String::from("ch02.tavern.010"),
        locale: String::from("zh-CN"),
        op_kind: NarrativeMediaDeltaOpKind::Modify,
        layer_tier: NarrativeMediaDeltaLayerTier::Patch,
        previous_audio_path: Some(String::from("audio/vo/zh-CN/ch02_010_v1.ogg")),
        next_audio_path: Some(String::from("audio/vo/zh-CN/ch02_010_v2.ogg")),
        previous_audio_blake3_hex: Some(digest_hex(b"vo-zh-v1")),
        next_audio_blake3_hex: Some(digest_hex(format!("vo-zh-v2-{seq}").as_bytes())),
        previous_byte_len: 18_400,
        next_byte_len: 21_600 + seq,
        previous_duration_ms: 3_200,
        next_duration_ms: 3_450,
        previous_lip_sync_cues: 16,
        next_lip_sync_cues: 20,
    }];

    let mut subtitle_deltas = vec![NarrativeMediaSubtitleTrackDelta {
        line_id: String::from("ch02.tavern.010"),
        locale: String::from("zh-CN"),
        op_kind: NarrativeMediaDeltaOpKind::Modify,
        previous_subtitle_key: Some(String::from("loc.ch02.tavern.010.v1")),
        next_subtitle_key: Some(String::from("loc.ch02.tavern.010.v2")),
        previous_text_blake3_hex: Some(digest_hex(b"sub-zh-v1")),
        next_text_blake3_hex: Some(digest_hex(format!("sub-zh-v2-{seq}").as_bytes())),
        previous_cue_count: 2,
        next_cue_count: 3,
        previous_duration_ms: 3_200,
        next_duration_ms: 3_450,
    }];

    let mut asset_variant_deltas = vec![
        NarrativeMediaAssetVariantDelta {
            variant_id: String::from("portrait.bard.smile"),
            locale: String::from("zh-CN"),
            variant_kind: NarrativeMediaDeltaAssetVariantKind::Portrait,
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_asset_path: None,
            next_asset_path: Some(String::from("media/portraits/zh-CN/bard_smile.png")),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some(digest_hex(format!("portrait-zh-{seq}").as_bytes())),
            previous_byte_len: 0,
            next_byte_len: 96_000 + seq,
        },
        NarrativeMediaAssetVariantDelta {
            variant_id: String::from("cutscene.ch02_finale"),
            locale: String::from("zh-CN"),
            variant_kind: NarrativeMediaDeltaAssetVariantKind::Cutscene,
            op_kind: NarrativeMediaDeltaOpKind::Remove,
            layer_tier: NarrativeMediaDeltaLayerTier::Base,
            previous_asset_path: Some(String::from("media/cutscenes/zh-CN/ch02_finale_old.webm")),
            next_asset_path: None,
            previous_asset_blake3_hex: Some(digest_hex(b"cutscene-old")),
            next_asset_blake3_hex: None,
            previous_byte_len: 420_000,
            next_byte_len: 0,
        },
    ];

    let mut locale_coverage = BTreeMap::new();
    let zh_cov = NarrativeMediaLocaleCoverageDelta::new(
        "zh-CN",
        200,
        180 + (seq as u32).min(10),
        200,
        24,
        117_600 + seq * 2,
        438_400,
        digest_hex(format!("cov-zh-{seq}").as_bytes()),
    )
    .expect("valid zh-CN coverage");
    locale_coverage.insert(zh_cov.locale.clone(), zh_cov);

    if include_ja_locale {
        voiceover_deltas.push(NarrativeMediaVoiceoverTrackDelta {
            line_id: String::from("ch02.tavern.010"),
            locale: String::from("ja-JP"),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_audio_path: None,
            next_audio_path: Some(String::from("audio/vo/ja-JP/ch02_010_v2.ogg")),
            previous_audio_blake3_hex: None,
            next_audio_blake3_hex: Some(digest_hex(format!("vo-ja-v2-{seq}").as_bytes())),
            previous_byte_len: 0,
            next_byte_len: 20_400 + seq,
            previous_duration_ms: 0,
            next_duration_ms: 3_400,
            previous_lip_sync_cues: 0,
            next_lip_sync_cues: 19,
        });
        subtitle_deltas.push(NarrativeMediaSubtitleTrackDelta {
            line_id: String::from("ch02.tavern.010"),
            locale: String::from("ja-JP"),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            previous_subtitle_key: None,
            next_subtitle_key: Some(String::from("loc.ch02.tavern.010.ja")),
            previous_text_blake3_hex: None,
            next_text_blake3_hex: Some(digest_hex(format!("sub-ja-v2-{seq}").as_bytes())),
            previous_cue_count: 0,
            next_cue_count: 3,
            previous_duration_ms: 0,
            next_duration_ms: 3_400,
        });
        asset_variant_deltas.push(NarrativeMediaAssetVariantDelta {
            variant_id: String::from("cg.ch02.moonlight"),
            locale: String::from("ja-JP"),
            variant_kind: NarrativeMediaDeltaAssetVariantKind::CgIllustration,
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Mod,
            previous_asset_path: None,
            next_asset_path: Some(String::from("media/cg/ja-JP/moonlight.png")),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some(digest_hex(format!("cg-ja-{seq}").as_bytes())),
            previous_byte_len: 0,
            next_byte_len: 256_000,
        });
        let ja_cov = NarrativeMediaLocaleCoverageDelta::new(
            "ja-JP",
            200,
            160,
            190,
            18,
            276_400 + seq,
            0,
            digest_hex(format!("cov-ja-{seq}").as_bytes()),
        )
        .expect("valid ja-JP coverage");
        locale_coverage.insert(ja_cov.locale.clone(), ja_cov);
    }

    let blocking_issues = if with_blocking_issue {
        vec![NarrativeMediaDeltaAuditFinding {
            code: String::from("MissingLipSyncReference"),
            locale: Some(String::from("zh-CN")),
            target_id: String::from("ch02.tavern.010"),
            detail: String::from("lip-sync cue table failed duration alignment check"),
        }]
    } else {
        Vec::new()
    };

    let (warnings, status) = if with_blocking_issue {
        (
            vec![String::from("cutscene fallback required")],
            NarrativeMediaDeltaAuditStatus::Failed,
        )
    } else if include_ja_locale {
        (
            vec![String::from("ja-JP voiceover coverage below 90%")],
            NarrativeMediaDeltaAuditStatus::Warning,
        )
    } else {
        (Vec::new(), NarrativeMediaDeltaAuditStatus::Passed)
    };

    let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
        "narrative-media-preflight",
        seq * 25,
        &voiceover_deltas,
        &subtitle_deltas,
        &asset_variant_deltas,
        &locale_coverage,
        blocking_issues,
        warnings,
        status,
    )
    .expect("valid preflight audit");

    let mut tags = BTreeSet::new();
    tags.insert(String::from("narrative-media"));
    tags.insert(format!("rev-{seq}"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("chapter"), String::from("ch02"));
    metadata.insert(String::from("build"), format!("b{seq}"));

    NarrativeMediaDeltaPatchSnapshot::with_metadata(
        seq,
        seq + 50,
        format!("nmdp-ch02-v{seq}"),
        "zh-CN",
        "zh-CN",
        digest_hex(format!("base-manifest-{seq}").as_bytes()),
        digest_hex(format!("target-manifest-{seq}").as_bytes()),
        voiceover_deltas,
        subtitle_deltas,
        asset_variant_deltas,
        locale_coverage,
        audit,
        tags,
        metadata,
    )
    .expect("valid narrative media delta patch snapshot")
}

#[test]
fn atomic_save_load_duplicate_patch_id_and_fault_rollback_preserve_active() {
    let temp = TempDir::new().expect("temp dir");
    let store = NarrativeMediaDeltaPatchStore::new(temp.path());

    assert!(store.load_active().expect("load empty").is_none());

    let snap1 = build_snapshot(1, false, false);
    let report1 = store.save_snapshot(&snap1).expect("save seq 1");
    assert_eq!(report1.saved_seq, 1);
    assert_eq!(report1.logical_patch_version, 51);
    assert_eq!(report1.previous_active_seq, None);
    assert_eq!(report1.retained_history_count, 1);
    assert_eq!(
        store.load_active().expect("load seq 1"),
        Some(snap1.clone())
    );

    let non_monotonic = build_snapshot(1, false, false);
    assert!(matches!(
        store.save_snapshot(&non_monotonic),
        Err(NarrativeMediaDeltaPatchStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1,
        })
    ));

    let mut dup_patch_id = build_snapshot(2, false, false);
    dup_patch_id.patch_id = snap1.patch_id.clone();
    dup_patch_id.payload_blake3_hex = dup_patch_id.compute_payload_blake3_hex();
    dup_patch_id.content_blake3_hex = dup_patch_id.compute_content_blake3_hex();
    assert!(matches!(
        store.save_snapshot(&dup_patch_id),
        Err(NarrativeMediaDeltaPatchStoreError::DuplicatePatchId { .. })
    ));

    let snap2 = build_snapshot(2, true, false);
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            NarrativeMediaDeltaPatchFaultInjection::FailBeforeReplace
        ),
        Err(NarrativeMediaDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active intact after FailBeforeReplace"),
        Some(snap1.clone())
    );
    assert!(!store.history_snapshot_path(2).exists());

    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            NarrativeMediaDeltaPatchFaultInjection::FailDuringReplaceRollback
        ),
        Err(NarrativeMediaDeltaPatchStoreError::RolledBack { .. })
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active intact after FailDuringReplaceRollback"),
        Some(snap1)
    );
    assert!(!store.history_snapshot_path(2).exists());

    let report2 = store.save_snapshot(&snap2).expect("save seq 2 cleanly");
    assert_eq!(report2.previous_active_seq, Some(1));
    assert_eq!(report2.saved_seq, 2);
    assert_eq!(store.load_active().expect("load seq 2"), Some(snap2));
}

#[test]
fn preflight_audit_path_guards_and_dual_layer_integrity_checks() {
    assert!(validate_narrative_media_delta_patch_id("nmdp-ch02_1.0").is_ok());
    assert!(validate_narrative_media_delta_patch_id("InvalidPatch").is_err());
    assert!(validate_narrative_media_delta_virtual_path("audio/vo/zh-CN/line.ogg").is_ok());
    assert!(validate_narrative_media_delta_virtual_path("../escape.ogg").is_err());
    assert!(validate_narrative_media_delta_virtual_path("engine/internal/secret.ogg").is_err());
    assert!(validate_narrative_media_delta_virtual_path("C:/abs/line.ogg").is_err());

    let blocked = build_snapshot(1, false, true);
    assert_eq!(
        blocked.preflight_audit.audit_status,
        NarrativeMediaDeltaAuditStatus::Failed
    );
    assert_eq!(blocked.preflight_audit.blocking_issue_count, 1);

    let mut bad_audit = blocked.clone();
    bad_audit.preflight_audit.audit_status = NarrativeMediaDeltaAuditStatus::Passed;
    bad_audit.payload_blake3_hex = bad_audit.compute_payload_blake3_hex();
    bad_audit.content_blake3_hex = bad_audit.compute_content_blake3_hex();
    assert!(matches!(
        bad_audit.validate(),
        Err(NarrativeMediaDeltaPatchStoreError::InvalidPreflightAudit { .. })
    ));

    let mut tampered_payload = blocked.clone();
    tampered_payload.voiceover_deltas[0].next_duration_ms += 1;
    assert!(matches!(
        tampered_payload.validate(),
        Err(NarrativeMediaDeltaPatchStoreError::IntegrityMismatch {
            layer: "payload",
            ..
        })
    ));

    let mut tampered_envelope = blocked.clone();
    tampered_envelope.tags.insert(String::from("injected"));
    assert!(matches!(
        tampered_envelope.validate(),
        Err(NarrativeMediaDeltaPatchStoreError::IntegrityMismatch {
            layer: "envelope",
            ..
        })
    ));

    let mut bad_schema = blocked;
    bad_schema.schema_version = NARRATIVE_MEDIA_DELTA_PATCH_SCHEMA_VERSION + 7;
    assert!(matches!(
        bad_schema.validate(),
        Err(NarrativeMediaDeltaPatchStoreError::UnsupportedSchemaVersion { .. })
    ));
}

#[test]
fn bounded_history_pruning_inspect_rollback_by_seq_and_patch_id_and_diff() {
    let temp = TempDir::new().expect("temp dir");
    let store = NarrativeMediaDeltaPatchStore::with_config(
        temp.path(),
        NarrativeMediaDeltaPatchStoreConfig {
            max_history: 3,
            max_quarantine_files: 4,
        },
    )
    .expect("valid config");

    for seq in 1..=5 {
        let snap = build_snapshot(seq, seq % 2 == 0, false);
        let report = store.save_snapshot(&snap).expect("save seq");
        if seq <= 3 {
            assert!(report.pruned_sequences.is_empty());
        } else {
            assert_eq!(report.pruned_sequences, vec![seq - 3]);
        }
        assert_eq!(report.retained_history_count, (seq as usize).min(3));
    }

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|s| s.snapshot_seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    let by_patch = store
        .load_history_by_patch_id("nmdp-ch02-v4")
        .expect("inspect by patch_id");
    assert_eq!(by_patch.snapshot_seq, 4);
    assert_eq!(by_patch.logical_patch_version, 54);

    let diff = store.diff_sequences(3, 4).expect("diff seq 3 -> 4");
    assert!(!diff.is_empty());
    assert!(diff.audit_status_changed);
    assert!(
        diff.voiceover_diffs
            .iter()
            .any(|d| d.locale == "ja-JP" && d.kind == NarrativeMediaDeltaPatchDiffKind::Added)
    );
    assert!(
        diff.subtitle_diffs
            .iter()
            .any(|d| d.locale == "ja-JP" && d.kind == NarrativeMediaDeltaPatchDiffKind::Added)
    );
    assert!(
        diff.asset_variant_diffs
            .iter()
            .any(|d| d.variant_id == "cg.ch02.moonlight"
                && d.kind == NarrativeMediaDeltaPatchDiffKind::Added)
    );
    assert!(
        diff.locale_coverage_diffs
            .iter()
            .any(|d| d.locale == "ja-JP" && d.kind == NarrativeMediaDeltaPatchDiffKind::Added)
    );
    assert!(diff.added_tags.contains("rev-4"));
    assert!(diff.removed_tags.contains("rev-3"));

    let diff_repeat = diff_narrative_media_delta_patch_snapshots(
        &store.load_history_sequence(3).expect("load 3"),
        &store.load_history_sequence(4).expect("load 4"),
    )
    .expect("repeat diff");
    assert_eq!(diff, diff_repeat);

    let rb_seq = store.rollback_to_sequence(3).expect("rollback to seq 3");
    assert_eq!(rb_seq.previous_active_seq, Some(5));
    assert_eq!(rb_seq.restored_seq, 3);
    assert_eq!(
        store
            .load_active()
            .expect("active seq 3")
            .map(|s| s.snapshot_seq),
        Some(3)
    );

    let rb_patch = store
        .rollback_to_patch_id("nmdp-ch02-v4")
        .expect("rollback to patch_id");
    assert_eq!(rb_patch.previous_active_seq, Some(3));
    assert_eq!(rb_patch.restored_seq, 4);
    assert_eq!(rb_patch.restored_patch_id, "nmdp-ch02-v4");
    assert_eq!(
        store
            .load_active()
            .expect("active seq 4")
            .map(|s| s.snapshot_seq),
        Some(4)
    );
}

#[test]
fn tampered_corrupted_and_crashed_files_are_quarantined_and_safely_recovered() {
    let temp = TempDir::new().expect("temp dir");
    let store = NarrativeMediaDeltaPatchStore::with_config(
        temp.path(),
        NarrativeMediaDeltaPatchStoreConfig {
            max_history: 4,
            max_quarantine_files: 2,
        },
    )
    .expect("valid config");

    let snap1 = build_snapshot(1, false, false);
    let snap2 = build_snapshot(2, true, false);
    store.save_snapshot(&snap1).expect("save 1");

    // 1. 模拟半写崩溃（保留 .bak 与孤儿 .tmp，损坏 active），自愈从 .bak 恢复 seq 1
    assert!(matches!(
        store.save_snapshot_with_fault(
            &snap2,
            NarrativeMediaDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(NarrativeMediaDeltaPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    let safe_outcome = store.load_active_safe().expect("safe load after crash");
    let rec_report = safe_outcome
        .recovery_report
        .expect("recovery report present");
    assert!(rec_report.had_recovery_actions());
    assert_eq!(
        rec_report.active_recovery_source,
        NarrativeMediaDeltaPatchRecoverySource::BackupFile
    );
    assert_eq!(rec_report.active_seq, Some(1));
    assert!(!rec_report.removed_temp_files.is_empty());
    assert_eq!(rec_report.quarantined_files.len(), 1);
    assert_eq!(safe_outcome.snapshot, Some(snap1));

    // 2. 损坏 active（无 .bak）时从最新有效历史快照降级恢复（seq 2 已落盘到 history）
    fs::write(store.active_snapshot_path(), b"corrupted ron payload {{{").expect("corrupt active");
    let outcome_hist = store
        .load_active_safe()
        .expect("safe load fallback to history");
    let report_hist = outcome_hist
        .recovery_report
        .expect("history recovery report");
    assert_eq!(
        report_hist.active_recovery_source,
        NarrativeMediaDeltaPatchRecoverySource::LatestValidHistory
    );
    assert_eq!(report_hist.active_seq, Some(2));
    assert_eq!(outcome_hist.snapshot, Some(snap2));

    // 3. 全部历史与 active 均损坏时安全降级为空状态，且隔离区受 max_quarantine_files 限制
    fs::write(
        store.active_snapshot_path(),
        b"(schema_version: 999, snapshot_seq: 1)",
    )
    .expect("corrupt active schema");
    for seq in [1_u64, 2_u64] {
        fs::write(store.history_snapshot_path(seq), b"broken history").expect("corrupt history");
    }
    let outcome_empty = store
        .load_active_safe()
        .expect("safe load degraded to empty");
    let report_empty = outcome_empty
        .recovery_report
        .expect("empty recovery report");
    assert_eq!(
        report_empty.active_recovery_source,
        NarrativeMediaDeltaPatchRecoverySource::DegradedToEmpty
    );
    assert_eq!(report_empty.active_seq, None);
    assert!(outcome_empty.snapshot.is_none());

    let quarantined = store.list_quarantined_files().expect("list quarantine");
    assert!(quarantined.len() <= 2);
}

#[test]
fn canonical_ron_json_roundtrip_crlf_lf_and_into_buffer_reuse() {
    let snap = build_snapshot(6, true, false);

    let mut ron_buf = String::from("dirty prefix to be cleared");
    to_canonical_narrative_media_delta_patch_snapshot_ron_into(&snap, &mut ron_buf)
        .expect("encode ron into");
    assert!(ron_buf.ends_with('\n'));
    assert!(!ron_buf.contains('\r'));
    assert_eq!(ron_buf, snap.to_canonical_ron().expect("encode ron"));

    let ron_crlf = ron_buf.replace('\n', "\r\n");
    let parsed_ron =
        parse_narrative_media_delta_patch_snapshot_ron_str(&ron_crlf).expect("parse ron crlf");
    assert_eq!(parsed_ron, snap);
    let parsed_ron_bytes =
        parse_narrative_media_delta_patch_snapshot_ron_bytes(ron_buf.as_bytes(), "roundtrip.ron")
            .expect("parse ron bytes");
    assert_eq!(parsed_ron_bytes, snap);

    let mut json_buf = String::from("dirty prefix to be cleared");
    to_canonical_narrative_media_delta_patch_snapshot_json_into(&snap, &mut json_buf)
        .expect("encode json into");
    assert!(json_buf.ends_with('\n'));
    assert!(!json_buf.contains('\r'));
    assert_eq!(json_buf, snap.to_canonical_json().expect("encode json"));

    let json_crlf = json_buf.replace('\n', "\r\n");
    let parsed_json =
        parse_narrative_media_delta_patch_snapshot_json_str(&json_crlf).expect("parse json crlf");
    assert_eq!(parsed_json, snap);
    let parsed_json_bytes = parse_narrative_media_delta_patch_snapshot_json_bytes(
        json_buf.as_bytes(),
        "roundtrip.json",
    )
    .expect("parse json bytes");
    assert_eq!(parsed_json_bytes, snap);

    // 未知字段必须被严格拒绝（RON 与 JSON 双端）
    let bad_json = json_buf.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1, \"unexpected_field\": true,",
        1,
    );
    assert!(matches!(
        parse_narrative_media_delta_patch_snapshot_json_str(&bad_json),
        Err(NarrativeMediaDeltaPatchStoreError::JsonCodec { .. })
    ));

    let bad_ron = ron_buf.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    unexpected_field: true,",
        1,
    );
    assert!(matches!(
        parse_narrative_media_delta_patch_snapshot_ron_str(&bad_ron),
        Err(NarrativeMediaDeltaPatchStoreError::RonCodec { .. })
    ));
}
