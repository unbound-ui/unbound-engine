use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::{
    EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED, EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED,
    EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND, HubError, NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME,
    NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME, NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME,
    NarrativeMediaBundleAuditStatus, NarrativeMediaBundleAuditSummary, NarrativeMediaBundleEntry,
    NarrativeMediaBundleInspectOptions, NarrativeMediaBundleIntegrityStatus,
    NarrativeMediaBundleLayerTier, NarrativeMediaBundleOrigin, NarrativeMediaBundleOutputFormat,
    NarrativeMediaBundleRecoverOptions, NarrativeMediaBundleRecoverySource,
    NarrativeMediaBundleRollbackOptions, NarrativeMediaBundleSnapshot,
    diff_narrative_media_bundle_cli, inspect_narrative_media_bundle_cli,
    narrative_media_bundle_history_file_name, parse_narrative_media_bundle_snapshot_str,
    recover_narrative_media_bundle_cli, rollback_narrative_media_bundle_cli, run_hub_args,
    save_narrative_media_bundle_snapshot,
};

use super::{TempDir, parse_json};

fn digest_of(tag: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(tag);
    hash_to_hex(&hasher.finalize())
}

fn base_origin() -> NarrativeMediaBundleOrigin {
    NarrativeMediaBundleOrigin::new(NarrativeMediaBundleLayerTier::Base, "base-game", 0)
        .expect("base origin")
}

fn patch_origin(id: &str, prio: i32) -> NarrativeMediaBundleOrigin {
    NarrativeMediaBundleOrigin::new(NarrativeMediaBundleLayerTier::Patch, id, prio)
        .expect("patch origin")
}

fn mod_origin(id: &str, prio: i32) -> NarrativeMediaBundleOrigin {
    NarrativeMediaBundleOrigin::new(NarrativeMediaBundleLayerTier::Mod, id, prio)
        .expect("mod origin")
}

#[allow(clippy::too_many_arguments)]
fn sample_entry(
    line_key: &str,
    scene_id: &str,
    locale: &str,
    origin: NarrativeMediaBundleOrigin,
    audio_path: Option<&str>,
    seed: &[u8],
    byte_size: u64,
    duration_ms: u32,
    subtitle_key: Option<&str>,
    subtitle_cues: u32,
    lip_sync_cues: u32,
    audit_status: NarrativeMediaBundleAuditStatus,
    conflict: bool,
) -> NarrativeMediaBundleEntry {
    let (vo_path, vo_hash, vo_bytes, vo_dur) = match audio_path {
        Some(path) => (
            Some(path.to_owned()),
            Some(digest_of(seed)),
            byte_size,
            duration_ms,
        ),
        None => (None, None, 0, 0),
    };
    NarrativeMediaBundleEntry::new(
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
    .expect("sample entry")
}

fn build_snapshot(
    seq: u64,
    bundle_version: &str,
    include_ja: bool,
    override_zh_mod: bool,
    audit_summary: NarrativeMediaBundleAuditSummary,
    reverse_entries: bool,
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
            NarrativeMediaBundleAuditStatus::Passed,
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
            NarrativeMediaBundleAuditStatus::Passed,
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
                NarrativeMediaBundleAuditStatus::Warning
            } else {
                NarrativeMediaBundleAuditStatus::Passed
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
            NarrativeMediaBundleAuditStatus::Passed,
            false,
        ));
    }

    if reverse_entries {
        entries.reverse();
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
fn inspect_lists_history_verifies_hashes_and_reports_locale_coverage_gaps() {
    let dir = TempDir::new("nmb_inspect");
    let store_dir = dir.path().join("store");

    let snap1_a = build_snapshot(
        1,
        "1.0.0",
        false,
        false,
        NarrativeMediaBundleAuditSummary::default(),
        false,
    );
    let snap1_b = build_snapshot(
        1,
        "1.0.0",
        false,
        false,
        NarrativeMediaBundleAuditSummary::default(),
        true,
    );
    assert_eq!(snap1_a.catalog_blake3_hex, snap1_b.catalog_blake3_hex);
    assert_eq!(snap1_a.content_blake3_hex, snap1_b.content_blake3_hex);
    assert_eq!(snap1_a.to_canonical_ron(), snap1_b.to_canonical_ron());
    assert_eq!(
        parse_narrative_media_bundle_snapshot_str(&snap1_a.to_canonical_ron()).expect("parse ron"),
        snap1_a
    );
    assert_eq!(
        parse_narrative_media_bundle_snapshot_str(&snap1_a.to_canonical_json())
            .expect("parse json"),
        snap1_a
    );

    let snap2 = build_snapshot(
        2,
        "1.1.0",
        true,
        true,
        NarrativeMediaBundleAuditSummary {
            status: NarrativeMediaBundleAuditStatus::Warning,
            info_count: 1,
            warning_count: 1,
            error_count: 0,
            orphan_audio_asset_count: 0,
            same_priority_conflict_count: 1,
            timecode_error_count: 0,
        },
        false,
    );

    save_narrative_media_bundle_snapshot(&store_dir, &snap1_a, 16).expect("save seq 1");
    save_narrative_media_bundle_snapshot(&store_dir, &snap2, 16).expect("save seq 2");

    let store_str = store_dir.to_string_lossy().into_owned();
    let json_a = run_hub_args(["narrative-media-bundle", "inspect", &store_str, "--json"])
        .expect("inspect json A");
    let json_b = run_hub_args([
        "narrative-media-bundle",
        "inspect",
        "--store",
        &store_str,
        "--format=json",
    ])
    .expect("inspect json B");
    assert_eq!(json_a, json_b);

    let parsed = parse_json(&json_a);
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("integrity_status").and_then(|v| v.as_str().ok()),
        Some("healthy")
    );
    assert_eq!(
        map.get("history_count").and_then(|v| v.as_u64().ok()),
        Some(2)
    );

    let active = map
        .get("active_snapshot")
        .and_then(|v| v.as_object().ok())
        .expect("active_snapshot");
    assert_eq!(
        active.get("snapshot_seq").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        active
            .get("has_coverage_gaps")
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        active
            .get("total_missing_voiceover_lines")
            .and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        active
            .get("total_missing_subtitle_lines")
            .and_then(|v| v.as_u64().ok()),
        Some(2)
    );

    let gaps = active
        .get("locale_coverage_gaps")
        .and_then(|v| v.as_object().ok())
        .expect("locale_coverage_gaps");
    let en_gap = gaps
        .get("en-US")
        .and_then(|v| v.as_object().ok())
        .expect("en-US gap");
    assert_eq!(
        en_gap.get("has_gaps").and_then(|v| v.as_bool().ok()),
        Some(false)
    );
    let zh_gap = gaps
        .get("zh-Hans")
        .and_then(|v| v.as_object().ok())
        .expect("zh-Hans gap");
    assert_eq!(
        zh_gap
            .get("missing_voiceover_count")
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    let zh_missing: Vec<&str> = zh_gap
        .get("missing_voiceover_lines")
        .and_then(|v| v.as_array().ok())
        .expect("missing_voiceover_lines")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(zh_missing, vec!["dialogue.intro.002"]);

    let plain =
        run_hub_args(["narrative-media-bundle", "inspect", &store_str]).expect("inspect text");
    assert!(plain.contains("status=healthy"), "plain={plain}");
    assert!(
        plain.contains("missing_vo=2 missing_sub=2"),
        "plain={plain}"
    );
    assert!(plain.contains("locale zh-Hans:"), "plain={plain}");
}

#[test]
fn diff_and_rollback_dry_run_and_atomic_execution_work_end_to_end() {
    let dir = TempDir::new("nmb_rollback");
    let store_dir = dir.path().join("store");

    let snap1 = build_snapshot(
        1,
        "1.0.0",
        false,
        false,
        NarrativeMediaBundleAuditSummary::default(),
        false,
    );
    let snap2 = build_snapshot(
        2,
        "1.2.0",
        true,
        true,
        NarrativeMediaBundleAuditSummary {
            status: NarrativeMediaBundleAuditStatus::Warning,
            info_count: 2,
            warning_count: 1,
            error_count: 0,
            orphan_audio_asset_count: 1,
            same_priority_conflict_count: 1,
            timecode_error_count: 0,
        },
        false,
    );
    save_narrative_media_bundle_snapshot(&store_dir, &snap1, 16).expect("save seq 1");
    save_narrative_media_bundle_snapshot(&store_dir, &snap2, 16).expect("save seq 2");

    let diff_report =
        diff_narrative_media_bundle_cli(&unbound_engine_hub::NarrativeMediaBundleDiffOptions {
            store_dir: store_dir.clone(),
            from_seq: 1,
            to_seq: 2,
            format: NarrativeMediaBundleOutputFormat::Json,
            out_path: None,
        })
        .expect("diff 1 -> 2");
    assert_eq!(diff_report.diff.added_count, 1);
    assert_eq!(diff_report.diff.modified_count, 1);
    assert_eq!(diff_report.diff.removed_count, 0);
    assert_eq!(diff_report.diff.unchanged_count, 2);
    assert!(diff_report.diff.added_locales.contains("ja-JP"));

    let store_str = store_dir.to_string_lossy().into_owned();
    let dry_run_json = run_hub_args([
        "narrative-media-bundle",
        "rollback",
        &store_str,
        "--to",
        "1",
        "--dry-run",
        "--json",
    ])
    .expect("dry-run rollback");
    let dry_parsed = parse_json(&dry_run_json);
    let dry_map = dry_parsed.as_object().expect("dry_run json object");
    assert_eq!(
        dry_map.get("dry_run").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        dry_map.get("applied").and_then(|v| v.as_bool().ok()),
        Some(false)
    );
    assert_eq!(
        dry_map
            .get("previous_active_seq")
            .and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        dry_map.get("target_seq").and_then(|v| v.as_u64().ok()),
        Some(1)
    );
    assert!(
        dry_map
            .get("diff")
            .and_then(|v| v.as_object().ok())
            .is_some()
    );

    let after_dry = inspect_narrative_media_bundle_cli(&NarrativeMediaBundleInspectOptions {
        store_dir: store_dir.clone(),
        format: NarrativeMediaBundleOutputFormat::Json,
        out_path: None,
    })
    .expect("inspect after dry-run");
    assert_eq!(
        after_dry.active_snapshot.as_ref().map(|s| s.snapshot_seq),
        Some(2)
    );

    let out_file = dir.path().join("rollback_report.json");
    let out_str = out_file.to_string_lossy().into_owned();
    let apply_json = run_hub_args([
        "narrative-media-bundle",
        "rollback",
        &store_str,
        "--to",
        "1",
        "--json",
        "--out",
        &out_str,
    ])
    .expect("apply rollback");
    assert_eq!(fs::read_to_string(&out_file).expect("read out"), apply_json);

    let apply_parsed = parse_json(&apply_json);
    let apply_map = apply_parsed.as_object().expect("apply json object");
    assert_eq!(
        apply_map.get("dry_run").and_then(|v| v.as_bool().ok()),
        Some(false)
    );
    assert_eq!(
        apply_map.get("applied").and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let after_apply = inspect_narrative_media_bundle_cli(&NarrativeMediaBundleInspectOptions {
        store_dir: store_dir.clone(),
        format: NarrativeMediaBundleOutputFormat::Json,
        out_path: None,
    })
    .expect("inspect after apply");
    assert_eq!(
        after_apply.active_snapshot.as_ref().map(|s| s.snapshot_seq),
        Some(1)
    );
    assert_eq!(
        after_apply
            .active_snapshot
            .as_ref()
            .map(|s| s.content_blake3_hex.as_str()),
        Some(snap1.content_blake3_hex.as_str())
    );
}

#[test]
fn tampered_snapshot_returns_exit_84_and_recovers_cleanly_and_missing_seq_returns_exit_85() {
    let dir = TempDir::new("nmb_tamper");
    let store_dir = dir.path().join("store");

    let snap1 = build_snapshot(
        1,
        "1.0.0",
        false,
        false,
        NarrativeMediaBundleAuditSummary::default(),
        false,
    );
    let snap2 = build_snapshot(
        2,
        "1.1.0",
        true,
        false,
        NarrativeMediaBundleAuditSummary::default(),
        false,
    );
    save_narrative_media_bundle_snapshot(&store_dir, &snap1, 16).expect("save seq 1");
    save_narrative_media_bundle_snapshot(&store_dir, &snap2, 16).expect("save seq 2");

    let active_path = store_dir.join(NARRATIVE_MEDIA_BUNDLE_ACTIVE_FILE_NAME);
    let active_text = fs::read_to_string(&active_path).expect("read active");
    let tampered = active_text.replacen("1.1.0", "9.9.9", 1);
    assert_ne!(active_text, tampered);
    fs::write(&active_path, tampered).expect("write tampered active");

    let store_str = store_dir.to_string_lossy().into_owned();
    let inspect_err = run_hub_args(["narrative-media-bundle", "inspect", &store_str, "--json"])
        .expect_err("tampered active must fail inspect");
    assert_eq!(
        inspect_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED
    );
    assert!(matches!(
        inspect_err,
        HubError::NarrativeMediaBundleCorrupted { .. }
    ));

    let dry_recover = recover_narrative_media_bundle_cli(&NarrativeMediaBundleRecoverOptions {
        store_dir: store_dir.clone(),
        dry_run: true,
        max_quarantine: 8,
        format: NarrativeMediaBundleOutputFormat::Json,
        out_path: None,
    })
    .expect("dry recover");
    assert_eq!(
        dry_recover.integrity_status,
        NarrativeMediaBundleIntegrityStatus::Corrupted
    );
    assert_eq!(
        dry_recover.recovery_source,
        NarrativeMediaBundleRecoverySource::LatestValidHistory
    );
    assert_eq!(dry_recover.quarantined_records.len(), 1);
    assert!(
        fs::read_dir(store_dir.join(NARRATIVE_MEDIA_BUNDLE_QUARANTINE_DIR_NAME))
            .expect("quarantine dir")
            .next()
            .is_none()
    );

    let real_recover = recover_narrative_media_bundle_cli(&NarrativeMediaBundleRecoverOptions {
        store_dir: store_dir.clone(),
        dry_run: false,
        max_quarantine: 8,
        format: NarrativeMediaBundleOutputFormat::Json,
        out_path: None,
    })
    .expect("real recover");
    assert_eq!(
        real_recover.recovery_source,
        NarrativeMediaBundleRecoverySource::LatestValidHistory
    );
    assert_eq!(
        real_recover
            .active_snapshot
            .as_ref()
            .map(|s| s.snapshot_seq),
        Some(2)
    );

    let post_inspect = inspect_narrative_media_bundle_cli(&NarrativeMediaBundleInspectOptions {
        store_dir: store_dir.clone(),
        format: NarrativeMediaBundleOutputFormat::Json,
        out_path: None,
    })
    .expect("post-recover inspect");
    assert_eq!(
        post_inspect.integrity_status,
        NarrativeMediaBundleIntegrityStatus::Healthy
    );
    assert_eq!(post_inspect.quarantine_files.len(), 1);

    let missing_err = rollback_narrative_media_bundle_cli(&NarrativeMediaBundleRollbackOptions {
        store_dir: store_dir.clone(),
        target_seq: 99,
        dry_run: false,
        format: NarrativeMediaBundleOutputFormat::Json,
        out_path: None,
    })
    .expect_err("missing seq must fail");
    assert_eq!(
        missing_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_BUNDLE_NOT_FOUND
    );

    let bad_arg_err =
        run_hub_args(["narrative-media-bundle", "unknown-op"]).expect_err("unknown op must fail");
    assert_eq!(bad_arg_err.exit_code(), EXIT_NARRATIVE_MEDIA_BUNDLE_FAILED);

    let hist_seq1 = store_dir
        .join(NARRATIVE_MEDIA_BUNDLE_HISTORY_DIR_NAME)
        .join(narrative_media_bundle_history_file_name(1));
    fs::write(&hist_seq1, "corrupt-history").expect("corrupt history seq 1");
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "narrative-media-bundle",
            "rollback",
            &store_str,
            "--to",
            "1",
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let cli_json = parse_json(stdout.trim());
    assert_eq!(
        cli_json
            .as_object()
            .ok()
            .and_then(|m| m.get("exit_code"))
            .and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_NARRATIVE_MEDIA_BUNDLE_CORRUPTED))
    );
}
