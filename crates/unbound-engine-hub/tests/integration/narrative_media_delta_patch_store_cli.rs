use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED,
    EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED,
    EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND, NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME,
    NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY, NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME,
    NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME, NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_SUFFIX,
    NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX, NarrativeMediaAssetVariantDelta,
    NarrativeMediaDeltaAssetVariantKind, NarrativeMediaDeltaAuditFinding,
    NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaLayerTier, NarrativeMediaDeltaOpKind,
    NarrativeMediaDeltaPatchSnapshot, NarrativeMediaDeltaPatchStoreAuditOptions,
    NarrativeMediaDeltaPatchStoreDiffOptions, NarrativeMediaDeltaPatchStoreInspectOptions,
    NarrativeMediaDeltaPatchStoreIntegrityStatus, NarrativeMediaDeltaPatchStoreOutputFormat,
    NarrativeMediaDeltaPatchStorePruneOptions, NarrativeMediaDeltaPatchStoreVerifyOptions,
    NarrativeMediaDeltaPreflightAudit, NarrativeMediaLocaleCoverageDelta,
    NarrativeMediaSubtitleTrackDelta, NarrativeMediaVoiceoverTrackDelta,
    audit_narrative_media_delta_patch_store_cli, diff_narrative_media_delta_patch_store_cli,
    inspect_narrative_media_delta_patch_store_cli, narrative_media_delta_patch_history_file_name,
    prune_narrative_media_delta_patch_store_cli, run_hub_args,
    save_narrative_media_delta_patch_snapshot, verify_narrative_media_delta_patch_store_cli,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_narrative_media_delta_patch_store_it_{}_{}_{}",
        std::process::id(),
        tag,
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp store dir");
    dir
}

fn hex_of(seed: &str) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(seed.as_bytes());
    hash_to_hex(&hasher.finalize())
}

fn make_snapshot(
    seq: u64,
    audit_status: NarrativeMediaDeltaAuditStatus,
    zh_vo_covered: u32,
    zh_sub_covered: u32,
    include_ja: bool,
) -> NarrativeMediaDeltaPatchSnapshot {
    let mut voiceover_deltas = vec![NarrativeMediaVoiceoverTrackDelta {
        line_id: String::from("ch1.opening.001"),
        locale: String::from("zh-Hans"),
        op_kind: NarrativeMediaDeltaOpKind::Add,
        layer_tier: NarrativeMediaDeltaLayerTier::Patch,
        previous_audio_path: None,
        next_audio_path: Some(format!("narrative/vo/zh-Hans/ch1_001_v{seq}.ogg")),
        previous_audio_blake3_hex: None,
        next_audio_blake3_hex: Some(hex_of(&format!("vo_zh_{seq}"))),
        previous_byte_len: 0,
        next_byte_len: 44_000 + seq * 100,
        previous_duration_ms: 0,
        next_duration_ms: 3_100,
        previous_lip_sync_cues: 0,
        next_lip_sync_cues: 12,
    }];
    let mut subtitle_deltas = vec![NarrativeMediaSubtitleTrackDelta {
        line_id: String::from("ch1.opening.001"),
        locale: String::from("zh-Hans"),
        op_kind: NarrativeMediaDeltaOpKind::Add,
        previous_subtitle_key: None,
        next_subtitle_key: Some(String::from("sub.ch1.opening.001")),
        previous_text_blake3_hex: None,
        next_text_blake3_hex: Some(hex_of(&format!("sub_zh_{seq}"))),
        previous_cue_count: 0,
        next_cue_count: 2,
        previous_duration_ms: 0,
        next_duration_ms: 3_100,
    }];
    let asset_variant_deltas = vec![NarrativeMediaAssetVariantDelta {
        variant_id: String::from("portrait.protagonist.neutral"),
        locale: String::from("zh-Hans"),
        variant_kind: NarrativeMediaDeltaAssetVariantKind::Portrait,
        op_kind: NarrativeMediaDeltaOpKind::Add,
        layer_tier: NarrativeMediaDeltaLayerTier::Patch,
        previous_asset_path: None,
        next_asset_path: Some(String::from("narrative/portraits/zh-Hans/protag.png")),
        previous_asset_blake3_hex: None,
        next_asset_blake3_hex: Some(hex_of("var_protag_zh")),
        previous_byte_len: 0,
        next_byte_len: 96_000,
    }];

    let mut locale_coverage = BTreeMap::new();
    locale_coverage.insert(
        String::from("zh-Hans"),
        NarrativeMediaLocaleCoverageDelta::new(
            "zh-Hans",
            10,
            zh_vo_covered,
            zh_sub_covered,
            1,
            140_000,
            0,
            hex_of(&format!("cov_zh_{seq}")),
        )
        .expect("build zh coverage"),
    );

    if include_ja {
        voiceover_deltas.push(NarrativeMediaVoiceoverTrackDelta {
            line_id: String::from("ch1.opening.002"),
            locale: String::from("ja-JP"),
            op_kind: NarrativeMediaDeltaOpKind::Modify,
            layer_tier: NarrativeMediaDeltaLayerTier::Mod,
            previous_audio_path: Some(String::from("narrative/vo/ja-JP/ch1_002_old.ogg")),
            next_audio_path: Some(String::from("narrative/vo/ja-JP/ch1_002_new.ogg")),
            previous_audio_blake3_hex: Some(hex_of("vo_ja_old")),
            next_audio_blake3_hex: Some(hex_of(&format!("vo_ja_new_{seq}"))),
            previous_byte_len: 40_000,
            next_byte_len: 42_000,
            previous_duration_ms: 2_800,
            next_duration_ms: 2_900,
            previous_lip_sync_cues: 10,
            next_lip_sync_cues: 11,
        });
        subtitle_deltas.push(NarrativeMediaSubtitleTrackDelta {
            line_id: String::from("ch1.opening.002"),
            locale: String::from("ja-JP"),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            previous_subtitle_key: None,
            next_subtitle_key: Some(String::from("sub.ch1.opening.002")),
            previous_text_blake3_hex: None,
            next_text_blake3_hex: Some(hex_of("sub_ja_002")),
            previous_cue_count: 0,
            next_cue_count: 3,
            previous_duration_ms: 0,
            next_duration_ms: 2_900,
        });
        locale_coverage.insert(
            String::from("ja-JP"),
            NarrativeMediaLocaleCoverageDelta::new(
                "ja-JP",
                10,
                9,
                10,
                1,
                42_000,
                40_000,
                hex_of(&format!("cov_ja_{seq}")),
            )
            .expect("build ja coverage"),
        );
    }

    let (blocking_issues, warnings) = match audit_status {
        NarrativeMediaDeltaAuditStatus::Passed => (Vec::new(), Vec::new()),
        NarrativeMediaDeltaAuditStatus::Warning => (
            Vec::new(),
            vec![String::from("subtitle duration slight drift")],
        ),
        NarrativeMediaDeltaAuditStatus::Pending => (Vec::new(), Vec::new()),
        NarrativeMediaDeltaAuditStatus::Failed => (
            vec![NarrativeMediaDeltaAuditFinding {
                code: String::from("E_LIPSYNC_MISSING"),
                locale: Some(String::from("zh-Hans")),
                target_id: String::from("ch1.opening.001"),
                detail: String::from("missing mandatory lip sync cues"),
            }],
            vec![String::from("fallback audio length mismatch")],
        ),
    };

    let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
        "narrative_ci_auditor",
        seq * 100,
        &voiceover_deltas,
        &subtitle_deltas,
        &asset_variant_deltas,
        &locale_coverage,
        blocking_issues,
        warnings,
        audit_status,
    )
    .expect("build preflight audit");

    NarrativeMediaDeltaPatchSnapshot::with_metadata(
        seq,
        seq,
        format!("narrative-patch-v{seq}"),
        "en-US",
        "en-US",
        hex_of("base_manifest"),
        hex_of(&format!("target_manifest_{seq}")),
        voiceover_deltas,
        subtitle_deltas,
        asset_variant_deltas,
        locale_coverage,
        audit,
        BTreeSet::from([String::from("release"), format!("seq-{seq}")]),
        BTreeMap::from([(String::from("rev"), format!("r{seq}"))]),
    )
    .expect("build snapshot")
}

#[test]
fn inspect_verify_diff_audit_happy_path_and_atomic_out() {
    let dir = temp_store_dir("happy_path");
    let snap1 = make_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10, 10, false);
    let snap2 = make_snapshot(2, NarrativeMediaDeltaAuditStatus::Warning, 8, 10, true);
    save_narrative_media_delta_patch_snapshot(
        &dir,
        &snap1,
        NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    )
    .expect("save snap1");
    save_narrative_media_delta_patch_snapshot(
        &dir,
        &snap2,
        NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    )
    .expect("save snap2");

    let (inspect, inspect_text) = inspect_narrative_media_delta_patch_store_cli(
        &NarrativeMediaDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect("inspect");
    assert_eq!(
        inspect.integrity_status,
        NarrativeMediaDeltaPatchStoreIntegrityStatus::Healthy
    );
    assert_eq!(
        inspect.active_summary.as_ref().map(|s| s.snapshot_seq),
        Some(2)
    );
    assert_eq!(inspect.valid_history_count, 2);
    assert!(inspect_text.contains("integrity_status: healthy"));

    let (verify, _) =
        verify_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        })
        .expect("verify strict");
    assert!(verify.verified);
    assert_eq!(verify.valid_file_count, 4); // active + backup + 2 history

    let (verify_seq, _) =
        verify_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: Some(1),
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("verify seq 1");
    assert!(verify_seq.verified);
    assert_eq!(verify_seq.checked_file_count, 1);

    let out_file = dir.join("reports").join("diff.json");
    let (diff, diff_json) =
        diff_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_audit_regression: false,
            fail_on_coverage_regression: false,
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            out_path: Some(out_file.clone()),
        })
        .expect("diff");
    assert!(diff.changed);
    assert!(diff.audit_regressed);
    assert!(diff.coverage_regressed);
    assert!(!diff.diff.voiceover_diffs.is_empty());
    assert!(!diff.diff.locale_coverage_diffs.is_empty());
    let written = fs::read_to_string(&out_file).expect("read atomic out");
    assert_eq!(written.trim_end(), diff_json.trim_end());
    let parsed = ParsedJson::parse(&written).expect("valid diff json");
    match parsed {
        ParsedJson::Object(map) => {
            assert_eq!(
                map.get("schema_version"),
                Some(&ParsedJson::Number(
                    NARRATIVE_MEDIA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION.to_string(),
                ))
            );
        }
        other => panic!("expected JSON object, got {other:?}"),
    }

    let (audit, _) =
        audit_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            require_passed: false,
            fail_on_failed: true,
            fail_on_pending: true,
            fail_on_warnings: false,
            max_blocking: Some(0),
            max_warnings: Some(2),
            min_voiceover_coverage_bps: Some(8_000),
            min_subtitle_coverage_bps: Some(9_500),
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Ron,
            out_path: None,
        })
        .expect("audit passing gates");
    assert!(audit.policy_gate_passed);
    assert_eq!(audit.transitions.len(), 1);
    assert!(audit.transitions[0].audit_regressed);
    assert!(audit.transitions[0].coverage_regressed);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_and_audit_policy_gates_return_failed_exit_code_107() {
    let dir = temp_store_dir("policy_gates");
    let snap1 = make_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10, 10, false);
    let snap2 = make_snapshot(2, NarrativeMediaDeltaAuditStatus::Failed, 7, 10, false);
    save_narrative_media_delta_patch_snapshot(
        &dir,
        &snap1,
        NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    )
    .expect("save snap1");
    save_narrative_media_delta_patch_snapshot(
        &dir,
        &snap2,
        NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    )
    .expect("save snap2");

    let diff_err =
        diff_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_audit_regression: true,
            fail_on_coverage_regression: true,
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("diff regression gate must fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED
    );

    let audit_err =
        audit_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            require_passed: true,
            fail_on_failed: true,
            fail_on_pending: false,
            fail_on_warnings: true,
            max_blocking: Some(0),
            max_warnings: Some(0),
            min_voiceover_coverage_bps: Some(8_000),
            min_subtitle_coverage_bps: Some(10_000),
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("audit gate must fail");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_FAILED
    );
    assert!(audit_err.to_string().contains("min_voiceover_coverage_bps"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tamper_and_strict_verify_return_corrupted_exit_code_105() {
    let dir = temp_store_dir("tamper_strict");
    let snap1 = make_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10, 10, false);
    save_narrative_media_delta_patch_snapshot(
        &dir,
        &snap1,
        NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    )
    .expect("save snap1");

    // Add residual .tmp and quarantine files -> strict verify must fail with 105
    let tmp_file = dir.join(format!("orphan{NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX}"));
    fs::write(&tmp_file, "partial").expect("write tmp");
    let q_file = dir
        .join(NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME)
        .join(format!(
            "0000_bad{NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_SUFFIX}"
        ));
    fs::write(&q_file, "bad").expect("write quarantine");

    let strict_err =
        verify_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("strict verify must fail with quarantine and tmp");
    assert_eq!(
        strict_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED
    );

    // Tamper active snapshot -> inspect must fail with 105
    let active_path = dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    fs::write(
        &active_path,
        raw.replace("narrative-patch-v1", "tampered-v1"),
    )
    .expect("tamper active");

    let inspect_err = inspect_narrative_media_delta_patch_store_cli(
        &NarrativeMediaDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("tampered store inspect must fail");
    assert_eq!(
        inspect_err.exit_code(),
        EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_CORRUPTED
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prune_protects_active_snapshot_and_supports_dry_run_and_clean_tmp() {
    let dir = temp_store_dir("prune_protect");
    for seq in 1..=4 {
        let snap = make_snapshot(seq, NarrativeMediaDeltaAuditStatus::Passed, 10, 10, false);
        save_narrative_media_delta_patch_snapshot(
            &dir,
            &snap,
            NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
        )
        .expect("save snap");
    }

    // Overwrite active snapshot with seq 1 so seq 1 is protected even though it is the oldest history entry
    let snap1 = make_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10, 10, false);
    fs::write(
        dir.join(NARRATIVE_MEDIA_DELTA_PATCH_ACTIVE_FILE_NAME),
        snap1.to_canonical_ron(),
    )
    .expect("set active to seq 1");

    // Create 3 quarantine files and 2 .tmp files
    let q_dir = dir.join(NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    for i in 0..3 {
        fs::write(
            q_dir.join(format!(
                "{i:04}_old{NARRATIVE_MEDIA_DELTA_PATCH_QUARANTINE_SUFFIX}"
            )),
            "corrupt",
        )
        .expect("write quarantine");
    }
    fs::write(
        dir.join(format!(
            "root_orphan{NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX}"
        )),
        "tmp",
    )
    .expect("write root tmp");
    fs::write(
        dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(format!(
                "hist_orphan{NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX}"
            )),
        "tmp",
    )
    .expect("write hist tmp");

    // Dry-run first
    let (dry, _) =
        prune_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("dry-run prune");
    assert!(dry.dry_run);
    assert_eq!(dry.protected_active_seq, Some(1));
    assert_eq!(dry.pruned_history_files.len(), 2);
    assert!(
        !dry.pruned_history_files
            .contains(&narrative_media_delta_patch_history_file_name(1))
    );
    assert_eq!(dry.pruned_quarantine_files.len(), 2);
    assert_eq!(dry.cleaned_tmp_files.len(), 2);
    // Files still exist after dry-run
    assert!(
        dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_media_delta_patch_history_file_name(2))
            .exists()
    );

    // Real prune
    let (real, _) =
        prune_narrative_media_delta_patch_store_cli(&NarrativeMediaDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: NarrativeMediaDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        })
        .expect("real prune");
    assert!(!real.dry_run);
    assert_eq!(real.retained_history_count, 2);
    assert_eq!(real.retained_quarantine_count, 1);
    assert!(
        dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_media_delta_patch_history_file_name(1))
            .exists(),
        "active seq 1 history must be protected"
    );
    assert!(
        !dir.join(NARRATIVE_MEDIA_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_media_delta_patch_history_file_name(2))
            .exists()
    );
    assert!(
        !dir.join(format!(
            "root_orphan{NARRATIVE_MEDIA_DELTA_PATCH_TEMP_SUFFIX}"
        ))
        .exists()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binary_end_to_end_exit_codes_and_determinism() {
    let dir = temp_store_dir("binary_e2e");
    let snap1 = make_snapshot(1, NarrativeMediaDeltaAuditStatus::Passed, 10, 10, false);
    save_narrative_media_delta_patch_snapshot(
        &dir,
        &snap1,
        NARRATIVE_MEDIA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
    )
    .expect("save snap1");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // 1. Healthy inspect -> exit 0, deterministic JSON across two runs
    let run1 = Command::new(bin)
        .args([
            "narrative-media-delta-patch-store",
            "inspect",
            dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run1");
    let run2 = Command::new(bin)
        .args([
            "narrative-media-delta-patch-store",
            "inspect",
            dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run2");
    assert_eq!(run1.status.code(), Some(0));
    assert_eq!(run1.stdout, run2.stdout);

    // 2. Missing store directory -> exit 106
    let missing_dir = dir.join("does_not_exist");
    let missing_out = Command::new(bin)
        .args([
            "narrative-media-delta-patch-store",
            "inspect",
            missing_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("missing inspect");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_NARRATIVE_MEDIA_DELTA_PATCH_STORE_NOT_FOUND))
    );
    let missing_stdout = String::from_utf8(missing_out.stdout).expect("utf8");
    assert!(ParsedJson::parse(&missing_stdout).is_ok());

    // 3. Help via run_hub_args
    let help = run_hub_args(["narrative-media-delta-patch-store", "--help"]).expect("help");
    assert!(help.contains("narrative-media-delta-patch-store inspect"));

    let _ = fs::remove_dir_all(&dir);
}
