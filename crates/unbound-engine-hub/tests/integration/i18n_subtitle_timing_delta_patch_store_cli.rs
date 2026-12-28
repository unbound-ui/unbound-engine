use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
    I18N_SUBTITLE_TIMING_DEFAULT_MAX_CPS_BPS, I18N_SUBTITLE_TIMING_DEFAULT_MAX_LINES,
    I18N_SUBTITLE_TIMING_DEFAULT_MIN_GAP_MS, I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME,
    I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME, I18nSubtitleCueSpec,
    I18nSubtitleLipSyncCueSpec, I18nSubtitleLipSyncViseme, I18nSubtitleTimingBaselineSnapshot,
    I18nSubtitleTimingDeltaPatchSnapshot, I18nSubtitleTimingLineSpec, I18nSubtitleTrackTimingSpec,
    i18n_subtitle_timing_delta_patch_history_file_name, run_hub_args,
    save_i18n_subtitle_timing_delta_patch_snapshot,
    serialize_i18n_subtitle_timing_baseline_to_canonical_ron,
};

use super::{TempDir, parse_json};

fn make_track(locale: &str, char_count: u32, with_lip_sync: bool) -> I18nSubtitleTrackTimingSpec {
    let lip_sync_cues = if with_lip_sync {
        vec![
            I18nSubtitleLipSyncCueSpec {
                at_ms: 80,
                duration_ms: 140,
                viseme: I18nSubtitleLipSyncViseme::AA,
                weight_permille: 820,
            },
            I18nSubtitleLipSyncCueSpec {
                at_ms: 260,
                duration_ms: 110,
                viseme: I18nSubtitleLipSyncViseme::OH,
                weight_permille: 740,
            },
        ]
    } else {
        Vec::new()
    };
    I18nSubtitleTrackTimingSpec {
        locale_tag: locale.to_owned(),
        track_duration_ms: 3200,
        max_lines: I18N_SUBTITLE_TIMING_DEFAULT_MAX_LINES,
        max_cps_bps: I18N_SUBTITLE_TIMING_DEFAULT_MAX_CPS_BPS,
        min_gap_ms: I18N_SUBTITLE_TIMING_DEFAULT_MIN_GAP_MS,
        subtitle_cues: vec![
            I18nSubtitleCueSpec {
                start_ms: 0,
                end_ms: 1200,
                subtitle_key: String::from("sub.ch01.c1"),
                line_count: 1,
                char_count,
            },
            I18nSubtitleCueSpec {
                start_ms: 1300,
                end_ms: 2700,
                subtitle_key: String::from("sub.ch01.c2"),
                line_count: 2,
                char_count: 18,
            },
        ],
        lip_sync_cues,
    }
}

fn make_baseline() -> I18nSubtitleTimingBaselineSnapshot {
    let line_normal = I18nSubtitleTimingLineSpec {
        line_key: String::from("dlg.ch01.intro"),
        scene_id: String::from("scene.ch01.plaza"),
        speaker_id: Some(String::from("npc.guide")),
        tracks: BTreeMap::from([
            (String::from("en-US"), make_track("en-US", 15, true)),
            (String::from("zh-Hans"), make_track("zh-Hans", 12, true)),
        ]),
    };
    let line_boss = I18nSubtitleTimingLineSpec {
        line_key: String::from("dlg.finale.boss"),
        scene_id: String::from("scene.finale.throne"),
        speaker_id: Some(String::from("boss.emperor")),
        tracks: BTreeMap::from([
            (String::from("en-US"), make_track("en-US", 14, true)),
            (String::from("ja-JP"), make_track("ja-JP", 10, true)),
        ]),
    };
    I18nSubtitleTimingBaselineSnapshot {
        workspace_id: String::from("ws.subtitle.main"),
        default_locale: String::from("en-US"),
        revision: 1,
        protected_scene_ids: BTreeSet::from([String::from("scene.finale.throne")]),
        locked_locales: BTreeSet::from([String::from("ja-JP")]),
        lines: BTreeMap::from([
            (line_normal.line_key.clone(), line_normal),
            (line_boss.line_key.clone(), line_boss),
        ]),
    }
}

fn seed_two_patch_store(
    store_dir: &Path,
) -> (
    I18nSubtitleTimingBaselineSnapshot,
    I18nSubtitleTimingDeltaPatchSnapshot,
    I18nSubtitleTimingDeltaPatchSnapshot,
) {
    let base1 = make_baseline();
    let mut base2 = base1.clone();
    base2.revision = 2;
    base2
        .lines
        .get_mut("dlg.ch01.intro")
        .expect("intro line")
        .tracks
        .get_mut("en-US")
        .expect("en-US track")
        .subtitle_cues[0]
        .char_count = 19;

    let p1 = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
        "patch-sub-001",
        1,
        "loc-bot",
        "tune en-US intro subtitle pacing",
        None,
        &base1,
        &base2,
        BTreeMap::new(),
    )
    .expect("build p1");

    let mut base3 = base2.clone();
    base3.revision = 3;
    base3
        .lines
        .get_mut("dlg.ch01.intro")
        .expect("intro line")
        .tracks
        .get_mut("zh-Hans")
        .expect("zh-Hans track")
        .lip_sync_cues
        .clear();

    let p2 = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
        "patch-sub-002",
        2,
        "loc-bot",
        "adjust zh-Hans intro track",
        Some(&p1.audit_hash),
        &base2,
        &base3,
        BTreeMap::new(),
    )
    .expect("build p2");

    save_i18n_subtitle_timing_delta_patch_snapshot(store_dir, &p1).expect("save p1");
    save_i18n_subtitle_timing_delta_patch_snapshot(store_dir, &p2).expect("save p2");
    (base1, p1, p2)
}

#[test]
fn inspect_verify_diff_audit_and_replay_happy_paths_with_json_ron_and_out() {
    let dir = TempDir::new("i18n_sub_timing_happy");
    let store_dir = dir.path().join("store");
    let (base1, p1, p2) = seed_two_patch_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();

    // inspect --json + determinism
    let insp_a = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "inspect",
        &store_str,
        "--json",
    ])
    .expect("inspect --json");
    let insp_b = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "inspect",
        "--store",
        &store_str,
        "--format",
        "json",
    ])
    .expect("inspect --format json");
    assert_eq!(insp_a, insp_b);
    let insp_json = parse_json(&insp_a);
    let insp_obj = insp_json.as_object().expect("json object");
    assert_eq!(
        insp_obj.get("active_status").and_then(|v| v.as_str().ok()),
        Some("valid")
    );
    assert_eq!(
        insp_obj
            .get("audit_chain_valid")
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    // verify --strict --ron --out
    let out_file = dir.path().join("verify_report.ron");
    let out_str = out_file.to_string_lossy().into_owned();
    let verify_ron = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
        "--ron",
        "--out",
        &out_str,
    ])
    .expect("verify --strict --ron");
    assert!(verify_ron.contains("passed: true"));
    let written = fs::read_to_string(&out_file).expect("read --out");
    assert!(!written.contains("\r\n"));
    assert!(written.contains("passed: true"));

    // diff seq 1 -> 2
    let diff_json = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff --json");
    let diff_parsed = parse_json(&diff_json);
    let diff_obj = diff_parsed.as_object().expect("diff obj");
    assert_eq!(
        diff_obj.get("passed").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        diff_obj.get("from_patch_id").and_then(|v| v.as_str().ok()),
        Some(p1.patch_id.as_str())
    );
    assert_eq!(
        diff_obj.get("to_patch_id").and_then(|v| v.as_str().ok()),
        Some(p2.patch_id.as_str())
    );

    // audit --require-clean
    let audit_txt = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "audit",
        &store_str,
        "--require-clean",
    ])
    .expect("audit --require-clean");
    assert!(audit_txt.contains("status=ok"));

    // replay with --baseline RON
    let base_path = dir.path().join("baseline.ron");
    let base_ron = serialize_i18n_subtitle_timing_baseline_to_canonical_ron(&base1)
        .expect("serialize baseline");
    fs::write(&base_path, base_ron).expect("write baseline");
    let base_str = base_path.to_string_lossy().into_owned();

    let replay_json = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "replay",
        &store_str,
        "--baseline",
        &base_str,
        "--json",
    ])
    .expect("replay --baseline --json");
    let replay_parsed = parse_json(&replay_json);
    let replay_obj = replay_parsed.as_object().expect("replay obj");
    assert_eq!(
        replay_obj
            .get("baseline_applied")
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        replay_obj
            .get("final_revision")
            .and_then(|v| v.as_u64().ok()),
        Some(3)
    );
}

#[test]
fn exclusive_exit_codes_159_160_161_via_binary_and_library() {
    let dir = TempDir::new("i18n_sub_timing_exits");
    let store_dir = dir.path().join("store");
    let (base1, p1, p2) = seed_two_patch_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // 160: audit policy gate (--require-lip-sync fails on p2 whose zh-Hans lip_sync_cues is empty)
    let out_160 = Command::new(bin)
        .args([
            "i18n-subtitle-timing-delta-patch-store",
            "audit",
            &store_str,
            "--require-lip-sync",
            "--json",
        ])
        .output()
        .expect("run audit 160");
    assert_eq!(
        out_160.status.code(),
        Some(i32::from(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );
    let stdout_160 = String::from_utf8(out_160.stdout).expect("utf8");
    let parsed_160 = parse_json(stdout_160.trim());
    assert_eq!(
        parsed_160
            .as_object()
            .ok()
            .and_then(|o| o.get("exit_code"))
            .and_then(|v| v.as_u64().ok()),
        Some(160)
    );

    // 160: protected scene & locked locale replay without approval token
    let mut base_blocked = base1.clone();
    base_blocked.revision = 2;
    base_blocked
        .lines
        .get_mut("dlg.finale.boss")
        .expect("boss")
        .tracks
        .get_mut("ja-JP")
        .expect("ja-JP")
        .subtitle_cues[0]
        .char_count = 11;
    let blocked_patch = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
        "patch-boss-locked",
        1,
        "loc-bot",
        "mutate boss ja-JP",
        None,
        &base1,
        &base_blocked,
        BTreeMap::new(),
    )
    .expect("build blocked patch");
    let blocked_store = dir.path().join("blocked_store");
    save_i18n_subtitle_timing_delta_patch_snapshot(&blocked_store, &blocked_patch)
        .expect("save blocked patch");
    let blocked_str = blocked_store.to_string_lossy().into_owned();
    let err_blocked = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "replay",
        &blocked_str,
        "--json",
    ])
    .expect_err("unapproved protected mutation must fail with 160");
    assert_eq!(
        err_blocked.exit_code(),
        EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // Same replay succeeds with approval token + scene/locale approvals
    let ok_replay = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "replay",
        &blocked_str,
        "--approve-scene",
        "scene.finale.throne",
        "--approve-locale",
        "ja-JP",
        "--approval-token",
        "TOKEN-APPROVED-297",
        "--required-approval-token",
        "TOKEN-APPROVED-297",
        "--json",
    ])
    .expect("approved replay must pass");
    assert!(ok_replay.contains("\"passed\": true"));

    // 159: tamper active snapshot digest -> verify fails with 159
    let active_path = store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    let tampered = raw.replace("adjust zh-Hans intro track", "TAMPERED REASON");
    fs::write(&active_path, tampered).expect("write tampered");

    let out_159 = Command::new(bin)
        .args([
            "i18n-subtitle-timing-delta-patch-store",
            "verify",
            &store_str,
            "--json",
        ])
        .output()
        .expect("run verify 159");
    assert_eq!(
        out_159.status.code(),
        Some(i32::from(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_VERIFY_FAILED
        ))
    );

    // 161: missing store directory / unknown action
    let missing_dir = dir.path().join("does_not_exist");
    let missing_str = missing_dir.to_string_lossy().into_owned();
    let out_161 = Command::new(bin)
        .args([
            "i18n-subtitle-timing-delta-patch-store",
            "inspect",
            &missing_str,
            "--json",
        ])
        .output()
        .expect("run inspect 161");
    assert_eq!(
        out_161.status.code(),
        Some(i32::from(
            EXIT_I18N_SUBTITLE_TIMING_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );

    let err_action = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "unknown-op",
        &store_str,
    ])
    .expect_err("unknown action must return 161");
    assert!(matches!(
        err_action,
        HubError::I18nSubtitleTimingDeltaPatchStoreIoOrFormatError { .. }
    ));

    // Suppress unused warnings
    let _ = (p1, p2);
}

#[test]
fn rollback_and_quarantine_recover_clean_tmp_and_prune() {
    let dir = TempDir::new("i18n_sub_timing_ops");
    let store_dir = dir.path().join("store");
    let (_base1, p1, _p2) = seed_two_patch_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();

    // rollback --dry-run then apply to seq 1
    let dry_rb = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "rollback",
        &store_str,
        "--seq",
        "1",
        "--dry-run",
        "--json",
    ])
    .expect("rollback dry-run");
    assert!(dry_rb.contains("\"applied\": false"));

    let real_rb = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "rollback",
        &store_str,
        "--patch-id",
        &p1.patch_id,
        "--json",
    ])
    .expect("rollback by patch-id");
    assert!(real_rb.contains("\"applied\": true"));
    assert!(real_rb.contains("\"target_sequence\": 1"));

    // Corrupt active + create stray .tmp, then quarantine --recover --clean-tmp --max-history 1
    let active_path = store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_ACTIVE_FILE_NAME);
    fs::write(&active_path, "CORRUPT RON PAYLOAD {{{").expect("corrupt active");
    let tmp_path = store_dir.join("stale.tmp");
    fs::write(&tmp_path, "leftover").expect("write stale tmp");

    let q_json = run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "quarantine",
        &store_str,
        "--recover",
        "--clean-tmp",
        "--max-history",
        "1",
        "--json",
    ])
    .expect("quarantine recover");
    let q_parsed = parse_json(&q_json);
    let q_obj = q_parsed.as_object().expect("q obj");
    assert_eq!(
        q_obj
            .get("quarantined_files")
            .and_then(|v| v.as_array().ok())
            .map(|a| a.len()),
        Some(1)
    );
    assert_eq!(
        q_obj
            .get("cleaned_tmp_files")
            .and_then(|v| v.as_array().ok())
            .map(|a| a.len()),
        Some(1)
    );
    assert_eq!(
        q_obj
            .get("pruned_history_files")
            .and_then(|v| v.as_array().ok())
            .map(|a| a.len()),
        Some(1)
    );
    assert!(
        q_obj
            .get("recovered_active_from")
            .and_then(|v| v.as_str().ok())
            .is_some()
    );

    // After recovery, verify passes!
    run_hub_args([
        "i18n-subtitle-timing-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
    ])
    .expect("verify passes after quarantine recovery");

    let q_dir = store_dir.join(I18N_SUBTITLE_TIMING_DELTA_PATCH_QUARANTINE_DIR_NAME);
    assert!(q_dir.is_dir());
    let hist_seq2 = store_dir
        .join(I18N_SUBTITLE_TIMING_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_subtitle_timing_delta_patch_history_file_name(2));
    assert!(hist_seq2.is_file());
}
