use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, Vec2, hash_to_hex};
use unbound_engine_hub::{
    EXIT_OK, EXIT_REPLAY_PROFILE_ANOMALY, EXIT_REPLAY_PROFILE_IO_ERROR,
    EXIT_REPLAY_PROFILE_MALFORMED, ParsedJson, REPLAY_PROFILE_JSON_SCHEMA_VERSION,
    ReplayProfileOptions, ReplayProfileOutputFormat, profile_replay_file, run_hub_args,
};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputSourceKind, ReplayCheckpoint,
    ReplayDeltaFrame, ReplayFile, ReplayHeader, ReplayRecorder,
};

use super::{TempDir, parse_json, sample_layered_hash};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn json_str<'a>(val: &'a ParsedJson, key: &str) -> &'a str {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_str()
        .unwrap_or_else(|e| panic!("key `{key}` not string: {e}"))
}

fn json_u64(val: &ParsedJson, key: &str) -> u64 {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_u64()
        .unwrap_or_else(|e| panic!("key `{key}` not u64: {e}"))
}

fn json_bool(val: &ParsedJson, key: &str) -> bool {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_bool()
        .unwrap_or_else(|e| panic!("key `{key}` not bool: {e}"))
}

fn json_array<'a>(val: &'a ParsedJson, key: &str) -> &'a [ParsedJson] {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing key `{key}`"))
        .as_array()
        .unwrap_or_else(|e| panic!("key `{key}` not array: {e}"))
}

fn build_sample_replay() -> ReplayFile {
    let initial = sample_layered_hash(10);
    let header = ReplayHeader::new_layered(0x1234_5678, "0.2.0", "arena_wf3", 60, initial, 30);
    let mut recorder = ReplayRecorder::new(header);

    let act_jump = ActionId(10);
    let act_throttle = ActionId(20);
    let act_move = ActionId(30);

    let mut snap0 = ActionSnapshot::new(0, InputSourceKind::KeyboardMouse);
    snap0.set(
        act_jump,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    snap0.set(act_throttle, ActionValue::Axis1D(0.75));
    recorder.record_tick(&snap0).expect("record tick 0");

    let mut snap5 = ActionSnapshot::new(5, InputSourceKind::KeyboardMouse);
    snap5.set(
        act_jump,
        ActionValue::Digital(DigitalState {
            pressed: false,
            just_pressed: false,
            just_released: true,
        }),
    );
    snap5.set(act_throttle, ActionValue::Axis1D(0.75));
    recorder.record_tick(&snap5).expect("record tick 5");

    let mut snap12 = ActionSnapshot::new(12, InputSourceKind::Gamepad);
    snap12.set(
        act_jump,
        ActionValue::Digital(DigitalState {
            pressed: false,
            just_pressed: false,
            just_released: false,
        }),
    );
    snap12.set(act_throttle, ActionValue::Axis1D(0.75));
    recorder.record_tick(&snap12).expect("record tick 12");

    let mut snap25 = ActionSnapshot::new(25, InputSourceKind::Gamepad);
    snap25.set(
        act_jump,
        ActionValue::Digital(DigitalState {
            pressed: false,
            just_pressed: false,
            just_released: false,
        }),
    );
    snap25.set(act_throttle, ActionValue::Axis1D(0.75));
    snap25.set(act_move, ActionValue::Axis2D(Vec2::new(1.0, -0.5)));
    recorder.record_tick(&snap25).expect("record tick 25");

    let mut snap60 = ActionSnapshot::new(60, InputSourceKind::Gamepad);
    snap60.set(
        act_jump,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    snap60.set(act_throttle, ActionValue::Axis1D(0.75));
    snap60.set(act_move, ActionValue::Axis2D(Vec2::new(1.0, -0.5)));
    recorder.record_tick(&snap60).expect("record tick 60");

    recorder
        .record_layered_checkpoint(30, sample_layered_hash(30))
        .expect("record cp 30");
    recorder
        .record_layered_checkpoint(60, sample_layered_hash(60))
        .expect("record cp 60");

    recorder
        .finish_layered(99, sample_layered_hash(99))
        .expect("finish replay")
}

#[test]
fn replay_profile_valid_json_text_and_markdown_outputs() {
    let dir = TempDir::new("wf3_replay_profile_valid");
    let replay_path = dir.path().join("sample.replay");
    let replay = build_sample_replay();
    let bytes = replay.to_bytes();
    fs::write(&replay_path, &bytes).expect("write sample replay");

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&bytes);
    let expected_blake3 = hash_to_hex(&hasher.finalize());

    let json_output = Command::new(hub_bin())
        .args([
            "replay-profile",
            replay_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run replay-profile --json");
    assert_eq!(json_output.status.code(), Some(i32::from(EXIT_OK)));
    let stdout = String::from_utf8(json_output.stdout).expect("utf8 stdout");
    let parsed = parse_json(&stdout);

    assert_eq!(json_str(&parsed, "command"), "replay-profile");
    assert_eq!(
        json_u64(&parsed, "schema_version"),
        REPLAY_PROFILE_JSON_SCHEMA_VERSION
    );
    assert_eq!(json_str(&parsed, "status"), "ok");
    assert_eq!(json_u64(&parsed, "exit_code"), 0);
    assert_eq!(json_str(&parsed, "file_blake3"), expected_blake3.as_str());
    assert_eq!(json_str(&parsed, "profile_blake3").len(), 64);
    assert_eq!(json_u64(&parsed, "total_ticks"), 100);
    assert_eq!(json_u64(&parsed, "delta_frame_count"), 5);
    assert_eq!(json_u64(&parsed, "active_input_frames"), 4);
    assert_eq!(json_u64(&parsed, "source_only_frames"), 1);
    assert_eq!(json_u64(&parsed, "empty_frames"), 96);
    assert_eq!(json_u64(&parsed, "empty_frame_ratio_bps"), 9600);
    assert_eq!(json_u64(&parsed, "active_frame_ratio_bps"), 400);
    assert_eq!(json_u64(&parsed, "checkpoint_count"), 2);
    assert_eq!(json_u64(&parsed, "unique_action_count"), 3);
    assert_eq!(json_u64(&parsed, "max_observed_tick_gap"), 35);
    assert_eq!(json_u64(&parsed, "anomaly_count"), 0);
    assert!(!json_bool(&parsed, "has_anomalies"));

    let actions = json_array(&parsed, "action_frequencies");
    assert_eq!(actions.len(), 3);
    assert_eq!(json_u64(&actions[0], "action_id"), 10);
    assert_eq!(json_u64(&actions[0], "event_count"), 3);
    assert_eq!(json_u64(&actions[0], "trigger_count"), 2);
    assert_eq!(json_u64(&actions[1], "action_id"), 20);
    assert_eq!(json_u64(&actions[1], "event_count"), 1);
    assert_eq!(json_u64(&actions[2], "action_id"), 30);
    assert_eq!(json_u64(&actions[2], "event_count"), 1);

    let text_output = Command::new(hub_bin())
        .args(["replay-profile", replay_path.to_str().expect("utf8")])
        .output()
        .expect("run replay-profile text");
    assert_eq!(text_output.status.code(), Some(i32::from(EXIT_OK)));
    let text_stdout = String::from_utf8(text_output.stdout).expect("utf8 text");
    assert!(text_stdout.contains("replay-profile: status=ok exit_code=0"));
    assert!(text_stdout.contains(&format!("file_blake3: {expected_blake3}")));
    assert!(text_stdout.contains("empty_frame_ratio_bps: 9600"));
    assert!(text_stdout.contains("action_id=10"));

    let md_output = Command::new(hub_bin())
        .args([
            "replay-profile",
            replay_path.to_str().expect("utf8"),
            "--markdown",
        ])
        .output()
        .expect("run replay-profile --markdown");
    assert_eq!(md_output.status.code(), Some(i32::from(EXIT_OK)));
    let md_stdout = String::from_utf8(md_output.stdout).expect("utf8 md");
    assert!(md_stdout.contains("# Replay Profile Report"));
    assert!(md_stdout.contains("## Action Frequency Distribution"));
    assert!(md_stdout.contains(&expected_blake3));
}

#[test]
fn replay_profile_repeated_runs_are_byte_identical() {
    let dir = TempDir::new("wf3_replay_profile_determinism");
    let replay_path = dir.path().join("determinism.replay");
    fs::write(&replay_path, build_sample_replay().to_bytes()).expect("write replay");
    let path_str = replay_path.to_str().expect("utf8");

    let json_a = run_hub_args(["replay-profile", path_str, "--json"]).expect("json run 1");
    let json_b = run_hub_args(["replay-profile", path_str, "--json"]).expect("json run 2");
    let json_c = run_hub_args(["replay-profile", path_str, "--format=json"]).expect("json run 3");
    assert_eq!(json_a.as_bytes(), json_b.as_bytes());
    assert_eq!(json_a.as_bytes(), json_c.as_bytes());

    let text_a = run_hub_args(["replay-profile", path_str]).expect("text run 1");
    let text_b =
        run_hub_args(["replay-profile", path_str, "--format", "text"]).expect("text run 2");
    assert_eq!(text_a.as_bytes(), text_b.as_bytes());

    let md_a = run_hub_args(["replay-profile", path_str, "--markdown"]).expect("md run 1");
    let md_b = run_hub_args(["replay-profile", path_str, "--format=markdown"]).expect("md run 2");
    assert_eq!(md_a.as_bytes(), md_b.as_bytes());
}

#[test]
fn replay_profile_detects_tick_gap_and_monotonicity_anomalies() {
    let dir = TempDir::new("wf3_replay_profile_anomalies");
    let replay_path = dir.path().join("gap.replay");
    fs::write(&replay_path, build_sample_replay().to_bytes()).expect("write replay");
    let path_str = replay_path.to_str().expect("utf8");

    let warn_json = run_hub_args(["replay-profile", path_str, "--max-tick-gap", "20", "--json"])
        .expect("warn without fail-on-anomaly");
    let parsed_warn = parse_json(&warn_json);
    assert!(json_bool(&parsed_warn, "has_anomalies"));
    assert_eq!(json_u64(&parsed_warn, "anomaly_count"), 1);
    let anomalies = json_array(&parsed_warn, "anomalies");
    assert_eq!(json_str(&anomalies[0], "code"), "LARGE_TICK_GAP");
    assert_eq!(json_u64(&anomalies[0], "delta_ticks"), 35);

    let fail_output = Command::new(hub_bin())
        .args([
            "replay-profile",
            path_str,
            "--max-tick-gap=20",
            "--fail-on-anomaly",
            "--json",
        ])
        .output()
        .expect("run replay-profile --fail-on-anomaly");
    assert_eq!(
        fail_output.status.code(),
        Some(i32::from(EXIT_REPLAY_PROFILE_ANOMALY))
    );
    let fail_parsed = parse_json(&String::from_utf8(fail_output.stdout).expect("utf8"));
    assert_eq!(json_str(&fail_parsed, "status"), "anomaly");
    assert_eq!(
        json_u64(&fail_parsed, "exit_code"),
        u64::from(EXIT_REPLAY_PROFILE_ANOMALY)
    );

    let mut changed = BTreeMap::new();
    changed.insert(ActionId(1), ActionValue::Axis1D(1.0));
    let synthetic = ReplayFile {
        header: ReplayHeader::new(1, "0.2.0", "synthetic", 0, 0, 10),
        frames: vec![
            ReplayDeltaFrame {
                tick: 10,
                active_source: InputSourceKind::KeyboardMouse,
                changed_actions: changed.clone(),
            },
            ReplayDeltaFrame {
                tick: 10,
                active_source: InputSourceKind::KeyboardMouse,
                changed_actions: changed.clone(),
            },
            ReplayDeltaFrame {
                tick: 25,
                active_source: InputSourceKind::KeyboardMouse,
                changed_actions: changed,
            },
        ],
        checkpoints: vec![
            ReplayCheckpoint::legacy(15, 1),
            ReplayCheckpoint::legacy(12, 2),
        ],
        final_tick: 20,
        final_world_hash: 2,
        final_layered_hash: None,
    };
    let report = profile_replay_file(
        "synthetic.replay",
        0,
        String::from("0000000000000000000000000000000000000000000000000000000000000000"),
        &synthetic,
        &ReplayProfileOptions {
            max_tick_gap: 100,
            fail_on_anomaly: true,
            output_format: ReplayProfileOutputFormat::Json,
        },
    );
    let codes: Vec<&str> = report.anomalies.iter().map(|a| a.code.as_str()).collect();
    assert!(codes.contains(&"ZERO_TICK_HZ"));
    assert!(codes.contains(&"NON_MONOTONIC_FRAME_TICK"));
    assert!(codes.contains(&"DUPLICATE_FRAME_TICK"));
    assert!(codes.contains(&"FRAME_TICK_EXCEEDS_FINAL_TICK"));
    assert!(codes.contains(&"NON_MONOTONIC_CHECKPOINT_TICK"));
}

#[test]
fn replay_profile_empty_malformed_and_truncated_files_return_dedicated_exit_code_without_panic() {
    let dir = TempDir::new("wf3_replay_profile_errors");
    let valid_bytes = build_sample_replay().to_bytes();

    let empty_path = dir.path().join("empty.replay");
    fs::write(&empty_path, []).expect("write empty");

    let garbage_path = dir.path().join("garbage.replay");
    fs::write(&garbage_path, b"NOT_A_VALID_REPLAY_STREAM_0123456789").expect("write garbage");

    let truncated_half_path = dir.path().join("truncated_half.replay");
    fs::write(&truncated_half_path, &valid_bytes[..valid_bytes.len() / 2])
        .expect("write truncated half");

    let truncated_tail_path = dir.path().join("truncated_tail.replay");
    fs::write(&truncated_tail_path, &valid_bytes[..valid_bytes.len() - 4])
        .expect("write truncated tail");

    let mut corrupted_bytes = valid_bytes.clone();
    corrupted_bytes[16] ^= 0xFF;
    let corrupted_path = dir.path().join("corrupted.replay");
    fs::write(&corrupted_path, &corrupted_bytes).expect("write corrupted");

    for (path, expected_code) in [
        (&empty_path, Some("EMPTY_REPLAY")),
        (&garbage_path, None),
        (&truncated_half_path, None),
        (&truncated_tail_path, None),
        (&corrupted_path, Some("CHECKSUM_MISMATCH")),
    ] {
        let path_str = path.to_str().expect("utf8");

        let json_out = Command::new(hub_bin())
            .args(["replay-profile", path_str, "--json"])
            .output()
            .expect("run malformed --json");
        assert_eq!(
            json_out.status.code(),
            Some(i32::from(EXIT_REPLAY_PROFILE_MALFORMED))
        );
        let parsed = parse_json(&String::from_utf8(json_out.stdout).expect("utf8"));
        assert_eq!(json_str(&parsed, "status"), "failed");
        assert_eq!(
            json_u64(&parsed, "exit_code"),
            u64::from(EXIT_REPLAY_PROFILE_MALFORMED)
        );
        if let Some(code) = expected_code {
            assert_eq!(json_str(&parsed, "error_code"), code);
        }

        let text_out = Command::new(hub_bin())
            .args(["replay-profile", path_str])
            .output()
            .expect("run malformed text");
        assert_eq!(
            text_out.status.code(),
            Some(i32::from(EXIT_REPLAY_PROFILE_MALFORMED))
        );
    }

    let missing_path = dir.path().join("does_not_exist.replay");
    let missing_out = Command::new(hub_bin())
        .args([
            "replay-profile",
            missing_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run missing --json");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_REPLAY_PROFILE_IO_ERROR))
    );

    let dir_out = Command::new(hub_bin())
        .args([
            "replay-profile",
            dir.path().to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run dir --json");
    assert_eq!(
        dir_out.status.code(),
        Some(i32::from(EXIT_REPLAY_PROFILE_IO_ERROR))
    );
}
