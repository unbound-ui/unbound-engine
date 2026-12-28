use std::fs;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_OK, EXIT_REPLAY_VERIFY_INCONSISTENT, EXIT_REPLAY_VERIFY_IO_ERROR,
    EXIT_REPLAY_VERIFY_MALFORMED, HubError, ParsedJson, REPLAY_VERIFY_JSON_SCHEMA_VERSION,
    run_hub_args,
};

use super::{TempDir, parse_json};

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

fn valid_replay_json() -> &'static str {
    r#"{
  "id": "boss_encounter_01",
  "kind": "replay",
  "pair_key": "encounter_01",
  "schema_version": 2,
  "engine_version": "0.1.0",
  "tick_hz": 60,
  "final_tick": 180,
  "ticks": [0, 60, 120, 180],
  "run_a": {
    "final_world_hash": "aaaa1111",
    "subsystem_hashes": {
      "ecs": "1111",
      "physics": "2222",
      "nav": "3333"
    }
  },
  "run_b": {
    "final_world_hash": "aaaa1111",
    "subsystem_hashes": {
      "nav": "3333",
      "ecs": "1111",
      "physics": "2222"
    }
  }
}"#
}

fn valid_save_ron() -> &'static str {
    r#"SaveArtifact(
    // Equivalent payload in RON with reordered keys and trailing commas
    id: "save_slot_02",
    kind: "save",
    schema_version: 2,
    engine_version: "0.1.0",
    tick_hz: 60,
    final_tick: 120,
    ticks: [0, 60, 120,],
    entities: {
        "player": (hp: 100, x: 12.0, y: 0.0),
    },
)"#
}

#[test]
fn replay_verify_directory_batch_auto_detects_json_and_ron_and_is_deterministic() {
    let dir = TempDir::new("wf3_replay_verify_batch");
    fs::write(dir.path().join("01_replay.json"), valid_replay_json()).expect("write json");
    fs::write(dir.path().join("02_save.ron"), valid_save_ron()).expect("write ron");
    fs::write(dir.path().join("README.txt"), "ignored non-artifact file").expect("write txt");

    let target = dir.path().to_str().expect("utf8 path");

    let out1 = run_hub_args(["replay-verify", target, "--json"]).expect("run 1 ok");
    let out2 = run_hub_args(["replay-verify", target, "--format", "json"]).expect("run 2 ok");
    assert_eq!(out1, out2, "repeated runs must be byte-for-byte identical");

    let parsed = parse_json(&out1);
    assert_eq!(json_str(&parsed, "command"), "replay-verify");
    assert_eq!(
        json_u64(&parsed, "schema_version"),
        REPLAY_VERIFY_JSON_SCHEMA_VERSION
    );
    assert_eq!(json_str(&parsed, "status"), "ok");
    assert_eq!(json_u64(&parsed, "exit_code"), u64::from(EXIT_OK));
    assert!(json_bool(&parsed, "consistent"));
    assert!(json_bool(&parsed, "double_run_verified"));
    assert!(json_bool(&parsed, "is_directory"));
    assert_eq!(json_u64(&parsed, "entry_count"), 2);
    assert_eq!(json_u64(&parsed, "json_entry_count"), 1);
    assert_eq!(json_u64(&parsed, "ron_entry_count"), 1);
    assert_eq!(json_u64(&parsed, "dual_run_checked_count"), 1);
    assert_eq!(json_u64(&parsed, "error_count"), 0);
    assert_eq!(json_u64(&parsed, "warning_count"), 0);

    let batch_digest = json_str(&parsed, "batch_blake3_pass1");
    assert_eq!(batch_digest, json_str(&parsed, "batch_blake3_pass2"));
    assert_eq!(batch_digest.len(), 64);

    // Passing matching --expected-digest succeeds
    let matched = run_hub_args([
        "replay-verify",
        target,
        "--expected-digest",
        batch_digest,
        "--strict-schema",
        "2",
        "--json",
    ])
    .expect("matching expected digest must succeed");
    let matched_json = parse_json(&matched);
    assert!(json_bool(&matched_json, "expected_digest_matched"));

    // Text and Markdown rendering
    let text = run_hub_args(["replay-verify", target]).expect("text format");
    assert!(text.contains("replay-verify: status=ok"));
    assert!(text.contains("double_run_verified=true"));

    let md = run_hub_args(["replay-verify", target, "--markdown"]).expect("markdown format");
    assert!(md.contains("# Replay & Save Batch Verification Report"));
    assert!(md.contains("| `boss_encounter_01` | `replay` | `json` |"));
    assert!(md.contains("| `save_slot_02` | `save` | `ron` |"));
}

#[test]
fn replay_verify_detects_dual_run_and_pair_group_inconsistency_with_exit_171() {
    let dir = TempDir::new("wf3_replay_verify_inconsistent");
    let diverged = r#"{
  "entries": [
    {
      "id": "pair_a",
      "pair_key": "shared_run",
      "kind": "replay",
      "schema_version": 1,
      "ticks": [0, 10, 5],
      "final_tick": 8,
      "run_a": { "subsystem_hashes": { "physics": "1111" } },
      "run_b": { "subsystem_hashes": { "physics": "9999" } }
    },
    {
      "id": "pair_b",
      "pair_key": "shared_run",
      "kind": "replay",
      "schema_version": 1,
      "ticks": [0, 10, 20],
      "final_tick": 20
    }
  ]
}"#;
    let file_path = dir.path().join("batch.json");
    fs::write(&file_path, diverged).expect("write batch");

    let output = Command::new(hub_bin())
        .args([
            "replay-verify",
            file_path.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub");

    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_REPLAY_VERIFY_INCONSISTENT))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed = parse_json(stdout.trim());
    assert_eq!(json_str(&parsed, "status"), "inconsistent");
    assert_eq!(
        json_u64(&parsed, "exit_code"),
        u64::from(EXIT_REPLAY_VERIFY_INCONSISTENT)
    );
    assert!(!json_bool(&parsed, "consistent"));

    let findings = json_array(&parsed, "findings");
    let codes: Vec<&str> = findings.iter().map(|f| json_str(f, "code")).collect();
    assert!(codes.contains(&"DUAL_RUN_HASH_MISMATCH"));
    assert!(codes.contains(&"SUBSYSTEM_HASH_DIVERGENCE"));
    assert!(codes.contains(&"TICK_NON_MONOTONIC"));
    assert!(codes.contains(&"FINAL_TICK_MISMATCH"));
    assert!(codes.contains(&"PAIR_GROUP_DIGEST_MISMATCH"));
}

#[test]
fn replay_verify_fail_on_warning_and_max_tick_gap_enforcement() {
    let dir = TempDir::new("wf3_replay_verify_warn");
    let payload = r#"{
  "id": "gap_run",
  "kind": "replay",
  "ticks": [0, 10, 50],
  "final_tick": 50
}"#;
    let file_path = dir.path().join("gap.json");
    fs::write(&file_path, payload).expect("write gap");
    let target = file_path.to_str().expect("utf8 path");

    // Without --fail-on-warning, warnings still exit 0
    let ok_out = run_hub_args(["replay-verify", target, "--max-tick-gap", "20", "--json"])
        .expect("warnings without --fail-on-warning should succeed");
    let ok_json = parse_json(&ok_out);
    assert!(json_bool(&ok_json, "consistent"));
    assert!(json_u64(&ok_json, "warning_count") >= 2); // missing schema_version + tick gap

    // With --fail-on-warning, returns EXIT_REPLAY_VERIFY_INCONSISTENT (171)
    let err = run_hub_args([
        "replay-verify",
        target,
        "--max-tick-gap=20",
        "--fail-on-warning",
        "--json",
    ])
    .expect_err("warnings with --fail-on-warning must fail");
    assert_eq!(err.exit_code(), EXIT_REPLAY_VERIFY_INCONSISTENT);
    assert!(matches!(err, HubError::ReplayVerifyInconsistent { .. }));
}

#[test]
fn replay_verify_io_and_malformed_errors_return_dedicated_exit_codes_without_panic() {
    let dir = TempDir::new("wf3_replay_verify_errors");

    // 1. Missing path -> EXIT_REPLAY_VERIFY_IO_ERROR (172)
    let missing = dir.path().join("does_not_exist.json");
    let missing_out = Command::new(hub_bin())
        .args([
            "replay-verify",
            missing.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("spawn hub");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_REPLAY_VERIFY_IO_ERROR))
    );
    let missing_json = parse_json(String::from_utf8(missing_out.stdout).expect("utf8").trim());
    assert_eq!(json_str(&missing_json, "status"), "failed");
    assert_eq!(json_str(&missing_json, "error_code"), "IO_ERROR");

    // 2. Empty directory -> EXIT_REPLAY_VERIFY_IO_ERROR (172)
    let empty_dir = dir.path().join("empty_sub");
    fs::create_dir_all(&empty_dir).expect("mkdir");
    let empty_err = run_hub_args(["replay-verify", empty_dir.to_str().expect("utf8")])
        .expect_err("empty dir must fail");
    assert_eq!(empty_err.exit_code(), EXIT_REPLAY_VERIFY_IO_ERROR);

    // 3. Invalid --expected-digest -> EXIT_REPLAY_VERIFY_IO_ERROR (172)
    let bad_digest_err = run_hub_args([
        "replay-verify",
        missing.to_str().expect("utf8"),
        "--expected-digest",
        "not_hex",
    ])
    .expect_err("invalid digest must fail");
    assert_eq!(bad_digest_err.exit_code(), EXIT_REPLAY_VERIFY_IO_ERROR);

    // 4. Malformed file -> EXIT_REPLAY_VERIFY_MALFORMED (173)
    let bad_file = dir.path().join("corrupt.ron");
    fs::write(&bad_file, "SaveArtifact( broken: [1, 2, ").expect("write corrupt");
    let bad_out = Command::new(hub_bin())
        .args([
            "replay-verify",
            bad_file.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("spawn hub");
    assert_eq!(
        bad_out.status.code(),
        Some(i32::from(EXIT_REPLAY_VERIFY_MALFORMED))
    );
    let bad_json = parse_json(String::from_utf8(bad_out.stdout).expect("utf8").trim());
    assert_eq!(json_str(&bad_json, "status"), "failed");
    assert_eq!(json_str(&bad_json, "error_code"), "MALFORMED_SYNTAX");
    assert_eq!(
        json_u64(&bad_json, "exit_code"),
        u64::from(EXIT_REPLAY_VERIFY_MALFORMED)
    );

    // 5. Binary NUL bytes -> EXIT_REPLAY_VERIFY_MALFORMED (173)
    let nul_file = dir.path().join("nul.json");
    fs::write(&nul_file, b"\x00\x01\x02\x03").expect("write nul");
    let nul_err = run_hub_args([
        "replay-verify",
        nul_file.to_str().expect("utf8"),
        "--markdown",
    ])
    .expect_err("nul bytes must fail");
    assert_eq!(nul_err.exit_code(), EXIT_REPLAY_VERIFY_MALFORMED);
    assert!(
        nul_err
            .to_string()
            .contains("# Replay & Save Batch Verification Error")
    );
}

#[test]
fn replay_verify_help_flag_returns_usage() {
    let usage = run_hub_args(["replay-verify", "--help"]).expect("help must succeed");
    assert!(usage.contains("unbound-engine-hub replay-verify"));
    assert!(usage.contains("--expected-digest"));
    assert!(usage.contains("--strict-schema"));
    assert!(usage.contains("--fail-on-warning"));

    let top_help = run_hub_args(["--help"]).expect("top-level help must succeed");
    assert!(top_help.contains("replay-verify"));
}
