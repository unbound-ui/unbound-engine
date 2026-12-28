use std::fs;
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::{
    EXIT_OK, EXIT_SNAPSHOT_DIFF_DETECTED, EXIT_SNAPSHOT_DIFF_IO_ERROR,
    EXIT_SNAPSHOT_DIFF_MALFORMED, HubError, ParsedJson, SNAPSHOT_DIFF_JSON_SCHEMA_VERSION,
    run_hub_args,
};

use super::{TempDir, parse_json};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn blake3_hex(bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hash_to_hex(&hasher.finalize())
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

fn base_world_json() -> &'static str {
    r#"{
  "tick": 100,
  "world_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "subsystem_hashes": {
    "physics": "1111111111111111",
    "ecs": "2222222222222222",
    "nav": "3333333333333333"
  },
  "resources": {
    "Score": { "points": 500, "combo": 3 },
    "Weather": { "kind": "clear", "wind": 1.0 }
  },
  "entities": [
    {
      "id": 10,
      "components": {
        "Transform": { "x": 12.0, "y": 4.5, "z": 0.0 },
        "Health": { "current": 100, "max": 100 },
        "Tags": ["player", "grounded"]
      }
    },
    {
      "id": 2,
      "components": {
        "Transform": { "x": 1.0, "y": 2.0, "z": 3.0 },
        "AiState": "patrol"
      }
    },
    {
      "id": "npc_removed",
      "components": {
        "Transform": { "x": 9.0, "y": 0.0, "z": 0.0 }
      }
    }
  ]
}"#
}

fn target_world_json() -> &'static str {
    r#"{
  "tick": 101,
  "world_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "subsystem_hashes": {
    "ecs": "2222222222222222",
    "physics": "9999999999999999",
    "audio": "4444444444444444"
  },
  "resources": {
    "Score": { "points": 650, "combo": 3 },
    "LootTable": { "seed": 42 }
  },
  "entities": [
    {
      "id": "npc_added",
      "components": {
        "Transform": { "x": 5.0, "y": 1.0, "z": -2.0 }
      }
    },
    {
      "id": 2,
      "components": {
        "Transform": { "x": 1.0, "y": 2.0, "z": 3.0 },
        "AiState": "chase",
        "Shield": { "value": 25 }
      }
    },
    {
      "id": 10,
      "components": {
        "Transform": { "x": 12.0, "y": 5.5, "z": 0.0 },
        "Health": { "current": 80, "max": 100 },
        "Tags": ["player", "airborne"]
      }
    }
  ]
}"#
}

fn base_world_ron() -> &'static str {
    r#"
    // Equivalent world snapshot in RON with permuted key order
    WorldSnapshot(
        world_hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        tick: 100,
        resources: {
            "Weather": (wind: 1.0, kind: "clear"),
            "Score": (combo: 3, points: 500),
        },
        subsystem_hashes: {
            "nav": "3333333333333333",
            "ecs": "2222222222222222",
            "physics": "1111111111111111",
        },
        entities: [
            (
                id: "npc_removed",
                components: (
                    Transform: (z: 0.0, y: 0.0, x: 9.0),
                ),
            ),
            (
                id: 2,
                components: (
                    AiState: "patrol",
                    Transform: (z: 3.0, y: 2.0, x: 1.0),
                ),
            ),
            (
                id: 10,
                components: (
                    Tags: ["player", "grounded"],
                    Health: (max: 100, current: 100),
                    Transform: (z: 0.0, y: 4.5, x: 12.0),
                ),
            ),
        ],
    )
    "#
}

#[test]
fn snapshot_diff_identical_json_and_ron_returns_exit_zero_even_with_fail_on_diff() {
    let dir = TempDir::new("wf3_snapshot_diff_identical");
    let json_path = dir.path().join("base.json");
    let ron_path = dir.path().join("base.ron");
    fs::write(&json_path, base_world_json()).expect("write base.json");
    fs::write(&ron_path, base_world_ron()).expect("write base.ron");

    let output = Command::new(hub_bin())
        .args([
            "snapshot-diff",
            json_path.to_str().expect("utf8"),
            ron_path.to_str().expect("utf8"),
            "--format",
            "json",
            "--fail-on-diff",
        ])
        .output()
        .expect("run snapshot-diff binary");

    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_OK)),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed = parse_json(&stdout);

    assert_eq!(json_str(&parsed, "command"), "snapshot-diff");
    assert_eq!(
        json_u64(&parsed, "schema_version"),
        SNAPSHOT_DIFF_JSON_SCHEMA_VERSION
    );
    assert_eq!(json_str(&parsed, "status"), "identical");
    assert_eq!(json_u64(&parsed, "exit_code"), 0);
    assert!(!json_bool(&parsed, "has_diff"));
    assert_eq!(json_str(&parsed, "base_format"), "json");
    assert_eq!(json_str(&parsed, "target_format"), "ron");
    assert_eq!(
        json_str(&parsed, "base_canonical_blake3"),
        json_str(&parsed, "target_canonical_blake3")
    );
    assert_eq!(json_str(&parsed, "report_blake3").len(), 64);
    assert_eq!(json_u64(&parsed, "total_diff_count"), 0);
    assert!(json_array(&parsed, "entity_diffs").is_empty());
    assert!(json_array(&parsed, "resource_diffs").is_empty());
    assert!(json_array(&parsed, "subsystem_hash_diffs").is_empty());
    assert!(json_array(&parsed, "metadata_diffs").is_empty());
}

#[test]
fn snapshot_diff_detects_entity_component_resource_and_subsystem_diffs_with_fail_on_diff_exit_code()
{
    let dir = TempDir::new("wf3_snapshot_diff_changes");
    let base_path = dir.path().join("base.json");
    let target_path = dir.path().join("target.json");
    fs::write(&base_path, base_world_json()).expect("write base.json");
    fs::write(&target_path, target_world_json()).expect("write target.json");

    let base_str = base_path.to_str().expect("utf8");
    let target_str = target_path.to_str().expect("utf8");

    // Without --fail-on-diff: exit 0
    let ok_out = Command::new(hub_bin())
        .args(["snapshot-diff", base_str, target_str, "--format=json"])
        .output()
        .expect("run snapshot-diff without fail-on-diff");
    assert_eq!(ok_out.status.code(), Some(i32::from(EXIT_OK)));

    // With --fail-on-diff: exit EXIT_SNAPSHOT_DIFF_DETECTED (168)
    let fail_out = Command::new(hub_bin())
        .args([
            "snapshot-diff",
            base_str,
            target_str,
            "--format",
            "json",
            "--fail-on-diff",
        ])
        .output()
        .expect("run snapshot-diff with fail-on-diff");
    assert_eq!(
        fail_out.status.code(),
        Some(i32::from(EXIT_SNAPSHOT_DIFF_DETECTED)),
        "stderr={}",
        String::from_utf8_lossy(&fail_out.stderr)
    );

    let stdout = String::from_utf8(fail_out.stdout).expect("utf8 stdout");
    let parsed = parse_json(&stdout);

    assert_eq!(json_str(&parsed, "status"), "diff");
    assert_eq!(
        json_u64(&parsed, "exit_code"),
        u64::from(EXIT_SNAPSHOT_DIFF_DETECTED)
    );
    assert!(json_bool(&parsed, "has_diff"));
    assert_eq!(json_u64(&parsed, "base_entity_count"), 3);
    assert_eq!(json_u64(&parsed, "target_entity_count"), 3);
    assert_eq!(json_u64(&parsed, "added_entity_count"), 1);
    assert_eq!(json_u64(&parsed, "removed_entity_count"), 1);
    assert_eq!(json_u64(&parsed, "modified_entity_count"), 2);
    assert_eq!(json_u64(&parsed, "resource_diff_count"), 3);
    assert_eq!(json_u64(&parsed, "subsystem_hash_diff_count"), 3);
    assert_eq!(json_u64(&parsed, "metadata_diff_count"), 2);
    assert_ne!(
        json_str(&parsed, "base_canonical_blake3"),
        json_str(&parsed, "target_canonical_blake3")
    );

    // Verify deterministic entity ordering: numeric (2, 10) then lexicographic (npc_added, npc_removed)
    let entity_ids: Vec<&str> = json_array(&parsed, "entity_diffs")
        .iter()
        .map(|entry| json_str(entry, "entity_id"))
        .collect();
    assert_eq!(entity_ids, vec!["2", "10", "npc_added", "npc_removed"]);

    // Verify sorted subsystem diffs: audio (added), nav (removed), physics (modified)
    let sub_names: Vec<&str> = json_array(&parsed, "subsystem_hash_diffs")
        .iter()
        .map(|entry| json_str(entry, "subsystem"))
        .collect();
    assert_eq!(sub_names, vec!["audio", "nav", "physics"]);

    // Verify sorted resource diffs: LootTable (added), Score (modified), Weather (removed)
    let res_names: Vec<&str> = json_array(&parsed, "resource_diffs")
        .iter()
        .map(|entry| json_str(entry, "resource"))
        .collect();
    assert_eq!(res_names, vec!["LootTable", "Score", "Weather"]);
}

#[test]
fn snapshot_diff_all_three_formats_are_byte_deterministic_across_repeated_runs() {
    let dir = TempDir::new("wf3_snapshot_diff_determinism");
    let base_path = dir.path().join("base.ron");
    let target_path = dir.path().join("target.json");
    fs::write(&base_path, base_world_ron()).expect("write base.ron");
    fs::write(&target_path, target_world_json()).expect("write target.json");

    let base_str = base_path.to_str().expect("utf8");
    let target_str = target_path.to_str().expect("utf8");

    for format in ["text", "markdown", "json"] {
        let run_a = run_hub_args(["snapshot-diff", base_str, target_str, "--format", format])
            .unwrap_or_else(|e| panic!("first run ({format}) failed: {e}"));
        let run_b = run_hub_args(["snapshot-diff", base_str, target_str, "--format", format])
            .unwrap_or_else(|e| panic!("second run ({format}) failed: {e}"));

        assert_eq!(
            run_a, run_b,
            "format `{format}` must be byte-for-byte deterministic"
        );
        assert_eq!(
            blake3_hex(run_a.as_bytes()),
            blake3_hex(run_b.as_bytes()),
            "BLAKE3 of `{format}` output must match across runs"
        );

        match format {
            "text" => {
                assert!(run_a.contains("snapshot-diff: status=diff"));
                assert!(run_a.contains("report_blake3: "));
                assert!(run_a.contains("entity_diffs:"));
                assert!(run_a.contains("subsystem_hash_diffs:"));
            }
            "markdown" => {
                assert!(run_a.contains("# World Snapshot Diff Report"));
                assert!(run_a.contains("## Subsystem Hash Diffs"));
                assert!(run_a.contains("## Entity & Component Diffs"));
                assert!(run_a.contains("## Resource Diffs"));
            }
            "json" => {
                let parsed = parse_json(&run_a);
                assert_eq!(json_str(&parsed, "command"), "snapshot-diff");
                assert!(json_bool(&parsed, "has_diff"));
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn snapshot_diff_missing_and_malformed_inputs_never_panic_and_return_dedicated_exit_codes() {
    let dir = TempDir::new("wf3_snapshot_diff_errors");
    let valid_path = dir.path().join("valid.json");
    fs::write(&valid_path, base_world_json()).expect("write valid.json");
    let valid_str = valid_path.to_str().expect("utf8");

    // 1. Missing file -> EXIT_SNAPSHOT_DIFF_IO_ERROR (169)
    let missing_path = dir.path().join("does_not_exist.json");
    let missing_out = Command::new(hub_bin())
        .args([
            "snapshot-diff",
            valid_str,
            missing_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run snapshot-diff on missing file");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_SNAPSHOT_DIFF_IO_ERROR))
    );
    let missing_json = parse_json(&String::from_utf8(missing_out.stdout).expect("utf8"));
    assert_eq!(json_str(&missing_json, "status"), "error");
    assert_eq!(json_str(&missing_json, "error_code"), "IO_ERROR");
    assert_eq!(
        json_u64(&missing_json, "exit_code"),
        u64::from(EXIT_SNAPSHOT_DIFF_IO_ERROR)
    );

    // 2. Directory instead of file -> EXIT_SNAPSHOT_DIFF_IO_ERROR (169)
    let dir_err = run_hub_args([
        "snapshot-diff",
        dir.path().to_str().expect("utf8"),
        valid_str,
    ])
    .expect_err("directory path must fail");
    assert!(matches!(dir_err, HubError::SnapshotDiffIoError { .. }));
    assert_eq!(dir_err.exit_code(), EXIT_SNAPSHOT_DIFF_IO_ERROR);

    // 3. Invalid arguments -> EXIT_SNAPSHOT_DIFF_IO_ERROR (169)
    let arg_err =
        run_hub_args(["snapshot-diff", valid_str]).expect_err("single positional arg must fail");
    assert!(matches!(arg_err, HubError::SnapshotDiffIoError { .. }));
    assert_eq!(arg_err.exit_code(), EXIT_SNAPSHOT_DIFF_IO_ERROR);

    // 4. Empty file -> EXIT_SNAPSHOT_DIFF_MALFORMED (170)
    let empty_path = dir.path().join("empty.json");
    fs::write(&empty_path, b"").expect("write empty.json");
    let empty_out = Command::new(hub_bin())
        .args([
            "snapshot-diff",
            valid_str,
            empty_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run snapshot-diff on empty file");
    assert_eq!(
        empty_out.status.code(),
        Some(i32::from(EXIT_SNAPSHOT_DIFF_MALFORMED))
    );
    let empty_json = parse_json(&String::from_utf8(empty_out.stdout).expect("utf8"));
    assert_eq!(json_str(&empty_json, "error_code"), "EMPTY_SNAPSHOT");

    // 5. Malformed JSON -> EXIT_SNAPSHOT_DIFF_MALFORMED (170)
    let bad_json_path = dir.path().join("broken.json");
    fs::write(&bad_json_path, r#"{"tick": 10, "entities": ["#).expect("write broken.json");
    let bad_json_out = Command::new(hub_bin())
        .args([
            "snapshot-diff",
            bad_json_path.to_str().expect("utf8"),
            valid_str,
            "--format",
            "json",
        ])
        .output()
        .expect("run snapshot-diff on malformed json");
    assert_eq!(
        bad_json_out.status.code(),
        Some(i32::from(EXIT_SNAPSHOT_DIFF_MALFORMED))
    );
    let bad_json_parsed = parse_json(&String::from_utf8(bad_json_out.stdout).expect("utf8"));
    assert_eq!(
        json_str(&bad_json_parsed, "error_code"),
        "MALFORMED_SNAPSHOT"
    );

    // 6. Malformed RON -> EXIT_SNAPSHOT_DIFF_MALFORMED (170)
    let bad_ron_path = dir.path().join("broken.ron");
    fs::write(&bad_ron_path, "WorldSnapshot(tick: 10, entities: [").expect("write broken.ron");
    let bad_ron_err = run_hub_args([
        "snapshot-diff",
        valid_str,
        bad_ron_path.to_str().expect("utf8"),
    ])
    .expect_err("malformed RON must fail");
    assert!(matches!(
        bad_ron_err,
        HubError::SnapshotDiffMalformed { .. }
    ));
    assert_eq!(bad_ron_err.exit_code(), EXIT_SNAPSHOT_DIFF_MALFORMED);

    // 7. Invalid UTF-8 binary garbage -> EXIT_SNAPSHOT_DIFF_MALFORMED (170)
    let bad_utf8_path = dir.path().join("garbage.ron");
    fs::write(&bad_utf8_path, [0xff, 0xfe, 0x00, 0x80]).expect("write garbage.ron");
    let bad_utf8_err = run_hub_args([
        "snapshot-diff",
        valid_str,
        bad_utf8_path.to_str().expect("utf8"),
    ])
    .expect_err("invalid utf-8 must fail");
    assert!(matches!(
        bad_utf8_err,
        HubError::SnapshotDiffMalformed { .. }
    ));
    assert_eq!(bad_utf8_err.exit_code(), EXIT_SNAPSHOT_DIFF_MALFORMED);

    // 8. Duplicate entity IDs -> EXIT_SNAPSHOT_DIFF_MALFORMED (170)
    let dup_entity_path = dir.path().join("dup_entity.json");
    fs::write(
        &dup_entity_path,
        r#"{"entities": [{"id": 1, "components": {}}, {"id": 1, "components": {}}]}"#,
    )
    .expect("write dup_entity.json");
    let dup_err = run_hub_args([
        "snapshot-diff",
        valid_str,
        dup_entity_path.to_str().expect("utf8"),
    ])
    .expect_err("duplicate entity id must fail");
    assert!(matches!(dup_err, HubError::SnapshotDiffMalformed { .. }));
    assert_eq!(dup_err.exit_code(), EXIT_SNAPSHOT_DIFF_MALFORMED);
}
