use std::fs;
use std::process::Command;

use unbound_engine_hub::{
    ASSET_GRAPH_AUDIT_JSON_SCHEMA_VERSION, EXIT_ASSET_GRAPH_AUDIT_IO_ERROR,
    EXIT_ASSET_GRAPH_AUDIT_MALFORMED, EXIT_ASSET_GRAPH_AUDIT_VIOLATION, EXIT_OK,
    MAX_ASSET_GRAPH_PARSE_DEPTH, ParsedJson,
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

fn clean_manifest_json() -> &'static str {
    r#"{
  "schema_version": 1,
  "roots": ["scene/level_01", "scene/menu"],
  "max_budget_bytes": 16384,
  "assets": [
    { "id": "scene/level_01", "bytes": 2048, "deps": ["mesh/boss", "tex/atlas"] },
    { "id": "scene/menu", "bytes": 1024, "deps": ["tex/atlas"] },
    { "id": "mesh/boss", "bytes": 4096, "deps": ["mat/boss"] },
    { "id": "mat/boss", "bytes": 512, "deps": ["tex/atlas"] },
    { "id": "tex/atlas", "bytes": 4096, "deps": [] }
  ]
}"#
}

fn clean_manifest_ron() -> &'static str {
    r#"AssetManifest(
    schema_version: 1,
    roots: ["scene/menu", "scene/level_01",],
    max_budget_bytes: Some(16_384),
    assets: {
        "tex/atlas": (bytes: 4096, deps: []),
        "mat/boss": (bytes: 512, deps: ["tex/atlas"]),
        "mesh/boss": (bytes: 4096, deps: ["mat/boss"]),
        "scene/menu": (bytes: 1024, deps: ["tex/atlas"]),
        "scene/level_01": (bytes: 2048, deps: ["tex/atlas", "mesh/boss"]),
    },
)"#
}

#[test]
fn asset_graph_audit_clean_json_and_ron_subprocess_determinism_and_digest_parity() {
    let dir = TempDir::new("wf3_asset_graph_clean");
    let json_path = dir.path().join("manifest.json");
    let ron_path = dir.path().join("manifest.ron");
    fs::write(&json_path, clean_manifest_json()).expect("write json");
    fs::write(&ron_path, clean_manifest_ron()).expect("write ron");

    let run1 = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&json_path)
        .args(["--format", "json"])
        .output()
        .expect("run json 1");
    let run2 = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&json_path)
        .args(["--format", "json"])
        .output()
        .expect("run json 2");

    assert_eq!(run1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(run2.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(run1.stdout, run2.stdout);

    let ron_run1 = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&ron_path)
        .args(["--format", "json"])
        .output()
        .expect("run ron 1");
    let ron_run2 = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&ron_path)
        .args(["--format", "json"])
        .output()
        .expect("run ron 2");

    assert_eq!(ron_run1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(ron_run2.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(ron_run1.stdout, ron_run2.stdout);

    let parsed_json = parse_json(&String::from_utf8_lossy(&run1.stdout));
    let parsed_ron = parse_json(&String::from_utf8_lossy(&ron_run1.stdout));

    assert_eq!(
        json_u64(&parsed_json, "schema_version"),
        ASSET_GRAPH_AUDIT_JSON_SCHEMA_VERSION
    );
    assert!(json_bool(&parsed_json, "passed"));
    assert!(json_bool(&parsed_ron, "passed"));
    assert_eq!(
        json_str(&parsed_json, "graph_digest_blake3"),
        json_str(&parsed_ron, "graph_digest_blake3")
    );
    assert_eq!(
        json_str(&parsed_json, "report_digest_blake3"),
        json_str(&parsed_ron, "report_digest_blake3")
    );
    assert_eq!(json_str(&parsed_json, "report_digest_blake3").len(), 64);

    let md_out = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&json_path)
        .args(["--format", "markdown"])
        .output()
        .expect("run markdown");
    assert_eq!(md_out.status.code(), Some(i32::from(EXIT_OK)));
    let md_text = String::from_utf8_lossy(&md_out.stdout);
    assert!(md_text.contains("# Asset Graph Audit Report (PASSED)"));
    assert!(md_text.contains("## Root Transitive Budgets"));

    let txt_out = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&ron_path)
        .args(["--format", "text"])
        .output()
        .expect("run text");
    assert_eq!(txt_out.status.code(), Some(i32::from(EXIT_OK)));
    let txt = String::from_utf8_lossy(&txt_out.stdout);
    assert!(txt.contains("asset-graph-audit: passed"));
    assert!(txt.contains("scene/level_01: total_bytes=10752 reachable_assets=4"));
}

#[test]
fn asset_graph_audit_subprocess_detects_multihop_cycles_self_deps_dangling_and_duplicates() {
    let dir = TempDir::new("wf3_asset_graph_cycles");
    let path = dir.path().join("broken.json");
    let broken = r#"{
  "roots": ["entry", "missing_root"],
  "assets": [
    { "id": "entry", "bytes": 100, "deps": ["node_c", "ghost_asset"] },
    { "id": "node_c", "bytes": 200, "deps": ["node_a"] },
    { "id": "node_a", "bytes": 300, "deps": ["node_b"] },
    { "id": "node_b", "bytes": 400, "deps": ["node_c"] },
    { "id": "self_loop", "bytes": 50, "deps": ["self_loop"] },
    { "id": "node_a", "bytes": 999, "deps": [] }
  ]
}"#;
    fs::write(&path, broken).expect("write broken");

    let out = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&path)
        .args(["--json"])
        .output()
        .expect("run broken");

    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_ASSET_GRAPH_AUDIT_VIOLATION))
    );
    let parsed = parse_json(&String::from_utf8_lossy(&out.stdout));
    assert!(!json_bool(&parsed, "passed"));
    assert_eq!(
        json_u64(&parsed, "exit_code"),
        u64::from(EXIT_ASSET_GRAPH_AUDIT_VIOLATION)
    );

    let self_deps = json_array(&parsed, "self_dependencies");
    assert_eq!(self_deps.len(), 1);
    assert_eq!(self_deps[0].as_str().expect("self dep str"), "self_loop");

    let cycles = json_array(&parsed, "cycles");
    assert_eq!(cycles.len(), 2);
    let cycle0: Vec<&str> = cycles[0]
        .as_array()
        .expect("cycle 0 array")
        .iter()
        .map(|v| v.as_str().expect("node str"))
        .collect();
    assert_eq!(cycle0, vec!["node_a", "node_b", "node_c", "node_a"]);

    let dangling = json_array(&parsed, "dangling_references");
    assert_eq!(dangling.len(), 2);

    let duplicates = json_array(&parsed, "duplicate_asset_keys");
    assert_eq!(duplicates.len(), 1);
    assert_eq!(json_str(&duplicates[0], "asset_id"), "node_a");
    assert_eq!(json_u64(&duplicates[0], "occurrences"), 2);
}

#[test]
fn asset_graph_audit_subprocess_enforces_max_budget_bytes_override() {
    let dir = TempDir::new("wf3_asset_graph_budget");
    let path = dir.path().join("manifest.json");
    fs::write(&path, clean_manifest_json()).expect("write manifest");

    let out = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&path)
        .args(["--max-budget-bytes", "8000", "--format", "json"])
        .output()
        .expect("run budget override");

    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_ASSET_GRAPH_AUDIT_VIOLATION))
    );
    let parsed = parse_json(&String::from_utf8_lossy(&out.stdout));
    assert!(!json_bool(&parsed, "passed"));
    assert_eq!(json_u64(&parsed, "max_budget_bytes"), 8000);

    let violations = json_array(&parsed, "budget_violations");
    assert_eq!(violations.len(), 1);
    assert_eq!(json_str(&violations[0], "root_id"), "scene/level_01");
    assert_eq!(json_u64(&violations[0], "total_bytes"), 10752);
    assert_eq!(json_u64(&violations[0], "over_budget_bytes"), 2752);
    assert!(json_bool(&violations[0], "budget_exceeded"));
}

#[test]
fn asset_graph_audit_subprocess_malformed_and_io_exit_codes_without_panic() {
    let dir = TempDir::new("wf3_asset_graph_errors");

    let missing = dir.path().join("does_not_exist.json");
    let io_out = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&missing)
        .args(["--json"])
        .output()
        .expect("run missing");
    assert_eq!(
        io_out.status.code(),
        Some(i32::from(EXIT_ASSET_GRAPH_AUDIT_IO_ERROR))
    );
    let io_parsed = parse_json(&String::from_utf8_lossy(&io_out.stdout));
    assert_eq!(
        json_u64(&io_parsed, "exit_code"),
        u64::from(EXIT_ASSET_GRAPH_AUDIT_IO_ERROR)
    );

    let deep_path = dir.path().join("deep.json");
    let deep_payload = format!(
        "{}{}",
        "[".repeat(MAX_ASSET_GRAPH_PARSE_DEPTH + 8),
        "]".repeat(MAX_ASSET_GRAPH_PARSE_DEPTH + 8)
    );
    fs::write(&deep_path, deep_payload).expect("write deep");
    let deep_out = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&deep_path)
        .args(["--json"])
        .output()
        .expect("run deep");
    assert_eq!(
        deep_out.status.code(),
        Some(i32::from(EXIT_ASSET_GRAPH_AUDIT_MALFORMED))
    );

    let garbage_path = dir.path().join("garbage.ron");
    fs::write(&garbage_path, [0xFF, 0x00, 0xFE, 0x80]).expect("write garbage");
    let garbage_out = Command::new(hub_bin())
        .args(["asset-graph-audit"])
        .arg(&garbage_path)
        .args(["--format", "json"])
        .output()
        .expect("run garbage");
    assert_eq!(
        garbage_out.status.code(),
        Some(i32::from(EXIT_ASSET_GRAPH_AUDIT_MALFORMED))
    );
    let garbage_parsed = parse_json(&String::from_utf8_lossy(&garbage_out.stdout));
    assert_eq!(json_str(&garbage_parsed, "error_code"), "INVALID_UTF8");
}
