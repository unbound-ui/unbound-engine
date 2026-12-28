use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    ASSET_GC_AUDIT_REPORT_HASH_DOMAIN, ASSET_GC_AUDIT_SCHEMA_VERSION, AssetGcAuditExitCode,
    AssetGcAuditOutputFormat, EXIT_ASSET_GC_AUDIT_INVALID_INPUT, EXIT_ASSET_GC_AUDIT_PASSED,
    EXIT_ASSET_GC_AUDIT_VIOLATION, HubError, evaluate_asset_gc_audit,
    parse_asset_gc_audit_input_json, run_hub_args,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("unbound_asset_gc_audit_{prefix}_{pid}_{id}"));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);
    dir
}

fn hub_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_unbound-engine-hub"))
}

fn clean_manifest_json() -> String {
    format!(
        r#"{{
  "schema_version": "{ASSET_GC_AUDIT_SCHEMA_VERSION}",
  "roots": ["scene.main"],
  "assets": [
    {{ "id": "scene.main", "kind": "scene", "size_bytes": 1024, "references": ["mesh.hero", "tex.albedo"] }},
    {{ "id": "mesh.hero", "kind": "mesh", "size_bytes": 4096, "references": ["tex.albedo"] }},
    {{ "id": "tex.albedo", "kind": "texture", "size_bytes": 8192, "references": [] }}
  ]
}}"#
    )
}

#[test]
fn exit_code_and_schema_constants_match_contract() {
    assert_eq!(
        ASSET_GC_AUDIT_SCHEMA_VERSION,
        "unbound.hub.asset_gc_audit_cli.v1"
    );
    assert_eq!(
        ASSET_GC_AUDIT_REPORT_HASH_DOMAIN,
        "unbound.hub.asset_gc_audit_cli.report.v1"
    );
    assert_eq!(EXIT_ASSET_GC_AUDIT_PASSED, 186);
    assert_eq!(EXIT_ASSET_GC_AUDIT_VIOLATION, 187);
    assert_eq!(EXIT_ASSET_GC_AUDIT_INVALID_INPUT, 188);
    assert_eq!(AssetGcAuditExitCode::Passed.code(), 186);
    assert_eq!(AssetGcAuditExitCode::Violation.code(), 187);
    assert_eq!(AssetGcAuditExitCode::InvalidInput.code(), 188);
}

#[test]
fn clean_manifest_passes_with_exit_code_186_and_byte_identical_json() {
    let dir = temp_dir("pass");
    let manifest_path = dir.join("clean.json");
    let write_res = fs::write(&manifest_path, clean_manifest_json());
    assert!(write_res.is_ok());

    let path_str = manifest_path.to_string_lossy().into_owned();
    let first = Command::new(hub_bin())
        .args(["asset-gc-audit", &path_str, "--json"])
        .output();
    assert!(first.is_ok());
    let Ok(first) = first else {
        return;
    };
    assert_eq!(first.status.code(), Some(186));
    assert!(first.stderr.is_empty());

    let second = Command::new(hub_bin())
        .args(["asset-gc-audit", &path_str, "--json"])
        .output();
    assert!(second.is_ok());
    let Ok(second) = second else {
        return;
    };
    assert_eq!(second.status.code(), Some(186));
    assert_eq!(first.stdout, second.stdout);

    let stdout_str = String::from_utf8_lossy(&first.stdout);
    assert!(!stdout_str.contains(&dir.to_string_lossy().into_owned()));

    let parsed = ParsedJson::parse(&stdout_str);
    assert!(parsed.is_ok());
    if let Ok(doc) = parsed
        && let Ok(obj) = doc.as_object()
    {
        assert_eq!(
            obj.get("status").and_then(|v| v.as_str().ok()),
            Some("passed")
        );
        assert_eq!(
            obj.get("exit_code").and_then(|v| v.as_u64().ok()),
            Some(186)
        );
        assert_eq!(
            obj.get("reachable_count").and_then(|v| v.as_u64().ok()),
            Some(3)
        );
        assert_eq!(
            obj.get("orphan_count").and_then(|v| v.as_u64().ok()),
            Some(0)
        );
        assert_eq!(
            obj.get("reclaimable_bytes").and_then(|v| v.as_u64().ok()),
            Some(0)
        );
        let hash = obj.get("report_hash").and_then(|v| v.as_str().ok());
        assert!(hash.is_some_and(|h| h.len() == 64));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn permutation_invariance_produces_identical_json_and_report_hash() {
    let manifest_a = format!(
        r#"{{
  "schema_version": "{ASSET_GC_AUDIT_SCHEMA_VERSION}",
  "roots": ["b.root", "a.root"],
  "assets": [
    {{ "id": "z.orphan", "kind": "audio", "size_bytes": 500, "references": [] }},
    {{ "id": "b.root", "kind": "scene", "size_bytes": 200, "references": ["c.shared", "a.root"] }},
    {{ "id": "a.root", "kind": "scene", "size_bytes": 100, "references": ["c.shared"] }},
    {{ "id": "c.shared", "kind": "mesh", "size_bytes": 300, "references": [] }}
  ]
}}"#
    );
    let manifest_b = format!(
        r#"{{
  "schema_version": "{ASSET_GC_AUDIT_SCHEMA_VERSION}",
  "roots": ["a.root", "b.root"],
  "assets": [
    {{ "id": "c.shared", "kind": "mesh", "size_bytes": 300, "references": [] }},
    {{ "id": "a.root", "kind": "scene", "size_bytes": 100, "references": ["c.shared"] }},
    {{ "id": "b.root", "kind": "scene", "size_bytes": 200, "references": ["a.root", "c.shared"] }},
    {{ "id": "z.orphan", "kind": "audio", "size_bytes": 500, "references": [] }}
  ]
}}"#
    );

    let parsed_a = parse_asset_gc_audit_input_json(&manifest_a);
    let parsed_b = parse_asset_gc_audit_input_json(&manifest_b);
    assert!(parsed_a.is_ok());
    assert!(parsed_b.is_ok());
    if let (Ok(in_a), Ok(in_b)) = (parsed_a, parsed_b) {
        let rep_a = evaluate_asset_gc_audit(&in_a);
        let rep_b = evaluate_asset_gc_audit(&in_b);
        assert_eq!(rep_a.exit_code, AssetGcAuditExitCode::Violation);
        assert_eq!(rep_a.report_hash, rep_b.report_hash);
        assert_eq!(rep_a.to_json_string(), rep_b.to_json_string());
        assert_eq!(rep_a.reclaimable_bytes, 500);
    }
}

#[test]
fn orphans_dangling_refs_and_unreachable_cycles_return_exit_code_187() {
    let manifest = format!(
        r#"{{
  "schema_version": "{ASSET_GC_AUDIT_SCHEMA_VERSION}",
  "roots": ["root.ok", "root.missing"],
  "assets": [
    {{ "id": "root.ok", "kind": "scene", "size_bytes": 100, "references": ["missing.dep"] }},
    {{ "id": "orphan.solo", "kind": "texture", "size_bytes": 200, "references": [] }},
    {{ "id": "cycle.a", "kind": "prefab", "size_bytes": 300, "references": ["cycle.b"] }},
    {{ "id": "cycle.b", "kind": "prefab", "size_bytes": 400, "references": ["cycle.a"] }},
    {{ "id": "self.loop", "kind": "material", "size_bytes": 50, "references": ["self.loop"] }}
  ]
}}"#
    );

    let dir = temp_dir("violation");
    let manifest_path = dir.join("violation.json");
    let write_res = fs::write(&manifest_path, &manifest);
    assert!(write_res.is_ok());

    let path_str = manifest_path.to_string_lossy().into_owned();
    let out = Command::new(hub_bin())
        .args(["asset-gc-audit", &path_str, "--format", "json"])
        .output();
    assert!(out.is_ok());
    let Ok(out) = out else {
        return;
    };
    assert_eq!(out.status.code(), Some(187));

    let parsed_in = parse_asset_gc_audit_input_json(&manifest);
    assert!(parsed_in.is_ok());
    if let Ok(input) = parsed_in {
        let report = evaluate_asset_gc_audit(&input);
        assert_eq!(report.exit_code, AssetGcAuditExitCode::Violation);
        assert_eq!(report.reachable_count, 1);
        assert_eq!(report.orphan_count, 4);
        assert_eq!(report.reclaimable_bytes, 950);
        assert_eq!(report.dangling_references.len(), 2);
        assert_eq!(report.cycles.len(), 2);
        assert_eq!(report.unreachable_cycles_count, 2);
        assert!(!report.render(AssetGcAuditOutputFormat::Text).is_empty());
        assert!(!report.render(AssetGcAuditOutputFormat::Markdown).is_empty());
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deep_cycle_and_saturating_byte_overflow_do_not_panic() {
    let depth: usize = 4_000;
    let mut entries = Vec::with_capacity(depth);
    let large_size = (u64::MAX / 2).saturating_add(1_024);
    for idx in 0..depth {
        let next = (idx + 1) % depth;
        let size = if idx < 4 { large_size } else { 10 };
        entries.push(format!(
            r#"    {{ "id": "node.{idx:05}", "kind": "mesh", "size_bytes": {size}, "references": ["node.{next:05}"] }}"#
        ));
    }
    let manifest = format!(
        "{{\n  \"schema_version\": \"{ASSET_GC_AUDIT_SCHEMA_VERSION}\",\n  \"roots\": [],\n  \"assets\": [\n{}\n  ]\n}}",
        entries.join(",\n")
    );

    let parsed = parse_asset_gc_audit_input_json(&manifest);
    assert!(parsed.is_ok());
    if let Ok(input) = parsed {
        let report = evaluate_asset_gc_audit(&input);
        assert_eq!(report.exit_code, AssetGcAuditExitCode::Violation);
        assert_eq!(report.orphan_count, depth);
        assert_eq!(report.reclaimable_bytes, u64::MAX);
        assert_eq!(report.total_bytes, u64::MAX);
        assert_eq!(report.cycles.len(), 1);
        assert_eq!(report.cycles[0].nodes.len(), depth);
        assert_eq!(report.unreachable_cycles_count, 1);
    }
}

#[test]
fn invalid_inputs_return_exit_code_188_without_panicking() {
    let dir = temp_dir("invalid");

    let empty_path = dir.join("empty.json");
    assert!(fs::write(&empty_path, "   ").is_ok());
    let empty_out = Command::new(hub_bin())
        .args(["asset-gc-audit", &empty_path.to_string_lossy()])
        .output();
    assert!(empty_out.is_ok());
    if let Ok(out) = empty_out {
        assert_eq!(out.status.code(), Some(188));
    }

    let bad_utf8_path = dir.join("bad_utf8.json");
    assert!(fs::write(&bad_utf8_path, [0xff_u8, 0xfe_u8, 0x00_u8]).is_ok());
    let bad_utf8_out = Command::new(hub_bin())
        .args(["asset-gc-audit", &bad_utf8_path.to_string_lossy()])
        .output();
    assert!(bad_utf8_out.is_ok());
    if let Ok(out) = bad_utf8_out {
        assert_eq!(out.status.code(), Some(188));
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!text.contains(&dir.to_string_lossy().into_owned()));
    }

    let dup_id_json = format!(
        r#"{{
  "schema_version": "{ASSET_GC_AUDIT_SCHEMA_VERSION}",
  "roots": [],
  "assets": [
    {{ "id": "dup.asset", "size_bytes": 10, "references": [] }},
    {{ "id": "dup.asset", "size_bytes": 20, "references": [] }}
  ]
}}"#
    );
    let dup_err = parse_asset_gc_audit_input_json(&dup_id_json);
    assert!(dup_err.is_err());
    if let Err(err) = dup_err {
        assert_eq!(err.code, "DUPLICATE_ASSET_ID");
        assert_eq!(err.exit_code(), AssetGcAuditExitCode::InvalidInput);
    }

    let overflow_size_json = format!(
        r#"{{
  "schema_version": "{ASSET_GC_AUDIT_SCHEMA_VERSION}",
  "roots": [],
  "assets": [
    {{ "id": "huge.asset", "size_bytes": 99999999999999999999999999999999, "references": [] }}
  ]
}}"#
    );
    assert!(parse_asset_gc_audit_input_json(&overflow_size_json).is_err());

    let missing_path = dir.join("does_not_exist.json");
    let missing_res = run_hub_args(["asset-gc-audit", &missing_path.to_string_lossy()]);
    assert!(matches!(
        missing_res,
        Err(HubError::AssetGcAuditInvalidInput { .. })
    ));
    if let Err(err) = missing_res {
        assert_eq!(err.exit_code(), 188);
        assert!(
            !err.to_string()
                .contains(&dir.to_string_lossy().into_owned())
        );
    }

    let unknown_flag = run_hub_args(["asset-gc-audit", "--unknown-flag"]);
    assert!(matches!(
        unknown_flag,
        Err(HubError::AssetGcAuditInvalidInput { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}
