use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_hub::{
    AuditSeverity, EXIT_OK, EXIT_SAVE_MIGRATION_AUDIT_FIXTURE_FAILED,
    EXIT_SAVE_MIGRATION_AUDIT_GRAPH_VIOLATION, EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT,
    MigrationAuditManifest, MigrationStepSpec, SAVE_MIGRATION_AUDIT_REPORT_HASH_DOMAIN,
    SAVE_MIGRATION_AUDIT_SCHEMA_VERSION, SaveFixtureCase, SaveMigrationAuditInputFormat,
    evaluate_save_migration_audit, evaluate_save_migration_audit_path,
    parse_save_migration_audit_manifest_json, parse_save_migration_audit_manifest_ron,
    run_hub_args,
};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_save_migration_audit_{tag}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn hub_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_unbound-engine-hub"))
}

fn valid_manifest_json() -> &'static str {
    r#"{
  "target_version": 4,
  "min_supported_version": 1,
  "max_hop_count": 3,
  "steps": [
    { "from_version": 1, "to_version": 2, "reversible": true, "lossy_fields": [] },
    { "from_version": 2, "to_version": 3, "reversible": true, "lossy_fields": [] },
    { "from_version": 3, "to_version": 4, "reversible": true, "lossy_fields": [] },
    { "from_version": 1, "to_version": 4, "reversible": false, "lossy_fields": ["legacy_cache", "debug_blob"] }
  ],
  "fixtures": [
    { "case_id": "v1_normal", "source_version": 1, "corrupted": false, "expected_final_version": 4, "expected_fallback_ok": false },
    { "case_id": "v2_corrupted_ok", "source_version": 2, "corrupted": true, "expected_final_version": 2, "expected_fallback_ok": true },
    { "case_id": "v4_current", "source_version": 4, "corrupted": false, "expected_final_version": 4, "expected_fallback_ok": false }
  ]
}"#
}

fn valid_manifest_json_shuffled() -> &'static str {
    r#"{
  "min_supported_version": 1,
  "max_hop_count": 3,
  "target_version": 4,
  "fixtures": [
    { "case_id": "v4_current", "source_version": 4, "corrupted": false, "expected_final_version": 4, "expected_fallback_ok": false },
    { "case_id": "v1_normal", "source_version": 1, "corrupted": false, "expected_final_version": 4, "expected_fallback_ok": false },
    { "case_id": "v2_corrupted_ok", "source_version": 2, "corrupted": true, "expected_final_version": 2, "expected_fallback_ok": true }
  ],
  "steps": [
    { "from_version": 1, "to_version": 4, "reversible": false, "lossy_fields": ["debug_blob", "legacy_cache"] },
    { "from_version": 3, "to_version": 4, "reversible": true, "lossy_fields": [] },
    { "from_version": 1, "to_version": 2, "reversible": true, "lossy_fields": [] },
    { "from_version": 2, "to_version": 3, "reversible": true, "lossy_fields": [] }
  ]
}"#
}

fn valid_manifest_ron() -> &'static str {
    r#"(
  target_version: 4,
  min_supported_version: 1,
  max_hop_count: 3,
  steps: [
    (from_version: 3, to_version: 4, reversible: true, lossy_fields: []),
    (from_version: 1, to_version: 2, reversible: true, lossy_fields: []),
    (from_version: 1, to_version: 4, reversible: false, lossy_fields: ["debug_blob", "legacy_cache"]),
    (from_version: 2, to_version: 3, reversible: true, lossy_fields: []),
  ],
  fixtures: [
    (case_id: "v2_corrupted_ok", source_version: 2, corrupted: true, expected_final_version: Some(2), expected_fallback_ok: true),
    (case_id: "v4_current", source_version: 4, corrupted: false, expected_final_version: Some(4), expected_fallback_ok: false),
    (case_id: "v1_normal", source_version: 1, corrupted: false, expected_final_version: Some(4), expected_fallback_ok: false),
  ],
)"#
}

#[test]
fn exit_0_passed_and_shuffled_json_ron_byte_identical() {
    let manifest_a = parse_save_migration_audit_manifest_json(valid_manifest_json())
        .expect("parse ordered json");
    let manifest_b = parse_save_migration_audit_manifest_json(valid_manifest_json_shuffled())
        .expect("parse shuffled json");
    let manifest_ron =
        parse_save_migration_audit_manifest_ron(valid_manifest_ron()).expect("parse ron");

    let report_a = evaluate_save_migration_audit(&manifest_a);
    let report_b = evaluate_save_migration_audit(&manifest_b);
    let report_ron = evaluate_save_migration_audit(&manifest_ron);

    assert_eq!(report_a.schema_version, SAVE_MIGRATION_AUDIT_SCHEMA_VERSION);
    assert_eq!(report_a.exit_code, i32::from(EXIT_OK));
    assert_eq!(report_a.reachable_versions, vec![1, 2, 3, 4]);
    assert!(report_a.unreachable_versions.is_empty());
    assert!(!report_a.cycle_detected);
    assert_eq!(report_a.passed_fixtures, 3);
    assert_eq!(report_a.failed_fixtures, 0);
    assert!(report_a.findings.is_empty());
    assert_eq!(report_a.report_hash.len(), 64);
    assert_eq!(
        SAVE_MIGRATION_AUDIT_REPORT_HASH_DOMAIN,
        b"unbound.hub.save_migration_audit_cli.v1"
    );

    assert_eq!(report_a.report_hash, report_b.report_hash);
    assert_eq!(report_a.report_hash, report_ron.report_hash);
    assert_eq!(report_a.to_json_string(), report_b.to_json_string());
    assert_eq!(report_a.to_json_string(), report_ron.to_json_string());
}

#[test]
fn cli_binary_exit_0_and_output_file_without_local_paths() {
    let dir = temp_test_dir("cli_pass");
    let manifest_path = dir.join("manifest.json");
    let output_path = dir.join("nested").join("audit_report.json");
    fs::write(&manifest_path, valid_manifest_json()).expect("write manifest");

    let out = Command::new(hub_bin())
        .args([
            "save-migration-audit",
            manifest_path.to_str().expect("utf8 path"),
            "--format",
            "json",
            "--output",
            output_path.to_str().expect("utf8 out path"),
        ])
        .output()
        .expect("run hub binary");

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let written = fs::read_to_string(&output_path).expect("read output file");
    assert_eq!(stdout, written);
    assert!(!stdout.contains(manifest_path.to_str().expect("path")));
    assert!(!stdout.contains(output_path.to_str().expect("out path")));
    assert!(stdout.contains("\"exit_code\": 0"));
    assert!(stdout.contains("\"report_hash\": \""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exit_192_on_missing_empty_malformed_and_duplicate_case_id() {
    let dir = temp_test_dir("cli_192");

    let missing_path = dir.join("does_not_exist.json");
    let out_missing = Command::new(hub_bin())
        .args([
            "save-migration-audit",
            missing_path.to_str().expect("utf8"),
            "--format",
            "json",
        ])
        .output()
        .expect("run missing");
    assert_eq!(
        out_missing.status.code(),
        Some(i32::from(EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT))
    );

    let empty_path = dir.join("empty.json");
    fs::write(&empty_path, "   ").expect("write empty");
    let out_empty = Command::new(hub_bin())
        .args(["save-migration-audit", empty_path.to_str().expect("utf8")])
        .output()
        .expect("run empty");
    assert_eq!(out_empty.status.code(), Some(192));

    let bad_json_path = dir.join("bad.json");
    fs::write(&bad_json_path, "{ not valid json").expect("write bad json");
    let out_bad_json = Command::new(hub_bin())
        .args([
            "save-migration-audit",
            bad_json_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run bad json");
    assert_eq!(out_bad_json.status.code(), Some(192));

    let bad_ron_path = dir.join("bad.ron");
    fs::write(&bad_ron_path, "(target_version: 2, steps: [").expect("write bad ron");
    let out_bad_ron = Command::new(hub_bin())
        .args([
            "save-migration-audit",
            bad_ron_path.to_str().expect("utf8"),
            "--input-format",
            "ron",
        ])
        .output()
        .expect("run bad ron");
    assert_eq!(out_bad_ron.status.code(), Some(192));

    let dup_case_path = dir.join("dup_case.json");
    fs::write(
        &dup_case_path,
        r#"{
  "target_version": 2,
  "min_supported_version": 1,
  "max_hop_count": 2,
  "steps": [
    { "from_version": 1, "to_version": 2, "reversible": true, "lossy_fields": [] }
  ],
  "fixtures": [
    { "case_id": "dup", "source_version": 1, "corrupted": false, "expected_final_version": 2, "expected_fallback_ok": false },
    { "case_id": "dup", "source_version": 2, "corrupted": false, "expected_final_version": 2, "expected_fallback_ok": false }
  ]
}"#,
    )
    .expect("write dup case");
    let out_dup = Command::new(hub_bin())
        .args([
            "save-migration-audit",
            dup_case_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run dup case");
    assert_eq!(out_dup.status.code(), Some(192));

    let err_no_args = run_hub_args(["save-migration-audit"]).expect_err("missing path must fail");
    assert_eq!(
        err_no_args.exit_code(),
        EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_193_on_graph_violations_cycles_duplicates_and_boundaries() {
    let dir = temp_test_dir("cli_193");

    let unreachable_manifest = MigrationAuditManifest {
        target_version: 3,
        min_supported_version: 1,
        max_hop_count: 4,
        steps: vec![MigrationStepSpec {
            from_version: 2,
            to_version: 3,
            reversible: true,
            lossy_fields: Vec::new(),
        }],
        fixtures: Vec::new(),
    };
    let rep_unreachable = evaluate_save_migration_audit(&unreachable_manifest);
    assert_eq!(
        rep_unreachable.exit_code,
        i32::from(EXIT_SAVE_MIGRATION_AUDIT_GRAPH_VIOLATION)
    );
    assert_eq!(rep_unreachable.unreachable_versions, vec![1]);
    assert_eq!(rep_unreachable.reachable_versions, vec![2, 3]);
    assert!(
        rep_unreachable
            .findings
            .iter()
            .any(|f| f.code == "UNREACHABLE_VERSION" && f.severity == AuditSeverity::Error)
    );

    let self_loop = MigrationAuditManifest {
        target_version: 2,
        min_supported_version: 1,
        max_hop_count: 4,
        steps: vec![
            MigrationStepSpec {
                from_version: 1,
                to_version: 1,
                reversible: true,
                lossy_fields: Vec::new(),
            },
            MigrationStepSpec {
                from_version: 1,
                to_version: 2,
                reversible: true,
                lossy_fields: Vec::new(),
            },
        ],
        fixtures: Vec::new(),
    };
    let rep_self_loop = evaluate_save_migration_audit(&self_loop);
    assert_eq!(rep_self_loop.exit_code, 193);
    assert!(rep_self_loop.cycle_detected);
    assert!(
        rep_self_loop
            .findings
            .iter()
            .any(|f| f.code == "MIGRATION_SELF_LOOP")
    );

    let multi_cycle_path = dir.join("multi_cycle.json");
    fs::write(
        &multi_cycle_path,
        r#"{
  "target_version": 3,
  "min_supported_version": 1,
  "max_hop_count": 5,
  "steps": [
    { "from_version": 1, "to_version": 2, "reversible": true, "lossy_fields": [] },
    { "from_version": 2, "to_version": 3, "reversible": true, "lossy_fields": [] },
    { "from_version": 3, "to_version": 1, "reversible": true, "lossy_fields": [] }
  ],
  "fixtures": []
}"#,
    )
    .expect("write multi_cycle");
    let out_cycle = Command::new(hub_bin())
        .args([
            "save-migration-audit",
            multi_cycle_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run cycle");
    assert_eq!(out_cycle.status.code(), Some(193));
    let cycle_stdout = String::from_utf8(out_cycle.stdout).expect("utf8");
    assert!(cycle_stdout.contains("\"cycle_detected\": true"));
    assert!(cycle_stdout.contains("MIGRATION_CYCLE_DETECTED"));

    let dup_edge = MigrationAuditManifest {
        target_version: 2,
        min_supported_version: 1,
        max_hop_count: 2,
        steps: vec![
            MigrationStepSpec {
                from_version: 1,
                to_version: 2,
                reversible: true,
                lossy_fields: Vec::new(),
            },
            MigrationStepSpec {
                from_version: 1,
                to_version: 2,
                reversible: true,
                lossy_fields: Vec::new(),
            },
        ],
        fixtures: Vec::new(),
    };
    let rep_dup = evaluate_save_migration_audit(&dup_edge);
    assert_eq!(rep_dup.exit_code, 193);
    assert!(
        rep_dup
            .findings
            .iter()
            .any(|f| f.code == "DUPLICATE_MIGRATION_EDGE")
    );

    let missing_fallback_decl = MigrationAuditManifest {
        target_version: 2,
        min_supported_version: 1,
        max_hop_count: 2,
        steps: vec![MigrationStepSpec {
            from_version: 1,
            to_version: 2,
            reversible: false,
            lossy_fields: Vec::new(),
        }],
        fixtures: Vec::new(),
    };
    let rep_missing_decl = evaluate_save_migration_audit(&missing_fallback_decl);
    assert_eq!(rep_missing_decl.exit_code, 193);
    assert!(
        rep_missing_decl
            .findings
            .iter()
            .any(|f| f.code == "MISSING_FALLBACK_DECLARATION")
    );

    let inverted_range = MigrationAuditManifest {
        target_version: 1,
        min_supported_version: 5,
        max_hop_count: 2,
        steps: Vec::new(),
        fixtures: Vec::new(),
    };
    let rep_inverted = evaluate_save_migration_audit(&inverted_range);
    assert_eq!(rep_inverted.exit_code, 193);
    assert!(
        rep_inverted
            .findings
            .iter()
            .any(|f| f.code == "INVALID_VERSION_RANGE")
    );

    let huge_span = MigrationAuditManifest {
        target_version: u32::MAX,
        min_supported_version: 0,
        max_hop_count: 10,
        steps: Vec::new(),
        fixtures: Vec::new(),
    };
    let rep_huge = evaluate_save_migration_audit(&huge_span);
    assert_eq!(rep_huge.exit_code, 193);
    assert!(
        rep_huge
            .findings
            .iter()
            .any(|f| f.code == "VERSION_SPAN_EXCEEDED")
    );

    let empty_steps = MigrationAuditManifest {
        target_version: 3,
        min_supported_version: 1,
        max_hop_count: 4,
        steps: Vec::new(),
        fixtures: Vec::new(),
    };
    let rep_empty_steps = evaluate_save_migration_audit(&empty_steps);
    assert_eq!(rep_empty_steps.exit_code, 193);
    assert_eq!(rep_empty_steps.unreachable_versions, vec![1, 2]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn exit_194_on_fixture_hop_limit_and_corrupted_fallback_failures() {
    let dir = temp_test_dir("cli_194");
    let manifest_path = dir.join("fixture_fail.json");
    fs::write(
        &manifest_path,
        r#"{
  "target_version": 4,
  "min_supported_version": 1,
  "max_hop_count": 2,
  "steps": [
    { "from_version": 1, "to_version": 2, "reversible": false, "lossy_fields": ["old_inventory"] },
    { "from_version": 2, "to_version": 3, "reversible": true, "lossy_fields": [] },
    { "from_version": 3, "to_version": 4, "reversible": true, "lossy_fields": [] }
  ],
  "fixtures": [
    { "case_id": "a_hop_exceeded", "source_version": 1, "corrupted": false, "expected_final_version": 4, "expected_fallback_ok": false },
    { "case_id": "b_corrupted_irreversible", "source_version": 1, "corrupted": true, "expected_final_version": 1, "expected_fallback_ok": true },
    { "case_id": "c_valid_v2", "source_version": 2, "corrupted": false, "expected_final_version": 4, "expected_fallback_ok": false }
  ]
}"#,
    )
    .expect("write fixture_fail");

    let out = Command::new(hub_bin())
        .args([
            "save-migration-audit",
            manifest_path.to_str().expect("utf8"),
            "--format",
            "json",
        ])
        .output()
        .expect("run fixture fail");

    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_SAVE_MIGRATION_AUDIT_FIXTURE_FAILED))
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(stdout.contains("\"exit_code\": 194"));
    assert!(stdout.contains("\"passed_fixtures\": 1"));
    assert!(stdout.contains("\"failed_fixtures\": 2"));
    assert!(stdout.contains("FIXTURE_MAX_HOP_EXCEEDED"));
    assert!(stdout.contains("CORRUPTED_FALLBACK_MISMATCH"));

    let parsed_report =
        evaluate_save_migration_audit_path(&manifest_path, SaveMigrationAuditInputFormat::Json)
            .expect("evaluate path");
    assert_eq!(parsed_report.exit_code, 194);
    for pair in parsed_report.findings.windows(2) {
        assert!(pair[0] <= pair[1]);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn u32_max_narrow_span_and_direct_duplicate_case_id_zero_panic() {
    let u32_max_ok = MigrationAuditManifest {
        target_version: u32::MAX,
        min_supported_version: u32::MAX - 2,
        max_hop_count: 2,
        steps: vec![
            MigrationStepSpec {
                from_version: u32::MAX - 2,
                to_version: u32::MAX - 1,
                reversible: true,
                lossy_fields: Vec::new(),
            },
            MigrationStepSpec {
                from_version: u32::MAX - 1,
                to_version: u32::MAX,
                reversible: true,
                lossy_fields: Vec::new(),
            },
        ],
        fixtures: vec![SaveFixtureCase {
            case_id: String::from("max_boundary"),
            source_version: u32::MAX - 2,
            corrupted: false,
            expected_final_version: Some(u32::MAX),
            expected_fallback_ok: false,
        }],
    };
    let rep_max = evaluate_save_migration_audit(&u32_max_ok);
    assert_eq!(rep_max.exit_code, 0);
    assert_eq!(
        rep_max.reachable_versions,
        vec![u32::MAX - 2, u32::MAX - 1, u32::MAX]
    );
    assert_eq!(rep_max.passed_fixtures, 1);

    let direct_dup = MigrationAuditManifest {
        target_version: 2,
        min_supported_version: 1,
        max_hop_count: 2,
        steps: vec![MigrationStepSpec {
            from_version: 1,
            to_version: 2,
            reversible: true,
            lossy_fields: Vec::new(),
        }],
        fixtures: vec![
            SaveFixtureCase {
                case_id: String::from("same"),
                source_version: 1,
                corrupted: false,
                expected_final_version: Some(2),
                expected_fallback_ok: false,
            },
            SaveFixtureCase {
                case_id: String::from("same"),
                source_version: 2,
                corrupted: false,
                expected_final_version: Some(2),
                expected_fallback_ok: false,
            },
        ],
    };
    let rep_dup = evaluate_save_migration_audit(&direct_dup);
    assert_eq!(rep_dup.exit_code, 192);
    assert!(
        rep_dup
            .findings
            .iter()
            .any(|f| f.code == "DUPLICATE_CASE_ID")
    );
}
