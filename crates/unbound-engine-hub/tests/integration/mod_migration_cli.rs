use std::fs;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_MIGRATION_BREAKING, EXIT_MOD_MIGRATION_MISSING, EXIT_OK, HubError, run_hub_args,
};

use crate::TempDir;

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

#[test]
fn zero_risk_compatible_json_and_ron_pass_all_gates() {
    let temp = TempDir::new("mod_migration_zero_risk");
    let baseline_ron = temp.path().join("baseline.ron");
    let target_json = temp.path().join("target.json");
    let out_json = temp.path().join("out/report.json");

    let ron_content = format!(
        "ModStackFingerprint(\n    schema_version: 1,\n    active_mods: [\n        (\n            id: \"community.alpha\",\n            version: \"1.0.0\",\n            manifest_sha256: \"{}\",\n        ),\n        (\n            id: \"community.beta\",\n            version: \"1.2.3\",\n            manifest_sha256: \"{}\",\n        ),\n    ],\n    vfs_snapshot_blake3: \"{}\",\n)\n",
        hex64('1'),
        hex64('2'),
        hex64('a'),
    );
    let json_content = format!(
        "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"mod_id\": \"community.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"mod_id\": \"community.beta\", \"version\": \"1.2.3\", \"manifest_sha256\": \"{}\" }}\n  ]\n}}\n",
        hex64('a'),
        hex64('1'),
        hex64('2'),
    );

    fs::write(&baseline_ron, ron_content).expect("write baseline.ron");
    fs::write(&target_json, json_content).expect("write target.json");

    let base_str = baseline_ron.to_string_lossy().into_owned();
    let tgt_str = target_json.to_string_lossy().into_owned();
    let out_str = out_json.to_string_lossy().into_owned();

    let rendered = run_hub_args([
        "mod-migration-audit",
        "--baseline",
        base_str.as_str(),
        "--target",
        tgt_str.as_str(),
        "--format",
        "json",
        "--out",
        out_str.as_str(),
        "--fail-on-breaking",
        "--fail-on-missing",
        "--fail-on-risk",
        "low",
    ])
    .expect("zero-risk stack should pass all gates");

    let parsed = parse_json(&rendered);
    let obj = parsed.as_object().expect("JSON root object");
    assert_eq!(obj["status"].as_str().unwrap(), "ok");
    assert_eq!(obj["classification"].as_str().unwrap(), "compatible");
    assert_eq!(obj["risk_level"].as_str().unwrap(), "none");
    assert_eq!(obj["exit_code"].as_u64().unwrap(), u64::from(EXIT_OK));
    assert_eq!(obj["missing_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["breaking_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["unchanged_count"].as_u64().unwrap(), 2);
    assert!(!obj["vfs_snapshot_changed"].as_bool().unwrap());
    assert!(!obj["load_order_changed"].as_bool().unwrap());

    let exported = fs::read(&out_json).expect("read exported report");
    assert!(exported.ends_with(b"\n"));
    assert!(!exported.contains(&b'\r'));
    let exported_str = String::from_utf8(exported).expect("UTF-8 report");
    assert_eq!(exported_str.trim_end_matches('\n'), rendered);

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-migration-audit",
            base_str.as_str(),
            tgt_str.as_str(),
            "--format=text",
            "--fail-on-breaking",
            "--fail-on-missing",
        ])
        .output()
        .expect("run unbound-engine-hub binary");
    assert_eq!(bin_out.status.code(), Some(i32::from(EXIT_OK)));
    let stdout = String::from_utf8(bin_out.stdout).expect("UTF-8 stdout");
    assert!(stdout.contains("mod-migration-audit: status=ok classification=compatible risk=none"));
}

#[test]
fn missing_mod_triggers_nonzero_exit_and_writes_out_file() {
    let temp = TempDir::new("mod_migration_missing");
    let baseline = temp.path().join("baseline.json");
    let target = temp.path().join("target.json");
    let out_file = temp.path().join("missing_audit.json");

    let base_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.beta\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }}\n  ]\n}}\n",
        hex64('a'),
        hex64('1'),
        hex64('2'),
    );
    let tgt_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }}\n  ]\n}}\n",
        hex64('b'),
        hex64('1'),
    );

    fs::write(&baseline, base_json).expect("write baseline");
    fs::write(&target, tgt_json).expect("write target");

    let base_str = baseline.to_string_lossy().into_owned();
    let tgt_str = target.to_string_lossy().into_owned();
    let out_str = out_file.to_string_lossy().into_owned();

    let err = run_hub_args([
        "mod-migration-audit",
        base_str.as_str(),
        tgt_str.as_str(),
        "--format=json",
        "--out",
        out_str.as_str(),
        "--fail-on-missing",
        "--fail-on-breaking",
    ])
    .expect_err("missing mod must be intercepted");

    assert_eq!(err.exit_code(), EXIT_MOD_MIGRATION_MISSING);
    let report_json = match err {
        HubError::ModMigrationMissing { report, .. } => report,
        other => panic!("expected ModMigrationMissing, got {other:?}"),
    };
    let parsed = parse_json(&report_json);
    let obj = parsed.as_object().expect("JSON root");
    assert_eq!(obj["status"].as_str().unwrap(), "failed");
    assert_eq!(obj["classification"].as_str().unwrap(), "blocked");
    assert_eq!(obj["risk_level"].as_str().unwrap(), "critical");
    assert_eq!(obj["missing_count"].as_u64().unwrap(), 1);
    assert_eq!(
        obj["exit_code"].as_u64().unwrap(),
        u64::from(EXIT_MOD_MIGRATION_MISSING)
    );

    let exported = fs::read_to_string(&out_file).expect("read exported audit on failure");
    assert!(!exported.contains('\r'));
    assert_eq!(exported.trim_end_matches('\n'), report_json);

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-migration-audit",
            base_str.as_str(),
            tgt_str.as_str(),
            "--json",
            "--fail-on-missing",
        ])
        .output()
        .expect("run binary");
    assert_eq!(
        bin_out.status.code(),
        Some(i32::from(EXIT_MOD_MIGRATION_MISSING))
    );
    let bin_stdout = String::from_utf8(bin_out.stdout).expect("UTF-8 stdout");
    let _ = parse_json(&bin_stdout);
}

#[test]
fn breaking_version_drift_and_silent_tamper_trigger_breaking_exit() {
    let temp = TempDir::new("mod_migration_breaking");
    let baseline = temp.path().join("baseline.json");
    let target = temp.path().join("target.json");

    let base_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.major\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.down\", \"version\": \"1.4.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.zero\", \"version\": \"0.2.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.tamper\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }}\n  ]\n}}\n",
        hex64('a'),
        hex64('1'),
        hex64('2'),
        hex64('3'),
        hex64('4'),
    );
    let tgt_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.major\", \"version\": \"2.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.down\", \"version\": \"1.3.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.zero\", \"version\": \"0.3.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.tamper\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }}\n  ]\n}}\n",
        hex64('b'),
        hex64('5'),
        hex64('6'),
        hex64('7'),
        hex64('8'),
    );

    fs::write(&baseline, base_json).expect("write baseline");
    fs::write(&target, tgt_json).expect("write target");

    let base_str = baseline.to_string_lossy().into_owned();
    let tgt_str = target.to_string_lossy().into_owned();

    let err = run_hub_args([
        "mod-migration-audit",
        base_str.as_str(),
        tgt_str.as_str(),
        "--format",
        "json",
        "--fail-on-breaking",
    ])
    .expect_err("breaking changes must be intercepted");
    assert_eq!(err.exit_code(), EXIT_MOD_MIGRATION_BREAKING);
    let report = match err {
        HubError::ModMigrationBreaking { report, .. } => report,
        other => panic!("expected ModMigrationBreaking, got {other:?}"),
    };
    let parsed = parse_json(&report);
    let obj = parsed.as_object().expect("JSON root");
    assert_eq!(obj["missing_count"].as_u64().unwrap(), 0);
    assert_eq!(obj["breaking_count"].as_u64().unwrap(), 4);
    assert_eq!(obj["version_drift_count"].as_u64().unwrap(), 3);
    assert_eq!(obj["manifest_digest_changed_count"].as_u64().unwrap(), 4);
    assert_eq!(obj["risk_level"].as_str().unwrap(), "critical");

    // Without gate flag, the audit succeeds while still reporting blocked classification.
    let ok_out = run_hub_args([
        "mod-migration-audit",
        base_str.as_str(),
        tgt_str.as_str(),
        "--format",
        "json",
    ])
    .expect("without gate flags, audit returns Ok");
    let ok_parsed = parse_json(&ok_out);
    let ok_obj = ok_parsed.as_object().expect("JSON root");
    assert_eq!(ok_obj["status"].as_str().unwrap(), "ok");
    assert_eq!(ok_obj["classification"].as_str().unwrap(), "blocked");
    assert_eq!(ok_obj["exit_code"].as_u64().unwrap(), u64::from(EXIT_OK));
}

#[test]
fn load_order_change_and_minor_upgrade_emit_warning_and_risk_gate() {
    let temp = TempDir::new("mod_migration_order_warn");
    let baseline = temp.path().join("baseline.json");
    let target = temp.path().join("target.json");

    let base_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.beta\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\" }}\n  ]\n}}\n",
        hex64('a'),
        hex64('1'),
        hex64('2'),
    );
    let tgt_json = format!(
        "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.beta\", \"version\": \"1.1.0\", \"manifest_sha256\": \"{}\" }},\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.1\", \"manifest_sha256\": \"{}\" }}\n  ]\n}}\n",
        hex64('b'),
        hex64('3'),
        hex64('4'),
    );

    fs::write(&baseline, base_json).expect("write baseline");
    fs::write(&target, tgt_json).expect("write target");

    let base_str = baseline.to_string_lossy().into_owned();
    let tgt_str = target.to_string_lossy().into_owned();

    let passed = run_hub_args([
        "mod-migration-audit",
        base_str.as_str(),
        tgt_str.as_str(),
        "--format=json",
        "--fail-on-breaking",
        "--fail-on-missing",
    ])
    .expect("non-breaking warning should pass breaking/missing gates");
    let parsed = parse_json(&passed);
    let obj = parsed.as_object().expect("JSON root");
    assert_eq!(obj["classification"].as_str().unwrap(), "warning");
    assert_eq!(obj["risk_level"].as_str().unwrap(), "medium");
    assert_eq!(obj["breaking_count"].as_u64().unwrap(), 0);
    assert!(obj["load_order_changed"].as_bool().unwrap());
    assert_eq!(obj["order_changed_count"].as_u64().unwrap(), 2);

    let risk_err = run_hub_args([
        "mod-migration-audit",
        base_str.as_str(),
        tgt_str.as_str(),
        "--format=json",
        "--fail-on-risk=medium",
    ])
    .expect_err("medium risk should trip --fail-on-risk=medium");
    assert_eq!(risk_err.exit_code(), EXIT_MOD_MIGRATION_BREAKING);
}

#[test]
fn cross_input_order_and_format_outputs_are_byte_identical() {
    let temp = TempDir::new("mod_migration_determinism");

    let base_a = temp.path().join("dir_a/baseline.json");
    let tgt_a = temp.path().join("dir_a/target.json");
    let out_json_a = temp.path().join("dir_a/report.json");
    let out_text_a = temp.path().join("dir_a/report.txt");

    let base_b = temp.path().join("dir_b/baseline.ron");
    let tgt_b = temp.path().join("dir_b/target.ron");
    let out_json_b = temp.path().join("dir_b/report.json");
    let out_text_b = temp.path().join("dir_b/report.txt");

    fs::create_dir_all(base_a.parent().unwrap()).expect("mkdir dir_a");
    fs::create_dir_all(base_b.parent().unwrap()).expect("mkdir dir_b");

    // Input A: JSON with entries ordered [alpha(rank 0), beta(rank 1)]
    fs::write(
        &base_a,
        format!(
            "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\", \"rank\": 0 }},\n    {{ \"id\": \"mod.beta\", \"version\": \"1.2.0\", \"manifest_sha256\": \"{}\", \"rank\": 1 }}\n  ]\n}}\n",
            hex64('a'),
            hex64('1'),
            hex64('2'),
        ),
    )
    .expect("write base_a");
    fs::write(
        &tgt_a,
        format!(
            "{{\n  \"schema_version\": 1,\n  \"vfs_snapshot_blake3\": \"{}\",\n  \"active_mods\": [\n    {{ \"id\": \"mod.alpha\", \"version\": \"1.0.1\", \"manifest_sha256\": \"{}\", \"rank\": 0 }},\n    {{ \"id\": \"mod.gamma\", \"version\": \"1.0.0\", \"manifest_sha256\": \"{}\", \"rank\": 1 }}\n  ]\n}}\n",
            hex64('b'),
            hex64('3'),
            hex64('4'),
        ),
    )
    .expect("write tgt_a");

    // Input B: RON with entries reversed in file [beta(rank 1), alpha(rank 0)]
    fs::write(
        &base_b,
        format!(
            "(\n    schema_version: 1,\n    vfs_snapshot_blake3: \"{}\",\n    active_mods: [\n        (id: \"mod.beta\", version: \"1.2.0\", manifest_sha256: \"{}\", rank: 1),\n        (id: \"mod.alpha\", version: \"1.0.0\", manifest_sha256: \"{}\", rank: 0),\n    ],\n)\n",
            hex64('a'),
            hex64('2'),
            hex64('1'),
        ),
    )
    .expect("write base_b");
    fs::write(
        &tgt_b,
        format!(
            "(\n    schema_version: 1,\n    vfs_snapshot_blake3: \"{}\",\n    active_mods: [\n        (id: \"mod.gamma\", version: \"1.0.0\", manifest_sha256: \"{}\", rank: 1),\n        (id: \"mod.alpha\", version: \"1.0.1\", manifest_sha256: \"{}\", rank: 0),\n    ],\n)\n",
            hex64('b'),
            hex64('4'),
            hex64('3'),
        ),
    )
    .expect("write tgt_b");

    let json_a = run_hub_args([
        "mod-migration-audit",
        base_a.to_str().unwrap(),
        tgt_a.to_str().unwrap(),
        "--format=json",
        "--out",
        out_json_a.to_str().unwrap(),
    ])
    .expect("run json A");
    let json_b = run_hub_args([
        "mod-migration-audit",
        base_b.to_str().unwrap(),
        tgt_b.to_str().unwrap(),
        "--format=json",
        "--out",
        out_json_b.to_str().unwrap(),
    ])
    .expect("run json B");

    assert_eq!(json_a.as_bytes(), json_b.as_bytes());
    let file_json_a = fs::read(&out_json_a).expect("read out_json_a");
    let file_json_b = fs::read(&out_json_b).expect("read out_json_b");
    assert_eq!(file_json_a, file_json_b);
    assert!(!file_json_a.contains(&b'\r'));

    let text_a = run_hub_args([
        "mod-migration-audit",
        base_a.to_str().unwrap(),
        tgt_a.to_str().unwrap(),
        "--format=text",
        "--out",
        out_text_a.to_str().unwrap(),
    ])
    .expect("run text A");
    let text_b = run_hub_args([
        "mod-migration-audit",
        base_b.to_str().unwrap(),
        tgt_b.to_str().unwrap(),
        "--format=text",
        "--out",
        out_text_b.to_str().unwrap(),
    ])
    .expect("run text B");

    assert_eq!(text_a.as_bytes(), text_b.as_bytes());
    let file_text_a = fs::read(&out_text_a).expect("read out_text_a");
    let file_text_b = fs::read(&out_text_b).expect("read out_text_b");
    assert_eq!(file_text_a, file_text_b);
    assert!(!file_text_a.contains(&b'\r'));
}
