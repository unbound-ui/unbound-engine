use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModId, ModManifest,
    ModSemVer, build_mod_integrity_manifest,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{EXIT_MOD_INVALID, EXIT_MOD_TAMPERED, HubError, run_hub_args};

use crate::TempDir;

fn create_valid_mod_fixture(dir: &Path) {
    fs::create_dir_all(dir.join("patches")).expect("create patches dir");
    fs::write(dir.join("patches/balance.ron"), b"(damage_scale: 1.25)").expect("write patch");

    let integrity = build_mod_integrity_manifest(dir).expect("build integrity");
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    capabilities.insert(ModCapability::ConfigPatch);

    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse("community.cli_sample").expect("valid mod id"),
        name: String::from("CLI Sample Mod"),
        version: ModSemVer::new(1, 0, 0),
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity,
    };
    let ron_text = manifest.to_ron_pretty().expect("serialize mod.ron");
    fs::write(dir.join(MOD_MANIFEST_FILE_NAME), ron_text).expect("write mod.ron");
}

#[test]
fn mod_validate_and_verify_cli_succeed_with_json_output() {
    let temp = TempDir::new("mod_cli_ok");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);
    let mod_dir_str = mod_dir.to_string_lossy().into_owned();

    let validate_out = run_hub_args([
        "mod-validate",
        mod_dir_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("mod-validate json should pass");
    let parsed_val = ParsedJson::parse(&validate_out).expect("parse validate json");
    let val_obj = parsed_val.as_object().expect("validate object");
    assert_eq!(val_obj["command"].as_str().ok(), Some("mod-validate"));
    assert_eq!(val_obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(val_obj["exit_code"].as_u64().ok(), Some(0));
    assert_eq!(
        val_obj["mod_id"].as_str().ok(),
        Some("community.cli_sample")
    );

    let verify_out = run_hub_args([
        "mod-verify",
        mod_dir_str.as_str(),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("mod-verify json should pass");
    let parsed_ver = ParsedJson::parse(&verify_out).expect("parse verify json");
    let ver_obj = parsed_ver.as_object().expect("verify object");
    assert_eq!(ver_obj["command"].as_str().ok(), Some("mod-verify"));
    assert_eq!(ver_obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(ver_obj["exit_code"].as_u64().ok(), Some(0));
    assert_eq!(ver_obj["verified_files"].as_u64().ok(), Some(1));
}

#[test]
fn mod_validate_returns_exit_mod_invalid_on_engine_mismatch() {
    let temp = TempDir::new("mod_cli_invalid");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);
    let mod_dir_str = mod_dir.to_string_lossy().into_owned();

    let err = run_hub_args([
        "mod-validate",
        mod_dir_str.as_str(),
        "--engine-version",
        "0.9.0",
        "--json",
    ])
    .expect_err("engine version mismatch must fail");

    assert_eq!(err.exit_code(), EXIT_MOD_INVALID);
    match err {
        HubError::ModInvalid { report, .. } => {
            let parsed = ParsedJson::parse(&report).expect("parse invalid json");
            let obj = parsed.as_object().expect("invalid object");
            assert_eq!(obj["status"].as_str().ok(), Some("failed"));
            assert_eq!(
                obj["exit_code"].as_u64().ok(),
                Some(u64::from(EXIT_MOD_INVALID))
            );
        }
        other => panic!("expected HubError::ModInvalid, got {other:?}"),
    }
}

#[test]
fn mod_verify_returns_exit_mod_tampered_on_file_modification_and_undeclared_file() {
    let temp = TempDir::new("mod_cli_tampered");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);
    let mod_dir_str = mod_dir.to_string_lossy().into_owned();

    fs::write(mod_dir.join("patches/balance.ron"), b"(damage_scale: 9.99)").expect("tamper");
    let err = run_hub_args(["mod-verify", mod_dir_str.as_str(), "--json"])
        .expect_err("tampered file must fail");

    assert_eq!(err.exit_code(), EXIT_MOD_TAMPERED);
    match err {
        HubError::ModTampered { report, .. } => {
            let parsed = ParsedJson::parse(&report).expect("parse tampered json");
            let obj = parsed.as_object().expect("tampered object");
            assert_eq!(obj["status"].as_str().ok(), Some("failed"));
            assert_eq!(
                obj["exit_code"].as_u64().ok(),
                Some(u64::from(EXIT_MOD_TAMPERED))
            );
        }
        other => panic!("expected HubError::ModTampered, got {other:?}"),
    }
}

#[test]
fn mod_cli_json_is_deterministic_and_detects_undeclared_and_missing_files() {
    let temp = TempDir::new("mod_cli_det_and_tamper");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);
    let mod_dir_str = mod_dir.to_string_lossy().into_owned();

    let val_a = run_hub_args([
        "mod-validate",
        mod_dir_str.as_str(),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("first mod-validate");
    let val_b = run_hub_args([
        "mod-validate",
        mod_dir_str.as_str(),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("second mod-validate");
    assert_eq!(val_a, val_b);

    let ver_a = run_hub_args(["mod-verify", mod_dir_str.as_str(), "--json"])
        .expect("first mod-verify");
    let ver_b = run_hub_args(["mod-verify", mod_dir_str.as_str(), "--json"])
        .expect("second mod-verify");
    assert_eq!(ver_a, ver_b);

    fs::write(mod_dir.join("patches/undeclared.ron"), b"(sneaky: true)")
        .expect("write undeclared");
    let undeclared_err = run_hub_args(["mod-verify", mod_dir_str.as_str(), "--json"])
        .expect_err("undeclared file must fail");
    assert_eq!(undeclared_err.exit_code(), EXIT_MOD_TAMPERED);
    match undeclared_err {
        HubError::ModTampered { report, .. } => {
            assert!(report.contains("UNDECLARED_FILE"));
        }
        other => panic!("expected HubError::ModTampered, got {other:?}"),
    }

    fs::remove_file(mod_dir.join("patches/undeclared.ron")).expect("clean undeclared");
    fs::remove_file(mod_dir.join("patches/balance.ron")).expect("remove declared");
    let missing_err = run_hub_args(["mod-verify", mod_dir_str.as_str(), "--json"])
        .expect_err("missing declared file must fail");
    assert_eq!(missing_err.exit_code(), EXIT_MOD_TAMPERED);
    match missing_err {
        HubError::ModTampered { report, .. } => {
            assert!(report.contains("MISSING_DECLARED_FILE"));
        }
        other => panic!("expected HubError::ModTampered, got {other:?}"),
    }
}
