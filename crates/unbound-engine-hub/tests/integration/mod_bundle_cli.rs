use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModId, ModManifest,
    ModSemVer, build_mod_integrity_manifest,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{EXIT_MOD_INVALID, EXIT_MOD_TAMPERED, HubError, run_hub_args};

use crate::TempDir;

fn create_valid_mod_fixture(dir: &Path) {
    fs::create_dir_all(dir.join("patches")).expect("create patches dir");
    fs::create_dir_all(dir.join("assets/textures")).expect("create textures dir");
    fs::write(dir.join("patches/balance.ron"), b"(damage_scale: 1.25)\n").expect("write patch");
    fs::write(
        dir.join("assets/textures/hero.bin"),
        [0x89_u8, 0x50, 0x4E, 0x47, 0x01, 0x02, 0x03, 0x04],
    )
    .expect("write texture");

    let integrity = build_mod_integrity_manifest(dir).expect("build integrity");
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    capabilities.insert(ModCapability::ConfigPatch);

    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse("community.bundle_sample").expect("valid mod id"),
        name: String::from("Bundle Sample Mod"),
        version: ModSemVer::new(1, 2, 0),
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
fn mod_pack_verify_unpack_roundtrip_is_byte_deterministic_and_verified() {
    let temp = TempDir::new("mod_bundle_roundtrip");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);

    let bundle_a = temp.path().join("dist/mod_a.ubmb");
    let bundle_b = temp.path().join("dist/mod_b.ubmb");
    let unpack_dir = temp.path().join("unpacked/sample_mod");

    let mod_dir_str = mod_dir.to_string_lossy().into_owned();
    let bundle_a_str = bundle_a.to_string_lossy().into_owned();
    let bundle_b_str = bundle_b.to_string_lossy().into_owned();
    let unpack_dir_str = unpack_dir.to_string_lossy().into_owned();

    // Two consecutive packs must produce byte-for-byte identical bundles.
    let pack_json_a = run_hub_args([
        "mod-pack",
        mod_dir_str.as_str(),
        "--out",
        bundle_a_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("first mod-pack must succeed");
    let pack_json_a_repeat = run_hub_args([
        "mod-pack",
        mod_dir_str.as_str(),
        &format!("--out={bundle_a_str}"),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("repeat mod-pack must succeed");
    assert_eq!(
        pack_json_a, pack_json_a_repeat,
        "mod-pack --json must be byte-for-byte deterministic"
    );

    let pack_json_b = run_hub_args([
        "mod-pack",
        mod_dir_str.as_str(),
        "--out",
        bundle_b_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("second mod-pack must succeed");

    let bytes_a = fs::read(&bundle_a).expect("read bundle_a");
    let bytes_b = fs::read(&bundle_b).expect("read bundle_b");
    assert_eq!(
        bytes_a, bytes_b,
        "two consecutive mod-pack runs must produce byte-for-byte identical bundle files"
    );

    let parsed_pack_a = ParsedJson::parse(&pack_json_a).expect("parse pack_json_a");
    let pack_obj_a = parsed_pack_a.as_object().expect("pack_obj_a");
    let parsed_pack_b = ParsedJson::parse(&pack_json_b).expect("parse pack_json_b");
    let pack_obj_b = parsed_pack_b.as_object().expect("pack_obj_b");
    assert_eq!(pack_obj_a["command"].as_str().ok(), Some("mod-pack"));
    assert_eq!(pack_obj_a["status"].as_str().ok(), Some("ok"));
    assert_eq!(pack_obj_a["exit_code"].as_u64().ok(), Some(0));
    assert_eq!(
        pack_obj_a["mod_id"].as_str().ok(),
        Some("community.bundle_sample")
    );
    assert_eq!(pack_obj_a["version"].as_str().ok(), Some("1.2.0"));
    assert_eq!(pack_obj_a["file_count"].as_u64().ok(), Some(2));
    assert_eq!(
        pack_obj_a["total_bundle_bytes"].as_u64().ok(),
        Some(bytes_a.len() as u64)
    );
    assert_eq!(pack_obj_a["bundle_sha256"], pack_obj_b["bundle_sha256"]);
    assert_eq!(pack_obj_a["bundle_blake3"], pack_obj_b["bundle_blake3"]);
    assert_eq!(pack_obj_a["content_sha256"], pack_obj_b["content_sha256"]);
    assert_eq!(pack_obj_a["content_blake3"], pack_obj_b["content_blake3"]);

    // Read-only verification must succeed deterministically without creating unpack_dir.
    let verify_json_1 = run_hub_args([
        "mod-bundle-verify",
        bundle_a_str.as_str(),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("first mod-bundle-verify must succeed");
    let verify_json_2 = run_hub_args([
        "mod-bundle-verify",
        bundle_a_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("second mod-bundle-verify must succeed");
    assert_eq!(
        verify_json_1, verify_json_2,
        "mod-bundle-verify --json must be byte-for-byte deterministic"
    );
    assert!(
        !unpack_dir.exists(),
        "mod-bundle-verify must be strictly read-only"
    );

    let parsed_verify = ParsedJson::parse(&verify_json_1).expect("parse verify json");
    let verify_obj = parsed_verify.as_object().expect("verify object");
    assert_eq!(
        verify_obj["command"].as_str().ok(),
        Some("mod-bundle-verify")
    );
    assert_eq!(verify_obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(verify_obj["exit_code"].as_u64().ok(), Some(0));
    assert_eq!(verify_obj["verified_files"].as_u64().ok(), Some(2));
    assert_eq!(verify_obj["bundle_sha256"], pack_obj_a["bundle_sha256"]);
    assert_eq!(verify_obj["bundle_blake3"], pack_obj_a["bundle_blake3"]);

    // Safe atomic unpack + post-unpack directory integrity re-verification.
    let unpack_json = run_hub_args([
        "mod-unpack",
        bundle_a_str.as_str(),
        "--out",
        unpack_dir_str.as_str(),
        "--engine-version",
        "0.1.5",
        "--json",
    ])
    .expect("mod-unpack must succeed");
    let parsed_unpack = ParsedJson::parse(&unpack_json).expect("parse unpack json");
    let unpack_obj = parsed_unpack.as_object().expect("unpack object");
    assert_eq!(unpack_obj["command"].as_str().ok(), Some("mod-unpack"));
    assert_eq!(unpack_obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(unpack_obj["exit_code"].as_u64().ok(), Some(0));
    assert_eq!(unpack_obj["verified_files"].as_u64().ok(), Some(2));
    assert_eq!(
        unpack_obj["post_unpack_verified"].as_bool().ok(),
        Some(true)
    );
    assert_eq!(unpack_obj["bundle_sha256"], pack_obj_a["bundle_sha256"]);
    assert_eq!(unpack_obj["bundle_blake3"], pack_obj_a["bundle_blake3"]);

    // Verify unpacked files match original source byte-for-byte.
    assert_eq!(
        fs::read(unpack_dir.join("patches/balance.ron")).expect("read unpacked patch"),
        fs::read(mod_dir.join("patches/balance.ron")).expect("read original patch")
    );
    assert_eq!(
        fs::read(unpack_dir.join("assets/textures/hero.bin")).expect("read unpacked texture"),
        fs::read(mod_dir.join("assets/textures/hero.bin")).expect("read original texture")
    );
    assert_eq!(
        fs::read(unpack_dir.join(MOD_MANIFEST_FILE_NAME)).expect("read unpacked manifest"),
        fs::read(mod_dir.join(MOD_MANIFEST_FILE_NAME)).expect("read original manifest")
    );

    // Unpacked directory must also pass existing `mod-verify`.
    let mod_verify_out = run_hub_args([
        "mod-verify",
        unpack_dir_str.as_str(),
        "--engine-version=0.1.5",
        "--json",
    ])
    .expect("mod-verify on unpacked directory must succeed");
    let mod_verify_parsed = ParsedJson::parse(&mod_verify_out).expect("parse mod-verify json");
    assert_eq!(
        mod_verify_parsed.as_object().expect("obj")["status"]
            .as_str()
            .ok(),
        Some("ok")
    );
}

#[test]
fn mod_bundle_tampering_fails_fast_and_never_creates_unpack_target_dir() {
    let temp = TempDir::new("mod_bundle_tamper");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);

    let bundle_path = temp.path().join("mod.ubmb");
    let mod_dir_str = mod_dir.to_string_lossy().into_owned();
    let bundle_str = bundle_path.to_string_lossy().into_owned();

    run_hub_args([
        "mod-pack",
        mod_dir_str.as_str(),
        "--out",
        bundle_str.as_str(),
    ])
    .expect("pack valid bundle");

    // 1. Flip a byte inside the payload section.
    let mut tampered_bytes = fs::read(&bundle_path).expect("read bundle");
    let payload_flip_idx = tampered_bytes.len() - 40;
    tampered_bytes[payload_flip_idx] ^= 0xFF;
    let tampered_path = temp.path().join("tampered.ubmb");
    fs::write(&tampered_path, &tampered_bytes).expect("write tampered bundle");
    let tampered_str = tampered_path.to_string_lossy().into_owned();

    let verify_err_a = run_hub_args(["mod-bundle-verify", tampered_str.as_str(), "--json"])
        .expect_err("tampered bundle must fail verification");
    let verify_err_b = run_hub_args(["mod-bundle-verify", tampered_str.as_str(), "--json"])
        .expect_err("repeat tampered bundle verification must fail");
    assert_eq!(verify_err_a.exit_code(), EXIT_MOD_TAMPERED);
    assert_eq!(verify_err_a.to_string(), verify_err_b.to_string());

    let HubError::ModTampered {
        report: verify_report,
        ..
    } = verify_err_a
    else {
        panic!("expected HubError::ModTampered");
    };
    let verify_json = ParsedJson::parse(&verify_report).expect("parse tampered verify json");
    let verify_obj = verify_json.as_object().expect("verify obj");
    assert_eq!(verify_obj["status"].as_str().ok(), Some("failed"));
    assert_eq!(
        verify_obj["exit_code"].as_u64().ok(),
        Some(u64::from(EXIT_MOD_TAMPERED))
    );
    assert_eq!(
        verify_obj["error_code"].as_str().ok(),
        Some("MOD_BUNDLE_CHECKSUM_MISMATCH")
    );

    // Unpack must fail fast and MUST NOT create target_dir.
    let forbidden_target = temp.path().join("must_not_exist/unpacked");
    let forbidden_target_str = forbidden_target.to_string_lossy().into_owned();
    let unpack_err = run_hub_args([
        "mod-unpack",
        tampered_str.as_str(),
        "--out",
        forbidden_target_str.as_str(),
        "--json",
    ])
    .expect_err("tampered bundle must fail unpack");
    assert_eq!(unpack_err.exit_code(), EXIT_MOD_TAMPERED);
    assert!(
        !forbidden_target.exists(),
        "unpack target directory must never be created when verification fails"
    );

    // 2. Corrupt magic bytes.
    let mut bad_magic = fs::read(&bundle_path).expect("read bundle");
    bad_magic[0..4].copy_from_slice(b"NOPE");
    let bad_magic_path = temp.path().join("bad_magic.ubmb");
    fs::write(&bad_magic_path, &bad_magic).expect("write bad_magic");
    let bad_magic_str = bad_magic_path.to_string_lossy().into_owned();

    let magic_err = run_hub_args(["mod-bundle-verify", bad_magic_str.as_str(), "--json"])
        .expect_err("bad magic must fail");
    assert_eq!(magic_err.exit_code(), EXIT_MOD_TAMPERED);
    let HubError::ModTampered {
        report: magic_report,
        ..
    } = magic_err
    else {
        panic!("expected HubError::ModTampered for bad magic");
    };
    assert!(magic_report.contains("MOD_BUNDLE_INVALID_MAGIC"));

    // 3. Truncated bundle.
    let trunc_path = temp.path().join("truncated.ubmb");
    fs::write(&trunc_path, &bad_magic[..12]).expect("write truncated");
    let trunc_str = trunc_path.to_string_lossy().into_owned();
    let trunc_err = run_hub_args(["mod-bundle-verify", trunc_str.as_str(), "--json"])
        .expect_err("truncated bundle must fail");
    assert_eq!(trunc_err.exit_code(), EXIT_MOD_TAMPERED);
}

#[test]
fn mod_bundle_rejects_bad_manifest_reserved_path_and_non_empty_target() {
    let temp = TempDir::new("mod_bundle_invalid");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);
    let mod_dir_str = mod_dir.to_string_lossy().into_owned();
    let bundle_path = temp.path().join("mod.ubmb");
    let bundle_str = bundle_path.to_string_lossy().into_owned();

    // 1. Incompatible engine version -> EXIT_MOD_INVALID during mod-pack.
    let compat_err = run_hub_args([
        "mod-pack",
        mod_dir_str.as_str(),
        "--out",
        bundle_str.as_str(),
        "--engine-version",
        "9.0.0",
        "--json",
    ])
    .expect_err("engine version mismatch must fail mod-pack");
    assert_eq!(compat_err.exit_code(), EXIT_MOD_INVALID);
    assert!(
        !bundle_path.exists(),
        "bundle file must not be written when manifest validation fails"
    );
    let HubError::ModInvalid {
        report: compat_report,
        ..
    } = compat_err
    else {
        panic!("expected HubError::ModInvalid");
    };
    let compat_json = ParsedJson::parse(&compat_report).expect("parse compat error json");
    assert_eq!(
        compat_json.as_object().expect("obj")["error_code"]
            .as_str()
            .ok(),
        Some("MOD_MANIFEST_INVALID")
    );

    // Pack validly for subsequent tests.
    run_hub_args([
        "mod-pack",
        mod_dir_str.as_str(),
        "--out",
        bundle_str.as_str(),
    ])
    .expect("pack valid bundle");

    // 2. Incompatible engine version during mod-unpack -> EXIT_MOD_INVALID and no target dir.
    let uncreated_target = temp.path().join("compat_fail_target");
    let uncreated_target_str = uncreated_target.to_string_lossy().into_owned();
    let unpack_compat_err = run_hub_args([
        "mod-unpack",
        bundle_str.as_str(),
        "--out",
        uncreated_target_str.as_str(),
        "--engine-version=9.0.0",
        "--json",
    ])
    .expect_err("engine version mismatch must fail mod-unpack");
    assert_eq!(unpack_compat_err.exit_code(), EXIT_MOD_INVALID);
    assert!(!uncreated_target.exists());

    // 3. Non-empty target directory rejected without --overwrite, allowed with --overwrite.
    let non_empty_target = temp.path().join("existing_dir");
    fs::create_dir_all(&non_empty_target).expect("create existing_dir");
    fs::write(non_empty_target.join("keep.txt"), b"keep").expect("write keep.txt");
    let non_empty_str = non_empty_target.to_string_lossy().into_owned();

    let non_empty_err = run_hub_args([
        "mod-unpack",
        bundle_str.as_str(),
        "--out",
        non_empty_str.as_str(),
        "--json",
    ])
    .expect_err("non-empty target without --overwrite must fail");
    assert_eq!(non_empty_err.exit_code(), EXIT_MOD_INVALID);
    assert!(
        non_empty_err
            .to_string()
            .contains("MOD_BUNDLE_TARGET_NOT_EMPTY")
    );
    assert_eq!(
        fs::read(non_empty_target.join("keep.txt")).expect("keep.txt intact"),
        b"keep"
    );

    // 4. Reserved namespace file in mod_dir -> EXIT_MOD_INVALID during mod-pack.
    let reserved_mod = temp.path().join("reserved_mod");
    create_valid_mod_fixture(&reserved_mod);
    fs::create_dir_all(reserved_mod.join("engine/internal")).expect("mkdir engine/internal");
    fs::write(
        reserved_mod.join("engine/internal/override.ron"),
        b"(bad: true)",
    )
    .expect("write reserved");
    let reserved_mod_str = reserved_mod.to_string_lossy().into_owned();
    let reserved_out = temp.path().join("reserved.ubmb");
    let reserved_out_str = reserved_out.to_string_lossy().into_owned();

    let reserved_err = run_hub_args([
        "mod-pack",
        reserved_mod_str.as_str(),
        "--out",
        reserved_out_str.as_str(),
        "--json",
    ])
    .expect_err("reserved namespace path must fail mod-pack");
    assert_eq!(reserved_err.exit_code(), EXIT_MOD_INVALID);
    assert!(
        reserved_err
            .to_string()
            .contains("MOD_BUNDLE_RESERVED_NAMESPACE")
    );
}

#[test]
fn mod_bundle_binary_cli_reports_exit_codes_and_structured_json() {
    let temp = TempDir::new("mod_bundle_bin");
    let mod_dir = temp.path().join("sample_mod");
    create_valid_mod_fixture(&mod_dir);
    let bundle_path = temp.path().join("cli.ubmb");
    let unpack_dir = temp.path().join("cli_out");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    let pack_out = Command::new(bin)
        .args([
            "mod-pack",
            &mod_dir.to_string_lossy(),
            "--out",
            &bundle_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn mod-pack");
    assert_eq!(pack_out.status.code(), Some(0));
    let pack_stdout = String::from_utf8(pack_out.stdout).expect("utf-8 stdout");
    let pack_parsed = ParsedJson::parse(pack_stdout.trim()).expect("parse pack json");
    assert_eq!(
        pack_parsed.as_object().expect("obj")["status"]
            .as_str()
            .ok(),
        Some("ok")
    );

    let verify_out = Command::new(bin)
        .args([
            "mod-bundle-verify",
            &bundle_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn mod-bundle-verify");
    assert_eq!(verify_out.status.code(), Some(0));

    let unpack_out = Command::new(bin)
        .args([
            "mod-unpack",
            &bundle_path.to_string_lossy(),
            "--out",
            &unpack_dir.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn mod-unpack");
    assert_eq!(unpack_out.status.code(), Some(0));

    // Tamper and verify non-zero EXIT_MOD_TAMPERED from binary.
    let mut bytes = fs::read(&bundle_path).expect("read bundle");
    let idx = bytes.len() - 40;
    bytes[idx] ^= 0x01;
    fs::write(&bundle_path, &bytes).expect("write tampered");

    let tampered_out = Command::new(bin)
        .args([
            "mod-bundle-verify",
            &bundle_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn tampered mod-bundle-verify");
    assert_eq!(
        tampered_out.status.code(),
        Some(i32::from(EXIT_MOD_TAMPERED))
    );
    let tampered_stdout = String::from_utf8(tampered_out.stdout).expect("utf-8 stdout");
    let tampered_parsed = ParsedJson::parse(tampered_stdout.trim()).expect("parse tampered json");
    assert_eq!(
        tampered_parsed.as_object().expect("obj")["exit_code"]
            .as_u64()
            .ok(),
        Some(u64::from(EXIT_MOD_TAMPERED))
    );
}
