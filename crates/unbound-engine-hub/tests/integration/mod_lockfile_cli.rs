use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{
    MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModId, ModLockfileModInput, ModManifest,
    ModManifestLockfile, ModSemVer, build_mod_integrity_manifest, build_mod_lockfile,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_IO, EXIT_MOD_LOCKFILE_FAILED, EXIT_MOD_LOCKFILE_PROFILE_DRIFT,
    EXIT_MOD_LOCKFILE_VIOLATION, EXIT_OK, HubError, MOD_PROFILE_ACTIVE_POINTER_DIGEST_DOMAIN,
    MOD_PROFILE_ACTIVE_POINTER_SCHEMA_VERSION, MOD_PROFILE_STORE_SCHEMA_VERSION,
    ModProfileDocumentSnapshot, ModProfileEntrySnapshot, parse_mod_profile_document_str,
    run_hub_args,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write fixture file");
}

fn create_mod_dir(dir: &Path, mod_id: &str, version: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    fs::create_dir_all(dir).expect("mkdir mod");
    for (rel, content) in files {
        write_file(&dir.join(rel), content);
    }
    let integrity = build_mod_integrity_manifest(dir).expect("build integrity manifest");
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(mod_id).expect("valid mod id"),
        name: format!("Mod {mod_id}"),
        version: ModSemVer::parse(version).expect("valid semver"),
        engine_compat: String::from(">=0.1.0"),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities: BTreeSet::new(),
        entry_scripts: Vec::new(),
        integrity,
    };
    let ron = manifest.to_ron_pretty().expect("serialize mod.ron");
    let raw_bytes = ron.into_bytes();
    write_file(&dir.join(MOD_MANIFEST_FILE_NAME), &raw_bytes);
    raw_bytes
}

fn build_profile(
    profile_id: &str,
    entries: Vec<ModProfileEntrySnapshot>,
    lockfile_hex: Option<String>,
    generation: u64,
) -> ModProfileDocumentSnapshot {
    let mut doc = ModProfileDocumentSnapshot {
        schema_version: MOD_PROFILE_STORE_SCHEMA_VERSION,
        profile_id: profile_id.to_owned(),
        name: format!("Profile {profile_id}"),
        entries,
        lockfile_blake3_hex: lockfile_hex,
        generation,
        tags: BTreeSet::from([String::from("ci"), String::from("release")]),
        metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
        content_blake3_hex: String::new(),
    };
    doc.content_blake3_hex = doc.compute_content_blake3_hex();
    doc.validate().expect("valid profile");
    doc
}

fn build_active_pointer_ron(doc: &ModProfileDocumentSnapshot) -> String {
    let payload = format!(
        "(\n    schema_version: {},\n    active_profile_id: \"{}\",\n    active_generation: {},\n    profile_content_blake3_hex: \"{}\",\n)",
        MOD_PROFILE_ACTIVE_POINTER_SCHEMA_VERSION,
        doc.profile_id,
        doc.generation,
        doc.content_blake3_hex
    );
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_PROFILE_ACTIVE_POINTER_DIGEST_DOMAIN);
    hasher.write_bytes(&(payload.len() as u64).to_le_bytes());
    hasher.write_bytes(payload.as_bytes());
    let ptr_hex = hash_to_hex(&hasher.finalize());
    format!(
        "(\n    schema_version: {},\n    active_profile_id: \"{}\",\n    active_generation: {},\n    profile_content_blake3_hex: \"{}\",\n    pointer_blake3_hex: \"{ptr_hex}\",\n)\n",
        MOD_PROFILE_ACTIVE_POINTER_SCHEMA_VERSION,
        doc.profile_id,
        doc.generation,
        doc.content_blake3_hex
    )
}

#[test]
fn verify_full_green_passes_with_zero_exit_and_exports_ron_and_json() {
    let dir = TempDir::new("mod_lockfile_verify_ok");
    let mod_a = dir.path().join("mods/alpha");
    let mod_b = dir.path().join("mods/beta");

    let manifest_a = create_mod_dir(
        &mod_a,
        "alpha.core",
        "1.0.0",
        &[("data/config.ron", b"(hp: 100)\n")],
    );
    let manifest_b = create_mod_dir(
        &mod_b,
        "beta.expansion",
        "2.1.0",
        &[("textures/icon.bin", b"\x89PNG\x01\x02\x03")],
    );

    let lockfile = build_mod_lockfile([
        ModLockfileModInput::new(
            ModId::parse("alpha.core").expect("id"),
            ModSemVer::new(1, 0, 0),
            0,
        )
        .with_manifest_bytes(&manifest_a)
        .with_asset_bytes("data/config.ron", b"(hp: 100)\n"),
        ModLockfileModInput::new(
            ModId::parse("beta.expansion").expect("id"),
            ModSemVer::new(2, 1, 0),
            1,
        )
        .with_manifest_bytes(&manifest_b)
        .with_asset_bytes("textures/icon.bin", b"\x89PNG\x01\x02\x03"),
    ])
    .expect("build lockfile");

    let lockfile_path = dir.path().join("mods.lock.ron");
    let lockfile_ron = lockfile.to_canonical_ron().expect("serialize lockfile");
    write_file(&lockfile_path, lockfile_ron.as_bytes());
    let roundtrip_lockfile =
        ModManifestLockfile::from_ron_str(&lockfile_ron).expect("lockfile roundtrip");
    assert_eq!(roundtrip_lockfile, lockfile);

    let out_json = dir.path().join("out/verify.json");
    let out_ron = dir.path().join("out/verify.ron");

    let lock_s = lockfile_path.to_string_lossy().into_owned();
    let mods_dir_s = dir.path().join("mods").to_string_lossy().into_owned();
    let out_json_s = out_json.to_string_lossy().into_owned();
    let out_ron_s = out_ron.to_string_lossy().into_owned();

    // JSON export via library CLI entrypoint
    let json_stdout = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &lock_s,
        "--mods-dir",
        &mods_dir_s,
        "--format",
        "json",
        "--out",
        &out_json_s,
    ])
    .expect("verify should pass");

    let exported_json = fs::read_to_string(&out_json).expect("read exported json");
    assert!(!exported_json.contains('\r'), "exported JSON must use LF");
    assert!(
        exported_json.ends_with('\n'),
        "exported JSON must end with LF"
    );
    assert_eq!(exported_json.trim_end(), json_stdout.trim_end());

    let parsed = parse_json(&exported_json);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(obj.get("status").and_then(|v| v.as_str().ok()), Some("ok"));
    assert_eq!(
        obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_OK))
    );
    assert_eq!(
        obj.get("checked_mod_count").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        obj.get("checked_asset_count").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        obj.get("total_violation_count")
            .and_then(|v| v.as_u64().ok()),
        Some(0)
    );

    // RON export + binary process exit code 0 check
    let bin_output = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-lockfile",
            "verify",
            "--lockfile",
            &lock_s,
            "--mods-dir",
            &mods_dir_s,
            "--format",
            "ron",
            "--out",
            &out_ron_s,
        ])
        .output()
        .expect("run hub binary");
    assert!(
        bin_output.status.success(),
        "expected exit 0, stderr={}",
        String::from_utf8_lossy(&bin_output.stderr)
    );
    let exported_ron = fs::read_to_string(&out_ron).expect("read exported ron");
    assert!(!exported_ron.contains('\r'), "exported RON must use LF");
    assert!(
        exported_ron.ends_with('\n'),
        "exported RON must end with LF"
    );
    assert!(exported_ron.contains("ModLockfileVerifyCliReport("));
    assert!(exported_ron.contains("status: \"ok\""));
}

#[test]
fn verify_intercepts_tampered_missing_extra_and_corrupted_lockfile_with_dedicated_exit_code() {
    let dir = TempDir::new("mod_lockfile_verify_fail");
    let mod_a = dir.path().join("mods/alpha");

    let manifest_a = create_mod_dir(
        &mod_a,
        "alpha.core",
        "1.0.0",
        &[("data/config.ron", b"(hp: 100)\n")],
    );

    let lockfile = build_mod_lockfile([ModLockfileModInput::new(
        ModId::parse("alpha.core").expect("id"),
        ModSemVer::new(1, 0, 0),
        0,
    )
    .with_manifest_bytes(&manifest_a)
    .with_asset_bytes("data/config.ron", b"(hp: 100)\n")])
    .expect("build lockfile");

    let lockfile_path = dir.path().join("mods.lock.ron");
    let lockfile_ron = lockfile.to_canonical_ron().expect("serialize lockfile");
    write_file(&lockfile_path, lockfile_ron.as_bytes());

    let lock_s = lockfile_path.to_string_lossy().into_owned();
    let mod_a_s = mod_a.to_string_lossy().into_owned();

    // 1. Tamper asset + add unregistered extra file
    write_file(&mod_a.join("data/config.ron"), b"(hp: 999)\n");
    write_file(&mod_a.join("data/unregistered.txt"), b"sneaky");

    let err = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &lock_s,
        "--mod",
        &mod_a_s,
        "--format",
        "json",
    ])
    .expect_err("tampered & extra asset must fail");
    assert_eq!(err.exit_code(), EXIT_MOD_LOCKFILE_VIOLATION);
    let HubError::ModLockfileViolation { report, .. } = err else {
        panic!("expected ModLockfileViolation");
    };
    let parsed = parse_json(&report);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("exit_code").and_then(|v| v.as_u64().ok()),
        Some(u64::from(EXIT_MOD_LOCKFILE_VIOLATION))
    );
    assert!(
        obj.get("violation_count")
            .and_then(|v| v.as_u64().ok())
            .unwrap_or(0)
            >= 2
    );
    assert!(
        obj.get("manifest_integrity_violation_count")
            .and_then(|v| v.as_u64().ok())
            .unwrap_or(0)
            >= 2
    );

    // 2. Tampered lockfile self-digest
    let bad_lockfile_path = dir.path().join("tampered.lock.ron");
    let tampered_ron = lockfile_ron.replacen(&lockfile.lockfile_digest_hex(), &"0".repeat(64), 1);
    write_file(&bad_lockfile_path, tampered_ron.as_bytes());
    let bad_lock_s = bad_lockfile_path.to_string_lossy().into_owned();
    let tamper_err = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &bad_lock_s,
        "--mod",
        &mod_a_s,
        "--json",
    ])
    .expect_err("tampered lockfile digest must fail");
    assert_eq!(tamper_err.exit_code(), EXIT_MOD_LOCKFILE_VIOLATION);

    // 3. Missing lockfile -> EXIT_IO
    let missing_s = dir
        .path()
        .join("missing.lock.ron")
        .to_string_lossy()
        .into_owned();
    let io_err = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &missing_s,
        "--mod",
        &mod_a_s,
        "--json",
    ])
    .expect_err("missing lockfile must fail");
    assert_eq!(io_err.exit_code(), EXIT_IO);

    // 4. Malformed RON -> EXIT_MOD_LOCKFILE_FAILED
    let broken_path = dir.path().join("broken.lock.ron");
    write_file(&broken_path, b"not valid ron ((((");
    let broken_s = broken_path.to_string_lossy().into_owned();
    let parse_err = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &broken_s,
        "--mod",
        &mod_a_s,
        "--json",
    ])
    .expect_err("broken lockfile RON must fail");
    assert_eq!(parse_err.exit_code(), EXIT_MOD_LOCKFILE_FAILED);
}

#[test]
fn diff_detects_profile_drift_and_supports_profile_store_and_roundtrip() {
    let dir = TempDir::new("mod_lockfile_diff");
    let lockfile = build_mod_lockfile([
        ModLockfileModInput::new(
            ModId::parse("alpha.core").expect("id"),
            ModSemVer::new(1, 0, 0),
            0,
        ),
        ModLockfileModInput::new(
            ModId::parse("beta.pack").expect("id"),
            ModSemVer::new(2, 0, 0),
            1,
        ),
        ModLockfileModInput::new(
            ModId::parse("gamma.ui").expect("id"),
            ModSemVer::new(0, 5, 0),
            2,
        ),
    ])
    .expect("build lockfile");

    let lockfile_path = dir.path().join("mods.lock.ron");
    write_file(
        &lockfile_path,
        lockfile
            .to_canonical_ron()
            .expect("lockfile ron")
            .as_bytes(),
    );

    // Clean profile in ModProfileStore layout
    let store_dir = dir.path().join("mod_profiles");
    let clean_profile = build_profile(
        "main-campaign",
        vec![
            ModProfileEntrySnapshot {
                mod_id: String::from("alpha.core"),
                enabled: true,
                pinned: true,
                declared_version: String::from("1.0.0"),
            },
            ModProfileEntrySnapshot {
                mod_id: String::from("beta.pack"),
                enabled: true,
                pinned: false,
                declared_version: String::from("2.0.0"),
            },
            ModProfileEntrySnapshot {
                mod_id: String::from("gamma.ui"),
                enabled: true,
                pinned: false,
                declared_version: String::from("0.5.0"),
            },
        ],
        Some(lockfile.lockfile_digest_hex()),
        1,
    );
    let clean_ron = clean_profile.to_canonical_ron();
    let parsed_clean =
        parse_mod_profile_document_str(&clean_ron, "clean.profile.ron").expect("roundtrip");
    assert_eq!(parsed_clean, clean_profile);

    write_file(
        &store_dir.join("profiles/main-campaign.profile.ron"),
        clean_ron.as_bytes(),
    );
    write_file(
        &store_dir.join("active_profile.ron"),
        build_active_pointer_ron(&clean_profile).as_bytes(),
    );

    let lock_s = lockfile_path.to_string_lossy().into_owned();
    let store_s = store_dir.to_string_lossy().into_owned();

    // Zero drift via --profile-store (reads active_profile.ron)
    let ok_json = run_hub_args([
        "mod-lockfile",
        "diff",
        "--lockfile",
        &lock_s,
        "--profile-store",
        &store_s,
        "--format",
        "json",
    ])
    .expect("clean profile diff should pass");
    let ok_parsed = parse_json(&ok_json);
    let ok_obj = ok_parsed.as_object().expect("json object");
    assert_eq!(
        ok_obj.get("status").and_then(|v| v.as_str().ok()),
        Some("ok")
    );
    assert_eq!(
        ok_obj.get("has_drift").and_then(|v| v.as_bool().ok()),
        Some(false)
    );

    // Drifted profile: remove gamma, reorder alpha/beta, bump beta version, add delta, wrong lockfile digest
    let drifted_profile = build_profile(
        "drifted-campaign",
        vec![
            ModProfileEntrySnapshot {
                mod_id: String::from("beta.pack"),
                enabled: true,
                pinned: false,
                declared_version: String::from("2.1.0"),
            },
            ModProfileEntrySnapshot {
                mod_id: String::from("alpha.core"),
                enabled: true,
                pinned: true,
                declared_version: String::from("1.0.0"),
            },
            ModProfileEntrySnapshot {
                mod_id: String::from("delta.new"),
                enabled: true,
                pinned: false,
                declared_version: String::from("0.1.0"),
            },
        ],
        Some("f".repeat(64)),
        2,
    );
    let drifted_path = dir.path().join("drifted.profile.json");
    write_file(
        &drifted_path,
        drifted_profile.to_canonical_json().as_bytes(),
    );
    let drifted_s = drifted_path.to_string_lossy().into_owned();
    let out_ron = dir.path().join("out/diff.ron");
    let out_ron_s = out_ron.to_string_lossy().into_owned();

    let bin_out = Command::new(env!("CARGO_BIN_EXE_unbound-engine-hub"))
        .args([
            "mod-lockfile",
            "diff",
            "--lockfile",
            &lock_s,
            "--profile",
            &drifted_s,
            "--format",
            "ron",
            "--out",
            &out_ron_s,
        ])
        .output()
        .expect("run hub binary for drifted diff");
    assert_eq!(
        bin_out.status.code(),
        Some(i32::from(EXIT_MOD_LOCKFILE_PROFILE_DRIFT))
    );
    let exported_ron = fs::read_to_string(&out_ron).expect("read exported diff ron");
    assert!(!exported_ron.contains('\r'));
    assert!(exported_ron.ends_with('\n'));
    assert!(exported_ron.contains("ModLockfileDiffCliReport("));
    assert!(exported_ron.contains("lockfile_digest_drifted: true"));
    assert!(exported_ron.contains("added_mods: 1"));
    assert!(exported_ron.contains("removed_mods: 1"));
    assert!(exported_ron.contains("modified_mods: 1"));
    assert!(exported_ron.contains("reordered_mods: 2"));

    // Tampered profile content_blake3_hex -> EXIT_MOD_LOCKFILE_VIOLATION
    let tampered_profile_path = dir.path().join("tampered.profile.ron");
    let tampered_profile_ron =
        clean_ron.replacen(&clean_profile.content_blake3_hex, &"a".repeat(64), 1);
    write_file(&tampered_profile_path, tampered_profile_ron.as_bytes());
    let tampered_profile_s = tampered_profile_path.to_string_lossy().into_owned();
    let tamper_err = run_hub_args([
        "mod-lockfile",
        "diff",
        "--lockfile",
        &lock_s,
        "--profile",
        &tampered_profile_s,
        "--json",
    ])
    .expect_err("tampered profile must fail");
    assert_eq!(tamper_err.exit_code(), EXIT_MOD_LOCKFILE_VIOLATION);
}

#[test]
fn verify_and_diff_are_byte_identical_across_input_order_and_crlf_vs_lf() {
    let dir = TempDir::new("mod_lockfile_determinism");
    let mod_a = dir.path().join("mods/alpha");
    let mod_b = dir.path().join("mods/beta");

    let manifest_a = create_mod_dir(&mod_a, "alpha.core", "1.0.0", &[("a.txt", b"aaa")]);
    let manifest_b = create_mod_dir(&mod_b, "beta.pack", "1.1.0", &[("b.txt", b"bbb")]);

    let lockfile = build_mod_lockfile([
        ModLockfileModInput::new(
            ModId::parse("alpha.core").expect("id"),
            ModSemVer::new(1, 0, 0),
            0,
        )
        .with_manifest_bytes(&manifest_a)
        .with_asset_bytes("a.txt", b"aaa"),
        ModLockfileModInput::new(
            ModId::parse("beta.pack").expect("id"),
            ModSemVer::new(1, 1, 0),
            1,
        )
        .with_manifest_bytes(&manifest_b)
        .with_asset_bytes("b.txt", b"bbb"),
    ])
    .expect("build lockfile");

    let lf_lock_ron = lockfile.to_canonical_ron().expect("lf lockfile ron");
    let crlf_lock_ron = lf_lock_ron.replace('\n', "\r\n");

    let lf_lock_path = dir.path().join("lf.lock.ron");
    let crlf_lock_path = dir.path().join("crlf.lock.ron");
    write_file(&lf_lock_path, lf_lock_ron.as_bytes());
    write_file(&crlf_lock_path, crlf_lock_ron.as_bytes());

    let lf_lock_s = lf_lock_path.to_string_lossy().into_owned();
    let crlf_lock_s = crlf_lock_path.to_string_lossy().into_owned();
    let mod_a_s = mod_a.to_string_lossy().into_owned();
    let mod_b_s = mod_b.to_string_lossy().into_owned();

    // Verify: (A, B) with LF lockfile == (B, A) with CRLF lockfile (JSON & RON)
    let verify_ab_json = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &lf_lock_s,
        "--mod",
        &mod_a_s,
        "--mod",
        &mod_b_s,
        "--format",
        "json",
    ])
    .expect("verify AB json");
    let verify_ba_crlf_json = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &crlf_lock_s,
        "--mod",
        &mod_b_s,
        "--mod",
        &mod_a_s,
        "--format",
        "json",
    ])
    .expect("verify BA crlf json");
    assert_eq!(verify_ab_json.as_bytes(), verify_ba_crlf_json.as_bytes());

    let verify_ab_ron = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &lf_lock_s,
        "--mod",
        &mod_a_s,
        "--mod",
        &mod_b_s,
        "--format",
        "ron",
    ])
    .expect("verify AB ron");
    let verify_ba_crlf_ron = run_hub_args([
        "mod-lockfile",
        "verify",
        "--lockfile",
        &crlf_lock_s,
        "--mod",
        &mod_b_s,
        "--mod",
        &mod_a_s,
        "--format",
        "ron",
    ])
    .expect("verify BA crlf ron");
    assert_eq!(verify_ab_ron.as_bytes(), verify_ba_crlf_ron.as_bytes());

    // Diff: LF RON profile vs CRLF JSON profile -> byte-identical diff output
    let profile = build_profile(
        "det-profile",
        vec![
            ModProfileEntrySnapshot {
                mod_id: String::from("beta.pack"),
                enabled: true,
                pinned: false,
                declared_version: String::from("1.1.0"),
            },
            ModProfileEntrySnapshot {
                mod_id: String::from("alpha.core"),
                enabled: true,
                pinned: false,
                declared_version: String::from("1.0.0"),
            },
        ],
        Some(lockfile.lockfile_digest_hex()),
        1,
    );
    let lf_prof_ron_path = dir.path().join("lf.profile.ron");
    let crlf_prof_json_path = dir.path().join("crlf.profile.json");
    write_file(&lf_prof_ron_path, profile.to_canonical_ron().as_bytes());
    write_file(
        &crlf_prof_json_path,
        profile.to_canonical_json().replace('\n', "\r\n").as_bytes(),
    );

    let lf_prof_s = lf_prof_ron_path.to_string_lossy().into_owned();
    let crlf_prof_s = crlf_prof_json_path.to_string_lossy().into_owned();

    let err_lf = run_hub_args([
        "mod-lockfile",
        "diff",
        "--lockfile",
        &lf_lock_s,
        "--profile",
        &lf_prof_s,
        "--format",
        "json",
    ])
    .expect_err("reordered profile should drift");
    let err_crlf = run_hub_args([
        "mod-lockfile",
        "diff",
        "--lockfile",
        &crlf_lock_s,
        "--profile",
        &crlf_prof_s,
        "--format",
        "json",
    ])
    .expect_err("reordered crlf profile should drift");
    assert_eq!(err_lf.exit_code(), EXIT_MOD_LOCKFILE_PROFILE_DRIFT);
    assert_eq!(err_crlf.exit_code(), EXIT_MOD_LOCKFILE_PROFILE_DRIFT);
    assert_eq!(
        err_lf.to_string().as_bytes(),
        err_crlf.to_string().as_bytes()
    );
}
