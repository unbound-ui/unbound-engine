use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use unbound_engine_assets::{
    COOK_PACK_VERSION, CookOptions, SceneAsset, cook_directory, meta_path_for,
};
use unbound_engine_hub::{
    BUNDLE_DIFF_JSON_SCHEMA_VERSION, BUNDLE_VERIFY_JSON_SCHEMA_VERSION, EXIT_BUNDLE_CHANGED,
    EXIT_BUNDLE_FAILED, EXIT_INVALID_ARGS, EXIT_IO, EXIT_OK, diff_bundle_paths, verify_bundle_path,
};

use super::{TempDir, minimal_png_bytes, minimal_wav_bytes, parse_json, write_meta_for};

fn hub_bin() -> &'static str {
    env!("CARGO_BIN_EXE_unbound-engine-hub")
}

fn minimal_glb_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"glTF");
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.extend_from_slice(&12_u32.to_le_bytes());
    bytes
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn rewrite_ubpk_manifest(archive: &[u8], transform: impl FnOnce(&str) -> String) -> Vec<u8> {
    let manifest_len = u64::from_le_bytes([
        archive[8],
        archive[9],
        archive[10],
        archive[11],
        archive[12],
        archive[13],
        archive[14],
        archive[15],
    ]) as usize;
    let manifest_end = 20 + manifest_len;
    let manifest_str =
        std::str::from_utf8(&archive[20..manifest_end]).expect("valid utf-8 manifest");
    let updated_manifest = transform(manifest_str);
    let updated_bytes = updated_manifest.as_bytes();
    let updated_crc = ieee_crc32(updated_bytes);

    let mut rebuilt = Vec::with_capacity(20 + updated_bytes.len() + (archive.len() - manifest_end));
    rebuilt.extend_from_slice(&archive[0..8]);
    rebuilt.extend_from_slice(&(updated_bytes.len() as u64).to_le_bytes());
    rebuilt.extend_from_slice(&updated_crc.to_le_bytes());
    rebuilt.extend_from_slice(updated_bytes);
    rebuilt.extend_from_slice(&archive[manifest_end..]);
    rebuilt
}

fn cook_revision_pair(root: &Path) -> (PathBuf, PathBuf) {
    let src_dir = root.join("assets");
    fs::create_dir_all(src_dir.join("textures")).expect("mkdir textures");
    fs::create_dir_all(src_dir.join("audio")).expect("mkdir audio");
    fs::create_dir_all(src_dir.join("config")).expect("mkdir config");
    fs::create_dir_all(src_dir.join("scenes")).expect("mkdir scenes");
    fs::create_dir_all(src_dir.join("meshes")).expect("mkdir meshes");

    fs::write(
        src_dir.join("textures/albedo.png"),
        minimal_png_bytes(32, 32),
    )
    .expect("write png");
    fs::write(src_dir.join("audio/hit.wav"), minimal_wav_bytes()).expect("write wav");
    fs::write(
        src_dir.join("config/balance.ron"),
        b"(speed: 10, stamina: 100)",
    )
    .expect("write ron v1");
    let scene_ron = SceneAsset::new("arena_v1")
        .to_ron_pretty()
        .expect("serialize scene");
    fs::write(src_dir.join("scenes/main.scene.ron"), scene_ron).expect("write scene");

    for rel in [
        "textures/albedo.png",
        "audio/hit.wav",
        "config/balance.ron",
        "scenes/main.scene.ron",
    ] {
        write_meta_for(&src_dir, rel);
    }

    let v1_path = root.join("dist/v1.ubpk");
    cook_directory(&src_dir, &v1_path, CookOptions::default()).expect("cook v1 bundle");

    fs::write(
        src_dir.join("config/balance.ron"),
        b"(speed: 14, stamina: 150, dash: true)",
    )
    .expect("write ron v2");
    fs::remove_file(src_dir.join("audio/hit.wav")).expect("remove wav");
    fs::remove_file(meta_path_for(&src_dir.join("audio/hit.wav"))).expect("remove wav meta");
    fs::write(src_dir.join("meshes/boss.glb"), minimal_glb_bytes()).expect("write glb");
    write_meta_for(&src_dir, "meshes/boss.glb");

    let v2_path = root.join("dist/v2.ubpk");
    cook_directory(&src_dir, &v2_path, CookOptions::default()).expect("cook v2 bundle");

    (v1_path, v2_path)
}

#[test]
fn bundle_verify_succeeds_and_json_output_is_byte_deterministic() {
    let dir = TempDir::new("bundle_verify_ok");
    let (v1_path, _) = cook_revision_pair(dir.path());
    let v1_str = v1_path.to_string_lossy().into_owned();

    let lib_report = verify_bundle_path(&v1_path).expect("verify_bundle_path should succeed");
    assert_eq!(lib_report.report.version, COOK_PACK_VERSION);
    assert_eq!(lib_report.report.asset_count, 4);

    let plain_out = Command::new(hub_bin())
        .args(["bundle-verify", &v1_str])
        .output()
        .expect("spawn plain bundle-verify");
    assert_eq!(plain_out.status.code(), Some(i32::from(EXIT_OK)));
    let plain_stdout = String::from_utf8(plain_out.stdout).expect("utf-8 stdout");
    assert!(plain_stdout.contains("bundle-verify: status=ok"));
    assert!(plain_stdout.contains("assets: 4"));
    assert!(plain_stdout.contains("textures/albedo.png"));

    let json_1 = Command::new(hub_bin())
        .args(["bundle-verify", &v1_str, "--json"])
        .output()
        .expect("spawn bundle-verify --json #1");
    let json_2 = Command::new(hub_bin())
        .args(["bundle-verify", &v1_str, "--json"])
        .output()
        .expect("spawn bundle-verify --json #2");

    assert_eq!(json_1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(json_2.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        json_1.stdout, json_2.stdout,
        "bundle-verify --json must be byte-for-byte deterministic across runs"
    );

    let parsed = parse_json(
        String::from_utf8(json_1.stdout)
            .expect("utf-8 json stdout")
            .trim(),
    );
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("schema_version")
            .expect("schema_version")
            .as_u64()
            .expect("json u64"),
        BUNDLE_VERIFY_JSON_SCHEMA_VERSION
    );
    assert_eq!(
        map.get("command")
            .expect("command")
            .as_str()
            .expect("json str"),
        "bundle-verify"
    );
    assert_eq!(
        map.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert_eq!(
        map.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_OK)
    );
    assert_eq!(
        map.get("version")
            .expect("version")
            .as_u64()
            .expect("json u64"),
        u64::from(COOK_PACK_VERSION)
    );
    assert_eq!(
        map.get("asset_count")
            .expect("asset_count")
            .as_u64()
            .expect("json u64"),
        4
    );

    let entry_paths: Vec<&str> = map
        .get("entries")
        .expect("entries")
        .as_array()
        .expect("json array")
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("json object")
                .get("path")
                .expect("path")
                .as_str()
                .expect("json str")
        })
        .collect();
    assert_eq!(
        entry_paths,
        vec![
            "audio/hit.wav",
            "config/balance.ron",
            "scenes/main.scene.ron",
            "textures/albedo.png",
        ]
    );
}

#[test]
fn bundle_verify_detects_all_corruption_modes_and_missing_files_deterministically() {
    let dir = TempDir::new("bundle_verify_corrupt");
    let (v1_path, _) = cook_revision_pair(dir.path());
    let valid = fs::read(&v1_path).expect("read valid bundle");
    let lib_report = verify_bundle_path(&v1_path).expect("verify baseline");

    let missing_path = dir.path().join("does_not_exist.ubpk");
    let missing_str = missing_path.to_string_lossy().into_owned();
    let miss_1 = Command::new(hub_bin())
        .args(["bundle-verify", &missing_str, "--json"])
        .output()
        .expect("spawn missing bundle-verify #1");
    let miss_2 = Command::new(hub_bin())
        .args(["bundle-verify", &missing_str, "--json"])
        .output()
        .expect("spawn missing bundle-verify #2");
    assert_eq!(miss_1.status.code(), Some(i32::from(EXIT_IO)));
    assert_eq!(miss_2.status.code(), Some(i32::from(EXIT_IO)));
    assert_eq!(miss_1.stdout, miss_2.stdout);
    let miss_json = parse_json(String::from_utf8(miss_1.stdout).expect("utf-8").trim());
    let miss_map = miss_json.as_object().expect("json object");
    assert_eq!(
        miss_map
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "failed"
    );
    assert_eq!(
        miss_map
            .get("error_code")
            .expect("error_code")
            .as_str()
            .expect("json str"),
        "IO_ERROR"
    );
    assert_eq!(
        miss_map
            .get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_IO)
    );

    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");

    let mut bad_header_version = valid.clone();
    bad_header_version[4..8].copy_from_slice(&99_u32.to_le_bytes());

    let bad_manifest_version =
        rewrite_ubpk_manifest(&valid, |m| m.replacen("version:1", "version:7", 1));

    let truncated = valid[..valid.len() - 4].to_vec();

    let mut trailing = valid.clone();
    trailing.extend_from_slice(b"TRAILING");

    let mut crc_tampered = valid.clone();
    let last_idx = crc_tampered.len() - 1;
    crc_tampered[last_idx] ^= 0xff;

    let manifest_len = u64::from_le_bytes([
        valid[8], valid[9], valid[10], valid[11], valid[12], valid[13], valid[14], valid[15],
    ]) as usize;
    let manifest_end = 20 + manifest_len;
    let first_entry = &lib_report.report.entries[0];
    let payload_start = manifest_end + first_entry.offset as usize;
    let payload_end = payload_start + first_entry.byte_len as usize;

    let mut forged_crc_payload = valid.clone();
    forged_crc_payload[payload_start] ^= 0x55;
    let forged_crc = ieee_crc32(&forged_crc_payload[payload_start..payload_end]);
    let old_crc_token = format!("crc32:{}", first_entry.crc32);
    let new_crc_token = format!("crc32:{forged_crc}");
    let blake3_tampered = rewrite_ubpk_manifest(&forged_crc_payload, |m| {
        assert!(m.contains(&old_crc_token), "expected crc token in manifest");
        m.replacen(&old_crc_token, &new_crc_token, 1)
    });

    let cases: [(&str, Vec<u8>, &str); 7] = [
        ("bad_magic.ubpk", bad_magic, "INVALID_MAGIC"),
        (
            "bad_header_ver.ubpk",
            bad_header_version,
            "UNSUPPORTED_VERSION",
        ),
        (
            "bad_manifest_ver.ubpk",
            bad_manifest_version,
            "UNSUPPORTED_VERSION",
        ),
        ("truncated.ubpk", truncated, "TRUNCATED_ARCHIVE"),
        ("trailing.ubpk", trailing, "TRAILING_BYTES"),
        ("crc_tampered.ubpk", crc_tampered, "CHECKSUM_MISMATCH"),
        ("blake3_tampered.ubpk", blake3_tampered, "BLAKE3_MISMATCH"),
    ];

    for (filename, bytes, expected_code) in cases {
        let path = dir.path().join(filename);
        fs::write(&path, bytes).expect("write corrupt fixture");
        let path_str = path.to_string_lossy().into_owned();

        let run_a = Command::new(hub_bin())
            .args(["bundle-verify", &path_str, "--json"])
            .output()
            .expect("spawn corrupt bundle-verify #1");
        let run_b = Command::new(hub_bin())
            .args(["bundle-verify", &path_str, "--json"])
            .output()
            .expect("spawn corrupt bundle-verify #2");

        assert_eq!(
            run_a.status.code(),
            Some(i32::from(EXIT_BUNDLE_FAILED)),
            "expected EXIT_BUNDLE_FAILED for {filename}"
        );
        assert_eq!(run_b.status.code(), Some(i32::from(EXIT_BUNDLE_FAILED)));
        assert_eq!(
            run_a.stdout, run_b.stdout,
            "corrupt bundle-verify --json must be byte-deterministic for {filename}"
        );

        let parsed = parse_json(String::from_utf8(run_a.stdout).expect("utf-8").trim());
        let map = parsed.as_object().expect("json object");
        assert_eq!(
            map.get("status")
                .expect("status")
                .as_str()
                .expect("json str"),
            "failed"
        );
        assert_eq!(
            map.get("error_code")
                .expect("error_code")
                .as_str()
                .expect("json str"),
            expected_code,
            "unexpected error_code for {filename}"
        );
        assert_eq!(
            map.get("exit_code")
                .expect("exit_code")
                .as_u64()
                .expect("json u64"),
            u64::from(EXIT_BUNDLE_FAILED)
        );
    }

    let args_out = Command::new(hub_bin())
        .args(["bundle-verify"])
        .output()
        .expect("spawn bundle-verify without path");
    assert_eq!(args_out.status.code(), Some(i32::from(EXIT_INVALID_ARGS)));
}

#[test]
fn bundle_diff_classifies_changes_enforces_fail_on_changes_and_is_byte_deterministic() {
    let dir = TempDir::new("bundle_diff_rev");
    let (v1_path, v2_path) = cook_revision_pair(dir.path());
    let v1_str = v1_path.to_string_lossy().into_owned();
    let v2_str = v2_path.to_string_lossy().into_owned();

    let lib_diff = diff_bundle_paths(&v1_path, &v2_path, true).expect("diff_bundle_paths");
    assert!(lib_diff.has_changes());
    assert_eq!(lib_diff.exit_code(), EXIT_BUNDLE_CHANGED);
    assert_eq!(lib_diff.diff.added.len(), 1);
    assert_eq!(lib_diff.diff.removed.len(), 1);
    assert_eq!(lib_diff.diff.modified.len(), 1);
    assert_eq!(lib_diff.diff.unchanged.len(), 2);

    let self_out = Command::new(hub_bin())
        .args([
            "bundle-diff",
            &v1_str,
            &v1_str,
            "--fail-on-changes",
            "--json",
        ])
        .output()
        .expect("spawn self bundle-diff");
    assert_eq!(self_out.status.code(), Some(i32::from(EXIT_OK)));
    let self_json = parse_json(String::from_utf8(self_out.stdout).expect("utf-8").trim());
    let self_map = self_json.as_object().expect("json object");
    assert_eq!(
        self_map
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert!(
        !self_map
            .get("changed")
            .expect("changed")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        self_map
            .get("changed_count")
            .expect("changed_count")
            .as_u64()
            .expect("json u64"),
        0
    );
    assert_eq!(
        self_map
            .get("unchanged_count")
            .expect("unchanged_count")
            .as_u64()
            .expect("json u64"),
        4
    );

    let diff_1 = Command::new(hub_bin())
        .args(["bundle-diff", &v1_str, &v2_str, "--json"])
        .output()
        .expect("spawn bundle-diff #1");
    let diff_2 = Command::new(hub_bin())
        .args(["bundle-diff", &v1_str, &v2_str, "--json"])
        .output()
        .expect("spawn bundle-diff #2");
    assert_eq!(diff_1.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(diff_2.status.code(), Some(i32::from(EXIT_OK)));
    assert_eq!(
        diff_1.stdout, diff_2.stdout,
        "bundle-diff --json must be byte-for-byte deterministic"
    );

    let parsed = parse_json(String::from_utf8(diff_1.stdout).expect("utf-8").trim());
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("schema_version")
            .expect("schema_version")
            .as_u64()
            .expect("json u64"),
        BUNDLE_DIFF_JSON_SCHEMA_VERSION
    );
    assert_eq!(
        map.get("command")
            .expect("command")
            .as_str()
            .expect("json str"),
        "bundle-diff"
    );
    assert_eq!(
        map.get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert!(
        map.get("changed")
            .expect("changed")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        !map.get("fail_on_changes")
            .expect("fail_on_changes")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        map.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_OK)
    );
    assert_eq!(
        map.get("added_count")
            .expect("added_count")
            .as_u64()
            .expect("json u64"),
        1
    );
    assert_eq!(
        map.get("removed_count")
            .expect("removed_count")
            .as_u64()
            .expect("json u64"),
        1
    );
    assert_eq!(
        map.get("modified_count")
            .expect("modified_count")
            .as_u64()
            .expect("json u64"),
        1
    );
    assert_eq!(
        map.get("unchanged_count")
            .expect("unchanged_count")
            .as_u64()
            .expect("json u64"),
        2
    );
    assert_eq!(
        map.get("changed_count")
            .expect("changed_count")
            .as_u64()
            .expect("json u64"),
        3
    );

    let added_paths: Vec<&str> = map
        .get("added")
        .expect("added")
        .as_array()
        .expect("json array")
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("json object")
                .get("path")
                .expect("path")
                .as_str()
                .expect("json str")
        })
        .collect();
    assert_eq!(added_paths, vec!["meshes/boss.glb"]);

    let removed_paths: Vec<&str> = map
        .get("removed")
        .expect("removed")
        .as_array()
        .expect("json array")
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("json object")
                .get("path")
                .expect("path")
                .as_str()
                .expect("json str")
        })
        .collect();
    assert_eq!(removed_paths, vec!["audio/hit.wav"]);

    let modified_entries = map
        .get("modified")
        .expect("modified")
        .as_array()
        .expect("json array");
    assert_eq!(modified_entries.len(), 1);
    let mod_obj = modified_entries[0].as_object().expect("json object");
    assert_eq!(
        mod_obj
            .get("old_path")
            .expect("old_path")
            .as_str()
            .expect("json str"),
        "config/balance.ron"
    );
    assert_eq!(
        mod_obj
            .get("new_path")
            .expect("new_path")
            .as_str()
            .expect("json str"),
        "config/balance.ron"
    );
    assert!(
        mod_obj
            .get("byte_delta")
            .expect("byte_delta")
            .as_i64()
            .expect("json i64")
            > 0,
        "v2 balance.ron should be larger than v1"
    );

    let unchanged_paths: Vec<&str> = map
        .get("unchanged")
        .expect("unchanged")
        .as_array()
        .expect("json array")
        .iter()
        .map(|entry| {
            entry
                .as_object()
                .expect("json object")
                .get("path")
                .expect("path")
                .as_str()
                .expect("json str")
        })
        .collect();
    assert_eq!(
        unchanged_paths,
        vec!["scenes/main.scene.ron", "textures/albedo.png"]
    );

    let fail_1 = Command::new(hub_bin())
        .args([
            "bundle-diff",
            &v1_str,
            &v2_str,
            "--fail-on-changes",
            "--json",
        ])
        .output()
        .expect("spawn fail-on-changes bundle-diff #1");
    let fail_2 = Command::new(hub_bin())
        .args([
            "bundle-diff",
            &v1_str,
            &v2_str,
            "--fail-on-changes",
            "--json",
        ])
        .output()
        .expect("spawn fail-on-changes bundle-diff #2");
    assert_eq!(fail_1.status.code(), Some(i32::from(EXIT_BUNDLE_CHANGED)));
    assert_eq!(fail_2.status.code(), Some(i32::from(EXIT_BUNDLE_CHANGED)));
    assert_eq!(fail_1.stdout, fail_2.stdout);

    let fail_json = parse_json(String::from_utf8(fail_1.stdout).expect("utf-8").trim());
    let fail_map = fail_json.as_object().expect("json object");
    assert_eq!(
        fail_map
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "changed"
    );
    assert!(
        fail_map
            .get("changed")
            .expect("changed")
            .as_bool()
            .expect("json bool")
    );
    assert!(
        fail_map
            .get("fail_on_changes")
            .expect("fail_on_changes")
            .as_bool()
            .expect("json bool")
    );
    assert_eq!(
        fail_map
            .get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        u64::from(EXIT_BUNDLE_CHANGED)
    );

    let plain_out = Command::new(hub_bin())
        .args(["bundle-diff", &v1_str, &v2_str])
        .output()
        .expect("spawn plain bundle-diff");
    assert_eq!(plain_out.status.code(), Some(i32::from(EXIT_OK)));
    let plain_stdout = String::from_utf8(plain_out.stdout).expect("utf-8");
    assert!(plain_stdout.contains("summary: added=1 removed=1 modified=1 unchanged=2 changed=3"));
    assert!(plain_stdout.contains("meshes/boss.glb"));
    assert!(plain_stdout.contains("audio/hit.wav"));
}

#[test]
fn bundle_diff_rejects_missing_corrupt_and_incompatible_version_bundles() {
    let dir = TempDir::new("bundle_diff_errors");
    let (v1_path, v2_path) = cook_revision_pair(dir.path());
    let v1_str = v1_path.to_string_lossy().into_owned();
    let v2_bytes = fs::read(&v2_path).expect("read v2 bytes");

    let missing_path = dir.path().join("missing.ubpk");
    let out_missing = Command::new(hub_bin())
        .args([
            "bundle-diff",
            &v1_str,
            &missing_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn bundle-diff missing file");
    assert_eq!(out_missing.status.code(), Some(i32::from(EXIT_IO)));
    let miss_json = parse_json(String::from_utf8(out_missing.stdout).expect("utf-8").trim());
    let miss_map = miss_json.as_object().expect("json object");
    assert_eq!(
        miss_map
            .get("error_code")
            .expect("error_code")
            .as_str()
            .expect("json str"),
        "IO_ERROR"
    );
    assert_eq!(
        miss_map
            .get("operand")
            .expect("operand")
            .as_str()
            .expect("json str"),
        "new"
    );

    let mut bad_ver = v2_bytes.clone();
    bad_ver[4..8].copy_from_slice(&42_u32.to_le_bytes());
    let bad_ver_path = dir.path().join("v42.ubpk");
    fs::write(&bad_ver_path, &bad_ver).expect("write v42 bundle");
    let out_ver = Command::new(hub_bin())
        .args([
            "bundle-diff",
            &v1_str,
            &bad_ver_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn bundle-diff bad version");
    assert_eq!(out_ver.status.code(), Some(i32::from(EXIT_BUNDLE_FAILED)));
    let ver_json = parse_json(String::from_utf8(out_ver.stdout).expect("utf-8").trim());
    let ver_map = ver_json.as_object().expect("json object");
    assert_eq!(
        ver_map
            .get("error_code")
            .expect("error_code")
            .as_str()
            .expect("json str"),
        "UNSUPPORTED_VERSION"
    );
    assert_eq!(
        ver_map
            .get("operand")
            .expect("operand")
            .as_str()
            .expect("json str"),
        "new"
    );

    let mut trailing_old = fs::read(&v1_path).expect("read v1 bytes");
    trailing_old.push(0xde);
    let trailing_path = dir.path().join("trailing_v1.ubpk");
    fs::write(&trailing_path, &trailing_old).expect("write trailing v1");
    let out_trailing = Command::new(hub_bin())
        .args([
            "bundle-diff",
            &trailing_path.to_string_lossy(),
            &v2_path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("spawn bundle-diff trailing old");
    assert_eq!(
        out_trailing.status.code(),
        Some(i32::from(EXIT_BUNDLE_FAILED))
    );
    let tr_json = parse_json(
        String::from_utf8(out_trailing.stdout)
            .expect("utf-8")
            .trim(),
    );
    let tr_map = tr_json.as_object().expect("json object");
    assert_eq!(
        tr_map
            .get("error_code")
            .expect("error_code")
            .as_str()
            .expect("json str"),
        "TRAILING_BYTES"
    );
    assert_eq!(
        tr_map
            .get("operand")
            .expect("operand")
            .as_str()
            .expect("json str"),
        "old"
    );

    let out_args = Command::new(hub_bin())
        .args(["bundle-diff", &v1_str])
        .output()
        .expect("spawn bundle-diff missing second arg");
    assert_eq!(out_args.status.code(), Some(i32::from(EXIT_INVALID_ARGS)));
}
