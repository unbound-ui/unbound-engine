use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use unbound_engine_assets::SceneAsset;
use unbound_engine_hub::{
    EXIT_PACKAGE_FAILED, EXIT_PACKAGE_TAMPERED, HubError, PACKAGE_MANIFEST_FILE,
    SYMBOL_BUNDLE_MANIFEST_FILE, run_hub_args,
};

use super::{TempDir, minimal_png_bytes, minimal_wav_bytes, parse_json, write_meta_for};

struct PackageFixture {
    _dir: TempDir,
    root: PathBuf,
    assets_dir: PathBuf,
    bin_path: PathBuf,
    pdb_path: PathBuf,
    dsym_path: PathBuf,
    debug_path: PathBuf,
    metadata_path: PathBuf,
}

impl PackageFixture {
    fn new(prefix: &str) -> Self {
        let dir = TempDir::new(prefix);
        let root = dir.path().to_path_buf();
        let assets_dir = root.join("src_assets");
        fs::create_dir_all(assets_dir.join("textures")).expect("mkdir textures");
        fs::create_dir_all(assets_dir.join("audio")).expect("mkdir audio");
        fs::create_dir_all(assets_dir.join("scenes")).expect("mkdir scenes");

        fs::write(
            assets_dir.join("textures/albedo.png"),
            minimal_png_bytes(16, 16),
        )
        .expect("write albedo.png");
        fs::write(assets_dir.join("audio/hit.wav"), minimal_wav_bytes()).expect("write hit.wav");
        let scene_ron = SceneAsset::new("pkg_scene")
            .to_ron_pretty()
            .expect("serialize scene");
        fs::write(assets_dir.join("scenes/main.scene.ron"), scene_ron)
            .expect("write main.scene.ron");

        for rel in [
            "textures/albedo.png",
            "audio/hit.wav",
            "scenes/main.scene.ron",
        ] {
            write_meta_for(&assets_dir, rel);
        }

        let input_dir = root.join("inputs");
        fs::create_dir_all(&input_dir).expect("mkdir inputs");
        let bin_path = input_dir.join("survivor_demo");
        let pdb_path = input_dir.join("survivor_demo.pdb");
        let dsym_path = input_dir.join("survivor_demo.dSYM");
        let debug_path = input_dir.join("survivor_demo.debug");
        let metadata_path = input_dir.join("RELEASE_NOTES.txt");

        fs::write(&bin_path, b"\x7fELF-deterministic-test-binary-payload-v1").expect("write bin");
        fs::write(&pdb_path, b"Microsoft C/C++ MSF 7.00\r\n\x1aDS-test-pdb").expect("write pdb");
        fs::write(&dsym_path, b"MACH-O-DSYM-TEST-PAYLOAD").expect("write dsym");
        fs::write(&debug_path, b"ELF-DWARF-DEBUG-TEST-PAYLOAD").expect("write debug");
        fs::write(&metadata_path, b"Unbound Engine Release v0.2.0\n").expect("write metadata");

        Self {
            _dir: dir,
            root,
            assets_dir,
            bin_path,
            pdb_path,
            dsym_path,
            debug_path,
            metadata_path,
        }
    }

    fn run_package(
        &self,
        out_dir: &Path,
        symbols_out: Option<&Path>,
        json: bool,
    ) -> Result<String, HubError> {
        let mut args = vec![
            String::from("package"),
            String::from("--out"),
            out_dir.to_string_lossy().into_owned(),
            String::from("--bin"),
            self.bin_path.to_string_lossy().into_owned(),
            String::from("--assets-dir"),
            self.assets_dir.to_string_lossy().into_owned(),
            String::from("--app-name"),
            String::from("survivor-demo"),
            String::from("--app-version"),
            String::from("0.2.0"),
            String::from("--build-id"),
            String::from("build-20261226-abcdef"),
            String::from("--target-triple"),
            String::from("x86_64-unknown-linux-gnu"),
            String::from("--symbol"),
            self.pdb_path.to_string_lossy().into_owned(),
            String::from("--symbol"),
            self.dsym_path.to_string_lossy().into_owned(),
            String::from("--symbol"),
            self.debug_path.to_string_lossy().into_owned(),
            String::from("--metadata"),
            self.metadata_path.to_string_lossy().into_owned(),
        ];
        if let Some(sym_dir) = symbols_out {
            args.push(String::from("--symbols-out"));
            args.push(sym_dir.to_string_lossy().into_owned());
        }
        if json {
            args.push(String::from("--json"));
        }
        run_hub_args(args)
    }
}

#[test]
fn package_two_runs_produce_byte_identical_manifests_and_verify_cleanly() {
    let fixture = PackageFixture::new("pkg_det");
    let out_a = fixture.root.join("release_a");
    let out_b = fixture.root.join("release_b");
    let sym_a = fixture.root.join("release_a-symbols");
    let sym_b = fixture.root.join("release_b-symbols");

    let output_a = fixture
        .run_package(&out_a, None, true)
        .expect("first hub package should succeed");
    let output_b = fixture
        .run_package(&out_b, None, true)
        .expect("second hub package should succeed");

    let parsed_a = parse_json(&output_a);
    let parsed_b = parse_json(&output_b);
    assert_eq!(
        parsed_a
            .as_object()
            .expect("json object")
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert_eq!(
        parsed_b
            .as_object()
            .expect("json object")
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );

    assert!(
        sym_a.is_dir(),
        "default symbols dir must sit outside out_dir"
    );
    assert!(
        sym_b.is_dir(),
        "default symbols dir must sit outside out_dir"
    );

    let pkg_manifest_a = fs::read(out_a.join(PACKAGE_MANIFEST_FILE)).expect("read manifest a");
    let pkg_manifest_b = fs::read(out_b.join(PACKAGE_MANIFEST_FILE)).expect("read manifest b");
    assert_eq!(
        pkg_manifest_a, pkg_manifest_b,
        "package-manifest.json must be byte-for-byte identical across runs"
    );

    let sym_manifest_a =
        fs::read(sym_a.join(SYMBOL_BUNDLE_MANIFEST_FILE)).expect("read sym manifest a");
    let sym_manifest_b =
        fs::read(sym_b.join(SYMBOL_BUNDLE_MANIFEST_FILE)).expect("read sym manifest b");
    assert_eq!(
        sym_manifest_a, sym_manifest_b,
        "symbol-bundle-manifest.json must be byte-for-byte identical across runs"
    );

    let pkg_json = parse_json(&String::from_utf8(pkg_manifest_a).expect("utf8 pkg manifest"));
    let pkg_obj = pkg_json.as_object().expect("json object");
    assert_eq!(
        pkg_obj
            .get("schema_version")
            .expect("schema_version")
            .as_u64()
            .expect("json u64"),
        1
    );
    assert_eq!(
        pkg_obj
            .get("app_name")
            .expect("app_name")
            .as_str()
            .expect("json str"),
        "survivor-demo"
    );
    assert_eq!(
        pkg_obj
            .get("app_version")
            .expect("app_version")
            .as_str()
            .expect("json str"),
        "0.2.0"
    );
    assert_eq!(
        pkg_obj
            .get("build_id")
            .expect("build_id")
            .as_str()
            .expect("json str"),
        "build-20261226-abcdef"
    );
    assert_eq!(
        pkg_obj
            .get("target_triple")
            .expect("target_triple")
            .as_str()
            .expect("json str"),
        "x86_64-unknown-linux-gnu"
    );

    let ubpk_obj = pkg_obj
        .get("ubpk")
        .expect("ubpk")
        .as_object()
        .expect("json object");
    assert_eq!(
        ubpk_obj
            .get("path")
            .expect("path")
            .as_str()
            .expect("json str"),
        "assets/game.ubpk"
    );
    assert_eq!(
        ubpk_obj
            .get("entry_count")
            .expect("entry_count")
            .as_u64()
            .expect("json u64"),
        3
    );
    assert!(
        ubpk_obj
            .get("manifest_bytes")
            .expect("manifest_bytes")
            .as_u64()
            .expect("json u64")
            > 0
    );
    assert!(
        ubpk_obj
            .get("payload_bytes")
            .expect("payload_bytes")
            .as_u64()
            .expect("json u64")
            > 0
    );

    let files = pkg_obj
        .get("files")
        .expect("files")
        .as_array()
        .expect("json array");
    let file_paths: Vec<&str> = files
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
        file_paths,
        vec![
            "assets/game.ubpk",
            "bin/survivor_demo",
            "metadata/RELEASE_NOTES.txt"
        ]
    );
    let bin_blake3 = files[1]
        .as_object()
        .expect("json object")
        .get("blake3")
        .expect("bin blake3")
        .as_str()
        .expect("json str");

    let sym_json = parse_json(&String::from_utf8(sym_manifest_a).expect("utf8 sym manifest"));
    let sym_obj = sym_json.as_object().expect("json object");
    assert_eq!(
        sym_obj
            .get("schema_version")
            .expect("schema_version")
            .as_u64()
            .expect("json u64"),
        1
    );
    assert_eq!(
        sym_obj
            .get("build_id")
            .expect("build_id")
            .as_str()
            .expect("json str"),
        "build-20261226-abcdef"
    );
    assert_eq!(
        sym_obj
            .get("target_triple")
            .expect("target_triple")
            .as_str()
            .expect("json str"),
        "x86_64-unknown-linux-gnu"
    );
    assert_eq!(
        sym_obj
            .get("binary_blake3")
            .expect("binary_blake3")
            .as_str()
            .expect("json str"),
        bin_blake3
    );

    let symbol_entries = sym_obj
        .get("symbols")
        .expect("symbols")
        .as_array()
        .expect("json array");
    let symbol_pairs: Vec<(&str, &str)> = symbol_entries
        .iter()
        .map(|entry| {
            let map = entry.as_object().expect("json object");
            (
                map.get("path").expect("path").as_str().expect("json str"),
                map.get("format")
                    .expect("format")
                    .as_str()
                    .expect("json str"),
            )
        })
        .collect();
    assert_eq!(
        symbol_pairs,
        vec![
            ("symbols/survivor_demo.dSYM", "dsym"),
            ("symbols/survivor_demo.debug", "dwarf"),
            ("symbols/survivor_demo.pdb", "pdb"),
        ]
    );

    let out_a_str = out_a.to_string_lossy().into_owned();
    let sym_a_str = sym_a.to_string_lossy().into_owned();
    let verify_out = run_hub_args([
        "package-verify",
        &out_a_str,
        "--symbols-dir",
        &sym_a_str,
        "--json",
    ])
    .expect("package-verify must succeed on clean package");
    let verify_parsed = parse_json(&verify_out);
    let verify_obj = verify_parsed.as_object().expect("json object");
    assert_eq!(
        verify_obj
            .get("status")
            .expect("status")
            .as_str()
            .expect("json str"),
        "ok"
    );
    assert_eq!(
        verify_obj
            .get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("json u64"),
        0
    );
    assert_eq!(
        verify_obj
            .get("verified_files")
            .expect("verified_files")
            .as_u64()
            .expect("json u64"),
        3
    );
    assert_eq!(
        verify_obj
            .get("verified_symbols")
            .expect("verified_symbols")
            .as_u64()
            .expect("json u64"),
        3
    );

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let cli_out = Command::new(bin)
        .args(["package-verify", &out_a_str, "--symbols-dir", &sym_a_str])
        .output()
        .expect("spawn unbound-engine-hub binary");
    assert_eq!(
        cli_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
}

#[test]
fn package_rejects_symbols_out_inside_or_equal_to_release_dir() {
    let fixture = PackageFixture::new("pkg_sym_inside");
    let out_dir = fixture.root.join("release");

    let nested_symbols = out_dir.join("symbols");
    let err_nested = fixture
        .run_package(&out_dir, Some(&nested_symbols), true)
        .expect_err("symbols-out inside out_dir must fail fast");
    assert_eq!(err_nested.exit_code(), EXIT_PACKAGE_FAILED);
    assert!(matches!(
        err_nested,
        HubError::PackageFailed {
            code: "SYMBOLS_DIR_OVERLAPS_PACKAGE",
            ..
        }
    ));

    let err_same = fixture
        .run_package(&out_dir, Some(&out_dir), false)
        .expect_err("symbols-out equal to out_dir must fail fast");
    assert_eq!(err_same.exit_code(), EXIT_PACKAGE_FAILED);

    let dotdot_inside = out_dir.join("sub/../inner-symbols");
    let err_dotdot = fixture
        .run_package(&out_dir, Some(&dotdot_inside), false)
        .expect_err("normalized symbols-out inside out_dir must fail fast");
    assert_eq!(err_dotdot.exit_code(), EXIT_PACKAGE_FAILED);
}

#[test]
fn package_verify_returns_exit_14_on_tampered_or_unregistered_files() {
    let fixture = PackageFixture::new("pkg_tamper");
    let out_dir = fixture.root.join("release");
    let sym_dir = fixture.root.join("release-symbols");
    fixture
        .run_package(&out_dir, Some(&sym_dir), false)
        .expect("package should succeed");

    let out_str = out_dir.to_string_lossy().into_owned();
    let sym_str = sym_dir.to_string_lossy().into_owned();

    let extra_file = out_dir.join("extra_unregistered.txt");
    fs::write(&extra_file, b"sneaky-file").expect("write extra file");
    let err_extra = run_hub_args(["package-verify", &out_str, "--json"])
        .expect_err("unregistered file must return EXIT_PACKAGE_TAMPERED");
    assert_eq!(err_extra.exit_code(), EXIT_PACKAGE_TAMPERED);
    assert!(matches!(
        err_extra,
        HubError::PackageTampered {
            code: "UNREGISTERED_FILE",
            ..
        }
    ));

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let cli_extra = Command::new(bin)
        .args(["package-verify", &out_str, "--json"])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        cli_extra.status.code(),
        Some(i32::from(EXIT_PACKAGE_TAMPERED))
    );
    fs::remove_file(&extra_file).expect("remove extra file");

    let release_bin = out_dir.join("bin/survivor_demo");
    let original_bin = fs::read(&release_bin).expect("read release bin");
    let mut mutated_bin = original_bin.clone();
    mutated_bin[0] ^= 0xff;
    fs::write(&release_bin, &mutated_bin).expect("tamper binary");
    let err_hash = run_hub_args(["package-verify", &out_str])
        .expect_err("tampered binary must return EXIT_PACKAGE_TAMPERED");
    assert_eq!(err_hash.exit_code(), EXIT_PACKAGE_TAMPERED);
    assert!(matches!(
        err_hash,
        HubError::PackageTampered {
            code: "FILE_HASH_MISMATCH",
            ..
        }
    ));
    fs::write(&release_bin, &original_bin).expect("restore binary");

    let release_meta = out_dir.join("metadata/RELEASE_NOTES.txt");
    fs::remove_file(&release_meta).expect("remove registered metadata");
    let err_missing = run_hub_args(["package-verify", &out_str])
        .expect_err("missing registered file must return EXIT_PACKAGE_TAMPERED");
    assert_eq!(err_missing.exit_code(), EXIT_PACKAGE_TAMPERED);
    assert!(matches!(
        err_missing,
        HubError::PackageTampered {
            code: "MISSING_FILE",
            ..
        }
    ));
    fs::write(&release_meta, b"Unbound Engine Release v0.2.0\n").expect("restore metadata");

    let sym_pdb = sym_dir.join("symbols/survivor_demo.pdb");
    let orig_pdb = fs::read(&sym_pdb).expect("read pdb");
    fs::write(&sym_pdb, b"corrupted-pdb").expect("corrupt pdb");
    let err_sym = run_hub_args(["package-verify", &out_str, "--symbols-dir", &sym_str])
        .expect_err("tampered symbol file must return EXIT_PACKAGE_TAMPERED");
    assert_eq!(err_sym.exit_code(), EXIT_PACKAGE_TAMPERED);
    fs::write(&sym_pdb, orig_pdb).expect("restore pdb");

    run_hub_args(["package-verify", &out_str, "--symbols-dir", &sym_str])
        .expect("restored package must verify cleanly");
}

#[test]
fn package_verify_returns_package_failed_on_forbidden_debug_and_editor_artifacts() {
    let fixture = PackageFixture::new("pkg_blacklist");
    let out_dir = fixture.root.join("release");
    fixture
        .run_package(&out_dir, None, false)
        .expect("package should succeed");
    let out_str = out_dir.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    let forbidden_files = [
        "bin/leaked.pdb",
        "bin/leaked.dSYM",
        "bin/leaked.debug",
        "src/leaked.rs",
        "Cargo.toml",
        "assets/raw.blend",
        "assets/ui.psd",
        "target/debug/app.bin",
        "crash-bundle/dump.bin",
    ];

    for rel in forbidden_files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&full, b"forbidden").expect("write forbidden file");

        let err = run_hub_args(["package-verify", &out_str, "--json"])
            .expect_err("forbidden artifact must fail with EXIT_PACKAGE_FAILED");
        assert_eq!(
            err.exit_code(),
            EXIT_PACKAGE_FAILED,
            "expected EXIT_PACKAGE_FAILED for `{rel}`, got {err:?}"
        );
        assert!(
            matches!(
                err,
                HubError::PackageFailed {
                    code: "FORBIDDEN_ARTIFACT_PRESENT",
                    ..
                }
            ),
            "expected FORBIDDEN_ARTIFACT_PRESENT for `{rel}`, got {err:?}"
        );

        let cli_out = Command::new(bin)
            .args(["package-verify", &out_str])
            .output()
            .expect("spawn hub binary");
        assert_eq!(
            cli_out.status.code(),
            Some(i32::from(EXIT_PACKAGE_FAILED)),
            "binary exit code must match EXIT_PACKAGE_FAILED for `{rel}`"
        );

        fs::remove_file(&full).expect("remove forbidden file");
        for dir_name in ["src", "target", "crash-bundle"] {
            let dir_path = out_dir.join(dir_name);
            if dir_path.exists() {
                fs::remove_dir_all(&dir_path).expect("cleanup forbidden dir");
            }
        }
    }

    run_hub_args(["package-verify", &out_str]).expect("clean release dir must verify again");
}

#[test]
fn package_verify_returns_package_failed_on_manifest_corruption_and_sidecar_triple_mismatch() {
    let fixture = PackageFixture::new("pkg_contract");
    let out_dir = fixture.root.join("release");
    let sym_dir = fixture.root.join("release-symbols");
    fixture
        .run_package(&out_dir, Some(&sym_dir), false)
        .expect("package should succeed");

    let out_str = out_dir.to_string_lossy().into_owned();
    let sym_str = sym_dir.to_string_lossy().into_owned();

    let sym_manifest_path = sym_dir.join(SYMBOL_BUNDLE_MANIFEST_FILE);
    let orig_sym_manifest =
        fs::read_to_string(&sym_manifest_path).expect("read original symbol manifest");

    let bad_build_id = orig_sym_manifest.replace("build-20261226-abcdef", "build-wrong");
    fs::write(&sym_manifest_path, bad_build_id).expect("write mismatched build_id");
    let err_build = run_hub_args(["package-verify", &out_str, "--symbols-dir", &sym_str])
        .expect_err("build_id mismatch must return EXIT_PACKAGE_FAILED");
    assert_eq!(err_build.exit_code(), EXIT_PACKAGE_FAILED);
    assert!(matches!(
        err_build,
        HubError::PackageFailed {
            code: "SYMBOL_TRIPLE_MISMATCH",
            ..
        }
    ));

    let bad_triple = orig_sym_manifest.replace("x86_64-unknown-linux-gnu", "aarch64-apple-darwin");
    fs::write(&sym_manifest_path, bad_triple).expect("write mismatched target_triple");
    let err_triple = run_hub_args(["package-verify", &out_str, "--symbols-dir", &sym_str])
        .expect_err("target_triple mismatch must return EXIT_PACKAGE_FAILED");
    assert_eq!(err_triple.exit_code(), EXIT_PACKAGE_FAILED);

    let sym_parsed = parse_json(&orig_sym_manifest);
    let orig_bin_hash = sym_parsed
        .as_object()
        .expect("json object")
        .get("binary_blake3")
        .expect("binary_blake3")
        .as_str()
        .expect("json str");
    let bad_bin_hash = orig_sym_manifest.replace(orig_bin_hash, &"0".repeat(64));
    fs::write(&sym_manifest_path, bad_bin_hash).expect("write mismatched binary_blake3");
    let err_bin = run_hub_args(["package-verify", &out_str, "--symbols-dir", &sym_str])
        .expect_err("binary_blake3 mismatch must return EXIT_PACKAGE_FAILED");
    assert_eq!(err_bin.exit_code(), EXIT_PACKAGE_FAILED);
    fs::write(&sym_manifest_path, &orig_sym_manifest).expect("restore symbol manifest");

    let pkg_manifest_path = out_dir.join(PACKAGE_MANIFEST_FILE);
    let orig_pkg_manifest =
        fs::read_to_string(&pkg_manifest_path).expect("read original package manifest");

    let bad_schema = orig_pkg_manifest.replace("\"schema_version\": 1", "\"schema_version\": 99");
    fs::write(&pkg_manifest_path, bad_schema).expect("write wrong schema_version");
    let err_schema = run_hub_args(["package-verify", &out_str])
        .expect_err("schema_version mismatch must return EXIT_PACKAGE_FAILED");
    assert_eq!(err_schema.exit_code(), EXIT_PACKAGE_FAILED);
    assert!(matches!(
        err_schema,
        HubError::PackageFailed {
            code: "SCHEMA_VERSION_MISMATCH",
            ..
        }
    ));

    fs::write(&pkg_manifest_path, "{broken json").expect("write invalid json");
    let err_json = run_hub_args(["package-verify", &out_str])
        .expect_err("malformed manifest JSON must return EXIT_PACKAGE_FAILED");
    assert_eq!(err_json.exit_code(), EXIT_PACKAGE_FAILED);

    fs::write(&pkg_manifest_path, orig_pkg_manifest).expect("restore package manifest");
    run_hub_args(["package-verify", &out_str, "--symbols-dir", &sym_str])
        .expect("restored manifests must verify cleanly");
}
