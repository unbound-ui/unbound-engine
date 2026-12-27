use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use tempfile::TempDir;
use unbound_engine_assets::{
    MOD_BUNDLE_DIGEST_DOMAIN, MOD_BUNDLE_HEADER_LEN, MOD_BUNDLE_MAGIC, MOD_BUNDLE_TRAILER_LEN,
    MOD_BUNDLE_VERSION, MOD_MANIFEST_FILE_NAME, MOD_MANIFEST_SCHEMA_VERSION, ModBundleEntry,
    ModBundleError, ModBundleIndex, ModBundlePackOptions, ModBundleUnpackOptions, ModCapability,
    ModDiagnosticCode, ModFileDigest, ModId, ModIntegrityAlgorithm, ModIntegrityManifest,
    ModManifest, ModSemVer, ModValidationOptions, blake3_hex, build_mod_integrity_manifest,
    compute_mod_bundle_content_digests, inspect_mod_bundle, pack_mod_bundle,
    pack_mod_bundle_from_dir, sha256_hex, unpack_mod_bundle_to_dir, unpack_mod_bundle_to_memory,
    verify_mod_bundle, verify_mod_directory,
};

fn build_manifest(
    id: &str,
    version: ModSemVer,
    engine_compat: &str,
    files: &[(&str, &[u8])],
    include_blake3: bool,
) -> ModManifest {
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
        integrity_files.insert(
            (*path).to_owned(),
            ModFileDigest {
                bytes: bytes.len() as u64,
                sha256: sha256_hex(bytes),
                blake3: include_blake3.then(|| blake3_hex(bytes)),
            },
        );
    }
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: format!("Bundle Test Mod {id}"),
        version,
        engine_compat: engine_compat.to_owned(),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: integrity_files,
            bundle_sha256: None,
        },
    }
}

fn write_mod_dir(root: &Path, manifest: &ModManifest, files: &[(&str, &[u8])]) {
    fs::create_dir_all(root).expect("create mod dir");
    for (rel, bytes) in files {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(full, bytes).expect("write file");
    }
    let ron_text = manifest.to_ron_pretty().expect("serialize manifest");
    fs::write(root.join(MOD_MANIFEST_FILE_NAME), ron_text).expect("write mod.ron");
}

fn forge_raw_bundle(index: &ModBundleIndex, payload: &[u8]) -> Vec<u8> {
    let index_ron = index.to_canonical_ron().expect("serialize forged index");
    let index_bytes = index_ron.as_bytes();
    let index_crc32 = crc32fast::hash(index_bytes);
    let mut out = Vec::with_capacity(
        MOD_BUNDLE_HEADER_LEN + index_bytes.len() + payload.len() + MOD_BUNDLE_TRAILER_LEN,
    );
    out.extend_from_slice(MOD_BUNDLE_MAGIC);
    out.extend_from_slice(&MOD_BUNDLE_VERSION.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&index_crc32.to_le_bytes());
    out.extend_from_slice(&(index_bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    out.extend_from_slice(index_bytes);
    out.extend_from_slice(payload);

    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_BUNDLE_DIGEST_DOMAIN);
    hasher.update(&out);
    out.extend_from_slice(hasher.finalize().as_bytes());
    out
}

#[test]
fn mod_bundle_dir_pack_verify_unpack_closed_loop() {
    let temp = TempDir::new().expect("tempdir");
    let src_dir = temp.path().join("src_mod");
    let out_dir = temp.path().join("unpacked_mod");
    let bundle_file = temp.path().join("dist").join("community.aurora.ubmb");

    let files: Vec<(&str, &[u8])> = vec![
        ("data/balance.ron", b"(damage: 42, speed: 12)"),
        ("meshes/hero.bin", b"\x00\x01\x02\x03HERO_MESH"),
        ("textures/albedo/sky.raw", b"RGBA_PIXELS_123456"),
    ];
    let manifest = build_manifest(
        "community.aurora",
        ModSemVer::new(1, 4, 0),
        ">=0.1.0, <0.2.0",
        &files,
        true,
    );
    write_mod_dir(&src_dir, &manifest, &files);

    let built_integrity = build_mod_integrity_manifest(&src_dir).expect("build integrity");
    assert_eq!(built_integrity.files, manifest.integrity.files);

    let pack_opts = ModBundlePackOptions {
        validation: ModValidationOptions {
            engine_version: Some(ModSemVer::new(0, 1, 5)),
            game_id: None,
            game_version: None,
        },
        require_manifest_blake3: true,
    };
    let dir_bundle = pack_mod_bundle_from_dir(&src_dir, &pack_opts).expect("pack from dir");
    let mem_bundle =
        pack_mod_bundle(&manifest, files.iter().copied(), &pack_opts).expect("pack from mem");
    assert_eq!(dir_bundle.as_bytes(), mem_bundle.as_bytes());
    assert_eq!(dir_bundle.bundle_blake3, mem_bundle.bundle_blake3);
    assert_eq!(dir_bundle.bundle_sha256, mem_bundle.bundle_sha256);

    dir_bundle
        .write_to_file(&bundle_file)
        .expect("write bundle file");
    let disk_bytes = fs::read(&bundle_file).expect("read bundle file");

    let inspected = inspect_mod_bundle(&disk_bytes).expect("inspect bundle");
    assert_eq!(inspected.bundle_version, MOD_BUNDLE_VERSION);
    assert_eq!(inspected.mod_id.as_str(), "community.aurora");
    assert_eq!(inspected.file_count, 3);
    assert_eq!(inspected.bundle_blake3, dir_bundle.bundle_blake3);
    assert_eq!(inspected.bundle_sha256, dir_bundle.bundle_sha256);

    let verify_report =
        verify_mod_bundle(&disk_bytes, &pack_opts.validation).expect("verify bundle");
    assert_eq!(verify_report.verified_files, 3);
    assert_eq!(verify_report.bundle_blake3, dir_bundle.bundle_blake3);

    let unpacked_mem =
        unpack_mod_bundle_to_memory(&disk_bytes, &pack_opts.validation).expect("unpack memory");
    assert_eq!(unpacked_mem.manifest, manifest);
    for (rel, expected_bytes) in &files {
        assert_eq!(unpacked_mem.files[*rel].as_slice(), *expected_bytes);
    }

    let unpack_opts = ModBundleUnpackOptions {
        validation: pack_opts.validation.clone(),
        allow_overwrite: false,
    };
    let unpack_report =
        unpack_mod_bundle_to_dir(&disk_bytes, &out_dir, &unpack_opts).expect("unpack to dir");
    assert_eq!(unpack_report, verify_report);

    let (reloaded_manifest, reloaded_sha256) =
        ModManifest::load_from_dir(&out_dir).expect("reload unpacked manifest");
    assert_eq!(reloaded_manifest, manifest);
    let integrity_report =
        verify_mod_directory(&out_dir, &reloaded_manifest, reloaded_sha256).expect("verify dir");
    assert!(integrity_report.is_ok());
    assert_eq!(integrity_report.verified_files, 3);

    let overwrite_err = unpack_mod_bundle_to_dir(&disk_bytes, &out_dir, &unpack_opts)
        .expect_err("reject non-empty");
    assert!(matches!(
        overwrite_err,
        ModBundleError::TargetDirectoryNotEmpty { .. }
    ));

    let allow_overwrite_opts = ModBundleUnpackOptions {
        validation: pack_opts.validation,
        allow_overwrite: true,
    };
    unpack_mod_bundle_to_dir(&disk_bytes, &out_dir, &allow_overwrite_opts)
        .expect("allow overwrite");
}

#[test]
fn mod_bundle_bit_identical_across_insertion_orders_and_platform_separators() {
    let canonical: Vec<(&str, &[u8])> = vec![
        ("a/alpha.ron", b"(id: 1)"),
        ("m/nested/mid.bin", b"MIDDLE_DATA"),
        ("z/zeta.txt", b"ZETA_TAIL"),
    ];
    let manifest = build_manifest(
        "community.determinism",
        ModSemVer::new(2, 0, 0),
        ">=0.1.0",
        &canonical,
        false,
    );

    let order_windows: Vec<(&str, &[u8])> = vec![
        ("z\\zeta.txt", b"ZETA_TAIL"),
        ("./a\\alpha.ron", b"(id: 1)"),
        ("m\\nested//mid.bin", b"MIDDLE_DATA"),
    ];
    let order_mixed: Vec<(&str, &[u8])> = vec![
        ("m/nested\\mid.bin", b"MIDDLE_DATA"),
        ("z/./zeta.txt", b"ZETA_TAIL"),
        ("a/alpha.ron", b"(id: 1)"),
    ];

    let opts = ModBundlePackOptions::default();
    let b1 = pack_mod_bundle(&manifest, canonical.iter().copied(), &opts).expect("pack canonical");
    let b2 =
        pack_mod_bundle(&manifest, order_windows.iter().copied(), &opts).expect("pack windows");
    let b3 = pack_mod_bundle(&manifest, order_mixed.iter().copied(), &opts).expect("pack mixed");

    assert_eq!(b1.as_bytes(), b2.as_bytes());
    assert_eq!(b2.as_bytes(), b3.as_bytes());
    assert_eq!(b1.index.content_sha256, b2.index.content_sha256);
    assert_eq!(b1.index.content_blake3, b3.index.content_blake3);
    assert_eq!(b1.bundle_blake3, b3.bundle_blake3);
    assert_eq!(b1.bundle_sha256, b3.bundle_sha256);
}

#[test]
fn mod_bundle_pack_validates_bundle_sha256_and_dual_digests() {
    let files: Vec<(&str, &[u8])> = vec![("data/item.ron", b"(cost: 99)")];
    let mut manifest = build_manifest(
        "community.dual_digest",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &files,
        false,
    );

    let strict_opts = ModBundlePackOptions {
        validation: ModValidationOptions::default(),
        require_manifest_blake3: true,
    };
    let missing_b3 = pack_mod_bundle(&manifest, files.iter().copied(), &strict_opts)
        .expect_err("require blake3 when strict");
    assert!(matches!(
        missing_b3,
        ModBundleError::FileBlake3Mismatch { .. }
    ));

    let entry = ModBundleEntry {
        path: String::from("data/item.ron"),
        offset: 0,
        length: 10,
        crc32: crc32fast::hash(b"(cost: 99)"),
        sha256: sha256_hex(b"(cost: 99)"),
        blake3: blake3_hex(b"(cost: 99)"),
    };
    let (expected_content_sha256, _) = compute_mod_bundle_content_digests(&[entry]);
    manifest.integrity.bundle_sha256 = Some(expected_content_sha256.clone());

    let ok_bundle = pack_mod_bundle(
        &manifest,
        files.iter().copied(),
        &ModBundlePackOptions::default(),
    )
    .expect("pack with matching bundle_sha256");
    let report = verify_mod_bundle(ok_bundle.as_bytes(), &ModValidationOptions::default())
        .expect("verify with matching bundle_sha256");
    assert_eq!(report.content_sha256, expected_content_sha256);

    manifest.integrity.bundle_sha256 = Some("0".repeat(64));
    let bad_bundle_sha = pack_mod_bundle(
        &manifest,
        files.iter().copied(),
        &ModBundlePackOptions::default(),
    )
    .expect_err("reject mismatched bundle_sha256");
    assert!(matches!(
        bad_bundle_sha,
        ModBundleError::BundleSha256Mismatch { .. }
    ));
}

#[test]
fn mod_bundle_pack_fault_injection_paths_registration_and_digests() {
    let files: Vec<(&str, &[u8])> = vec![("data/a.ron", b"(a: 1)"), ("data/b.ron", b"(b: 2)")];
    let manifest = build_manifest(
        "community.fault_pack",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0",
        &files,
        true,
    );
    let opts = ModBundlePackOptions::default();

    for bad_path in [
        "../outside.ron",
        "data/../../escape.ron",
        "/abs/path.ron",
        "\\unc\\share.ron",
        "D:\\windows.ron",
    ] {
        let err = pack_mod_bundle(&manifest, [(bad_path, b"x".as_slice())], &opts)
            .expect_err("reject unsafe path");
        assert!(matches!(err, ModBundleError::InvalidPath { .. }));
    }

    for reserved in [
        "engine/internal/core.ron",
        "meta/package-manifest.json",
        "crash-bundle/dump.bin",
    ] {
        let err = pack_mod_bundle(&manifest, [(reserved, b"x".as_slice())], &opts)
            .expect_err("reject reserved namespace");
        assert!(matches!(
            err,
            ModBundleError::ReservedNamespaceViolation { .. }
        ));
    }

    let err_self = pack_mod_bundle(
        &manifest,
        [(MOD_MANIFEST_FILE_NAME, b"x".as_slice())],
        &opts,
    )
    .expect_err("reject mod.ron in payload");
    assert!(matches!(
        err_self,
        ModBundleError::SelfReferencingManifest { .. }
    ));

    let err_dup = pack_mod_bundle(
        &manifest,
        [
            ("data/a.ron", b"(a: 1)".as_slice()),
            ("data\\a.ron", b"(a: 1)".as_slice()),
        ],
        &opts,
    )
    .expect_err("reject duplicate normalized path");
    assert!(matches!(err_dup, ModBundleError::DuplicatePath { .. }));

    let err_missing = pack_mod_bundle(&manifest, [("data/a.ron", b"(a: 1)".as_slice())], &opts)
        .expect_err("reject missing declared file");
    assert!(matches!(
        err_missing,
        ModBundleError::MissingDeclaredFile { ref path } if path == "data/b.ron"
    ));

    let err_extra = pack_mod_bundle(
        &manifest,
        [
            ("data/a.ron", b"(a: 1)".as_slice()),
            ("data/b.ron", b"(b: 2)".as_slice()),
            ("data/rogue.ron", b"(r: 3)".as_slice()),
        ],
        &opts,
    )
    .expect_err("reject undeclared extra file");
    assert!(matches!(
        err_extra,
        ModBundleError::UndeclaredFile { ref path } if path == "data/rogue.ron"
    ));

    let err_size = pack_mod_bundle(
        &manifest,
        [
            ("data/a.ron", b"(a: 100)".as_slice()),
            ("data/b.ron", b"(b: 2)".as_slice()),
        ],
        &opts,
    )
    .expect_err("reject size mismatch");
    assert!(matches!(err_size, ModBundleError::FileSizeMismatch { .. }));

    let err_sha = pack_mod_bundle(
        &manifest,
        [
            ("data/a.ron", b"(a: 9)".as_slice()),
            ("data/b.ron", b"(b: 2)".as_slice()),
        ],
        &opts,
    )
    .expect_err("reject sha256 mismatch");
    assert!(matches!(err_sha, ModBundleError::FileSha256Mismatch { .. }));
}

#[test]
fn mod_bundle_verify_and_unpack_fault_injection_tamper_truncation_and_forged_index() {
    let files: Vec<(&str, &[u8])> = vec![
        ("data/alpha.ron", b"(alpha: true)"),
        ("data/beta.ron", b"(beta: false)"),
    ];
    let manifest = build_manifest(
        "community.fault_verify",
        ModSemVer::new(1, 0, 0),
        ">=0.1.0, <0.2.0",
        &files,
        true,
    );
    let bundle = pack_mod_bundle(
        &manifest,
        files.iter().copied(),
        &ModBundlePackOptions::default(),
    )
    .expect("pack bundle");

    let err_short = inspect_mod_bundle(&bundle.as_bytes()[..16]).expect_err("reject short header");
    assert!(matches!(err_short, ModBundleError::TruncatedBundle { .. }));

    let mut bad_magic = bundle.as_bytes().to_vec();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    let err_magic = inspect_mod_bundle(&bad_magic).expect_err("reject bad magic");
    assert!(matches!(err_magic, ModBundleError::InvalidMagic { .. }));

    let mut bad_flags = bundle.as_bytes().to_vec();
    bad_flags[8..12].copy_from_slice(&1_u32.to_le_bytes());
    let err_flags = inspect_mod_bundle(&bad_flags).expect_err("reject unknown flags");
    assert!(matches!(
        err_flags,
        ModBundleError::UnsupportedFlags { found: 1 }
    ));

    let mut trailing_garbage = bundle.as_bytes().to_vec();
    trailing_garbage.push(0xAA);
    let err_garbage = verify_mod_bundle(&trailing_garbage, &ModValidationOptions::default())
        .expect_err("reject trailing bytes");
    assert!(matches!(err_garbage, ModBundleError::LengthMismatch { .. }));

    let mut tampered = bundle.as_bytes().to_vec();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let temp = TempDir::new().expect("tempdir");
    let untouched_dir = temp.path().join("must_not_exist");
    let err_unpack = unpack_mod_bundle_to_dir(
        &tampered,
        &untouched_dir,
        &ModBundleUnpackOptions::default(),
    )
    .expect_err("fail-fast before touching disk");
    assert!(matches!(
        err_unpack,
        ModBundleError::BundleChecksumMismatch { .. }
    ));
    assert!(!untouched_dir.exists());

    let incompat_opts = ModValidationOptions {
        engine_version: Some(ModSemVer::new(0, 9, 0)),
        game_id: None,
        game_version: None,
    };
    let err_compat = verify_mod_bundle(bundle.as_bytes(), &incompat_opts)
        .expect_err("reject incompatible engine version");
    assert!(matches!(
        err_compat,
        ModBundleError::InvalidManifest { ref diagnostics, .. }
            if diagnostics
                .iter()
                .any(|d| d.code == ModDiagnosticCode::EngineVersionIncompatible)
    ));

    let mut unsorted_index = bundle.index.clone();
    unsorted_index.entries.swap(0, 1);
    unsorted_index.entries[0].offset = 0;
    unsorted_index.entries[1].offset = unsorted_index.entries[0].length;
    let mut swapped_payload = Vec::new();
    swapped_payload.extend_from_slice(files[1].1);
    swapped_payload.extend_from_slice(files[0].1);
    let forged_unsorted = forge_raw_bundle(&unsorted_index, &swapped_payload);
    let err_order = verify_mod_bundle(&forged_unsorted, &ModValidationOptions::default())
        .expect_err("reject non-canonical order even with valid trailer");
    assert!(matches!(
        err_order,
        ModBundleError::NonCanonicalEntryOrder { .. }
    ));

    let mut traversal_index = bundle.index.clone();
    traversal_index.entries[0].path = String::from("../escape.ron");
    let forged_traversal = forge_raw_bundle(&traversal_index, &bundle.payload_section);
    let err_trav = verify_mod_bundle(&forged_traversal, &ModValidationOptions::default())
        .expect_err("reject traversal path in forged index");
    assert!(matches!(err_trav, ModBundleError::InvalidPath { .. }));

    let mut forged_payload = bundle.payload_section.clone();
    forged_payload[0] ^= 0xFF;
    let forged_tampered_payload = forge_raw_bundle(&bundle.index, &forged_payload);
    let err_crc = verify_mod_bundle(&forged_tampered_payload, &ModValidationOptions::default())
        .expect_err("reject tampered payload even with recomputed trailer");
    assert!(matches!(err_crc, ModBundleError::FileCrcMismatch { .. }));
}
