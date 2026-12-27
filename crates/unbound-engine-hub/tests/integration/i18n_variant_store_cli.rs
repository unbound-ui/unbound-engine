use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::{
    EXIT_I18N_VARIANT_STORE_CORRUPTED, EXIT_I18N_VARIANT_STORE_FAILED,
    EXIT_I18N_VARIANT_STORE_NOT_FOUND, HubError, I18N_VARIANT_ACTIVE_FILE_NAME,
    I18N_VARIANT_HISTORY_DIR_NAME, I18N_VARIANT_QUARANTINE_DIR_NAME, I18nVariantStoreAssetKind,
    I18nVariantStoreDiffOptions, I18nVariantStoreEntry, I18nVariantStoreInspectOptions,
    I18nVariantStoreLayerTier, I18nVariantStoreOrigin, I18nVariantStoreOutputFormat,
    I18nVariantStoreRecoverOptions, I18nVariantStoreRollbackOptions, I18nVariantStoreSnapshot,
    diff_i18n_variant_store_cli, history_file_name_for_seq, inspect_i18n_variant_store_cli,
    parse_i18n_variant_store_snapshot_str, recover_i18n_variant_store_cli,
    rollback_i18n_variant_store_cli, run_hub_args, save_i18n_variant_store_snapshot,
};

use super::{TempDir, parse_json};

fn digest_of(tag: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(tag);
    hash_to_hex(&hasher.finalize())
}

fn build_snapshot_v1(reverse_entries: bool) -> I18nVariantStoreSnapshot {
    let mut assets = BTreeMap::new();
    assets.insert(
        String::from("ui/title.png"),
        I18nVariantStoreAssetKind::Texture,
    );
    assets.insert(
        String::from("audio/intro.ogg"),
        I18nVariantStoreAssetKind::Audio,
    );

    let mut entries = vec![
        I18nVariantStoreEntry {
            logical_path: String::from("ui/title.png"),
            kind: I18nVariantStoreAssetKind::Texture,
            locale_tag: String::from("en-US"),
            variant_path: String::from("variants/en-US/ui/title.png"),
            origin: I18nVariantStoreOrigin {
                mount_id: String::from("base"),
                tier: I18nVariantStoreLayerTier::Base,
                priority: 0,
            },
            blake3_hex: digest_of(b"v1-title-en"),
            byte_size: 1000,
        },
        I18nVariantStoreEntry {
            logical_path: String::from("audio/intro.ogg"),
            kind: I18nVariantStoreAssetKind::Audio,
            locale_tag: String::from("en-US"),
            variant_path: String::from("variants/en-US/audio/intro.ogg"),
            origin: I18nVariantStoreOrigin {
                mount_id: String::from("base"),
                tier: I18nVariantStoreLayerTier::Base,
                priority: 0,
            },
            blake3_hex: digest_of(b"v1-intro-en"),
            byte_size: 2000,
        },
        I18nVariantStoreEntry {
            logical_path: String::from("ui/title.png"),
            kind: I18nVariantStoreAssetKind::Texture,
            locale_tag: String::from("zh-Hans"),
            variant_path: String::from("variants/zh-Hans/ui/title.png"),
            origin: I18nVariantStoreOrigin {
                mount_id: String::from("mod.cn"),
                tier: I18nVariantStoreLayerTier::Mod(10),
                priority: 10,
            },
            blake3_hex: digest_of(b"v1-title-zh"),
            byte_size: 1200,
        },
    ];
    if reverse_entries {
        entries.reverse();
    }
    let tags = if reverse_entries {
        vec![String::from("v1"), String::from("base")]
    } else {
        vec![String::from("base"), String::from("v1")]
    };
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("release"), String::from("1.0.0"));

    I18nVariantStoreSnapshot::new(1, "en-US", assets, entries, tags, metadata)
        .expect("build snapshot v1")
}

fn build_snapshot_v2(reverse_entries: bool) -> I18nVariantStoreSnapshot {
    let mut assets = BTreeMap::new();
    assets.insert(
        String::from("ui/title.png"),
        I18nVariantStoreAssetKind::Texture,
    );
    assets.insert(
        String::from("audio/intro.ogg"),
        I18nVariantStoreAssetKind::Audio,
    );

    let mut entries = vec![
        // Unchanged
        I18nVariantStoreEntry {
            logical_path: String::from("ui/title.png"),
            kind: I18nVariantStoreAssetKind::Texture,
            locale_tag: String::from("en-US"),
            variant_path: String::from("variants/en-US/ui/title.png"),
            origin: I18nVariantStoreOrigin {
                mount_id: String::from("base"),
                tier: I18nVariantStoreLayerTier::Base,
                priority: 0,
            },
            blake3_hex: digest_of(b"v1-title-en"),
            byte_size: 1000,
        },
        // Modified zh-Hans title
        I18nVariantStoreEntry {
            logical_path: String::from("ui/title.png"),
            kind: I18nVariantStoreAssetKind::Texture,
            locale_tag: String::from("zh-Hans"),
            variant_path: String::from("variants/zh-Hans/ui/title_v2.png"),
            origin: I18nVariantStoreOrigin {
                mount_id: String::from("patch.cn"),
                tier: I18nVariantStoreLayerTier::Patch(20),
                priority: 20,
            },
            blake3_hex: digest_of(b"v2-title-zh"),
            byte_size: 1500,
        },
        // Added zh-Hans intro (now 100% coverage for zh-Hans)
        I18nVariantStoreEntry {
            logical_path: String::from("audio/intro.ogg"),
            kind: I18nVariantStoreAssetKind::Audio,
            locale_tag: String::from("zh-Hans"),
            variant_path: String::from("variants/zh-Hans/audio/intro.ogg"),
            origin: I18nVariantStoreOrigin {
                mount_id: String::from("dlc.vo"),
                tier: I18nVariantStoreLayerTier::Dlc(5),
                priority: 5,
            },
            blake3_hex: digest_of(b"v2-intro-zh"),
            byte_size: 2500,
        },
        // Removed en-US audio/intro.ogg (so en-US drops from 10000 bps to 5000 bps)
    ];
    if reverse_entries {
        entries.reverse();
    }
    let tags = vec![String::from("v2")];
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("release"), String::from("1.1.0"));

    I18nVariantStoreSnapshot::new(2, "en-US", assets, entries, tags, metadata)
        .expect("build snapshot v2")
}

fn seed_two_version_store(root: &Path, reverse_entries: bool) -> std::path::PathBuf {
    let store_dir = root.join("i18n_variant_snapshots");
    let v1 = build_snapshot_v1(reverse_entries);
    let v2 = build_snapshot_v2(reverse_entries);
    save_i18n_variant_store_snapshot(&store_dir, &v1, 16).expect("save v1");
    save_i18n_variant_store_snapshot(&store_dir, &v2, 16).expect("save v2");
    store_dir
}

#[test]
fn i18n_variant_store_inspect_diff_rollback_green_paths_and_out_atomic_write() {
    let dir = TempDir::new("i18n_variant_store_green");
    let store_dir = seed_two_version_store(dir.path(), false);
    let store_str = store_dir.to_string_lossy().into_owned();

    // 1. inspect --json
    let inspect_json = run_hub_args(["i18n-variant-store", "inspect", &store_str, "--json"])
        .expect("inspect should succeed");
    assert!(inspect_json.ends_with('\n'));
    assert!(!inspect_json.contains("\r\n"));
    let parsed = parse_json(&inspect_json);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("integrity_status")
            .expect("integrity_status")
            .as_str()
            .expect("str"),
        "healthy"
    );
    let active = obj
        .get("active_snapshot")
        .expect("active_snapshot")
        .as_object()
        .expect("active object");
    assert_eq!(
        active
            .get("snapshot_seq")
            .expect("seq")
            .as_u64()
            .expect("u64"),
        2
    );
    let coverages = active
        .get("locale_coverages")
        .expect("locale_coverages")
        .as_object()
        .expect("coverages obj");
    assert_eq!(
        coverages
            .get("zh-Hans")
            .expect("zh-Hans")
            .as_object()
            .expect("cov obj")
            .get("coverage_bps")
            .expect("bps")
            .as_u64()
            .expect("u64"),
        10_000
    );
    assert_eq!(
        coverages
            .get("en-US")
            .expect("en-US")
            .as_object()
            .expect("cov obj")
            .get("coverage_bps")
            .expect("bps")
            .as_u64()
            .expect("u64"),
        5_000
    );

    // 2. diff --from 1 --to 2 --format json --out <file>
    let diff_out_json = dir.path().join("out/diff.json");
    let diff_out_json_str = diff_out_json.to_string_lossy().into_owned();
    let diff_json = run_hub_args([
        "i18n-variant-store",
        "diff",
        "--store",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--format",
        "json",
        "--out",
        &diff_out_json_str,
    ])
    .expect("diff json should succeed");
    assert_eq!(
        fs::read_to_string(&diff_out_json).expect("read diff.json"),
        diff_json
    );
    let diff_parsed = parse_json(&diff_json);
    let diff_obj = diff_parsed.as_object().expect("diff obj");
    assert_eq!(
        diff_obj
            .get("added_count")
            .expect("added")
            .as_u64()
            .expect("u64"),
        1
    );
    assert_eq!(
        diff_obj
            .get("removed_count")
            .expect("removed")
            .as_u64()
            .expect("u64"),
        1
    );
    assert_eq!(
        diff_obj
            .get("modified_count")
            .expect("modified")
            .as_u64()
            .expect("u64"),
        1
    );
    assert_eq!(
        diff_obj
            .get("unchanged_count")
            .expect("unchanged")
            .as_u64()
            .expect("u64"),
        1
    );
    let cov_diffs = diff_obj
        .get("locale_coverage_diffs")
        .expect("cov diffs")
        .as_object()
        .expect("cov diffs obj");
    assert_eq!(
        cov_diffs
            .get("zh-Hans")
            .expect("zh-Hans")
            .as_object()
            .expect("zh cov diff")
            .get("coverage_bps_delta")
            .expect("bps delta")
            .as_i64()
            .expect("i64"),
        5_000
    );
    assert_eq!(
        cov_diffs
            .get("en-US")
            .expect("en-US")
            .as_object()
            .expect("en cov diff")
            .get("coverage_bps_delta")
            .expect("bps delta")
            .as_i64()
            .expect("i64"),
        -5_000
    );

    // 3. diff --format ron --out <file> & text
    let diff_out_ron = dir.path().join("out/diff.ron");
    let diff_out_ron_str = diff_out_ron.to_string_lossy().into_owned();
    let diff_ron = run_hub_args([
        "i18n-variant-store",
        "diff",
        &store_str,
        "--from=1",
        "--to=2",
        "--format=ron",
        "--out",
        &diff_out_ron_str,
    ])
    .expect("diff ron should succeed");
    assert_eq!(
        fs::read_to_string(&diff_out_ron).expect("read diff.ron"),
        diff_ron
    );
    assert!(diff_ron.contains("added_count: 1,"));
    assert!(diff_ron.contains("coverage_bps_delta: 5000,"));

    let diff_text = run_hub_args([
        "i18n-variant-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--format",
        "text",
    ])
    .expect("diff text should succeed");
    assert!(diff_text.contains("added=1 removed=1 modified=1 unchanged=1"));

    // 4. rollback --to 1
    let rb_json = run_hub_args([
        "i18n-variant-store",
        "rollback",
        &store_str,
        "--to",
        "1",
        "--json",
    ])
    .expect("rollback should succeed");
    let rb_parsed = parse_json(&rb_json);
    let rb_obj = rb_parsed.as_object().expect("rb obj");
    assert_eq!(
        rb_obj
            .get("previous_active_seq")
            .expect("prev")
            .as_u64()
            .expect("u64"),
        2
    );
    assert_eq!(
        rb_obj
            .get("target_seq")
            .expect("target")
            .as_u64()
            .expect("u64"),
        1
    );

    // Confirm active snapshot is now seq 1
    let inspect_after = run_hub_args(["i18n-variant-store", "inspect", &store_str, "--json"])
        .expect("inspect after rollback");
    let after_parsed = parse_json(&inspect_after);
    assert_eq!(
        after_parsed
            .as_object()
            .expect("obj")
            .get("active_snapshot")
            .expect("active")
            .as_object()
            .expect("active obj")
            .get("snapshot_seq")
            .expect("seq")
            .as_u64()
            .expect("u64"),
        1
    );
}

#[test]
fn i18n_variant_store_recover_dry_run_and_quarantine_exit_code_78() {
    let dir = TempDir::new("i18n_variant_store_recover");
    let store_dir = seed_two_version_store(dir.path(), false);
    let store_str = store_dir.to_string_lossy().into_owned();

    // Tamper active snapshot and history seq 2
    let active_path = store_dir.join(I18N_VARIANT_ACTIVE_FILE_NAME);
    let history_v2_path = store_dir
        .join(I18N_VARIANT_HISTORY_DIR_NAME)
        .join(history_file_name_for_seq(2));
    fs::write(&active_path, "(schema_version: 1, tampered: true)\n").expect("corrupt active");
    let mut tampered_v2 = fs::read_to_string(&history_v2_path).expect("read v2");
    tampered_v2 = tampered_v2.replace("1500", "9999");
    fs::write(&history_v2_path, tampered_v2).expect("corrupt history v2");

    // inspect must fail with exit code 78
    let inspect_err = run_hub_args(["i18n-variant-store", "inspect", &store_str, "--json"])
        .expect_err("corrupted store inspect must fail");
    assert_eq!(inspect_err.exit_code(), EXIT_I18N_VARIANT_STORE_CORRUPTED);
    assert_eq!(inspect_err.exit_code(), 78);

    // recover --dry-run must report corruption (exit 78) without mutating disk
    let dry_err = run_hub_args([
        "i18n-variant-store",
        "recover",
        &store_str,
        "--dry-run",
        "--json",
    ])
    .expect_err("recover --dry-run on corrupted store must return exit 78");
    assert_eq!(dry_err.exit_code(), EXIT_I18N_VARIANT_STORE_CORRUPTED);
    let HubError::I18nVariantStoreCorrupted {
        report: dry_report, ..
    } = dry_err
    else {
        panic!("expected I18nVariantStoreCorrupted");
    };
    let dry_json = parse_json(&dry_report);
    let dry_obj = dry_json.as_object().expect("dry obj");
    assert!(
        dry_obj
            .get("dry_run")
            .expect("dry_run")
            .as_bool()
            .expect("bool")
    );
    assert_eq!(
        dry_obj
            .get("quarantined_records")
            .expect("records")
            .as_array()
            .expect("arr")
            .len(),
        2
    );
    assert!(
        history_v2_path.exists(),
        "dry-run must not delete corrupt history"
    );

    // Execute real recovery -> quarantines active & history v2, restores active from history v1
    let rec_err = run_hub_args(["i18n-variant-store", "recover", &store_str, "--json"])
        .expect_err("recover triggering quarantine must return exit 78");
    assert_eq!(rec_err.exit_code(), EXIT_I18N_VARIANT_STORE_CORRUPTED);
    let HubError::I18nVariantStoreCorrupted {
        report: rec_report, ..
    } = rec_err
    else {
        panic!("expected I18nVariantStoreCorrupted");
    };
    let rec_json = parse_json(&rec_report);
    let rec_obj = rec_json.as_object().expect("rec obj");
    assert_eq!(
        rec_obj
            .get("recovery_source")
            .expect("recovery_source")
            .as_object()
            .expect("src obj")
            .get("sequence")
            .expect("seq")
            .as_u64()
            .expect("u64"),
        1
    );
    assert!(
        !history_v2_path.exists(),
        "corrupt history v2 must be moved to quarantine"
    );
    let quarantine_dir = store_dir.join(I18N_VARIANT_QUARANTINE_DIR_NAME);
    let q_count = fs::read_dir(&quarantine_dir)
        .expect("read quarantine")
        .count();
    assert_eq!(q_count, 2);

    // Subsequent recover & inspect on healed store must return exit 0 (healthy)
    let healed_recover = run_hub_args(["i18n-variant-store", "recover", &store_str, "--json"])
        .expect("healed store recover must succeed with exit 0");
    let healed_json = parse_json(&healed_recover);
    assert_eq!(
        healed_json
            .as_object()
            .expect("obj")
            .get("integrity_status")
            .expect("status")
            .as_str()
            .expect("str"),
        "healthy"
    );

    let healed_inspect = run_hub_args(["i18n-variant-store", "inspect", &store_str, "--json"])
        .expect("healed store inspect must succeed");
    let insp_json = parse_json(&healed_inspect);
    assert_eq!(
        insp_json
            .as_object()
            .expect("obj")
            .get("active_snapshot")
            .expect("active")
            .as_object()
            .expect("active obj")
            .get("snapshot_seq")
            .expect("seq")
            .as_u64()
            .expect("u64"),
        1
    );
}

#[test]
fn i18n_variant_store_exit_codes_78_79_80_in_binary_and_api() {
    let dir = TempDir::new("i18n_variant_store_codes");
    let store_dir = seed_two_version_store(dir.path(), false);
    let store_str = store_dir.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // 79: missing sequence on diff and rollback
    let diff_missing = Command::new(bin)
        .args([
            "i18n-variant-store",
            "diff",
            &store_str,
            "--from",
            "1",
            "--to",
            "999",
            "--json",
        ])
        .output()
        .expect("run bin diff missing");
    assert_eq!(
        diff_missing.status.code(),
        Some(i32::from(EXIT_I18N_VARIANT_STORE_NOT_FOUND))
    );
    assert_eq!(diff_missing.status.code(), Some(79));

    let rb_missing = run_hub_args([
        "i18n-variant-store",
        "rollback",
        &store_str,
        "--to",
        "404",
        "--json",
    ])
    .expect_err("rollback missing seq must fail");
    assert_eq!(rb_missing.exit_code(), EXIT_I18N_VARIANT_STORE_NOT_FOUND);
    assert_eq!(rb_missing.exit_code(), 79);

    // 80: missing store dir / invalid args / invalid format
    let missing_dir_out = Command::new(bin)
        .args([
            "i18n-variant-store",
            "inspect",
            &dir.path().join("does_not_exist").to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run bin missing dir");
    assert_eq!(
        missing_dir_out.status.code(),
        Some(i32::from(EXIT_I18N_VARIANT_STORE_FAILED))
    );
    assert_eq!(missing_dir_out.status.code(), Some(80));

    let bad_args = run_hub_args(["i18n-variant-store", "diff", &store_str, "--from", "abc"])
        .expect_err("non-numeric --from must fail with 80");
    assert_eq!(bad_args.exit_code(), EXIT_I18N_VARIANT_STORE_FAILED);
    assert_eq!(bad_args.exit_code(), 80);

    // 78: tampered active file via binary
    fs::write(
        store_dir.join(I18N_VARIANT_ACTIVE_FILE_NAME),
        "not valid ron",
    )
    .expect("corrupt active");
    let corrupt_out = Command::new(bin)
        .args(["i18n-variant-store", "inspect", &store_str, "--json"])
        .output()
        .expect("run bin corrupt inspect");
    assert_eq!(
        corrupt_out.status.code(),
        Some(i32::from(EXIT_I18N_VARIANT_STORE_CORRUPTED))
    );
    assert_eq!(corrupt_out.status.code(), Some(78));
    let stdout = String::from_utf8(corrupt_out.stdout).expect("utf-8 stdout");
    let parsed = parse_json(stdout.trim());
    assert_eq!(
        parsed
            .as_object()
            .expect("obj")
            .get("integrity_status")
            .expect("status")
            .as_str()
            .expect("str"),
        "corrupted"
    );
}

#[test]
fn i18n_variant_store_determinism_crlf_ron_json_roundtrip_and_into_reuse() {
    let dir_a = TempDir::new("i18n_variant_store_det_a");
    let dir_b = TempDir::new("i18n_variant_store_det_b");

    let store_a = seed_two_version_store(dir_a.path(), false);
    let store_b = seed_two_version_store(dir_b.path(), true);

    // Rewrite store_b files with CRLF line endings to verify CRLF/LF byte determinism
    let active_b = store_b.join(I18N_VARIANT_ACTIVE_FILE_NAME);
    let active_b_text = fs::read_to_string(&active_b).expect("read active_b");
    fs::write(&active_b, active_b_text.replace('\n', "\r\n")).expect("write CRLF active_b");
    for seq in [1_u64, 2_u64] {
        let hist_b = store_b
            .join(I18N_VARIANT_HISTORY_DIR_NAME)
            .join(history_file_name_for_seq(seq));
        let txt = fs::read_to_string(&hist_b).expect("read hist_b");
        fs::write(&hist_b, txt.replace('\n', "\r\n")).expect("write CRLF hist_b");
    }

    // RON <-> JSON roundtrip on snapshot
    let snap_from_ron = parse_i18n_variant_store_snapshot_str(&active_b_text).expect("parse ron");
    let snap_json = snap_from_ron.to_deterministic_json();
    let snap_from_json = parse_i18n_variant_store_snapshot_str(&snap_json.replace('\n', "\r\n"))
        .expect("parse json");
    assert_eq!(snap_from_ron, snap_from_json);
    assert_eq!(
        snap_from_ron.to_canonical_ron(),
        snap_from_json.to_canonical_ron()
    );

    // Compare inspect/diff/recover/rollback report digests across input order & CRLF/LF
    let inspect_a = inspect_i18n_variant_store_cli(&I18nVariantStoreInspectOptions {
        store_dir: store_a.clone(),
        format: I18nVariantStoreOutputFormat::Json,
        out_path: None,
    })
    .expect("inspect_a");
    let inspect_b = inspect_i18n_variant_store_cli(&I18nVariantStoreInspectOptions {
        store_dir: store_b.clone(),
        format: I18nVariantStoreOutputFormat::Json,
        out_path: None,
    })
    .expect("inspect_b");
    assert_eq!(
        inspect_a.report_digest_blake3_hex,
        inspect_b.report_digest_blake3_hex
    );

    let diff_a = diff_i18n_variant_store_cli(&I18nVariantStoreDiffOptions {
        store_dir: store_a.clone(),
        from_seq: 1,
        to_seq: 2,
        format: I18nVariantStoreOutputFormat::Json,
        out_path: None,
    })
    .expect("diff_a");
    let diff_b = diff_i18n_variant_store_cli(&I18nVariantStoreDiffOptions {
        store_dir: store_b.clone(),
        from_seq: 1,
        to_seq: 2,
        format: I18nVariantStoreOutputFormat::Json,
        out_path: None,
    })
    .expect("diff_b");
    assert_eq!(diff_a.diff.diff_blake3_hex, diff_b.diff.diff_blake3_hex);
    assert_eq!(
        diff_a.report_digest_blake3_hex,
        diff_b.report_digest_blake3_hex
    );

    let recover_a = recover_i18n_variant_store_cli(&I18nVariantStoreRecoverOptions {
        store_dir: store_a.clone(),
        ..I18nVariantStoreRecoverOptions::default()
    })
    .expect("recover_a");
    let rollback_a = rollback_i18n_variant_store_cli(&I18nVariantStoreRollbackOptions {
        store_dir: store_a,
        target_seq: 1,
        format: I18nVariantStoreOutputFormat::Json,
        out_path: None,
    })
    .expect("rollback_a");

    // Verify `*_into(&mut String)` consistency and zero reallocation across all formats
    let mut buf = String::with_capacity(16_384);
    let ptr = buf.as_ptr();
    let cap = buf.capacity();

    for fmt in [
        I18nVariantStoreOutputFormat::Text,
        I18nVariantStoreOutputFormat::Json,
        I18nVariantStoreOutputFormat::Ron,
    ] {
        inspect_a.render_into(fmt, &mut buf);
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);
        assert_eq!(buf, inspect_a.render(fmt));
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains("\r\n"));

        diff_a.render_into(fmt, &mut buf);
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);
        assert_eq!(buf, diff_a.render(fmt));
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains("\r\n"));

        recover_a.render_into(fmt, &mut buf);
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);
        assert_eq!(buf, recover_a.render(fmt));
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains("\r\n"));

        rollback_a.render_into(fmt, &mut buf);
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);
        assert_eq!(buf, rollback_a.render(fmt));
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains("\r\n"));
    }
}
