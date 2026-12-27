use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED, I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME, I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME,
    I18N_VARIANT_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION, I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX,
    I18nFallbackChainDelta, I18nRegisteredAssetDelta, I18nVariantConstraintDelta,
    I18nVariantDeltaAssetKind, I18nVariantDeltaAuditFinding, I18nVariantDeltaAuditStatus,
    I18nVariantDeltaConstraint, I18nVariantDeltaEntry, I18nVariantDeltaKey,
    I18nVariantDeltaLayerTier, I18nVariantDeltaOpKind, I18nVariantDeltaOrigin,
    I18nVariantDeltaPatchBuildParams, I18nVariantDeltaPatchSnapshot,
    I18nVariantDeltaPatchStoreAuditOptions, I18nVariantDeltaPatchStoreDiffOptions,
    I18nVariantDeltaPatchStoreInspectOptions, I18nVariantDeltaPatchStoreIntegrityStatus,
    I18nVariantDeltaPatchStoreOutputFormat, I18nVariantDeltaPatchStorePruneOptions,
    I18nVariantDeltaPatchStoreVerifyOptions, I18nVariantDeltaPlatformTarget,
    I18nVariantDeltaQualityTier, I18nVariantEntryDelta, audit_i18n_variant_delta_patch_store_cli,
    diff_i18n_variant_delta_patch_store_cli, i18n_variant_delta_patch_history_file_name,
    inspect_i18n_variant_delta_patch_store_cli, prune_i18n_variant_delta_patch_store_cli,
    run_hub_args, save_i18n_variant_delta_patch_snapshot,
    verify_i18n_variant_delta_patch_store_cli,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_i18n_variant_delta_patch_store_it_{}_{}_{}",
        std::process::id(),
        tag,
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp store dir");
    dir
}

fn hex_of(seed: &str) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(seed.as_bytes());
    hash_to_hex(&hasher.finalize())
}

fn make_variant_entry(
    logical_path: &str,
    locale_tag: &str,
    variant_path: &str,
    mount_id: &str,
    byte_size: u64,
    seed: &str,
) -> I18nVariantDeltaEntry {
    I18nVariantDeltaEntry {
        logical_path: String::from(logical_path),
        kind: I18nVariantDeltaAssetKind::Audio,
        locale_tag: String::from(locale_tag),
        variant_path: String::from(variant_path),
        blake3_hex: hex_of(seed),
        byte_size,
        origin: I18nVariantDeltaOrigin {
            mount_id: String::from(mount_id),
            tier: I18nVariantDeltaLayerTier::Base,
            priority: 10,
        },
    }
}

fn make_snapshot(
    seq: u64,
    with_fallback_change: bool,
    with_default_locale_change: bool,
    extra_findings: Vec<I18nVariantDeltaAuditFinding>,
    byte_size: u64,
) -> I18nVariantDeltaPatchSnapshot {
    let logical_path = "audio/dialogue/intro.ogg";
    let key = I18nVariantDeltaKey {
        logical_path: String::from(logical_path),
        locale_tag: String::from("zh-CN"),
        mount_id: String::from("base"),
    };
    let target_entry = make_variant_entry(
        logical_path,
        "zh-CN",
        &format!("audio/dialogue/zh_cn/intro_v{seq}.ogg"),
        "base",
        byte_size,
        &format!("intro_v{seq}"),
    );

    let registered_asset_deltas = vec![
        I18nRegisteredAssetDelta::new(
            logical_path,
            I18nVariantDeltaOpKind::Add,
            None,
            Some(I18nVariantDeltaAssetKind::Audio),
        )
        .expect("registered asset delta"),
    ];

    let variant_deltas = vec![
        I18nVariantEntryDelta::new(
            key.clone(),
            I18nVariantDeltaOpKind::Add,
            None,
            Some(target_entry),
        )
        .expect("variant delta"),
    ];

    let fallback_chain_deltas = if with_fallback_change {
        vec![
            I18nFallbackChainDelta::new(
                "zh-HK",
                I18nVariantDeltaOpKind::Add,
                None,
                Some(vec![
                    String::from("zh-TW"),
                    String::from("zh-CN"),
                    String::from("en-US"),
                ]),
            )
            .expect("fallback chain delta"),
        ]
    } else {
        Vec::new()
    };

    let constraint_deltas = vec![
        I18nVariantConstraintDelta::new(
            key,
            I18nVariantDeltaOpKind::Add,
            None,
            Some(I18nVariantDeltaConstraint {
                platforms: BTreeSet::from([
                    I18nVariantDeltaPlatformTarget::Windows,
                    I18nVariantDeltaPlatformTarget::Linux,
                ]),
                min_quality: I18nVariantDeltaQualityTier::Medium,
                max_quality: I18nVariantDeltaQualityTier::Ultra,
                max_byte_size: Some(1024 * 1024),
            }),
        )
        .expect("constraint delta"),
    ];

    I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: format!("i18n-variant-patch-v{seq}"),
        base_default_locale: String::from("en-US"),
        target_default_locale: if with_default_locale_change {
            String::from("zh-CN")
        } else {
            String::from("en-US")
        },
        base_manifest_blake3_hex: hex_of("base_manifest"),
        target_manifest_blake3_hex: hex_of(&format!("target_manifest_{seq}")),
        registered_asset_deltas,
        variant_deltas,
        fallback_chain_deltas,
        constraint_deltas,
        extra_audit_findings: extra_findings,
        tags: BTreeSet::from([String::from("release"), format!("seq-{seq}")]),
        metadata: BTreeMap::from([(String::from("rev"), format!("r{seq}"))]),
    })
    .expect("build i18n variant delta patch snapshot")
}

#[test]
fn inspect_verify_diff_audit_happy_path_and_atomic_out() {
    let dir = temp_store_dir("happy_path");
    let snap1 = make_snapshot(1, false, false, Vec::new(), 1024);
    let snap2 = make_snapshot(2, true, false, Vec::new(), 2048);
    save_i18n_variant_delta_patch_snapshot(&dir, &snap1).expect("save snap1");
    save_i18n_variant_delta_patch_snapshot(&dir, &snap2).expect("save snap2");

    // 1. inspect (JSON + atomic --out)
    let out_inspect = dir.join("reports/inspect.json");
    let (inspect, inspect_rendered) =
        inspect_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: I18nVariantDeltaPatchStoreOutputFormat::Json,
            out_path: Some(out_inspect.clone()),
        })
        .expect("inspect should pass");
    assert_eq!(
        inspect.integrity_status,
        I18nVariantDeltaPatchStoreIntegrityStatus::Healthy
    );
    assert!(inspect.active_present);
    assert!(inspect.active_valid);
    assert_eq!(inspect.valid_history_count, 2);
    assert_eq!(inspect.corrupted_history_count, 0);
    assert_eq!(
        inspect.active_summary.as_ref().map(|s| s.snapshot_seq),
        Some(2)
    );
    let inspect_json = ParsedJson::parse(&inspect_rendered).expect("valid inspect json");
    assert_eq!(
        inspect_json
            .as_object()
            .ok()
            .and_then(|o| o.get("schema_version"))
            .and_then(|v| v.as_u64().ok()),
        Some(I18N_VARIANT_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION)
    );
    assert!(out_inspect.is_file());
    assert_eq!(
        fs::read_to_string(&out_inspect)
            .expect("read out_inspect")
            .trim_end(),
        inspect_rendered.trim_end()
    );
    // 确认原子写入无残留 .tmp 文件
    for entry in fs::read_dir(dir.join("reports")).expect("read reports dir") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        assert!(
            !name.contains(".tmp"),
            "unexpected leftover tmp file: {name}"
        );
    }

    // 2. verify (strict + text/ron)
    let (verify, verify_ron) =
        verify_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: I18nVariantDeltaPatchStoreOutputFormat::Ron,
            out_path: Some(dir.join("reports/verify.ron")),
        })
        .expect("verify should pass");
    assert!(verify.verified);
    assert_eq!(verify.failed_file_count, 0);
    assert!(verify.valid_file_count >= 3);
    assert!(verify_ron.contains("verified: true"));

    // 3. diff (1 -> 2)
    let (diff, _diff_text) =
        diff_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_audit_regression: false,
            fail_on_blocked: false,
            fail_on_payload_increase: false,
            format: I18nVariantDeltaPatchStoreOutputFormat::Text,
            out_path: Some(dir.join("reports/diff.txt")),
        })
        .expect("diff should pass");
    assert_eq!(diff.diff.from_seq, 1);
    assert_eq!(diff.diff.to_seq, 2);
    assert!(diff.changed);
    assert!(!diff.audit_regressed);
    assert!(diff.payload_increased);
    assert!(diff.gate_passed);

    // 4. audit (require_clean passes on Clean snapshots)
    let (audit, audit_json_str) =
        audit_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            require_clean: true,
            fail_on_blocked: true,
            fail_on_warnings: true,
            max_findings: Some(0),
            max_payload_bytes: Some(4096),
            disallow_fallback_changes: false,
            disallow_default_locale_change: true,
            format: I18nVariantDeltaPatchStoreOutputFormat::Json,
            out_path: Some(dir.join("reports/audit.json")),
        })
        .expect("audit should pass");
    assert!(audit.policy_gate_passed);
    assert_eq!(audit.history_count, 2);
    assert_eq!(audit.transitions.len(), 1);
    assert!(ParsedJson::parse(&audit_json_str).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tampered_snapshot_and_strict_residuals_return_exit_111() {
    let dir = temp_store_dir("tamper_111");
    let snap1 = make_snapshot(1, false, false, Vec::new(), 512);
    save_i18n_variant_delta_patch_snapshot(&dir, &snap1).expect("save snap1");

    // 1. 严格模式检测残留 .tmp 文件 -> 退出码 111
    let stray_tmp = dir.join(format!("stray{I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX}"));
    fs::write(&stray_tmp, "partial").expect("write stray tmp");
    let err = run_hub_args(&[
        String::from("i18n-variant-delta-patch-store"),
        String::from("verify"),
        dir.display().to_string(),
        String::from("--strict"),
        String::from("--json"),
    ])
    .expect_err("strict verify must fail on leftover tmp");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    fs::remove_file(&stray_tmp).expect("remove stray tmp");

    // 2. 篡改 active 快照业务字段破坏双层 BLAKE3 完整性 -> 退出码 111
    let active_path = dir.join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    let tampered = raw.replace("i18n-variant-patch-v1", "i18n-variant-patch-v9");
    assert_ne!(raw, tampered);
    fs::write(&active_path, tampered).expect("write tampered active");

    let err = run_hub_args(&[
        String::from("i18n-variant-delta-patch-store"),
        String::from("verify"),
        dir.display().to_string(),
        String::from("--json"),
    ])
    .expect_err("verify must fail on tampered active snapshot");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(ParsedJson::parse(&err.to_string()).is_ok());

    // 3. 篡改历史文件也触发 111
    let hist_path = dir
        .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_variant_delta_patch_history_file_name(1));
    fs::write(&hist_path, "not valid ron {{{").expect("corrupt history");
    let err = verify_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreVerifyOptions {
        store_dir: dir.clone(),
        strict: false,
        target_seq: Some(1),
        format: I18nVariantDeltaPatchStoreOutputFormat::Text,
        out_path: None,
    })
    .expect_err("verify seq 1 must fail");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_and_diff_policy_violations_return_exit_112() {
    let dir = temp_store_dir("audit_112");
    let snap1 = make_snapshot(1, false, false, Vec::new(), 1000);
    let snap2 = make_snapshot(
        2,
        true,
        true,
        vec![I18nVariantDeltaAuditFinding {
            code: String::from("W_LOCALE_FALLBACK_ADDED"),
            severity: I18nVariantDeltaAuditStatus::Warning,
            target_key: String::from("zh-HK"),
            detail: String::from("added new fallback chain for zh-HK"),
        }],
        2500,
    );
    save_i18n_variant_delta_patch_snapshot(&dir, &snap1).expect("save snap1");
    save_i18n_variant_delta_patch_snapshot(&dir, &snap2).expect("save snap2");

    // 1. diff --fail-on-change / --fail-on-audit-regression / --fail-on-payload-increase -> 112
    let diff_err = run_hub_args(&[
        String::from("i18n-variant-delta-patch-store"),
        String::from("diff"),
        dir.display().to_string(),
        String::from("--from"),
        String::from("1"),
        String::from("--to"),
        String::from("2"),
        String::from("--fail-on-change"),
        String::from("--fail-on-audit-regression"),
        String::from("--fail-on-payload-increase"),
        String::from("--json"),
    ])
    .expect_err("diff gates should fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // 2. audit --require-clean --disallow-fallback-changes --disallow-default-locale-change -> 112
    let audit_err = run_hub_args(&[
        String::from("i18n-variant-delta-patch-store"),
        String::from("audit"),
        dir.display().to_string(),
        String::from("--require-clean"),
        String::from("--disallow-fallback-changes"),
        String::from("--disallow-default-locale-change"),
        String::from("--max-payload-bytes"),
        String::from("1500"),
        String::from("--format"),
        String::from("ron"),
    ])
    .expect_err("audit gates should fail");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_store_missing_seq_and_invalid_args_return_exit_113() {
    let missing_dir = std::env::temp_dir().join(format!(
        "unbound_hub_i18n_variant_delta_patch_nonexistent_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&missing_dir);

    let err = run_hub_args(&[
        String::from("i18n-variant-delta-patch-store"),
        String::from("inspect"),
        missing_dir.display().to_string(),
        String::from("--json"),
    ])
    .expect_err("missing dir should fail with 113");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    // 缺失序号
    let dir = temp_store_dir("missing_seq_113");
    let snap1 = make_snapshot(1, false, false, Vec::new(), 256);
    save_i18n_variant_delta_patch_snapshot(&dir, &snap1).expect("save snap1");

    let err_seq = run_hub_args(&[
        String::from("i18n-variant-delta-patch-store"),
        String::from("diff"),
        dir.display().to_string(),
        String::from("--from"),
        String::from("1"),
        String::from("--to"),
        String::from("99"),
    ])
    .expect_err("missing seq 99 should fail with 113");
    assert_eq!(
        err_seq.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    // 非法格式参数
    let err_fmt = run_hub_args(&[
        String::from("i18n-variant-delta-patch-store"),
        String::from("inspect"),
        dir.display().to_string(),
        String::from("--format"),
        String::from("yaml"),
    ])
    .expect_err("unsupported format should fail with 113");
    assert_eq!(
        err_fmt.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    // 非法 max-history=0
    let err_prune =
        prune_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 0,
            max_quarantine: 4,
            clean_tmp: false,
            dry_run: true,
            format: I18nVariantDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        })
        .expect_err("max_history=0 should fail with 113");
    assert_eq!(
        err_prune.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prune_dry_run_and_actual_execution_protect_active_snapshot() {
    let dir = temp_store_dir("prune_flow");
    for seq in 1..=4 {
        let snap = make_snapshot(seq, false, false, Vec::new(), 512 * seq);
        save_i18n_variant_delta_patch_snapshot(&dir, &snap).expect("save snap");
    }

    // 制造隔离区文件与残留 .tmp
    let quarantine_dir = dir.join(I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&quarantine_dir).expect("create quarantine dir");
    for idx in 1..=3 {
        fs::write(
            quarantine_dir.join(format!(
                "bad_{idx}{I18N_VARIANT_DELTA_PATCH_QUARANTINE_SUFFIX}"
            )),
            "corrupted",
        )
        .expect("write quarantine file");
    }
    let tmp_file = dir.join(format!("stale{I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX}"));
    fs::write(&tmp_file, "tmp").expect("write tmp file");

    // 1. --dry-run 不删除任何文件
    let (dry_report, _) =
        prune_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: I18nVariantDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("dry run prune should pass");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.protected_active_seq, Some(4));
    assert_eq!(dry_report.pruned_history_files.len(), 2);
    assert_eq!(dry_report.pruned_quarantine_files.len(), 2);
    assert_eq!(dry_report.cleaned_tmp_files.len(), 1);
    assert!(tmp_file.is_file(), "dry-run must not delete tmp file");

    // 2. 实际修剪
    let (real_report, _) =
        prune_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: I18nVariantDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("real prune should pass");
    assert!(!real_report.dry_run);
    assert_eq!(real_report.retained_history_count, 2);
    assert_eq!(real_report.retained_quarantine_count, 1);
    assert!(!tmp_file.exists());
    // 激活快照 4 与历史 4 必须仍存在
    assert!(
        dir.join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(i18n_variant_delta_patch_history_file_name(4))
            .is_file()
    );

    // 3. 修剪后常规校验全绿；因仍保留 1 个隔离区文件，严格校验应返回 111
    let (verify, _) =
        verify_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: I18nVariantDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        })
        .expect("non-strict verify after prune should pass");
    assert!(verify.verified);
    let strict_err =
        verify_i18n_variant_delta_patch_store_cli(&I18nVariantDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: I18nVariantDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        })
        .expect_err("strict verify must flag remaining quarantine file");
    assert_eq!(
        strict_err.exit_code(),
        EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binary_cli_end_to_end_exit_codes_and_formats() {
    let dir = temp_store_dir("bin_e2e");
    let snap1 = make_snapshot(1, false, false, Vec::new(), 1024);
    let snap2 = make_snapshot(
        2,
        false,
        false,
        vec![I18nVariantDeltaAuditFinding {
            code: String::from("E_ASSET_MISSING_REQUIRED_TAG"),
            severity: I18nVariantDeltaAuditStatus::Blocked,
            target_key: String::from("audio/dialogue/intro.ogg"),
            detail: String::from("blocking audit finding for cli test"),
        }],
        1024,
    );
    save_i18n_variant_delta_patch_snapshot(&dir, &snap1).expect("save snap1");
    save_i18n_variant_delta_patch_snapshot(&dir, &snap2).expect("save snap2");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // 1. --help -> exit 0
    let help = Command::new(bin)
        .args(["i18n-variant-delta-patch-store", "--help"])
        .output()
        .expect("run help");
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("i18n-variant-delta-patch-store"));
    assert!(help_stdout.contains("111"));
    assert!(help_stdout.contains("112"));
    assert!(help_stdout.contains("113"));

    // 2. inspect --json -> exit 0
    let out_file = dir.join("e2e_inspect.json");
    let inspect = Command::new(bin)
        .args([
            "i18n-variant-delta-patch-store",
            "inspect",
            "--store",
            dir.to_str().expect("dir str"),
            "--format",
            "json",
            "--out",
            out_file.to_str().expect("out str"),
        ])
        .output()
        .expect("run inspect");
    assert!(
        inspect.status.success(),
        "inspect failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    assert!(out_file.is_file());
    assert!(ParsedJson::parse(&String::from_utf8_lossy(&inspect.stdout)).is_ok());

    // 3. audit --fail-on-blocked --json -> exit 112
    let audit = Command::new(bin)
        .args([
            "i18n-variant-delta-patch-store",
            "audit",
            dir.to_str().expect("dir str"),
            "--fail-on-blocked",
            "--json",
        ])
        .output()
        .expect("run audit");
    assert_eq!(
        audit.status.code(),
        Some(i32::from(
            EXIT_I18N_VARIANT_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );
    assert!(ParsedJson::parse(&String::from_utf8_lossy(&audit.stdout)).is_ok());

    // 4. missing store -> exit 113
    let missing = Command::new(bin)
        .args([
            "i18n-variant-delta-patch-store",
            "verify",
            dir.join("does_not_exist").to_str().expect("missing str"),
        ])
        .output()
        .expect("run missing verify");
    assert_eq!(
        missing.status.code(),
        Some(i32::from(
            EXIT_I18N_VARIANT_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );

    // 5. tampered active -> exit 111
    let active_path = dir.join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME);
    fs::write(&active_path, "corrupted_payload").expect("corrupt active");
    let verify = Command::new(bin)
        .args([
            "i18n-variant-delta-patch-store",
            "verify",
            dir.to_str().expect("dir str"),
            "--json",
        ])
        .output()
        .expect("run tampered verify");
    assert_eq!(
        verify.status.code(),
        Some(i32::from(EXIT_I18N_VARIANT_DELTA_PATCH_STORE_VERIFY_FAILED))
    );

    let _ = fs::remove_dir_all(&dir);
}
