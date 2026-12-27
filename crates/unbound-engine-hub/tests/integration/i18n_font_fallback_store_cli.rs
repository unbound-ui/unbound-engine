use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED, EXIT_I18N_FONT_FALLBACK_STORE_FAILED,
    EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND, I18N_FONT_FALLBACK_ACTIVE_FILE_NAME,
    I18N_FONT_FALLBACK_HISTORY_DIR_NAME, I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME,
    I18N_FONT_FALLBACK_STORE_DIR_NAME, I18N_FONT_FALLBACK_TEMP_SUFFIX,
    I18nFontFallbackCoverageStatus, I18nFontFallbackEntry, I18nFontFallbackPolicySnapshot,
    I18nFontFallbackRole, I18nFontFallbackScriptProfile, I18nFontFallbackStoreAuditOptions,
    I18nFontFallbackStoreDiffOptions, I18nFontFallbackStoreInspectOptions,
    I18nFontFallbackStoreIntegrityStatus, I18nFontFallbackStoreOutputFormat,
    I18nFontFallbackStorePruneOptions, I18nFontFallbackStoreVerifyOptions,
    I18nGlyphCoverageDiagnostic, I18nLocaleFontPolicy, ParsedJson,
    audit_i18n_font_fallback_store_cli, diff_i18n_font_fallback_store_cli,
    i18n_font_fallback_history_file_name, inspect_i18n_font_fallback_store_cli,
    parse_i18n_font_fallback_snapshot_str, prune_i18n_font_fallback_store_cli, run_hub_args,
    save_i18n_font_fallback_snapshot, verify_i18n_font_fallback_store_cli,
};

use super::{TempDir, parse_json};

fn json_get<'a>(val: &'a ParsedJson, key: &str) -> &'a ParsedJson {
    val.as_object()
        .expect("json object")
        .get(key)
        .unwrap_or_else(|| panic!("missing JSON key `{key}`"))
}

fn json_u64(val: &ParsedJson, key: &str) -> u64 {
    json_get(val, key).as_u64().expect("json u64")
}

fn json_str<'a>(val: &'a ParsedJson, key: &str) -> &'a str {
    json_get(val, key).as_str().expect("json str")
}

fn json_bool(val: &ParsedJson, key: &str) -> bool {
    json_get(val, key).as_bool().expect("json bool")
}

fn digest_hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn build_snapshot(
    seq: u64,
    include_arabic: bool,
    cjk_covered: u32,
    cjk_status: I18nFontFallbackCoverageStatus,
) -> I18nFontFallbackPolicySnapshot {
    let mut policies = BTreeMap::new();

    let zh_primary = I18nFontFallbackEntry::new(
        "Noto Sans CJK SC",
        "fonts/cjk/NotoSansCJKsc-Regular.otf",
        I18nFontFallbackScriptProfile::Cjk,
        I18nFontFallbackRole::Primary,
        400,
        10_000,
        digest_hex(0x11),
        65_535,
    )
    .expect("zh primary");
    let zh_fallback = I18nFontFallbackEntry::new(
        "Noto Color Emoji",
        "fonts/emoji/NotoColorEmoji.ttf",
        I18nFontFallbackScriptProfile::Emoji,
        I18nFontFallbackRole::EmojiFallback,
        400,
        10_500,
        digest_hex(0x22),
        3_800,
    )
    .expect("zh fallback");
    let zh_policy = I18nLocaleFontPolicy::new(
        "zh-CN",
        I18nFontFallbackScriptProfile::Cjk,
        false,
        9_500,
        vec![zh_primary, zh_fallback],
    )
    .expect("zh policy");
    policies.insert(zh_policy.locale_tag.clone(), zh_policy);

    let en_primary = I18nFontFallbackEntry::new(
        "Inter",
        "fonts/latin/Inter-Regular.ttf",
        I18nFontFallbackScriptProfile::Latin,
        I18nFontFallbackRole::Primary,
        400,
        10_000,
        digest_hex(0x33),
        2_400,
    )
    .expect("en primary");
    let en_policy = I18nLocaleFontPolicy::new(
        "en-US",
        I18nFontFallbackScriptProfile::Latin,
        false,
        9_800,
        vec![en_primary],
    )
    .expect("en policy");
    policies.insert(en_policy.locale_tag.clone(), en_policy);

    if include_arabic {
        let ar_primary = I18nFontFallbackEntry::new(
            "Noto Naskh Arabic",
            "fonts/rtl/NotoNaskhArabic-Regular.ttf",
            I18nFontFallbackScriptProfile::Rtl,
            I18nFontFallbackRole::Primary,
            400,
            10_200,
            digest_hex(0x44),
            1_950,
        )
        .expect("ar primary");
        let ar_policy = I18nLocaleFontPolicy::new(
            "ar-SA",
            I18nFontFallbackScriptProfile::Rtl,
            true,
            9_600,
            vec![ar_primary],
        )
        .expect("ar policy");
        policies.insert(ar_policy.locale_tag.clone(), ar_policy);
    }

    let missing_samples = if cjk_covered < 1000 {
        BTreeSet::from([0x4E00, 0x4E01])
    } else {
        BTreeSet::new()
    };
    let zh_diag = I18nGlyphCoverageDiagnostic::new(
        "zh-CN",
        I18nFontFallbackScriptProfile::Cjk,
        1000,
        cjk_covered,
        missing_samples,
        cjk_status,
        vec![String::from("Noto Sans CJK SC")],
    )
    .expect("zh diag");
    let en_diag = I18nGlyphCoverageDiagnostic::new(
        "en-US",
        I18nFontFallbackScriptProfile::Latin,
        500,
        500,
        BTreeSet::new(),
        I18nFontFallbackCoverageStatus::Full,
        vec![String::from("Inter")],
    )
    .expect("en diag");

    let mut tags = BTreeSet::new();
    tags.insert(String::from("font-policy"));
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("source"), String::from("integration-test"));

    I18nFontFallbackPolicySnapshot::new(
        seq,
        "en-US",
        policies,
        vec![zh_diag, en_diag],
        tags,
        metadata,
    )
    .expect("construct valid snapshot")
}

fn seed_three_snapshots(root: &Path) {
    let s1 = build_snapshot(1, false, 1000, I18nFontFallbackCoverageStatus::Full);
    let s2 = build_snapshot(2, true, 980, I18nFontFallbackCoverageStatus::Degraded);
    let s3 = build_snapshot(3, true, 1000, I18nFontFallbackCoverageStatus::Full);
    save_i18n_font_fallback_snapshot(root, &s1, 16).expect("save s1");
    save_i18n_font_fallback_snapshot(root, &s2, 16).expect("save s2");
    save_i18n_font_fallback_snapshot(root, &s3, 16).expect("save s3");
}

#[test]
fn inspect_verify_diff_audit_happy_path_determinism_and_atomic_out() {
    let temp = TempDir::new("iffs_happy_path");
    seed_three_snapshots(temp.path());

    let (inspect_a, json_a) =
        inspect_i18n_font_fallback_store_cli(&I18nFontFallbackStoreInspectOptions {
            store_dir: temp.path().to_path_buf(),
            format: I18nFontFallbackStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect json a");
    let (inspect_b, json_b) =
        inspect_i18n_font_fallback_store_cli(&I18nFontFallbackStoreInspectOptions {
            store_dir: temp.path().to_path_buf(),
            format: I18nFontFallbackStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect json b");

    assert_eq!(inspect_a, inspect_b);
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains('\r'));
    assert_eq!(
        inspect_a.integrity_status,
        I18nFontFallbackStoreIntegrityStatus::Healthy
    );
    assert_eq!(inspect_a.history_items.len(), 3);
    assert!(inspect_a.active_valid);
    assert!(inspect_a.backup_valid);

    let parsed_inspect = parse_json(&json_a);
    assert_eq!(json_str(&parsed_inspect, "status"), "ok");
    assert_eq!(json_u64(&parsed_inspect, "exit_code"), 0);
    assert_eq!(json_str(&parsed_inspect, "integrity_status"), "healthy");

    let (verify, verify_ron) =
        verify_i18n_font_fallback_store_cli(&I18nFontFallbackStoreVerifyOptions {
            store_dir: temp.path().to_path_buf(),
            strict: true,
            target_seq: None,
            format: I18nFontFallbackStoreOutputFormat::Ron,
            out_path: None,
        })
        .expect("strict verify");
    assert!(verify.verified);
    assert_eq!(verify.failed_file_count, 0);
    assert!(verify_ron.contains("verified: true"));
    assert!(!verify_ron.contains('\r'));

    let (diff_report, diff_json) =
        diff_i18n_font_fallback_store_cli(&I18nFontFallbackStoreDiffOptions {
            store_dir: temp.path().to_path_buf(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_coverage_regression: false,
            format: I18nFontFallbackStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("diff 1->2");
    assert!(diff_report.changed);
    assert!(diff_report.coverage_regressed);
    assert_eq!(diff_report.diff.added_locale_count, 1);
    let parsed_diff = parse_json(&diff_json);
    assert!(json_bool(&parsed_diff, "changed"));
    assert!(json_bool(&parsed_diff, "coverage_regressed"));

    let out_file = temp.path().join("exports/audit_report.json");
    let (audit_report, audit_json) =
        audit_i18n_font_fallback_store_cli(&I18nFontFallbackStoreAuditOptions {
            store_dir: temp.path().to_path_buf(),
            min_coverage_bps: Some(9_500),
            fail_on_missing_required: true,
            format: I18nFontFallbackStoreOutputFormat::Json,
            out_path: Some(out_file.clone()),
        })
        .expect("audit with atomic out");
    assert_eq!(audit_report.transitions.len(), 2);
    assert_eq!(audit_report.corrupted_history_count, 0);
    assert!(audit_report.policy_gate_passed);

    let on_disk = fs::read_to_string(&out_file).expect("read exported audit file");
    assert!(!on_disk.contains('\r'));
    assert_eq!(
        on_disk.trim_end_matches('\n'),
        audit_json.trim_end_matches('\n')
    );
    let export_dir = out_file.parent().expect("export dir");
    let leftovers: Vec<String> = fs::read_dir(export_dir)
        .expect("read export dir")
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.ends_with(I18N_FONT_FALLBACK_TEMP_SUFFIX))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn tampered_history_and_corrupted_store_return_exit_93() {
    let temp = TempDir::new("iffs_corrupted");
    seed_three_snapshots(temp.path());

    let store_dir = temp.path().join(I18N_FONT_FALLBACK_STORE_DIR_NAME);
    let hist2 = store_dir
        .join(I18N_FONT_FALLBACK_HISTORY_DIR_NAME)
        .join(i18n_font_fallback_history_file_name(2));
    let raw = fs::read_to_string(&hist2).expect("read hist 2");
    let tampered = raw.replace("glyph_count: 65535", "glyph_count: 12345");
    fs::write(&hist2, tampered).expect("write tampered hist 2");

    let err = verify_i18n_font_fallback_store_cli(&I18nFontFallbackStoreVerifyOptions {
        store_dir: temp.path().to_path_buf(),
        strict: false,
        target_seq: None,
        format: I18nFontFallbackStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("tampered history must fail verify");
    assert_eq!(err.exit_code(), EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED);

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "i18n-font-fallback-store",
            "inspect",
            temp.path().to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("run binary inspect");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed = parse_json(stdout.trim());
    assert_eq!(json_str(&parsed, "integrity_status"), "corrupted");
    assert_eq!(
        json_u64(&parsed, "exit_code"),
        u64::from(EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED)
    );
}

#[test]
fn missing_targets_return_exit_94_and_gates_return_exit_93() {
    let temp = TempDir::new("iffs_missing_and_gates");
    seed_three_snapshots(temp.path());

    let missing_dir_err =
        inspect_i18n_font_fallback_store_cli(&I18nFontFallbackStoreInspectOptions {
            store_dir: temp.path().join("nonexistent_store_root"),
            format: I18nFontFallbackStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("missing store dir must return 94");
    assert_eq!(
        missing_dir_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND
    );

    let missing_seq_err =
        verify_i18n_font_fallback_store_cli(&I18nFontFallbackStoreVerifyOptions {
            store_dir: temp.path().to_path_buf(),
            strict: false,
            target_seq: Some(99),
            format: I18nFontFallbackStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("missing seq must return 94");
    assert_eq!(
        missing_seq_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND
    );

    let diff_missing = diff_i18n_font_fallback_store_cli(&I18nFontFallbackStoreDiffOptions {
        store_dir: temp.path().to_path_buf(),
        from_seq: 1,
        to_seq: 42,
        fail_on_change: false,
        fail_on_coverage_regression: false,
        format: I18nFontFallbackStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("diff missing seq must return 94");
    assert_eq!(
        diff_missing.exit_code(),
        EXIT_I18N_FONT_FALLBACK_STORE_NOT_FOUND
    );

    let diff_change_err = diff_i18n_font_fallback_store_cli(&I18nFontFallbackStoreDiffOptions {
        store_dir: temp.path().to_path_buf(),
        from_seq: 1,
        to_seq: 2,
        fail_on_change: true,
        fail_on_coverage_regression: false,
        format: I18nFontFallbackStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("fail-on-change must block with 93");
    assert_eq!(
        diff_change_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    );

    let diff_reg_err = diff_i18n_font_fallback_store_cli(&I18nFontFallbackStoreDiffOptions {
        store_dir: temp.path().to_path_buf(),
        from_seq: 1,
        to_seq: 2,
        fail_on_change: false,
        fail_on_coverage_regression: true,
        format: I18nFontFallbackStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("fail-on-coverage-regression must block with 93");
    assert_eq!(
        diff_reg_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    );

    let (same_diff, _) = diff_i18n_font_fallback_store_cli(&I18nFontFallbackStoreDiffOptions {
        store_dir: temp.path().to_path_buf(),
        from_seq: 2,
        to_seq: 2,
        fail_on_change: true,
        fail_on_coverage_regression: true,
        format: I18nFontFallbackStoreOutputFormat::Text,
        out_path: None,
    })
    .expect("identical seq diff must pass");
    assert!(!same_diff.changed);
    assert!(!same_diff.coverage_regressed);

    let s4 = build_snapshot(
        4,
        true,
        850,
        I18nFontFallbackCoverageStatus::MissingRequired,
    );
    save_i18n_font_fallback_snapshot(temp.path(), &s4, 16).expect("save s4");

    let audit_gate_err = audit_i18n_font_fallback_store_cli(&I18nFontFallbackStoreAuditOptions {
        store_dir: temp.path().to_path_buf(),
        min_coverage_bps: Some(9_000),
        fail_on_missing_required: true,
        format: I18nFontFallbackStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("audit gate must block with 93");
    assert_eq!(
        audit_gate_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    );
}

#[test]
fn prune_dry_run_and_apply_respect_retention_and_clean_tmp() {
    let temp = TempDir::new("iffs_prune");
    seed_three_snapshots(temp.path());

    let store_dir = temp.path().join(I18N_FONT_FALLBACK_STORE_DIR_NAME);
    let q_dir = store_dir.join(I18N_FONT_FALLBACK_QUARANTINE_DIR_NAME);
    fs::write(q_dir.join("q1.quarantine"), "corrupt-1").expect("write q1");
    fs::write(q_dir.join("q2.quarantine"), "corrupt-2").expect("write q2");
    fs::write(q_dir.join("q3.quarantine"), "corrupt-3").expect("write q3");
    fs::write(
        store_dir.join(format!("crash{I18N_FONT_FALLBACK_TEMP_SUFFIX}")),
        "partial",
    )
    .expect("write tmp");

    let strict_err = verify_i18n_font_fallback_store_cli(&I18nFontFallbackStoreVerifyOptions {
        store_dir: temp.path().to_path_buf(),
        strict: true,
        target_seq: None,
        format: I18nFontFallbackStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("strict verify must flag tmp and quarantine files");
    assert_eq!(
        strict_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_STORE_CORRUPTED
    );

    let (dry_report, _) = prune_i18n_font_fallback_store_cli(&I18nFontFallbackStorePruneOptions {
        store_dir: temp.path().to_path_buf(),
        max_history: 2,
        max_quarantine: 1,
        clean_tmp: true,
        dry_run: true,
        format: I18nFontFallbackStoreOutputFormat::Json,
        out_path: None,
    })
    .expect("dry run prune");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.pruned_history_files.len(), 1);
    assert_eq!(dry_report.pruned_quarantine_files.len(), 2);
    assert_eq!(dry_report.cleaned_tmp_files.len(), 1);

    let (apply_report, apply_json) =
        prune_i18n_font_fallback_store_cli(&I18nFontFallbackStorePruneOptions {
            store_dir: temp.path().to_path_buf(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: I18nFontFallbackStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("apply prune");
    assert!(!apply_report.dry_run);
    assert_eq!(apply_report.retained_history_count, 2);
    assert_eq!(apply_report.retained_quarantine_count, 1);
    assert_eq!(apply_report.protected_active_seq, Some(3));
    let parsed = parse_json(&apply_json);
    assert_eq!(json_u64(&parsed, "retained_history_count"), 2);

    let active_text = fs::read_to_string(store_dir.join(I18N_FONT_FALLBACK_ACTIVE_FILE_NAME))
        .expect("read active");
    let active_snap = parse_i18n_font_fallback_snapshot_str(&active_text).expect("parse active");
    assert_eq!(active_snap.snapshot_seq, 3);
}

#[test]
fn cli_dispatch_and_invalid_args_return_exit_95() {
    let err = run_hub_args(["i18n-font-fallback-store", "unknown-op", "--json"])
        .expect_err("unknown subcommand must return 95");
    assert_eq!(err.exit_code(), EXIT_I18N_FONT_FALLBACK_STORE_FAILED);

    let bad_fmt = run_hub_args([
        "i18n-font-fallback-store",
        "inspect",
        ".",
        "--format",
        "yaml",
    ])
    .expect_err("invalid format must return 95");
    assert_eq!(bad_fmt.exit_code(), EXIT_I18N_FONT_FALLBACK_STORE_FAILED);

    let bad_bps = run_hub_args([
        "i18n-font-fallback-store",
        "audit",
        ".",
        "--min-coverage-bps",
        "20000",
    ])
    .expect_err("out-of-range bps must return 95");
    assert_eq!(bad_bps.exit_code(), EXIT_I18N_FONT_FALLBACK_STORE_FAILED);

    let help = run_hub_args(["i18n-font-fallback-store", "--help"]).expect("help text");
    assert!(help.contains("i18n-font-fallback-store inspect"));
    assert!(help.contains("i18n-font-fallback-store verify"));
    assert!(help.contains("i18n-font-fallback-store diff"));
    assert!(help.contains("i18n-font-fallback-store audit"));
    assert!(help.contains("i18n-font-fallback-store prune"));
}
