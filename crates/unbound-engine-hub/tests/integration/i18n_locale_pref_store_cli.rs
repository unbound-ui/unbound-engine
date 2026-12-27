use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_LOCALE_PREF_STORE_AUDIT_VIOLATION, EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED, I18N_LOCALE_PREF_DEFAULT_FILE_NAME,
    I18N_LOCALE_PREF_DIGEST_DOMAIN, I18N_LOCALE_PREF_JOURNAL_DIGEST_DOMAIN,
    I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION, I18N_LOCALE_PREF_SCHEMA_VERSION,
    I18nLocaleFontWeightPreference, I18nLocaleLayoutDirectionPreference,
    I18nLocalePrefJournalState, I18nLocalePrefRollbackJournal, I18nLocalePreferenceRecord,
    I18nLocaleTypographyPreferences, compute_i18n_locale_pref_digest_hex,
    compute_i18n_locale_pref_domain_digest_hex, compute_i18n_locale_pref_journal_digest_hex,
    i18n_locale_pref_journal_path_for, parse_i18n_locale_pref_ron_str, run_hub_args,
    save_i18n_locale_pref_journal, save_i18n_locale_pref_record,
    serialize_i18n_locale_pref_to_canonical_ron,
};

use super::{TempDir, parse_json};

fn j_field<'a>(val: &'a ParsedJson, key: &str) -> Option<&'a ParsedJson> {
    val.as_object().ok().and_then(|obj| obj.get(key))
}

fn j_bool(val: &ParsedJson, key: &str) -> Option<bool> {
    j_field(val, key).and_then(|v| v.as_bool().ok())
}

fn j_str<'a>(val: &'a ParsedJson, key: &str) -> Option<&'a str> {
    j_field(val, key).and_then(|v| v.as_str().ok())
}

fn j_u64(val: &ParsedJson, key: &str) -> Option<u64> {
    j_field(val, key).and_then(|v| v.as_u64().ok())
}

fn run_hub_bin(args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args(args)
        .output()
        .expect("execute unbound-engine-hub binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn sample_pref_record() -> I18nLocalePreferenceRecord {
    I18nLocalePreferenceRecord {
        schema_version: I18N_LOCALE_PREF_SCHEMA_VERSION,
        revision: 2,
        primary_locale: "zh-Hans-CN".to_owned(),
        fallback_chain: vec!["zh-Hant-TW".to_owned(), "en-US".to_owned()],
        typography: I18nLocaleTypographyPreferences {
            preferred_font_family: Some("Noto Sans CJK SC".to_owned()),
            font_scale_percent: 115,
            line_height_percent: 130,
            letter_spacing_milli_em: 20,
            layout_direction: I18nLocaleLayoutDirectionPreference::Auto,
            font_weight: I18nLocaleFontWeightPreference::Regular,
            tabular_numerals: true,
            enable_ligatures: true,
            enable_script_fallback: true,
        },
        tags: BTreeSet::from(["cjk".to_owned(), "desktop".to_owned()]),
        updated_by: Some("hub-it".to_owned()),
    }
}

fn sample_alt_pref_record() -> I18nLocalePreferenceRecord {
    I18nLocalePreferenceRecord {
        schema_version: I18N_LOCALE_PREF_SCHEMA_VERSION,
        revision: 3,
        primary_locale: "ar-EG".to_owned(),
        fallback_chain: vec!["en-GB".to_owned()],
        typography: I18nLocaleTypographyPreferences {
            preferred_font_family: Some("Noto Naskh Arabic".to_owned()),
            font_scale_percent: 150,
            line_height_percent: 145,
            letter_spacing_milli_em: 50,
            layout_direction: I18nLocaleLayoutDirectionPreference::RightToLeft,
            font_weight: I18nLocaleFontWeightPreference::Bold,
            tabular_numerals: false,
            enable_ligatures: false,
            enable_script_fallback: false,
        },
        tags: BTreeSet::from(["rtl".to_owned()]),
        updated_by: Some("qa-user".to_owned()),
    }
}

fn build_journal_for(
    target_path: &std::path::Path,
    previous: Option<&I18nLocalePreferenceRecord>,
    target: &I18nLocalePreferenceRecord,
    state: I18nLocalePrefJournalState,
) -> I18nLocalePrefRollbackJournal {
    let backup_content = previous.map(|rec| {
        serialize_i18n_locale_pref_to_canonical_ron(rec).expect("serialize previous record")
    });
    let previous_digest_hex = previous.map(|rec| {
        compute_i18n_locale_pref_digest_hex(rec).expect("compute previous record digest")
    });
    let target_digest_hex =
        compute_i18n_locale_pref_digest_hex(target).expect("compute target digest");

    I18nLocalePrefRollbackJournal {
        schema_version: I18N_LOCALE_PREF_JOURNAL_SCHEMA_VERSION,
        state,
        target_path: target_path.to_string_lossy().into_owned(),
        had_previous_file: previous.is_some(),
        previous_revision: previous.map(|r| r.revision),
        previous_digest_hex,
        target_revision: target.revision,
        target_digest_hex,
        backup_content,
        failure_reason: None,
    }
}

#[test]
fn i18n_locale_pref_store_inspect_and_verify_happy_path_all_formats_and_out() {
    let dir = TempDir::new("i18n_locale_pref_inspect_verify");
    let store_file = dir.path().join(I18N_LOCALE_PREF_DEFAULT_FILE_NAME);
    let record = sample_pref_record();
    save_i18n_locale_pref_record(&store_file, &record).expect("save pref record");

    let expected_digest =
        compute_i18n_locale_pref_digest_hex(&record).expect("compute record digest");
    let canonical = serialize_i18n_locale_pref_to_canonical_ron(&record).expect("canonical ron");
    let recomputed = compute_i18n_locale_pref_domain_digest_hex(
        I18N_LOCALE_PREF_DIGEST_DOMAIN,
        canonical.as_bytes(),
    );
    assert_eq!(expected_digest, recomputed);

    let out_json = dir.path().join("out/inspect.json");
    let out_ron = dir.path().join("out/inspect.ron");
    let out_text = dir.path().join("out/inspect.txt");

    let json_text = run_hub_args([
        "i18n-locale-pref-store",
        "inspect",
        dir.path().to_str().unwrap(),
        "--format",
        "json",
        "--out",
        out_json.to_str().unwrap(),
    ])
    .expect("inspect json");
    assert_eq!(fs::read_to_string(&out_json).unwrap(), json_text);

    let parsed = parse_json(&json_text);
    assert_eq!(j_str(&parsed, "target_status"), Some("valid"));
    let summary = j_field(&parsed, "target_summary").expect("target_summary");
    assert_eq!(j_str(summary, "primary_locale"), Some("zh-Hans-CN"));
    assert_eq!(j_str(summary, "digest_hex"), Some(expected_digest.as_str()));
    assert_eq!(
        j_u64(summary, "schema_version"),
        Some(u64::from(I18N_LOCALE_PREF_SCHEMA_VERSION))
    );

    let ron_text = run_hub_args([
        "i18n-locale-pref-store",
        "inspect",
        "--file",
        store_file.to_str().unwrap(),
        "--ron",
        "--out",
        out_ron.to_str().unwrap(),
    ])
    .expect("inspect ron");
    assert_eq!(fs::read_to_string(&out_ron).unwrap(), ron_text);
    assert!(ron_text.contains("primary_locale: \"zh-Hans-CN\""));
    assert!(ron_text.contains(&expected_digest));

    let text_out = run_hub_args([
        "i18n-locale-pref-store",
        "inspect",
        store_file.to_str().unwrap(),
        "--format",
        "text",
        "--out",
        out_text.to_str().unwrap(),
    ])
    .expect("inspect text");
    assert_eq!(fs::read_to_string(&out_text).unwrap(), text_out);
    assert!(text_out.contains("primary_locale: zh-Hans-CN"));
    assert!(text_out.contains("font_scale=115%"));

    // Verify with --expected-digest and --strict
    let verify_json = run_hub_args([
        "i18n-locale-pref-store",
        "verify",
        store_file.to_str().unwrap(),
        "--expected-digest",
        &expected_digest,
        "--strict",
        "--json",
    ])
    .expect("verify strict");
    let vparsed = parse_json(&verify_json);
    assert_eq!(j_bool(&vparsed, "ok"), Some(true));
    assert_eq!(j_str(&vparsed, "target_status"), Some("valid"));
}

#[test]
fn i18n_locale_pref_store_verify_tampered_digest_and_corrupt_journal_exit_147_and_io_149() {
    let dir = TempDir::new("i18n_locale_pref_verify_errors");
    let store_file = dir.path().join("prefs.locale.pref.ron");
    let record = sample_pref_record();
    save_i18n_locale_pref_record(&store_file, &record).expect("save pref record");

    // Wrong expected digest -> exit 147
    let wrong_digest = "0".repeat(64);
    let (code, stdout, _stderr) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "verify",
        store_file.to_str().unwrap(),
        "--expected-digest",
        &wrong_digest,
        "--json",
    ]);
    assert_eq!(code, i32::from(EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED));
    let parsed = parse_json(&stdout);
    assert_eq!(j_bool(&parsed, "ok"), Some(false));

    // Prepared (pending) journal without --allow-pending-journal -> exit 147
    let alt = sample_alt_pref_record();
    let journal = build_journal_for(
        &store_file,
        Some(&record),
        &alt,
        I18nLocalePrefJournalState::Prepared,
    );
    let journal_path = i18n_locale_pref_journal_path_for(&store_file);
    save_i18n_locale_pref_journal(&journal_path, &journal).expect("save journal");

    let j_digest = compute_i18n_locale_pref_journal_digest_hex(&journal).expect("journal digest");
    let j_ron = fs::read_to_string(&journal_path).expect("read journal");
    let j_recomputed = compute_i18n_locale_pref_domain_digest_hex(
        I18N_LOCALE_PREF_JOURNAL_DIGEST_DOMAIN,
        j_ron.as_bytes(),
    );
    assert_eq!(j_digest, j_recomputed);

    let (code_pending, stdout_pending, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "verify",
        store_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code_pending,
        i32::from(EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED)
    );
    let pending_parsed = parse_json(&stdout_pending);
    assert_eq!(j_bool(&pending_parsed, "ok"), Some(false));

    // With --allow-pending-journal and matching --expected-journal-digest -> exit 0
    let (code_allowed, stdout_allowed, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "verify",
        store_file.to_str().unwrap(),
        "--allow-pending-journal",
        "--expected-journal-digest",
        &j_digest,
        "--json",
    ]);
    assert_eq!(code_allowed, 0);
    let allowed_parsed = parse_json(&stdout_allowed);
    assert_eq!(j_bool(&allowed_parsed, "ok"), Some(true));

    // Missing file -> exit 149
    let missing_file = dir.path().join("does_not_exist.ron");
    let (code_missing, stdout_missing, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "verify",
        missing_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code_missing,
        i32::from(EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR)
    );
    let missing_parsed = parse_json(&stdout_missing);
    assert!(j_field(&missing_parsed, "code").is_some());

    // Corrupted RON syntax under verify -> exit 147 (integrity verification failure)
    let broken_file = dir.path().join("broken.ron");
    fs::write(&broken_file, "NOT_VALID_RON(((").expect("write broken ron");
    let (code_broken, stdout_broken, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "verify",
        broken_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code_broken,
        i32::from(EXIT_I18N_LOCALE_PREF_STORE_VERIFY_FAILED)
    );
    let broken_parsed = parse_json(&stdout_broken);
    assert_eq!(j_bool(&broken_parsed, "ok"), Some(false));

    // Corrupted RON syntax under audit -> exit 149 (IO/format error)
    let (code_audit_broken, stdout_audit_broken, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "audit",
        broken_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code_audit_broken,
        i32::from(EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR)
    );
    let audit_broken_parsed = parse_json(&stdout_audit_broken);
    assert!(j_field(&audit_broken_parsed, "code").is_some());

    // Invalid output format -> exit 149 (format error)
    let (code_bad_fmt, _, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "verify",
        store_file.to_str().unwrap(),
        "--format",
        "xml",
    ]);
    assert_eq!(
        code_bad_fmt,
        i32::from(EXIT_I18N_LOCALE_PREF_STORE_IO_OR_FORMAT_ERROR)
    );
}

#[test]
fn i18n_locale_pref_store_diff_zero_and_multi_field_with_policy_gates() {
    let dir = TempDir::new("i18n_locale_pref_diff");
    let left_file = dir.path().join("left.ron");
    let right_same = dir.path().join("right_same.ron");
    let right_diff = dir.path().join("right_diff.ron");

    let rec_a = sample_pref_record();
    let rec_b = sample_alt_pref_record();
    save_i18n_locale_pref_record(&left_file, &rec_a).expect("save left");
    save_i18n_locale_pref_record(&right_same, &rec_a).expect("save right_same");
    save_i18n_locale_pref_record(&right_diff, &rec_b).expect("save right_diff");

    // Zero diff with --fail-on-change -> exit 0
    let (code_zero, stdout_zero, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "diff",
        "--left",
        left_file.to_str().unwrap(),
        "--right",
        right_same.to_str().unwrap(),
        "--fail-on-change",
        "--json",
    ]);
    assert_eq!(code_zero, 0);
    let zero_parsed = parse_json(&stdout_zero);
    assert_eq!(j_bool(&zero_parsed, "changed"), Some(false));
    assert_eq!(j_bool(&zero_parsed, "digest_changed"), Some(false));
    assert_eq!(j_bool(&zero_parsed, "policy_ok"), Some(true));

    // Multi-field diff without policy gates -> exit 0, writes --out in ron
    let diff_out_ron = dir.path().join("out/diff.ron");
    let ron_diff = run_hub_args([
        "i18n-locale-pref-store",
        "diff",
        "--left",
        left_file.to_str().unwrap(),
        "--right",
        right_diff.to_str().unwrap(),
        "--ron",
        "--out",
        diff_out_ron.to_str().unwrap(),
    ])
    .expect("diff ron");
    assert_eq!(fs::read_to_string(&diff_out_ron).unwrap(), ron_diff);
    assert!(ron_diff.contains("primary_locale"));
    assert!(ron_diff.contains("typography.font_scale_percent"));
    assert!(ron_diff.contains("typography.layout_direction"));

    // Multi-field diff with --fail-on-primary-locale-change -> exit 148
    let (code_gate, stdout_gate, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "diff",
        "--left",
        left_file.to_str().unwrap(),
        "--right",
        right_diff.to_str().unwrap(),
        "--fail-on-primary-locale-change",
        "--fail-on-typography-change",
        "--json",
    ]);
    assert_eq!(
        code_gate,
        i32::from(EXIT_I18N_LOCALE_PREF_STORE_AUDIT_VIOLATION)
    );
    let gate_parsed = parse_json(&stdout_gate);
    assert_eq!(j_bool(&gate_parsed, "policy_ok"), Some(false));
    assert_eq!(j_bool(&gate_parsed, "digest_changed"), Some(true));
    assert!(
        j_field(&gate_parsed, "entries")
            .and_then(|v| v.as_array().ok())
            .map(|a| a.len())
            .unwrap_or(0)
            >= 8
    );
}

#[test]
fn i18n_locale_pref_store_audit_pass_and_violation_exit_148() {
    let dir = TempDir::new("i18n_locale_pref_audit");
    let store_file = dir.path().join("locale_preferences.ron");
    let record = sample_pref_record();
    save_i18n_locale_pref_record(&store_file, &record).expect("save pref record");

    // Compliant audit -> exit 0
    let audit_out = dir.path().join("out/audit_ok.json");
    let (code_ok, stdout_ok, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "audit",
        store_file.to_str().unwrap(),
        "--allowed-locale",
        "zh-Hans-CN",
        "--allowed-locale",
        "zh-Hant-TW",
        "--allowed-locale",
        "en-US",
        "--required-fallback",
        "en-US",
        "--min-font-scale",
        "80",
        "--max-font-scale",
        "150",
        "--min-line-height",
        "110",
        "--max-line-height",
        "160",
        "--require-script-fallback",
        "--disallow-rtl",
        "--require-updated-by",
        "--json",
        "--out",
        audit_out.to_str().unwrap(),
    ]);
    assert_eq!(code_ok, 0);
    assert_eq!(
        fs::read_to_string(&audit_out).unwrap(),
        stdout_ok.trim_end()
    );
    let ok_parsed = parse_json(&stdout_ok);
    assert_eq!(j_bool(&ok_parsed, "ok"), Some(true));
    assert_eq!(j_u64(&ok_parsed, "violation_count"), Some(0));

    // Violating audit (wrong whitelist, missing required fallback, font_scale > max, pending journal) -> exit 148
    let alt = sample_alt_pref_record();
    let journal = build_journal_for(
        &store_file,
        Some(&record),
        &alt,
        I18nLocalePrefJournalState::Prepared,
    );
    let journal_path = i18n_locale_pref_journal_path_for(&store_file);
    save_i18n_locale_pref_journal(&journal_path, &journal).expect("save pending journal");

    let (code_fail, stdout_fail, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "audit",
        store_file.to_str().unwrap(),
        "--allowed-locale",
        "en-US",
        "--required-fallback",
        "ja-JP",
        "--max-font-scale",
        "100",
        "--max-line-height",
        "120",
        "--json",
    ]);
    assert_eq!(
        code_fail,
        i32::from(EXIT_I18N_LOCALE_PREF_STORE_AUDIT_VIOLATION)
    );
    let fail_parsed = parse_json(&stdout_fail);
    assert_eq!(j_bool(&fail_parsed, "ok"), Some(false));
    assert!(j_u64(&fail_parsed, "violation_count").unwrap_or(0) >= 4);
}

#[test]
fn i18n_locale_pref_store_recover_dry_run_and_atomic_restore_with_cleanup() {
    let dir = TempDir::new("i18n_locale_pref_recover");
    let store_file = dir.path().join("locale_preferences.ron");
    let previous = sample_pref_record();
    let candidate = sample_alt_pref_record();

    // Simulate a torn write: main file is corrupted, while a Prepared rollback journal holds valid previous state
    fs::write(&store_file, "CORRUPTED_TORN_WRITE!!!").expect("write corrupted main file");
    let journal = build_journal_for(
        &store_file,
        Some(&previous),
        &candidate,
        I18nLocalePrefJournalState::Prepared,
    );
    let journal_path = i18n_locale_pref_journal_path_for(&store_file);
    save_i18n_locale_pref_journal(&journal_path, &journal).expect("save rollback journal");

    // 1. Dry-run recover: must not modify store_file or remove journal
    let dry_out = dir.path().join("out/recover_dry.json");
    let (code_dry, stdout_dry, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "recover",
        store_file.to_str().unwrap(),
        "--dry-run",
        "--json",
        "--out",
        dry_out.to_str().unwrap(),
    ]);
    assert_eq!(code_dry, 0);
    assert_eq!(fs::read_to_string(&dry_out).unwrap(), stdout_dry.trim_end());
    let dry_parsed = parse_json(&stdout_dry);
    assert_eq!(j_bool(&dry_parsed, "dry_run"), Some(true));
    assert_eq!(j_str(&dry_parsed, "outcome"), Some("restored_previous"));
    assert_eq!(
        fs::read_to_string(&store_file).unwrap(),
        "CORRUPTED_TORN_WRITE!!!"
    );
    assert!(journal_path.exists());

    // 2. Real atomic recover with --apply and --cleanup-journal
    let real_out = dir.path().join("out/recover_apply.ron");
    let (code_real, stdout_real, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "recover",
        store_file.to_str().unwrap(),
        "--apply",
        "--cleanup-journal",
        "--ron",
        "--out",
        real_out.to_str().unwrap(),
    ]);
    assert_eq!(code_real, 0);
    assert_eq!(
        fs::read_to_string(&real_out).unwrap().trim_end(),
        stdout_real.trim_end()
    );
    assert!(stdout_real.contains("restored_previous"));
    assert!(!journal_path.exists(), "journal should be cleaned up");

    // Restored main file must parse cleanly and match `previous`
    let restored_raw = fs::read_to_string(&store_file).expect("read restored file");
    let restored_rec = parse_i18n_locale_pref_ron_str(&restored_raw).expect("parse restored");
    assert_eq!(restored_rec, previous);

    // Subsequent strict verify must pass with exit 0
    let (code_verify, stdout_verify, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "verify",
        store_file.to_str().unwrap(),
        "--strict",
        "--json",
    ]);
    assert_eq!(code_verify, 0);
    let v_parsed = parse_json(&stdout_verify);
    assert_eq!(j_bool(&v_parsed, "ok"), Some(true));

    // Also verify text output on no-journal recover
    let (code_noop, stdout_noop, _) = run_hub_bin(&[
        "i18n-locale-pref-store",
        "recover",
        store_file.to_str().unwrap(),
        "--format",
        "text",
    ]);
    assert_eq!(code_noop, 0);
    assert!(stdout_noop.contains("no_pending_journal"));

    // Verify usage path is deterministic
    let help_out = run_hub_args(["i18n-locale-pref-store", "--help"]).expect("help");
    assert!(help_out.contains("i18n-locale-pref-store inspect"));
    assert!(help_out.contains("i18n-locale-pref-store recover"));
}
