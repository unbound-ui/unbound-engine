use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_assets::{
    FontAssetDescriptor, FontCoverageAuditReport, FontFallbackRegistry, FontRole, FontScript,
    TofuSeverity, UnicodeRangeSet,
};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_FONT_AUDIT_CRITICAL, EXIT_I18N_FONT_AUDIT_FAILED, EXIT_I18N_FONT_AUDIT_WARNING,
    EXIT_IO, EXIT_OK, HubError, run_hub_args,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write fixture file");
}

fn build_multilingual_registry() -> FontFallbackRegistry {
    let latin = FontAssetDescriptor::new(
        "font.latin.regular",
        "fonts/inter-regular.ttf",
        "Inter",
        FontRole::Primary,
        UnicodeRangeSet::latin_extended(),
    )
    .expect("latin descriptor")
    .with_script(FontScript::Latin)
    .with_locale("en")
    .expect("en locale");

    let cjk = FontAssetDescriptor::new(
        "font.cjk.hans",
        "fonts/noto-sans-sc.otf",
        "Noto Sans SC",
        FontRole::ScriptFallback,
        UnicodeRangeSet::cjk_unified(),
    )
    .expect("cjk descriptor")
    .with_script(FontScript::HanSimplified);

    let arabic = FontAssetDescriptor::new(
        "font.rtl.arabic",
        "fonts/noto-sans-arabic.ttf",
        "Noto Sans Arabic",
        FontRole::ScriptFallback,
        UnicodeRangeSet::arabic_rtl(),
    )
    .expect("arabic descriptor")
    .with_script(FontScript::Arabic);

    let symbols = FontAssetDescriptor::new(
        "font.symbols.ui",
        "fonts/ui-symbols.ttf",
        "UI Symbols",
        FontRole::SymbolFallback,
        UnicodeRangeSet::common_symbols(),
    )
    .expect("symbols descriptor")
    .with_script(FontScript::Symbols);

    FontFallbackRegistry::builder()
        .with_default_locale("en-US")
        .add_fonts([latin, cjk, arabic, symbols])
        .add_locale_rule("en-US", ["font.latin.regular"])
        .add_locale_rule("zh-CN", ["font.cjk.hans", "font.latin.regular"])
        .add_locale_rule("ar-SA", ["font.rtl.arabic", "font.latin.regular"])
        .set_global_fallbacks(["font.symbols.ui"])
        .build()
        .expect("build multilingual registry")
}

fn sample_zh_loc_ron() -> &'static str {
    concat!(
        "(\n",
        "    schema_version: 1,\n",
        "    locale: \"zh-CN\",\n",
        "    metadata: (\n",
        "        domain: Some(\"game.ui\"),\n",
        "        author: Some(\"loc-team\"),\n",
        "        fallback_locale: Some(\"en-US\"),\n",
        "        revision: 1,\n",
        "        tags: [\"hud\"],\n",
        "    ),\n",
        "    entries: {\n",
        "        \"ui.title\": (\n",
        "            text: \"你好 World →\",\n",
        "            plurals: {},\n",
        "            variants: {},\n",
        "            context: None,\n",
        "        ),\n",
        "        \"ui.play\": (\n",
        "            text: \"开始游戏\",\n",
        "            plurals: {},\n",
        "            variants: {},\n",
        "            context: None,\n",
        "        ),\n",
        "    },\n",
        ")\n",
    )
}

fn sample_ar_loc_json() -> &'static str {
    r#"{
  "locale": "ar-SA",
  "entries": {
    "ui.greeting": "مرحبا العالم",
    "ui.play": {
      "text": "ابدأ اللعب →"
    }
  }
}
"#
}

#[test]
fn full_coverage_passes_with_zero_exit_and_roundtrips_ron_and_json() {
    let dir = TempDir::new("i18n_font_audit_ok");
    let registry = build_multilingual_registry();
    let reg_ron_path = dir.path().join("fonts.ron");
    let reg_json_path = dir.path().join("fonts.json");
    let zh_path = dir.path().join("zh-CN.loc.ron");
    let ar_path = dir.path().join("ar-SA.loc.json");
    let out_ron_path = dir.path().join("out/zh-report.ron");
    let out_json_path = dir.path().join("out/multi-report.json");

    write_file(
        &reg_ron_path,
        &registry.to_canonical_ron().expect("serialize registry RON"),
    );
    write_file(&reg_json_path, &registry.to_deterministic_json(true));
    write_file(&zh_path, sample_zh_loc_ron());
    write_file(&ar_path, sample_ar_loc_json());

    let reg_ron_s = reg_ron_path.to_string_lossy().into_owned();
    let reg_json_s = reg_json_path.to_string_lossy().into_owned();
    let zh_s = zh_path.to_string_lossy().into_owned();
    let ar_s = ar_path.to_string_lossy().into_owned();
    let out_ron_s = out_ron_path.to_string_lossy().into_owned();
    let out_json_s = out_json_path.to_string_lossy().into_owned();

    // 1. Single-locale RON export roundtrips directly via FontCoverageAuditReport::from_ron_str
    let ron_stdout = run_hub_args([
        "i18n-font-audit",
        "audit",
        "--registry",
        &reg_ron_s,
        "--input",
        &zh_s,
        "--format",
        "ron",
        "--out",
        &out_ron_s,
    ])
    .expect("zh-CN full coverage audit should pass");

    let exported_ron = fs::read_to_string(&out_ron_path).expect("read exported RON");
    assert!(!exported_ron.contains('\r'), "exported RON must use LF");
    assert!(
        exported_ron.ends_with('\n'),
        "exported RON must end with LF"
    );
    assert_eq!(exported_ron.trim_end(), ron_stdout.trim_end());

    let parsed_report =
        FontCoverageAuditReport::from_ron_str(&exported_ron).expect("RON roundtrip must pass");
    assert!(parsed_report.verify_self_digest());
    assert_eq!(parsed_report.missing_glyph_occurrences, 0);
    assert_eq!(parsed_report.coverage_bps, 10_000);
    assert_eq!(parsed_report.severity, TofuSeverity::Info);
    assert!(parsed_report.fallback_glyph_occurrences > 0);

    // 2. Multi-locale (CJK + RTL + Symbols) JSON export using JSON registry config
    let json_stdout = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_json_s,
        "--input",
        &zh_s,
        "--input",
        &ar_s,
        "--format",
        "json",
        "--out",
        &out_json_s,
    ])
    .expect("multi-locale full coverage audit should pass");

    let exported_json = fs::read_to_string(&out_json_path).expect("read exported JSON");
    assert!(!exported_json.contains('\r'), "exported JSON must use LF");
    assert!(
        exported_json.ends_with('\n'),
        "exported JSON must end with LF"
    );
    assert_eq!(exported_json.trim_end(), json_stdout.trim_end());

    let parsed = parse_json(&exported_json);
    let obj = parsed.as_object().expect("json object");
    assert_eq!(
        obj.get("status").expect("status").as_str().expect("str"),
        "ok"
    );
    assert_eq!(
        obj.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("u64"),
        u64::from(EXIT_OK)
    );
    assert_eq!(
        obj.get("locale_count")
            .expect("locale_count")
            .as_u64()
            .expect("u64"),
        2
    );
    assert_eq!(
        obj.get("total_missing_glyph_occurrences")
            .expect("total_missing_glyph_occurrences")
            .as_u64()
            .expect("u64"),
        0
    );

    // 3. Binary invocation exits with 0
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "i18n-font-audit",
            "resolve",
            "--registry",
            &reg_ron_s,
            "--locale",
            "zh-CN",
            "--locale",
            "ar-SA",
            "--format",
            "json",
        ])
        .output()
        .expect("spawn unbound-engine-hub binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_OK)),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let resolve_json = parse_json(
        String::from_utf8(output.stdout)
            .expect("utf8 stdout")
            .trim(),
    );
    assert_eq!(
        resolve_json
            .as_object()
            .expect("obj")
            .get("locale_count")
            .expect("locale_count")
            .as_u64()
            .expect("u64"),
        2
    );
}

#[test]
fn missing_glyphs_and_strict_gates_return_dedicated_nonzero_exit_codes() {
    let dir = TempDir::new("i18n_font_audit_gates");
    let registry = build_multilingual_registry();
    let reg_path = dir.path().join("fonts.ron");
    let warn_loc_path = dir.path().join("warn.json");
    let crit_loc_path = dir.path().join("crit.json");
    let info_loc_path = dir.path().join("info.json");

    write_file(
        &reg_path,
        &registry.to_canonical_ron().expect("serialize registry RON"),
    );
    // 1 missing CJK glyph out of ~30 latin glyphs in en-US -> Warning when threshold is 5000 bps
    write_file(
        &warn_loc_path,
        r#"{
  "locale": "en-US",
  "entries": {
    "ui.note": "Hello world from unbound engine 龍"
  }
}
"#,
    );
    // 100% missing glyphs in en-US -> Critical
    write_file(
        &crit_loc_path,
        r#"{
  "locale": "en-US",
  "entries": {
    "ui.broken": "龍鳳麒麟"
  }
}
"#,
    );
    // Fallback used (0 missing) in zh-CN -> Info
    write_file(
        &info_loc_path,
        r#"{
  "locale": "zh-CN",
  "entries": {
    "ui.mixed": "你好 World"
  }
}
"#,
    );

    let reg_s = reg_path.to_string_lossy().into_owned();
    let warn_s = warn_loc_path.to_string_lossy().into_owned();
    let crit_s = crit_loc_path.to_string_lossy().into_owned();
    let info_s = info_loc_path.to_string_lossy().into_owned();

    // Critical missing glyphs fail by default with EXIT_I18N_FONT_AUDIT_CRITICAL
    let crit_err = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_s,
        "--input",
        &crit_s,
        "--format",
        "json",
    ])
    .expect_err("critical missing glyphs must fail");
    assert_eq!(crit_err.exit_code(), EXIT_I18N_FONT_AUDIT_CRITICAL);
    assert!(matches!(crit_err, HubError::I18nFontAuditCritical { .. }));
    let crit_json = parse_json(&crit_err.to_string());
    assert_eq!(
        crit_json
            .as_object()
            .expect("obj")
            .get("overall_severity")
            .expect("overall_severity")
            .as_str()
            .expect("str"),
        "critical"
    );

    // Warning passes without --fail-on-warning, fails with --fail-on-warning
    let warn_ok = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_s,
        "--input",
        &warn_s,
        "--critical-missing-ratio-bps",
        "5000",
        "--format",
        "json",
    ])
    .expect("warning should pass without --fail-on-warning");
    assert_eq!(
        parse_json(&warn_ok)
            .as_object()
            .expect("obj")
            .get("overall_severity")
            .expect("overall_severity")
            .as_str()
            .expect("str"),
        "warning"
    );

    let warn_err = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_s,
        "--input",
        &warn_s,
        "--critical-missing-ratio-bps",
        "5000",
        "--fail-on-warning",
        "--format",
        "json",
    ])
    .expect_err("warning must fail under --fail-on-warning");
    assert_eq!(warn_err.exit_code(), EXIT_I18N_FONT_AUDIT_WARNING);
    assert!(matches!(warn_err, HubError::I18nFontAuditWarning { .. }));

    // Info (fallback used) fails under --strict
    let strict_err = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_s,
        "--input",
        &info_s,
        "--strict",
        "--format",
        "json",
    ])
    .expect_err("fallback usage must fail under --strict");
    assert_eq!(strict_err.exit_code(), EXIT_I18N_FONT_AUDIT_WARNING);

    // Binary exit code verification on critical missing glyphs
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "i18n-font-audit",
            "--registry",
            &reg_s,
            "--input",
            &crit_s,
            "--format",
            "json",
        ])
        .output()
        .expect("spawn binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_I18N_FONT_AUDIT_CRITICAL))
    );
}

#[test]
fn output_is_byte_identical_across_input_order_and_crlf_lf() {
    let dir = TempDir::new("i18n_font_audit_det");
    let registry = build_multilingual_registry();
    let reg_lf = registry.to_canonical_ron().expect("serialize registry RON");
    let reg_crlf = reg_lf.replace('\n', "\r\n");

    let reg_lf_path = dir.path().join("lf/fonts.ron");
    let reg_crlf_path = dir.path().join("crlf/fonts.ron");
    let zh_lf_path = dir.path().join("lf/zh.loc.ron");
    let ar_lf_path = dir.path().join("lf/ar.loc.json");
    let zh_crlf_path = dir.path().join("crlf/zh.loc.ron");
    let ar_crlf_path = dir.path().join("crlf/ar.loc.json");

    write_file(&reg_lf_path, &reg_lf);
    write_file(&reg_crlf_path, &reg_crlf);
    write_file(&zh_lf_path, sample_zh_loc_ron());
    write_file(&ar_lf_path, sample_ar_loc_json());
    write_file(&zh_crlf_path, &sample_zh_loc_ron().replace('\n', "\r\n"));
    write_file(&ar_crlf_path, &sample_ar_loc_json().replace('\n', "\r\n"));

    let out_a_path = dir.path().join("out/a.json");
    let out_b_path = dir.path().join("out/b.json");
    let out_ron_a = dir.path().join("out/a.ron");
    let out_ron_b = dir.path().join("out/b.ron");

    let json_a = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_lf_path.to_string_lossy(),
        "--input",
        &zh_lf_path.to_string_lossy(),
        "--input",
        &ar_lf_path.to_string_lossy(),
        "--format",
        "json",
        "--out",
        &out_a_path.to_string_lossy(),
    ])
    .expect("run A should pass");

    let json_b = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_crlf_path.to_string_lossy(),
        "--input",
        &ar_crlf_path.to_string_lossy(),
        "--input",
        &zh_crlf_path.to_string_lossy(),
        "--format",
        "json",
        "--out",
        &out_b_path.to_string_lossy(),
    ])
    .expect("run B should pass");

    assert_eq!(
        json_a, json_b,
        "JSON stdout must be byte-identical across input order and CRLF/LF"
    );
    assert_eq!(
        fs::read(&out_a_path).expect("read out_a"),
        fs::read(&out_b_path).expect("read out_b"),
        "JSON --out files must be byte-identical across input order and CRLF/LF"
    );

    let ron_a = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_lf_path.to_string_lossy(),
        "--input",
        &zh_lf_path.to_string_lossy(),
        "--input",
        &ar_lf_path.to_string_lossy(),
        "--format",
        "ron",
        "--out",
        &out_ron_a.to_string_lossy(),
    ])
    .expect("ron run A should pass");

    let ron_b = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &reg_crlf_path.to_string_lossy(),
        "--input",
        &ar_crlf_path.to_string_lossy(),
        "--input",
        &zh_crlf_path.to_string_lossy(),
        "--format",
        "ron",
        "--out",
        &out_ron_b.to_string_lossy(),
    ])
    .expect("ron run B should pass");

    assert_eq!(
        ron_a, ron_b,
        "RON stdout must be byte-identical across input order and CRLF/LF"
    );
    assert_eq!(
        fs::read(&out_ron_a).expect("read out_ron_a"),
        fs::read(&out_ron_b).expect("read out_ron_b"),
        "RON --out files must be byte-identical across input order and CRLF/LF"
    );
}

#[test]
fn missing_files_invalid_payloads_and_tampered_digests_return_structured_diagnostics() {
    let dir = TempDir::new("i18n_font_audit_errors");
    let registry = build_multilingual_registry();
    let valid_reg_path = dir.path().join("valid.ron");
    let tampered_reg_path = dir.path().join("tampered.ron");
    let bad_json_path = dir.path().join("bad.json");
    let valid_loc_path = dir.path().join("loc.json");
    let missing_path = dir.path().join("does-not-exist.ron");

    let reg_ron = registry.to_canonical_ron().expect("serialize registry RON");
    let tampered_ron = reg_ron.replace(
        &registry.config_digest_hex(),
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    );

    write_file(&valid_reg_path, &reg_ron);
    write_file(&tampered_reg_path, &tampered_ron);
    write_file(&bad_json_path, "{ not valid json");
    write_file(&valid_loc_path, sample_ar_loc_json());

    // 1. Missing input file -> EXIT_IO
    let missing_err = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &valid_reg_path.to_string_lossy(),
        "--input",
        &missing_path.to_string_lossy(),
        "--format",
        "json",
    ])
    .expect_err("missing input file must fail");
    assert_eq!(missing_err.exit_code(), EXIT_IO);
    let missing_json = parse_json(&missing_err.to_string());
    assert_eq!(
        missing_json
            .as_object()
            .expect("obj")
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "failed"
    );

    // 2. Invalid JSON localization input -> EXIT_I18N_FONT_AUDIT_FAILED
    let bad_json_err = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &valid_reg_path.to_string_lossy(),
        "--input",
        &bad_json_path.to_string_lossy(),
        "--format",
        "json",
    ])
    .expect_err("invalid JSON input must fail");
    assert_eq!(bad_json_err.exit_code(), EXIT_I18N_FONT_AUDIT_FAILED);
    let bad_json = parse_json(&bad_json_err.to_string());
    assert_eq!(
        bad_json
            .as_object()
            .expect("obj")
            .get("error_code")
            .expect("error_code")
            .as_str()
            .expect("str"),
        "FONT_AUDIT_LOC_JSON_INVALID"
    );

    // 3. Tampered registry fingerprint -> EXIT_I18N_FONT_AUDIT_FAILED
    let tampered_err = run_hub_args([
        "i18n-font-audit",
        "--registry",
        &tampered_reg_path.to_string_lossy(),
        "--input",
        &valid_loc_path.to_string_lossy(),
        "--format",
        "json",
    ])
    .expect_err("tampered registry digest must fail");
    assert_eq!(tampered_err.exit_code(), EXIT_I18N_FONT_AUDIT_FAILED);
    let tampered_json = parse_json(&tampered_err.to_string());
    assert_eq!(
        tampered_json
            .as_object()
            .expect("obj")
            .get("error_code")
            .expect("error_code")
            .as_str()
            .expect("str"),
        "FONT_REGISTRY_DIGEST_MISMATCH"
    );
}
