use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
    I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
    I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME,
    I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_DIR_NAME, I18nFontEntryDelta,
    I18nFontFallbackDeltaFontEntry, I18nFontFallbackDeltaOpKind,
    I18nFontFallbackDeltaPatchBuildParams, I18nFontFallbackDeltaPatchRecord,
    I18nFontFallbackDeltaRole, I18nFontFallbackDeltaScript, I18nLocaleChainDelta,
    I18nLocaleFallbackChainDelta, I18nScriptChainDelta,
    i18n_font_fallback_delta_patch_history_file_name, run_hub_args,
    save_i18n_font_fallback_delta_patch_record,
};

use super::{TempDir, parse_json};

fn json_str<'a>(val: &'a ParsedJson, key: &str) -> Option<&'a str> {
    val.as_object().ok()?.get(key)?.as_str().ok()
}

fn json_i64(val: &ParsedJson, key: &str) -> Option<i64> {
    val.as_object().ok()?.get(key)?.as_i64().ok()
}

fn json_bool(val: &ParsedJson, key: &str) -> Option<bool> {
    val.as_object().ok()?.get(key)?.as_bool().ok()
}

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_font(id: &str, cov_bps: u32) -> I18nFontFallbackDeltaFontEntry {
    let mut scripts = BTreeSet::new();
    scripts.insert(I18nFontFallbackDeltaScript::HanSimplified);
    scripts.insert(I18nFontFallbackDeltaScript::Latin);
    let mut locales = BTreeSet::new();
    locales.insert(String::from("zh-CN"));
    I18nFontFallbackDeltaFontEntry {
        font_id: id.to_owned(),
        family_name: format!("Font {id}"),
        asset_virtual_path: format!("fonts/{id}.otf"),
        role: I18nFontFallbackDeltaRole::ScriptFallback,
        weight_class: 400,
        italic: false,
        size_adjust_bps: 10_000,
        scripts,
        locales,
        min_coverage_bps: cov_bps,
        font_blake3_hex: hex64('a'),
    }
}

fn build_clean_record(
    seq: u64,
    patch_id: &str,
    parent_hex: &str,
    default_locale: &str,
    cov_bps: u32,
    approved: bool,
) -> I18nFontFallbackDeltaPatchRecord {
    let font_id = format!("noto-sc-v{seq}");
    let mut font_deltas = BTreeMap::new();
    font_deltas.insert(
        font_id.clone(),
        I18nFontEntryDelta {
            font_id: font_id.clone(),
            op: I18nFontFallbackDeltaOpKind::Add,
            before: None,
            after: Some(make_font(&font_id, cov_bps)),
            reason: format!("add font {font_id}"),
        },
    );
    let mut locale_chain_deltas = BTreeMap::new();
    locale_chain_deltas.insert(
        String::from("zh-CN"),
        I18nLocaleChainDelta {
            locale_tag: String::from("zh-CN"),
            op: I18nFontFallbackDeltaOpKind::Add,
            before_chain: None,
            after_chain: Some(vec![font_id.clone()]),
            reason: String::from("bind zh-CN fallback chain"),
        },
    );
    let mut script_chain_deltas = BTreeMap::new();
    script_chain_deltas.insert(
        I18nFontFallbackDeltaScript::HanSimplified,
        I18nScriptChainDelta {
            script: I18nFontFallbackDeltaScript::HanSimplified,
            op: I18nFontFallbackDeltaOpKind::Add,
            before_chain: None,
            after_chain: Some(vec![font_id.clone()]),
            reason: String::from("bind han simplified script chain"),
        },
    );
    let mut locale_fallback_chain_deltas = BTreeMap::new();
    locale_fallback_chain_deltas.insert(
        String::from("zh-SG"),
        I18nLocaleFallbackChainDelta {
            locale_tag: String::from("zh-SG"),
            op: I18nFontFallbackDeltaOpKind::Add,
            before_locales: None,
            after_locales: Some(vec![String::from("zh-CN")]),
            reason: String::from("zh-SG falls back to zh-CN"),
        },
    );

    let rec = I18nFontFallbackDeltaPatchRecord::build(I18nFontFallbackDeltaPatchBuildParams {
        seq,
        patch_id: patch_id.to_owned(),
        logical_tick: seq * 200,
        rollback_of_seq: None,
        rollback_of_patch_id: None,
        base_baseline_id: String::from("baseline-i18n-prod"),
        base_baseline_sequence: seq - 1,
        base_baseline_blake3_hex: hex64('1'),
        target_baseline_sequence: seq,
        target_default_locale: default_locale.to_owned(),
        target_default_fallback_font_id: Some(font_id.clone()),
        target_global_fallbacks: Some(vec![font_id]),
        font_deltas,
        locale_chain_deltas,
        script_chain_deltas,
        locale_fallback_chain_deltas,
        tags: [String::from("cjk-release")].into_iter().collect(),
        notes: format!("clean patch seq {seq}"),
        parent_state_chain_blake3_hex: parent_hex.to_owned(),
    })
    .expect("build clean record");

    if approved {
        rec.with_approval("release-bot", seq * 200 + 10, "approved for release")
            .expect("approve record")
    } else {
        rec
    }
}

#[test]
fn inspect_verify_strict_seq_and_formats_work_end_to_end() {
    let dir = TempDir::new("i18n_font_delta_inspect_verify");
    let store = dir.path().join("store");

    let r1 = build_clean_record(
        1,
        "patch-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        "en-US",
        9_800,
        true,
    );
    let r2 = build_clean_record(
        2,
        "patch-02",
        &r1.state_chain_blake3_hex,
        "en-US",
        9_700,
        true,
    );
    save_i18n_font_fallback_delta_patch_record(&store, &r1).expect("save r1");
    save_i18n_font_fallback_delta_patch_record(&store, &r2).expect("save r2");

    let out_json = dir.path().join("inspect.json");
    let inspect_out = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("inspect"),
        store.to_string_lossy().into_owned(),
        String::from("--json"),
        String::from("--out"),
        out_json.to_string_lossy().into_owned(),
    ])
    .expect("inspect json");
    let parsed = parse_json(&inspect_out);
    assert_eq!(json_str(&parsed, "integrity_status"), Some("Healthy"));
    assert_eq!(json_i64(&parsed, "history_valid_count"), Some(2));
    assert_eq!(json_i64(&parsed, "hash_chain_broken_links"), Some(0));
    assert!(out_json.is_file());

    let ron_out = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("verify"),
        String::from("--store"),
        store.to_string_lossy().into_owned(),
        String::from("--strict"),
        String::from("--require-approved"),
        String::from("--ron"),
    ])
    .expect("verify strict ron");
    assert!(ron_out.contains("verified: true"));

    let seq_out = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("verify"),
        store.to_string_lossy().into_owned(),
        String::from("--seq"),
        String::from("1"),
        String::from("--json"),
    ])
    .expect("verify seq 1");
    let seq_parsed = parse_json(&seq_out);
    assert_eq!(json_bool(&seq_parsed, "verified"), Some(true));
    assert_eq!(json_i64(&seq_parsed, "target_seq"), Some(1));
}

#[test]
fn verify_detects_broken_hash_chain_and_tampered_digest() {
    let dir = TempDir::new("i18n_font_delta_broken_chain");
    let store = dir.path().join("store");

    let r1 = build_clean_record(
        1,
        "patch-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        "en-US",
        9_800,
        true,
    );
    // 故意使用错误的 parent_state_chain_blake3_hex 制造哈希链断链
    let r2_broken = build_clean_record(2, "patch-02", &hex64('f'), "en-US", 9_700, true);
    save_i18n_font_fallback_delta_patch_record(&store, &r1).expect("save r1");
    save_i18n_font_fallback_delta_patch_record(&store, &r2_broken).expect("save r2_broken");

    let err = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("verify"),
        store.to_string_lossy().into_owned(),
        String::from("--json"),
    ])
    .expect_err("broken hash chain must fail verify");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(matches!(
        err,
        HubError::I18nFontFallbackDeltaPatchStoreVerifyFailed { .. }
    ));
    let parsed = parse_json(&err.to_string());
    assert_eq!(json_bool(&parsed, "verified"), Some(false));
    assert_eq!(json_i64(&parsed, "hash_chain_broken_links"), Some(1));

    // 篡改 active 文件内容，触发摘要不匹配
    let active_path = store.join(I18N_FONT_FALLBACK_DELTA_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    fs::write(&active_path, raw.replace("clean patch seq 2", "tampered")).expect("tamper active");
    let err2 = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("verify"),
        store.to_string_lossy().into_owned(),
    ])
    .expect_err("tampered active must fail verify");
    assert_eq!(
        err2.exit_code(),
        EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(err2.to_string().contains("content_blake3_hex mismatch"));
}

#[test]
fn diff_and_audit_enforce_policy_gates_and_exit_code_130() {
    let dir = TempDir::new("i18n_font_delta_diff_audit");
    let store = dir.path().join("store");

    let r1 = build_clean_record(
        1,
        "patch-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        "en-US",
        9_800,
        true,
    );
    // seq 2 变更默认 locale、降低覆盖率且未审批
    let r2 = build_clean_record(
        2,
        "patch-02",
        &r1.state_chain_blake3_hex,
        "zh-CN",
        7_500,
        false,
    );
    save_i18n_font_fallback_delta_patch_record(&store, &r1).expect("save r1");
    save_i18n_font_fallback_delta_patch_record(&store, &r2).expect("save r2");

    // 无门禁时 diff 与 audit 应成功
    let diff_ok = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("diff"),
        store.to_string_lossy().into_owned(),
        String::from("--from"),
        String::from("1"),
        String::from("--to"),
        String::from("2"),
        String::from("--json"),
    ])
    .expect("diff ok");
    let diff_parsed = parse_json(&diff_ok);
    assert_eq!(json_bool(&diff_parsed, "changed"), Some(true));
    assert_eq!(json_bool(&diff_parsed, "chain_linked_directly"), Some(true));
    assert_eq!(
        json_bool(&diff_parsed, "default_locale_changed"),
        Some(true)
    );

    // 开启策略门禁后 diff 应返回 130
    let diff_err = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("diff"),
        store.to_string_lossy().into_owned(),
        String::from("--fail-on-default-locale-change"),
        String::from("--fail-on-unapproved"),
        String::from("--min-coverage-bps"),
        String::from("9000"),
        String::from("--json"),
    ])
    .expect_err("diff policy violation");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // 开启策略门禁后 audit 应返回 130
    let audit_err = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("audit"),
        store.to_string_lossy().into_owned(),
        String::from("--require-approved"),
        String::from("--disallow-default-locale-change"),
        String::from("--min-coverage-bps"),
        String::from("9000"),
        String::from("--json"),
    ])
    .expect_err("audit policy violation");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );
    let audit_parsed = parse_json(&audit_err.to_string());
    assert_eq!(json_bool(&audit_parsed, "compliant"), Some(false));
    assert_eq!(json_i64(&audit_parsed, "unapproved_count"), Some(1));
}

#[test]
fn prune_protects_active_seq_and_supports_dry_run_and_clean_tmp() {
    let dir = TempDir::new("i18n_font_delta_prune");
    let store = dir.path().join("store");

    let r1 = build_clean_record(
        1,
        "patch-01",
        I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        "en-US",
        9_800,
        true,
    );
    let r2 = build_clean_record(
        2,
        "patch-02",
        &r1.state_chain_blake3_hex,
        "en-US",
        9_800,
        true,
    );
    let r3 = build_clean_record(
        3,
        "patch-03",
        &r2.state_chain_blake3_hex,
        "en-US",
        9_800,
        true,
    );
    save_i18n_font_fallback_delta_patch_record(&store, &r1).expect("save r1");
    save_i18n_font_fallback_delta_patch_record(&store, &r2).expect("save r2");
    save_i18n_font_fallback_delta_patch_record(&store, &r3).expect("save r3");

    let q_dir = store.join(I18N_FONT_FALLBACK_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&q_dir).expect("create quarantine");
    fs::write(q_dir.join("q1.quarantine"), "bad1").expect("write q1");
    fs::write(q_dir.join("q2.quarantine"), "bad2").expect("write q2");
    fs::write(store.join("stale.tmp"), "tmp").expect("write tmp");

    let dry_out = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("prune"),
        store.to_string_lossy().into_owned(),
        String::from("--max-history"),
        String::from("1"),
        String::from("--max-quarantine"),
        String::from("1"),
        String::from("--clean-tmp"),
        String::from("--dry-run"),
        String::from("--json"),
    ])
    .expect("prune dry-run");
    let dry_parsed = parse_json(&dry_out);
    assert_eq!(json_bool(&dry_parsed, "dry_run"), Some(true));
    assert_eq!(json_i64(&dry_parsed, "protected_active_seq"), Some(3));
    assert!(store.join("stale.tmp").exists());

    let real_out = run_hub_args(vec![
        String::from("i18n-font-fallback-delta-patch-store"),
        String::from("prune"),
        store.to_string_lossy().into_owned(),
        String::from("--max-history"),
        String::from("1"),
        String::from("--max-quarantine"),
        String::from("1"),
        String::from("--clean-tmp"),
        String::from("--json"),
    ])
    .expect("prune apply");
    let real_parsed = parse_json(&real_out);
    assert_eq!(json_i64(&real_parsed, "kept_history_count"), Some(1));
    assert_eq!(json_i64(&real_parsed, "kept_quarantine_count"), Some(1));
    assert!(!store.join("stale.tmp").exists());
    let active_hist = store
        .join(I18N_FONT_FALLBACK_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_font_fallback_delta_patch_history_file_name(
            3, "patch-03",
        ));
    assert!(active_hist.is_file());
}

#[test]
fn binary_exit_codes_for_missing_store_and_io_errors() {
    let exe = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let dir = TempDir::new("i18n_font_delta_bin_exit");
    let missing = dir.path().join("does-not-exist");

    let out = Command::new(exe)
        .args([
            "i18n-font-fallback-delta-patch-store",
            "inspect",
            &missing.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run hub binary");
    assert_eq!(
        out.status.code(),
        Some(i32::from(
            EXIT_I18N_FONT_FALLBACK_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed = parse_json(stdout.trim());
    assert_eq!(json_str(&parsed, "error_code"), Some("INSPECT_FAILED"));
}
