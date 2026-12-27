use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED,
    I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME,
    I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME,
    I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME,
    I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX, I18nLocaleCatalogDeltaAuditFinding,
    I18nLocaleCatalogDeltaAuditStatus, I18nLocaleCatalogDeltaOpKind,
    I18nLocaleCatalogDeltaPatchBuildParams, I18nLocaleCatalogDeltaPatchSnapshot,
    I18nLocaleCatalogDeltaPatchStoreAuditOptions, I18nLocaleCatalogDeltaPatchStoreDiffOptions,
    I18nLocaleCatalogDeltaPatchStoreInspectOptions,
    I18nLocaleCatalogDeltaPatchStoreIntegrityStatus, I18nLocaleCatalogDeltaPatchStoreOutputFormat,
    I18nLocaleCatalogDeltaPatchStorePruneOptions, I18nLocaleCatalogDeltaPatchStoreVerifyOptions,
    I18nLocaleMessageDelta, I18nLocaleMessageProtectionPolicy, I18nLocaleMessageRecord,
    I18nLocaleMessageStatus, I18nLocalePlaceholderType, I18nLocalePluralCategory,
    audit_i18n_locale_catalog_delta_patch_store_cli,
    diff_i18n_locale_catalog_delta_patch_store_cli,
    i18n_locale_catalog_delta_patch_history_file_name,
    inspect_i18n_locale_catalog_delta_patch_store_cli,
    prune_i18n_locale_catalog_delta_patch_store_cli, run_hub_args,
    save_i18n_locale_catalog_delta_patch_snapshot,
    verify_i18n_locale_catalog_delta_patch_store_cli,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_i18n_locale_catalog_delta_patch_store_it_{}_{}_{}",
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

fn make_record(
    key: &str,
    default_text: &str,
    plurals: Vec<(I18nLocalePluralCategory, &str)>,
    placeholders: Vec<(&str, I18nLocalePlaceholderType)>,
    max_char_width: Option<u32>,
    status: I18nLocaleMessageStatus,
    policy: I18nLocaleMessageProtectionPolicy,
) -> I18nLocaleMessageRecord {
    I18nLocaleMessageRecord::new(
        key,
        default_text,
        plurals
            .into_iter()
            .map(|(cat, s)| (cat, s.to_owned()))
            .collect(),
        placeholders
            .into_iter()
            .map(|(k, ty)| (k.to_owned(), ty))
            .collect(),
        max_char_width,
        status,
        policy,
        "integration test",
    )
    .expect("valid message record")
}

fn make_clean_snapshot(seq: u64, text_suffix: &str) -> I18nLocaleCatalogDeltaPatchSnapshot {
    let rec = make_record(
        "ui.bag.items",
        &format!("{{count}} items {text_suffix}"),
        vec![
            (
                I18nLocalePluralCategory::One,
                &format!("{{count}} item {text_suffix}"),
            ),
            (
                I18nLocalePluralCategory::Other,
                &format!("{{count}} items {text_suffix}"),
            ),
        ],
        vec![("count", I18nLocalePlaceholderType::Integer)],
        Some(48),
        I18nLocaleMessageStatus::Reviewed,
        I18nLocaleMessageProtectionPolicy::Standard,
    );
    let delta = I18nLocaleMessageDelta::new(
        "ui.bag.items",
        I18nLocaleCatalogDeltaOpKind::Add,
        None,
        Some(rec),
    )
    .expect("valid delta");

    I18nLocaleCatalogDeltaPatchSnapshot::build(I18nLocaleCatalogDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: format!("locale-catalog-patch-v{seq}"),
        base_catalog_id: String::from("main-ui"),
        target_catalog_id: String::from("main-ui"),
        base_locale: String::from("en-US"),
        target_locale: String::from("en-US"),
        base_fallback_locale: String::from("en"),
        target_fallback_locale: String::from("en"),
        base_catalog_blake3_hex: hex_of(&format!("base-{seq}")),
        target_catalog_blake3_hex: hex_of(&format!("target-{seq}")),
        message_deltas: vec![delta],
        extra_audit_findings: Vec::new(),
        tags: BTreeSet::from([String::from("spec-297")]),
        metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
    })
    .expect("build clean snapshot")
}

fn make_risky_snapshot(
    seq: u64,
    include_removed: bool,
    include_protected_mod: bool,
    include_placeholder_drift: bool,
    blocked: bool,
    locale_change: bool,
) -> I18nLocaleCatalogDeltaPatchSnapshot {
    let mut deltas = Vec::new();

    if include_protected_mod {
        let base = make_record(
            "ui.legal.eula",
            "Accept {version}",
            vec![],
            vec![("version", I18nLocalePlaceholderType::String)],
            Some(64),
            I18nLocaleMessageStatus::Locked,
            I18nLocaleMessageProtectionPolicy::LockContent,
        );
        let target = make_record(
            "ui.legal.eula",
            "Accept updated {version}",
            vec![],
            vec![("version", I18nLocalePlaceholderType::String)],
            Some(64),
            I18nLocaleMessageStatus::Locked,
            I18nLocaleMessageProtectionPolicy::LockContent,
        );
        deltas.push(
            I18nLocaleMessageDelta::new(
                "ui.legal.eula",
                I18nLocaleCatalogDeltaOpKind::Modify,
                Some(base),
                Some(target),
            )
            .expect("protected mod delta"),
        );
    }

    if include_placeholder_drift {
        let base = make_record(
            "ui.damage.hit",
            "Dealt {dmg} damage",
            vec![],
            vec![("dmg", I18nLocalePlaceholderType::Integer)],
            Some(64),
            I18nLocaleMessageStatus::Draft,
            I18nLocaleMessageProtectionPolicy::Standard,
        );
        let target = make_record(
            "ui.damage.hit",
            "Dealt {dmg} damage!",
            vec![],
            vec![("dmg", I18nLocalePlaceholderType::FixedDecimal)],
            Some(64),
            I18nLocaleMessageStatus::Draft,
            I18nLocaleMessageProtectionPolicy::Standard,
        );
        deltas.push(
            I18nLocaleMessageDelta::new(
                "ui.damage.hit",
                I18nLocaleCatalogDeltaOpKind::Modify,
                Some(base),
                Some(target),
            )
            .expect("drift delta"),
        );
    }

    if include_removed {
        let base = make_record(
            "ui.old.banner",
            "Legacy banner",
            vec![],
            vec![],
            Some(40),
            I18nLocaleMessageStatus::Deprecated,
            I18nLocaleMessageProtectionPolicy::Standard,
        );
        deltas.push(
            I18nLocaleMessageDelta::new(
                "ui.old.banner",
                I18nLocaleCatalogDeltaOpKind::Remove,
                Some(base),
                None,
            )
            .expect("remove delta"),
        );
    }

    let extra_audit_findings = if blocked {
        vec![I18nLocaleCatalogDeltaAuditFinding {
            code: String::from("HIGH_RISK_CATALOG_MUTATION"),
            severity: I18nLocaleCatalogDeltaAuditStatus::Blocked,
            target_key: String::from("ui.legal.eula"),
            detail: String::from("unapproved high-risk mutation blocked by compliance gate"),
        }]
    } else {
        Vec::new()
    };

    I18nLocaleCatalogDeltaPatchSnapshot::build(I18nLocaleCatalogDeltaPatchBuildParams {
        snapshot_seq: seq,
        logical_patch_version: seq,
        patch_id: format!("locale-catalog-risky-v{seq}"),
        base_catalog_id: String::from("main-ui"),
        target_catalog_id: String::from("main-ui"),
        base_locale: String::from("en-US"),
        target_locale: if locale_change {
            String::from("zh-CN")
        } else {
            String::from("en-US")
        },
        base_fallback_locale: String::from("en"),
        target_fallback_locale: String::from("en"),
        base_catalog_blake3_hex: hex_of(&format!("risky-base-{seq}")),
        target_catalog_blake3_hex: hex_of(&format!("risky-target-{seq}")),
        message_deltas: deltas,
        extra_audit_findings,
        tags: BTreeSet::from([String::from("audit")]),
        metadata: BTreeMap::new(),
    })
    .expect("build risky snapshot")
}

#[test]
fn inspect_verify_and_deterministic_outputs_with_atomic_out() {
    let dir = temp_store_dir("inspect_verify");
    let snap1 = make_clean_snapshot(1, "v1");
    let snap2 = make_clean_snapshot(2, "v2");
    save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap1).expect("save 1");
    save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap2).expect("save 2");

    let out_json = dir.join("reports/inspect_out.json");
    let (inspect_a, json_a) = inspect_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: Some(out_json.clone()),
        },
    )
    .expect("inspect json a");
    let (inspect_b, json_b) = inspect_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("inspect json b");

    assert_eq!(inspect_a, inspect_b);
    assert_eq!(json_a, json_b);
    assert_eq!(
        inspect_a.integrity_status,
        I18nLocaleCatalogDeltaPatchStoreIntegrityStatus::Healthy
    );
    assert!(inspect_a.active_present && inspect_a.active_valid && inspect_a.backup_present);
    assert_eq!(inspect_a.valid_history_count, 2);
    assert_eq!(inspect_a.corrupted_history_count, 0);

    let disk_json = fs::read_to_string(&out_json).expect("read out_json");
    assert_eq!(disk_json.trim_end(), json_a);
    let parsed = ParsedJson::parse(&json_a).expect("parse inspect json");
    let root = parsed.as_object().expect("json object");
    assert_eq!(
        root.get("schema_version").and_then(|v| v.as_u64().ok()),
        Some(I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION)
    );
    assert_eq!(root.get("status").and_then(|v| v.as_str().ok()), Some("ok"));

    // Verify full store in strict mode passes when clean.
    let (verify_report, verify_ron) = verify_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Ron,
            out_path: None,
        },
    )
    .expect("verify strict clean");
    assert!(verify_report.verified);
    assert_eq!(verify_report.valid_file_count, 4); // active + backup + 2 history
    assert_eq!(verify_report.failed_file_count, 0);
    assert!(verify_ron.contains("verified: true"));

    // Verify single sequence `--seq 1` passes.
    let (seq_report, _) = verify_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: Some(1),
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect("verify seq 1");
    assert!(seq_report.verified);
    assert_eq!(seq_report.valid_file_count, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_rejects_tampered_digest_unknown_fields_and_strict_residuals() {
    let dir = temp_store_dir("verify_tamper");
    let snap1 = make_clean_snapshot(1, "orig");
    save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap1).expect("save 1");

    // Residual .tmp file fails strict verify with exit code 117.
    let tmp_file = dir.join(format!(
        "leftover{I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX}"
    ));
    fs::write(&tmp_file, "partial").expect("write tmp");
    let err = verify_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("strict verify must fail on residual tmp");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    let _ = fs::remove_file(&tmp_file);

    // Tamper active snapshot text without updating BLAKE3 digest.
    let active_path = dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME);
    let original = fs::read_to_string(&active_path).expect("read active");
    let tampered = original.replace("orig", "hack");
    fs::write(&active_path, &tampered).expect("write tampered");
    let err = verify_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("tampered digest must fail verify");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    // Inject unknown field into active snapshot.
    let with_unknown = original.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue_field: 999,",
        1,
    );
    fs::write(&active_path, &with_unknown).expect("write unknown field");
    let err = verify_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect_err("unknown field must fail verify");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(err.to_string().contains("unknown field `rogue_field`"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_and_audit_gates_enforce_compliance_and_exit_code_118() {
    let dir = temp_store_dir("diff_audit");
    let snap1 = make_clean_snapshot(1, "base");
    let snap2 = make_risky_snapshot(2, true, true, true, true, true);
    save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap1).expect("save 1");
    save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap2).expect("save 2");

    // Unconstrained diff succeeds and reports structured changes.
    let (diff_ok, _) = diff_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_removed: false,
            fail_on_protected_change: false,
            fail_on_placeholder_drift: false,
            fail_on_audit_regression: false,
            fail_on_blocked: false,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("diff ok");
    assert!(diff_ok.changed);
    assert!(diff_ok.removed_change_count >= 1);
    assert!(diff_ok.protected_change_count >= 1);
    assert!(diff_ok.placeholder_drift_count >= 1);
    assert!(diff_ok.audit_regressed);
    assert!(diff_ok.gate_passed);

    // Constrained diff triggers exit code 118.
    let diff_err = diff_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: true,
            fail_on_removed: true,
            fail_on_protected_change: true,
            fail_on_placeholder_drift: true,
            fail_on_audit_regression: true,
            fail_on_blocked: true,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("diff gates must fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // Audit with compliance gates fails with exit code 118.
    let audit_err = audit_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            require_clean: true,
            fail_on_blocked: true,
            fail_on_warnings: true,
            disallow_protected_change: true,
            disallow_placeholder_drift: true,
            disallow_locale_change: true,
            disallow_fallback_locale_change: false,
            disallow_catalog_id_change: false,
            max_findings: Some(0),
            max_char_width: Some(10),
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("audit gates must fail");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prune_protects_active_snapshot_and_supports_dry_run() {
    let dir = temp_store_dir("prune");
    for seq in 1..=4 {
        let snap = make_clean_snapshot(seq, &format!("s{seq}"));
        save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap).expect("save seq");
    }

    let qdir = dir.join(I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&qdir).expect("create quarantine");
    for i in 1..=3 {
        fs::write(
            qdir.join(format!(
                "bad_{i}{I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_SUFFIX}"
            )),
            "corrupt",
        )
        .expect("write quarantine");
    }
    let tmp_path = dir.join(format!(
        "stale{I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX}"
    ));
    fs::write(&tmp_path, "tmp").expect("write tmp");

    // Dry-run does not delete anything.
    let (dry_report, _) = prune_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("prune dry run");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.protected_active_seq, Some(4));
    assert_eq!(dry_report.pruned_history_files.len(), 2);
    assert_eq!(dry_report.pruned_quarantine_files.len(), 2);
    assert_eq!(dry_report.cleaned_tmp_files.len(), 1);
    assert!(tmp_path.is_file());

    // Actual prune removes old history, excess quarantine, and tmp while keeping active seq 4.
    let (real_report, _) = prune_i18n_locale_catalog_delta_patch_store_cli(
        &I18nLocaleCatalogDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: I18nLocaleCatalogDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("prune real");
    assert!(!real_report.dry_run);
    assert_eq!(real_report.retained_history_count, 2);
    assert_eq!(real_report.retained_quarantine_count, 1);
    assert!(!tmp_path.is_file());

    let active_hist = dir
        .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_locale_catalog_delta_patch_history_file_name(4));
    assert!(active_hist.is_file());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hub_cli_end_to_end_subcommand_and_binary_exit_codes() {
    let dir = temp_store_dir("e2e_cli");
    let snap1 = make_clean_snapshot(1, "alpha");
    let snap2 = make_clean_snapshot(2, "beta");
    save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap1).expect("save 1");
    save_i18n_locale_catalog_delta_patch_snapshot(&dir, &snap2).expect("save 2");

    // In-process run_hub_args dispatch with --from-seq / --to-seq.
    let out = run_hub_args([
        "i18n-locale-catalog-delta-patch-store",
        "diff",
        "--store",
        dir.to_str().expect("utf8 path"),
        "--from-seq",
        "1",
        "--to-seq",
        "2",
        "--json",
    ])
    .expect("run_hub_args diff");
    let parsed = ParsedJson::parse(&out).expect("parse diff json");
    let root = parsed.as_object().expect("json obj");
    assert_eq!(
        root.get("changed").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        root.get("gate_passed").and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    // Missing store dir yields exit code 119.
    let missing_dir = dir.join("does_not_exist");
    let err = run_hub_args([
        "i18n-locale-catalog-delta-patch-store",
        "inspect",
        missing_dir.to_str().expect("utf8 path"),
        "--json",
    ])
    .expect_err("missing store must fail");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    // Spawn compiled binary to verify real process exit codes (0, 118, 119).
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let ok_output = Command::new(bin)
        .args([
            "i18n-locale-catalog-delta-patch-store",
            "verify",
            dir.to_str().expect("utf8 path"),
            "--strict",
            "--json",
        ])
        .output()
        .expect("spawn verify");
    assert!(ok_output.status.success());

    let gate_output = Command::new(bin)
        .args([
            "i18n-locale-catalog-delta-patch-store",
            "diff",
            dir.to_str().expect("utf8 path"),
            "--from",
            "1",
            "--to",
            "2",
            "--fail-on-change",
            "--json",
        ])
        .output()
        .expect("spawn diff fail-on-change");
    assert_eq!(
        gate_output.status.code(),
        Some(i32::from(
            EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );

    let bad_output = Command::new(bin)
        .args([
            "i18n-locale-catalog-delta-patch-store",
            "inspect",
            missing_dir.to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("spawn inspect missing");
    assert_eq!(
        bad_output.status.code(),
        Some(i32::from(
            EXIT_I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );

    let _ = fs::remove_dir_all(&dir);
}
