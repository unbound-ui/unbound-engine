use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_hub::{
    EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED, EXIT_I18N_GLOSSARY_TERM_STORE_FAILED,
    EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND, I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME,
    I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY,
    I18N_GLOSSARY_TERM_HISTORY_DIR_NAME, I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME,
    I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX, I18N_GLOSSARY_TERM_TEMP_SUFFIX,
    I18nGlossaryComplianceReview, I18nGlossaryComplianceVerdict, I18nGlossaryConsistencyRule,
    I18nGlossaryLockPolicy, I18nGlossaryRuleKind, I18nGlossaryRuleSeverity, I18nGlossaryTermEntry,
    I18nGlossaryTermSnapshot, I18nGlossaryTermStoreAuditOptions, I18nGlossaryTermStoreDiffOptions,
    I18nGlossaryTermStoreInspectOptions, I18nGlossaryTermStoreIntegrityStatus,
    I18nGlossaryTermStoreOutputFormat, I18nGlossaryTermStorePruneOptions,
    I18nGlossaryTermStoreVerifyOptions, audit_i18n_glossary_term_store_cli,
    diff_i18n_glossary_term_store_cli, i18n_glossary_term_history_file_name,
    inspect_i18n_glossary_term_store_cli, prune_i18n_glossary_term_store_cli, run_hub_args,
    save_i18n_glossary_term_snapshot, verify_i18n_glossary_term_store_cli,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_i18n_glossary_term_store_it_{}_{}_{}",
        std::process::id(),
        tag,
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp store dir");
    dir
}

fn sample_term(
    term_id: &str,
    source_text: &str,
    lock_policy: I18nGlossaryLockPolicy,
    translations: &[(&str, &str)],
    forbidden: &[(&str, &[&str])],
) -> I18nGlossaryTermEntry {
    let mut target_translations = BTreeMap::new();
    for (locale, text) in translations {
        target_translations.insert((*locale).to_owned(), (*text).to_owned());
    }
    let mut forbidden_terms = BTreeMap::new();
    for (locale, variants) in forbidden {
        let mut set = BTreeSet::new();
        for variant in *variants {
            set.insert((*variant).to_owned());
        }
        forbidden_terms.insert((*locale).to_owned(), set);
    }
    I18nGlossaryTermEntry::new(
        term_id,
        "en-US",
        source_text,
        target_translations,
        lock_policy,
        forbidden_terms,
        BTreeSet::new(),
        BTreeSet::from(["core".to_owned()]),
        "core glossary term",
    )
    .expect("build term entry")
}

fn sample_rule(
    rule_id: &str,
    kind: I18nGlossaryRuleKind,
    severity: I18nGlossaryRuleSeverity,
    locales: &[&str],
) -> I18nGlossaryConsistencyRule {
    let mut target_locales = BTreeSet::new();
    for locale in locales {
        target_locales.insert((*locale).to_owned());
    }
    I18nGlossaryConsistencyRule::new(
        rule_id,
        kind,
        severity,
        true,
        target_locales,
        BTreeSet::from(["core".to_owned()]),
        "standard glossary consistency rule",
    )
    .expect("build consistency rule")
}

fn make_snapshot(
    sequence: u64,
    verdict: I18nGlossaryComplianceVerdict,
    warning_count: u32,
    error_count: u32,
    blocking_count: u32,
    extra_term: Option<I18nGlossaryTermEntry>,
    extra_rule: Option<I18nGlossaryConsistencyRule>,
) -> I18nGlossaryTermSnapshot {
    let mut terms = vec![
        sample_term(
            "term.mana",
            "Mana",
            I18nGlossaryLockPolicy::StrictLocked,
            &[("zh-Hans", "法力"), ("ja-JP", "マナ")],
            &[("zh-Hans", &["蓝量"])],
        ),
        sample_term(
            "term.brand",
            "Unbound",
            I18nGlossaryLockPolicy::DoNotTranslate,
            &[("zh-Hans", "Unbound")],
            &[],
        ),
    ];
    if let Some(term) = extra_term {
        terms.push(term);
    }
    let mut rules = vec![sample_rule(
        "rule.placeholder",
        I18nGlossaryRuleKind::PreservePlaceholders,
        I18nGlossaryRuleSeverity::Error,
        &["zh-Hans", "ja-JP"],
    )];
    if let Some(rule) = extra_rule {
        rules.push(rule);
    }
    let mut findings = Vec::new();
    for i in 0..warning_count {
        findings.push(format!("warning-{i}"));
    }
    for i in 0..error_count {
        findings.push(format!("error-{i}"));
    }
    for i in 0..blocking_count {
        findings.push(format!("blocking-{i}"));
    }
    let review = I18nGlossaryComplianceReview::new(
        "qa_bot",
        sequence * 100,
        verdict,
        0,
        warning_count,
        error_count,
        blocking_count,
        findings,
    )
    .expect("build review");
    I18nGlossaryTermSnapshot::with_metadata(
        sequence,
        "core_glossary",
        "en-US",
        terms,
        rules,
        review,
        BTreeSet::from(["release".to_owned()]),
        BTreeMap::from([("rev".to_owned(), format!("rev-{sequence}"))]),
    )
    .expect("build snapshot")
}

#[test]
fn inspect_verify_diff_audit_happy_path_and_atomic_out() {
    let dir = temp_store_dir("happy_path");
    let snap1 = make_snapshot(
        1,
        I18nGlossaryComplianceVerdict::Compliant,
        0,
        0,
        0,
        None,
        None,
    );
    let snap2 = make_snapshot(
        2,
        I18nGlossaryComplianceVerdict::CompliantWithWarnings,
        1,
        0,
        0,
        Some(sample_term(
            "term.guild",
            "Guild",
            I18nGlossaryLockPolicy::Preferred,
            &[("zh-Hans", "公会")],
            &[],
        )),
        Some(sample_rule(
            "rule.forbid",
            I18nGlossaryRuleKind::ForbidTerms,
            I18nGlossaryRuleSeverity::Warning,
            &["zh-Hans"],
        )),
    );
    save_i18n_glossary_term_snapshot(&dir, &snap1, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY)
        .expect("save snap1");
    save_i18n_glossary_term_snapshot(&dir, &snap2, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY)
        .expect("save snap2");

    let (inspect, _) = inspect_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreInspectOptions {
        store_dir: dir.clone(),
        format: I18nGlossaryTermStoreOutputFormat::Text,
        out_path: None,
    })
    .expect("inspect");
    assert_eq!(
        inspect.integrity_status,
        I18nGlossaryTermStoreIntegrityStatus::Healthy
    );
    assert_eq!(
        inspect.active_summary.as_ref().map(|s| s.snapshot_seq),
        Some(2)
    );
    assert_eq!(inspect.valid_history_count, 2);

    let (verify, _) = verify_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreVerifyOptions {
        store_dir: dir.clone(),
        strict: true,
        target_seq: None,
        format: I18nGlossaryTermStoreOutputFormat::Text,
        out_path: None,
    })
    .expect("verify strict");
    assert!(verify.verified);
    assert_eq!(verify.valid_file_count, 4); // active + backup + 2 history

    let (diff, _) = diff_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreDiffOptions {
        store_dir: dir.clone(),
        from_seq: 1,
        to_seq: 2,
        fail_on_change: false,
        fail_on_verdict_regression: false,
        format: I18nGlossaryTermStoreOutputFormat::Text,
        out_path: None,
    })
    .expect("diff");
    assert!(diff.changed);
    assert!(diff.verdict_regressed);
    assert_eq!(diff.diff.added_term_count, 1);
    assert_eq!(diff.diff.added_rule_count, 1);

    let (audit, _) = audit_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreAuditOptions {
        store_dir: dir.clone(),
        require_publishable: true,
        fail_on_rejected: true,
        fail_on_warnings: false,
        max_findings: Some(2),
        format: I18nGlossaryTermStoreOutputFormat::Text,
        out_path: None,
    })
    .expect("audit");
    assert!(audit.policy_gate_passed);
    assert_eq!(audit.transitions.len(), 1);
    assert!(audit.transitions[0].verdict_regressed);

    // Deterministic JSON and atomic --out export via run_hub_args
    let out_json = dir.join("reports/audit.json");
    let run1 = run_hub_args([
        "i18n-glossary-term-store",
        "audit",
        dir.to_str().unwrap(),
        "--json",
        "--out",
        out_json.to_str().unwrap(),
    ])
    .expect("run audit json 1");
    let run2 = run_hub_args([
        "i18n-glossary-term-store",
        "audit",
        dir.to_str().unwrap(),
        "--json",
    ])
    .expect("run audit json 2");
    assert_eq!(run1, run2);
    assert!(!run1.contains("\r\n"));
    assert_eq!(
        fs::read_to_string(&out_json)
            .expect("read out")
            .trim_end_matches('\n'),
        run1
    );

    let parsed = unbound_engine_hub::ParsedJson::parse(&run1).expect("valid json");
    let schema = parsed
        .as_object()
        .expect("json object")
        .get("schema_version")
        .and_then(|v| v.as_u64().ok());
    assert_eq!(schema, Some(I18N_GLOSSARY_TERM_CLI_JSON_SCHEMA_VERSION));

    let ron_out = run_hub_args([
        "i18n-glossary-term-store",
        "inspect",
        "--store",
        dir.to_str().unwrap(),
        "--ron",
    ])
    .expect("run inspect ron");
    assert!(ron_out.contains("subcommand: \"inspect\""));
    assert!(ron_out.contains("integrity_status: \"healthy\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_and_gates_intercept_with_exit_code_99() {
    let dir = temp_store_dir("corrupt_and_gates");
    let snap1 = make_snapshot(
        1,
        I18nGlossaryComplianceVerdict::Compliant,
        0,
        0,
        0,
        None,
        None,
    );
    let snap2 = make_snapshot(
        2,
        I18nGlossaryComplianceVerdict::Rejected,
        1,
        1,
        1,
        None,
        None,
    );
    save_i18n_glossary_term_snapshot(&dir, &snap1, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY)
        .expect("save snap1");
    save_i18n_glossary_term_snapshot(&dir, &snap2, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY)
        .expect("save snap2");

    // Audit gate: --require-publishable fails with 99
    let err_pub = run_hub_args([
        "i18n-glossary-term-store",
        "audit",
        dir.to_str().unwrap(),
        "--require-publishable",
        "--json",
    ])
    .expect_err("require-publishable must fail");
    assert_eq!(err_pub.exit_code(), EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED);

    // Audit gate: --fail-on-rejected fails with 99
    let err_rej = run_hub_args([
        "i18n-glossary-term-store",
        "audit",
        dir.to_str().unwrap(),
        "--fail-on-rejected",
    ])
    .expect_err("fail-on-rejected must fail");
    assert_eq!(err_rej.exit_code(), EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED);

    // Audit gate: --fail-on-warnings fails with 99
    let err_warn = run_hub_args([
        "i18n-glossary-term-store",
        "audit",
        dir.to_str().unwrap(),
        "--fail-on-warnings",
    ])
    .expect_err("fail-on-warnings must fail");
    assert_eq!(
        err_warn.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    );

    // Audit gate: --max-findings 2 fails (3 findings > 2)
    let err_max = run_hub_args([
        "i18n-glossary-term-store",
        "audit",
        dir.to_str().unwrap(),
        "--max-findings",
        "2",
    ])
    .expect_err("max-findings must fail");
    assert_eq!(err_max.exit_code(), EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED);

    // Diff gate: --fail-on-verdict-regression fails with 99
    let err_diff = run_hub_args([
        "i18n-glossary-term-store",
        "diff",
        dir.to_str().unwrap(),
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-verdict-regression",
    ])
    .expect_err("verdict regression must fail");
    assert_eq!(
        err_diff.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    );

    // Tamper active snapshot -> verify fails with 99
    let active_path = dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    let tampered = fs::read_to_string(&active_path)
        .expect("read active")
        .replace("rev-2", "rev-tampered");
    fs::write(&active_path, tampered).expect("write tampered");

    let err_verify = run_hub_args([
        "i18n-glossary-term-store",
        "verify",
        dir.to_str().unwrap(),
        "--json",
    ])
    .expect_err("tampered active must fail verify");
    assert_eq!(
        err_verify.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    );

    // History seq 1 itself is still verifiable with --seq 1
    let seq1_ok = run_hub_args([
        "i18n-glossary-term-store",
        "verify",
        dir.to_str().unwrap(),
        "--seq",
        "1",
        "--json",
    ])
    .expect("seq 1 should still pass");
    assert!(seq1_ok.contains("\"verified\": true"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_paths_and_invalid_arguments_return_100_and_101() {
    let missing_dir = temp_store_dir("missing_parent").join("does_not_exist");
    let err_missing = run_hub_args([
        "i18n-glossary-term-store",
        "inspect",
        missing_dir.to_str().unwrap(),
        "--json",
    ])
    .expect_err("missing store must fail with 100");
    assert_eq!(
        err_missing.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND
    );

    let dir = temp_store_dir("missing_seq");
    let snap1 = make_snapshot(
        1,
        I18nGlossaryComplianceVerdict::Compliant,
        0,
        0,
        0,
        None,
        None,
    );
    save_i18n_glossary_term_snapshot(&dir, &snap1, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY)
        .expect("save snap1");

    let err_seq = run_hub_args([
        "i18n-glossary-term-store",
        "verify",
        dir.to_str().unwrap(),
        "--seq",
        "99",
    ])
    .expect_err("missing seq must fail with 100");
    assert_eq!(err_seq.exit_code(), EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND);

    // Invalid args -> 101
    let err_unknown = run_hub_args(["i18n-glossary-term-store", "unknown-op"])
        .expect_err("unknown op must fail with 101");
    assert_eq!(
        err_unknown.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_FAILED
    );

    let err_seq_zero = run_hub_args([
        "i18n-glossary-term-store",
        "verify",
        dir.to_str().unwrap(),
        "--seq",
        "0",
    ])
    .expect_err("--seq 0 must fail with 101");
    assert_eq!(
        err_seq_zero.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_FAILED
    );

    let err_max_hist_zero = run_hub_args([
        "i18n-glossary-term-store",
        "prune",
        dir.to_str().unwrap(),
        "--max-history",
        "0",
    ])
    .expect_err("--max-history 0 must fail with 101");
    assert_eq!(
        err_max_hist_zero.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_FAILED
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(missing_dir.parent().unwrap());
}

#[test]
fn prune_cleans_history_quarantine_and_orphan_tmp_files() {
    let dir = temp_store_dir("prune_clean");
    for seq in 1..=4 {
        let snap = make_snapshot(
            seq,
            I18nGlossaryComplianceVerdict::Compliant,
            0,
            0,
            0,
            None,
            None,
        );
        save_i18n_glossary_term_snapshot(&dir, &snap, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY)
            .expect("save snap");
    }

    // Plant quarantine artifacts and orphan .tmp files in root & subdirs
    let quarantine_dir = dir.join(I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&quarantine_dir).expect("create quarantine dir");
    fs::write(
        quarantine_dir.join(format!("q1{I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX}")),
        "corrupt-1",
    )
    .expect("write q1");
    fs::write(
        quarantine_dir.join(format!("q2{I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX}")),
        "corrupt-2",
    )
    .expect("write q2");
    let root_tmp = dir.join(format!("orphan_root{I18N_GLOSSARY_TERM_TEMP_SUFFIX}"));
    let history_tmp = dir
        .join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME)
        .join(format!("orphan_hist{I18N_GLOSSARY_TERM_TEMP_SUFFIX}"));
    fs::write(&root_tmp, "partial").expect("write root tmp");
    fs::write(&history_tmp, "partial").expect("write history tmp");

    // Strict verify catches quarantine + orphan tmp files with exit code 99
    let err_strict = run_hub_args([
        "i18n-glossary-term-store",
        "verify",
        dir.to_str().unwrap(),
        "--strict",
    ])
    .expect_err("strict verify must catch quarantine & tmp");
    assert_eq!(
        err_strict.exit_code(),
        EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED
    );

    // Dry-run does not delete files
    let (dry, _) = prune_i18n_glossary_term_store_cli(&I18nGlossaryTermStorePruneOptions {
        store_dir: dir.clone(),
        max_history: 2,
        max_quarantine: 1,
        clean_tmp: true,
        dry_run: true,
        format: I18nGlossaryTermStoreOutputFormat::Text,
        out_path: None,
    })
    .expect("prune dry-run");
    assert!(dry.dry_run);
    assert_eq!(dry.pruned_history_files.len(), 2);
    assert_eq!(dry.pruned_quarantine_files.len(), 1);
    assert_eq!(dry.cleaned_tmp_files.len(), 2);
    assert!(root_tmp.exists());
    assert!(history_tmp.exists());

    // Actual prune removes old history (1,2), excess quarantine (1 of 2), and orphan .tmp
    let (applied, _) = prune_i18n_glossary_term_store_cli(&I18nGlossaryTermStorePruneOptions {
        store_dir: dir.clone(),
        max_history: 2,
        max_quarantine: 1,
        clean_tmp: true,
        dry_run: false,
        format: I18nGlossaryTermStoreOutputFormat::Text,
        out_path: None,
    })
    .expect("prune apply");
    assert!(!applied.dry_run);
    assert_eq!(applied.retained_history_count, 2);
    assert_eq!(applied.retained_quarantine_count, 1);
    assert_eq!(applied.cleaned_tmp_files.len(), 2);
    assert!(!root_tmp.exists());
    assert!(!history_tmp.exists());
    assert!(
        dir.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME)
            .join(i18n_glossary_term_history_file_name(4))
            .exists()
    );

    // Non-strict verify passes with 0 residual tmp files
    let (verify_after, _) =
        verify_i18n_glossary_term_store_cli(&I18nGlossaryTermStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            format: I18nGlossaryTermStoreOutputFormat::Text,
            out_path: None,
        })
        .expect("verify after prune");
    assert!(verify_after.verified);
    assert_eq!(verify_after.residual_tmp_count, 0);
    assert_eq!(verify_after.quarantine_file_count, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binary_exit_codes_for_i18n_glossary_term_store() {
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let dir = temp_store_dir("bin_codes");
    let snap1 = make_snapshot(
        1,
        I18nGlossaryComplianceVerdict::Compliant,
        0,
        0,
        0,
        None,
        None,
    );
    save_i18n_glossary_term_snapshot(&dir, &snap1, I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY)
        .expect("save snap1");

    // 0: healthy verify --json
    let ok_out = Command::new(bin)
        .args([
            "i18n-glossary-term-store",
            "verify",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run bin verify");
    assert_eq!(ok_out.status.code(), Some(0));
    let stdout = String::from_utf8(ok_out.stdout).expect("utf8 stdout");
    assert!(unbound_engine_hub::ParsedJson::parse(&stdout).is_ok());

    // 100: missing store
    let missing = dir.join("missing_store");
    let not_found = Command::new(bin)
        .args([
            "i18n-glossary-term-store",
            "inspect",
            missing.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run bin not found");
    assert_eq!(
        not_found.status.code(),
        Some(i32::from(EXIT_I18N_GLOSSARY_TERM_STORE_NOT_FOUND))
    );

    // 101: invalid argument
    let invalid = Command::new(bin)
        .args(["i18n-glossary-term-store", "inspect", "--bogus-flag"])
        .output()
        .expect("run bin invalid");
    assert_eq!(
        invalid.status.code(),
        Some(i32::from(EXIT_I18N_GLOSSARY_TERM_STORE_FAILED))
    );

    // 99: tampered active snapshot
    let active_path = dir.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME);
    fs::write(&active_path, "not valid ron").expect("corrupt active");
    let corrupted = Command::new(bin)
        .args([
            "i18n-glossary-term-store",
            "verify",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run bin corrupted");
    assert_eq!(
        corrupted.status.code(),
        Some(i32::from(EXIT_I18N_GLOSSARY_TERM_STORE_CORRUPTED))
    );
    let err_stdout = String::from_utf8(corrupted.stdout).expect("utf8 stdout");
    assert!(unbound_engine_hub::ParsedJson::parse(&err_stdout).is_ok());

    let _ = fs::remove_dir_all(&dir);
}
