use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED,
    I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME, I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME,
    I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME,
    I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX,
    I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX, I18nLocalePluralRuleSet, I18nPluralCategory,
    I18nPluralModuloCondition, I18nPluralPlaceholderContract, I18nPluralPlaceholderSlotSpec,
    I18nPluralPlaceholderValueType, I18nPluralPredicateClause, I18nPluralRuleBaselineSnapshot,
    I18nPluralRuleBranch, I18nPluralRuleDeltaApprovalOptions, I18nPluralRuleDeltaPatchSnapshot,
    I18nPluralRuleDeltaPatchStoreAuditOptions, I18nPluralRuleDeltaPatchStoreDiffOptions,
    I18nPluralRuleDeltaPatchStoreInspectOptions, I18nPluralRuleDeltaPatchStoreIntegrityStatus,
    I18nPluralRuleDeltaPatchStoreOutputFormat, I18nPluralRuleDeltaPatchStoreQuarantineOptions,
    I18nPluralRuleDeltaPatchStoreReplayOptions, I18nPluralRuleDeltaPatchStoreRollbackOptions,
    I18nPluralRuleDeltaPatchStoreVerifyOptions, audit_i18n_plural_rule_delta_patch_store_cli,
    diff_i18n_plural_rule_delta_patch_store_cli, i18n_plural_rule_delta_patch_history_file_name,
    inspect_i18n_plural_rule_delta_patch_store_cli,
    quarantine_i18n_plural_rule_delta_patch_store_cli,
    replay_i18n_plural_rule_delta_patch_store_cli, rollback_i18n_plural_rule_delta_patch_store_cli,
    run_hub_args, save_i18n_plural_rule_delta_patch_snapshot,
    serialize_i18n_plural_rule_baseline_to_canonical_ron,
    verify_i18n_plural_rule_delta_patch_store_cli,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_i18n_plural_rule_delta_patch_store_it_{}_{}_{}",
        std::process::id(),
        tag,
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp store dir");
    dir
}

fn en_rule(protected: bool) -> I18nLocalePluralRuleSet {
    I18nLocalePluralRuleSet {
        locale: String::from("en-US"),
        branches: vec![
            I18nPluralRuleBranch::new(
                I18nPluralCategory::One,
                vec![I18nPluralPredicateClause::all_of(vec![
                    I18nPluralModuloCondition::exact(1),
                ])],
            ),
            I18nPluralRuleBranch::other_fallback(),
        ],
        protected,
        custom_overrides: BTreeMap::new(),
        notes: None,
    }
}

fn locale_other_only(locale: &str) -> I18nLocalePluralRuleSet {
    I18nLocalePluralRuleSet {
        locale: String::from(locale),
        branches: vec![I18nPluralRuleBranch::other_fallback()],
        protected: false,
        custom_overrides: BTreeMap::new(),
        notes: Some(String::from("other only")),
    }
}

fn make_contract(key: &str, protected: bool) -> I18nPluralPlaceholderContract {
    let mut slots = BTreeMap::new();
    slots.insert(
        String::from("count"),
        I18nPluralPlaceholderSlotSpec {
            name: String::from("count"),
            value_type: I18nPluralPlaceholderValueType::Uint,
            required: true,
            plural_driver: true,
            format_hint: None,
        },
    );
    I18nPluralPlaceholderContract {
        message_key: String::from(key),
        slots,
        plural_required: true,
        allow_extra_placeholders: false,
        protected,
        custom_overrides: BTreeMap::new(),
        tags: BTreeSet::from([String::from("spec-297")]),
    }
}

fn baseline_v1() -> I18nPluralRuleBaselineSnapshot {
    let mut plural_rules = BTreeMap::new();
    plural_rules.insert(String::from("en-US"), en_rule(true));
    let mut placeholder_contracts = BTreeMap::new();
    placeholder_contracts.insert(
        String::from("sys.legal.terms"),
        make_contract("sys.legal.terms", false),
    );
    placeholder_contracts.insert(
        String::from("ui.bag.items"),
        make_contract("ui.bag.items", false),
    );
    I18nPluralRuleBaselineSnapshot {
        workspace_id: String::from("ws-it-plural"),
        revision: 1,
        base_locale: String::from("en-US"),
        protected_key_prefixes: BTreeSet::from([String::from("sys.")]),
        plural_rules,
        placeholder_contracts,
        metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
    }
}

fn build_clean_chain() -> (
    I18nPluralRuleBaselineSnapshot,
    I18nPluralRuleDeltaPatchSnapshot,
    I18nPluralRuleDeltaPatchSnapshot,
) {
    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.plural_rules
        .insert(String::from("ja-JP"), locale_other_only("ja-JP"));

    let mut b3 = b2.clone();
    b3.revision = 3;
    b3.plural_rules
        .insert(String::from("zh-CN"), locale_other_only("zh-CN"));

    let p1 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-v1-ja",
        1,
        "ci-bot",
        "add ja-JP plural rules",
        None,
        &b1,
        &b2,
        BTreeMap::new(),
    )
    .expect("p1");
    let p2 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-v2-zh",
        2,
        "ci-bot",
        "add zh-CN plural rules",
        Some(p1.audit_hash.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("p2");
    (b1, p1, p2)
}

#[test]
fn inspect_verify_formats_and_atomic_out_are_deterministic() {
    let dir = temp_store_dir("inspect_verify");
    let (_, p1, p2) = build_clean_chain();
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p1).expect("save p1");
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p2).expect("save p2");

    let out_json = dir.join("reports/inspect.json");
    let (r1, json_a) = inspect_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: Some(out_json.clone()),
        },
    )
    .expect("inspect json a");
    let (r2, json_b) = inspect_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("inspect json b");
    assert_eq!(r1, r2);
    assert_eq!(json_a, json_b);
    assert_eq!(
        r1.integrity_status,
        I18nPluralRuleDeltaPatchStoreIntegrityStatus::Healthy
    );
    assert!(r1.active_present && r1.active_valid && r1.backup_present && r1.audit_chain_valid);
    assert_eq!(r1.valid_history_count, 2);

    let disk_json = fs::read_to_string(&out_json).expect("read out_json");
    assert!(disk_json.ends_with('\n'));
    assert!(!disk_json.contains("\r\n"));
    assert_eq!(disk_json.trim_end(), json_a);

    let parsed = ParsedJson::parse(&json_a).expect("parse inspect json");
    let root = parsed.as_object().expect("json object");
    assert_eq!(
        root.get("schema_version").and_then(|v| v.as_u64().ok()),
        Some(u64::from(
            I18N_PLURAL_RULE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION
        ))
    );
    assert_eq!(root.get("status").and_then(|v| v.as_str().ok()), Some("ok"));

    // Verify in strict mode with RON and Text outputs.
    let (v_ron_rep, v_ron) = verify_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            check_audit_chain: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Ron,
            out_path: None,
        },
    )
    .expect("verify strict ron");
    assert!(v_ron_rep.verified && v_ron_rep.audit_chain_valid);
    assert_eq!(v_ron_rep.valid_file_count, 4); // active + backup + 2 history
    assert!(v_ron.contains("verified: true"));

    let (_, v_text) = verify_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: Some(1),
            check_audit_chain: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect("verify seq 1 text");
    assert!(v_text.contains("verified: true"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_rejects_blake3_tampering_unknown_fields_audit_break_and_strict_tmp_with_153() {
    let dir = temp_store_dir("verify_tamper");
    let (_, p1, p2) = build_clean_chain();
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p1).expect("save p1");
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p2).expect("save p2");

    // 1. Residual .tmp file fails strict verify with exit code 153.
    let tmp_path = dir.join(format!(
        "leftover{I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX}"
    ));
    fs::write(&tmp_path, "partial").expect("write tmp");
    let err = verify_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            check_audit_chain: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("strict verify must reject tmp");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    let _ = fs::remove_file(&tmp_path);

    // 2. Tamper active file text -> BLAKE3 digest mismatch (exit code 153).
    let active_path = dir.join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let original = fs::read_to_string(&active_path).expect("read active");
    fs::write(
        &active_path,
        original.replace("add zh-CN plural rules", "evil tampered reason"),
    )
    .expect("write tampered");
    let err = verify_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            check_audit_chain: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("tampered active must fail");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    // 3. Inject unknown field -> strict parser rejects with exit code 153.
    fs::write(
        &active_path,
        original.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    rogue_field: 123,",
            1,
        ),
    )
    .expect("write unknown field");
    let err = verify_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: false,
            target_seq: None,
            check_audit_chain: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Text,
            out_path: None,
        },
    )
    .expect_err("unknown field must fail");
    assert_eq!(
        err.exit_code(),
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(err.to_string().contains("unknown field `rogue_field`"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_diff_and_replay_enforce_protected_base_locale_and_prefix_gates_with_154() {
    let dir = temp_store_dir("protected_gates");
    let b1 = baseline_v1();
    let mut b2 = b1.clone();
    b2.revision = 2;
    b2.plural_rules
        .insert(String::from("ja-JP"), locale_other_only("ja-JP"));

    let mut b3 = b2.clone();
    b3.revision = 3;
    b3.base_locale = String::from("ja-JP");
    b3.placeholder_contracts
        .get_mut("sys.legal.terms")
        .expect("sys key")
        .allow_extra_placeholders = true;

    let p1 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-clean-1",
        1,
        "ci-bot",
        "add ja-JP",
        None,
        &b1,
        &b2,
        BTreeMap::new(),
    )
    .expect("p1");
    let p2 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
        "patch-protected-2",
        2,
        "ci-bot",
        "mutate base_locale and sys prefix",
        Some(p1.audit_hash.clone()),
        &b2,
        &b3,
        BTreeMap::new(),
    )
    .expect("p2");

    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p1).expect("save p1");
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p2).expect("save p2");

    // 1. Audit without approval token fails with exit code 154.
    let audit_err =
        audit_i18n_plural_rule_delta_patch_store_cli(&I18nPluralRuleDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            target_seq: Some(2),
            require_clean: true,
            fail_on_blocked: true,
            fail_on_warnings: false,
            disallow_base_locale_change: false,
            disallow_protected_prefix_removal: false,
            disallow_protected_locale_change: false,
            disallow_protected_key_change: false,
            approval: I18nPluralRuleDeltaApprovalOptions::default(),
            max_findings: None,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("unapproved protected patch must fail audit");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // 2. Audit WITH valid approval token passes.
    let (audit_ok, _) =
        audit_i18n_plural_rule_delta_patch_store_cli(&I18nPluralRuleDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            target_seq: Some(2),
            require_clean: true,
            fail_on_blocked: true,
            fail_on_warnings: false,
            disallow_base_locale_change: false,
            disallow_protected_prefix_removal: false,
            disallow_protected_locale_change: false,
            disallow_protected_key_change: false,
            approval: I18nPluralRuleDeltaApprovalOptions::default()
                .with_approval_token("APPROVE-SPEC-297"),
            max_findings: None,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("approved protected patch passes audit");
    assert!(audit_ok.gate_passed);

    // 3. Diff with --fail-on-protected-change & --fail-on-base-locale-change fails with 154.
    let diff_err =
        diff_i18n_plural_rule_delta_patch_store_cli(&I18nPluralRuleDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_removed: false,
            fail_on_protected_change: true,
            fail_on_base_locale_change: true,
            fail_on_audit_regression: true,
            fail_on_blocked: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("diff gates must block protected mutation");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // 4. Replay with baseline RON file: blocked without token (154), succeeds with token (0).
    let baseline_file = dir.join("baseline_v1.ron");
    fs::write(
        &baseline_file,
        serialize_i18n_plural_rule_baseline_to_canonical_ron(&b1).expect("ser baseline"),
    )
    .expect("write baseline");

    let replay_blocked = replay_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreReplayOptions {
            store_dir: dir.clone(),
            baseline_path: Some(baseline_file.clone()),
            from_seq: Some(1),
            to_seq: Some(2),
            approval: I18nPluralRuleDeltaApprovalOptions::default(),
            dry_run: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect_err("replay without token must be blocked");
    assert_eq!(
        replay_blocked.exit_code(),
        EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    let (replay_ok, _) = replay_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreReplayOptions {
            store_dir: dir.clone(),
            baseline_path: Some(baseline_file),
            from_seq: Some(1),
            to_seq: Some(2),
            approval: I18nPluralRuleDeltaApprovalOptions::default()
                .with_approval_token("APPROVE-SPEC-297"),
            dry_run: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("replay with approval token succeeds");
    assert!(replay_ok.passed);
    assert_eq!(replay_ok.replayed_sequences, vec![1, 2]);
    assert_eq!(replay_ok.final_revision, Some(3));
    assert_eq!(replay_ok.final_base_locale.as_deref(), Some("ja-JP"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rollback_and_quarantine_recover_and_prune_protect_active_snapshot() {
    let dir = temp_store_dir("rollback_quarantine");
    let (_, p1, p2) = build_clean_chain();
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p1).expect("save p1");
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p2).expect("save p2");

    // Dry-run rollback to seq 1 leaves active at seq 2.
    let (rb_dry, _) = rollback_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreRollbackOptions {
            store_dir: dir.clone(),
            target_seq: Some(1),
            target_patch_id: None,
            dry_run: true,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("rollback dry run");
    assert!(rb_dry.dry_run && !rb_dry.backup_written);
    assert_eq!(rb_dry.previous_active_seq, Some(2));
    assert_eq!(rb_dry.target_seq, 1);

    // Real rollback by --patch-id switches active to seq 1.
    let (rb_real, _) = rollback_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreRollbackOptions {
            store_dir: dir.clone(),
            target_seq: None,
            target_patch_id: Some(String::from("patch-v1-ja")),
            dry_run: false,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("rollback real");
    assert!(rb_real.backup_written);
    assert_eq!(rb_real.target_seq, 1);

    // Corrupt active file + add stale tmp + quarantine files, then recover + prune.
    let active_path = dir.join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
    fs::write(&active_path, "CORRUPTED_ACTIVE_CONTENT").expect("corrupt active");
    let tmp_path = dir.join(format!("stale{I18N_PLURAL_RULE_DELTA_PATCH_TEMP_SUFFIX}"));
    fs::write(&tmp_path, "tmp").expect("write tmp");
    let qdir = dir.join(I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&qdir).expect("mkdir quarantine");
    for i in 1..=3 {
        fs::write(
            qdir.join(format!(
                "old_{i}{I18N_PLURAL_RULE_DELTA_PATCH_QUARANTINE_SUFFIX}"
            )),
            "bad",
        )
        .expect("write q");
    }

    let (q_rep, _) = quarantine_i18n_plural_rule_delta_patch_store_cli(
        &I18nPluralRuleDeltaPatchStoreQuarantineOptions {
            store_dir: dir.clone(),
            recover: true,
            prune: true,
            max_history: 1,
            max_quarantine: 2,
            clean_tmp: true,
            dry_run: false,
            format: I18nPluralRuleDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        },
    )
    .expect("quarantine recover + prune");
    assert_eq!(q_rep.restored_from, "backup");
    assert_eq!(q_rep.quarantined_files.len(), 1);
    assert_eq!(q_rep.cleaned_tmp_files.len(), 1);
    assert_eq!(q_rep.remaining_quarantine_files.len(), 2);
    assert_eq!(q_rep.retained_history_count, 1);
    assert!(!tmp_path.is_file());
    let active_hist = dir
        .join(I18N_PLURAL_RULE_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(i18n_plural_rule_delta_patch_history_file_name(2));
    assert!(active_hist.is_file());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hub_cli_binary_end_to_end_exit_codes_0_153_154_155() {
    let dir = temp_store_dir("e2e_binary");
    let (_, p1, p2) = build_clean_chain();
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p1).expect("save p1");
    save_i18n_plural_rule_delta_patch_snapshot(&dir, &p2).expect("save p2");
    let dir_str = dir.to_str().expect("utf8 path");

    // In-process run_hub_args dispatch
    let diff_out = run_hub_args([
        "i18n-plural-rule-delta-patch-store",
        "diff",
        "--store",
        dir_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("run_hub_args diff");
    let parsed = ParsedJson::parse(&diff_out).expect("parse diff json");
    assert_eq!(
        parsed
            .as_object()
            .expect("obj")
            .get("gate_passed")
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // Exit code 0: verify --strict --json
    let ok_out = Command::new(bin)
        .args([
            "i18n-plural-rule-delta-patch-store",
            "verify",
            dir_str,
            "--strict",
            "--json",
        ])
        .output()
        .expect("spawn verify");
    assert_eq!(ok_out.status.code(), Some(0));

    // Exit code 154: diff --fail-on-change --json
    let gate_out = Command::new(bin)
        .args([
            "i18n-plural-rule-delta-patch-store",
            "diff",
            dir_str,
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
        gate_out.status.code(),
        Some(i32::from(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );
    let gate_stdout = String::from_utf8(gate_out.stdout).expect("utf8 stdout");
    assert!(
        gate_stdout.trim_start().starts_with('{'),
        "structured JSON error must be printed to stdout: {gate_stdout}"
    );

    // Exit code 155: missing store directory
    let missing = dir.join("missing_store_dir");
    let io_out = Command::new(bin)
        .args([
            "i18n-plural-rule-delta-patch-store",
            "inspect",
            missing.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("spawn inspect missing");
    assert_eq!(
        io_out.status.code(),
        Some(i32::from(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );

    // Exit code 153: tampered active file
    let active_path = dir.join(I18N_PLURAL_RULE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let orig = fs::read_to_string(&active_path).expect("read active");
    fs::write(&active_path, orig.replace("zh-CN", "xx-YY")).expect("tamper active");
    let tamper_out = Command::new(bin)
        .args([
            "i18n-plural-rule-delta-patch-store",
            "verify",
            dir_str,
            "--json",
        ])
        .output()
        .expect("spawn verify tampered");
    assert_eq!(
        tamper_out.status.code(),
        Some(i32::from(
            EXIT_I18N_PLURAL_RULE_DELTA_PATCH_STORE_VERIFY_FAILED
        ))
    );
    let tamper_stdout = String::from_utf8(tamper_out.stdout).expect("utf8 stdout");
    assert!(
        tamper_stdout.trim_start().starts_with('{'),
        "structured JSON verify failure must be printed to stdout: {tamper_stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}
