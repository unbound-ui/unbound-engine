use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED, EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED,
    EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND, MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME,
    MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME, MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME,
    MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_SUFFIX,
    MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
    MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX, ModLoadOrderApprovalVerdict,
    ModLoadOrderConflictFinding, ModLoadOrderConflictKind, ModLoadOrderDeltaOp,
    ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreAuditOptions,
    ModLoadOrderDeltaPatchStoreDiffOptions, ModLoadOrderDeltaPatchStoreInspectOptions,
    ModLoadOrderDeltaPatchStoreIntegrityStatus, ModLoadOrderDeltaPatchStoreOutputFormat,
    ModLoadOrderDeltaPatchStorePruneOptions, ModLoadOrderDeltaPatchStoreVerifyOptions,
    ModLoadOrderEntry, ModLoadOrderPreflightAudit, ModLoadOrderRiskLevel,
    audit_mod_load_order_delta_patch_store_cli, diff_mod_load_order_delta_patch_store_cli,
    inspect_mod_load_order_delta_patch_store_cli, mod_load_order_delta_patch_history_file_name,
    prune_mod_load_order_delta_patch_store_cli, run_hub_args,
    save_mod_load_order_delta_patch_snapshot, verify_mod_load_order_delta_patch_store_cli,
};

static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn temp_store_dir(tag: &str) -> PathBuf {
    let seq = NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_mod_load_order_delta_patch_store_it_{}_{}_{}",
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

fn make_snapshot(
    seq: u64,
    verdict: ModLoadOrderApprovalVerdict,
    with_conflict_override: bool,
    with_blocking_finding: bool,
    with_extra_mod: bool,
) -> ModLoadOrderDeltaPatchSnapshot {
    let mut base_core = ModLoadOrderEntry::new("core.base", 0, true, true);
    base_core
        .override_domains
        .insert(String::from("assets/core"));

    let mut mod_alpha = ModLoadOrderEntry::new("mod.alpha", 1, true, false);
    mod_alpha.load_after.insert(String::from("core.base"));
    mod_alpha
        .override_domains
        .insert(String::from("scripts/gameplay"));

    let mut mod_beta = ModLoadOrderEntry::new("mod.beta", 2, true, false);
    mod_beta.load_after.insert(String::from("core.base"));
    mod_beta.override_domains.insert(String::from("ui/hud"));

    let mut baseline_entries = BTreeMap::new();
    baseline_entries.insert(String::from("core.base"), base_core);
    baseline_entries.insert(String::from("mod.alpha"), mod_alpha);
    baseline_entries.insert(String::from("mod.beta"), mod_beta);

    let mut operations = vec![ModLoadOrderDeltaOp::reorder(
        "mod.beta",
        2,
        10 + seq as u32,
        format!("reorder beta seq {seq}"),
    )];

    let mut approved_override_domains = BTreeSet::new();
    if with_conflict_override {
        operations.push(ModLoadOrderDeltaOp::conflict_override(
            "mod.alpha",
            "assets/core",
            "approved override on core assets",
        ));
        approved_override_domains.insert(String::from("assets/core"));
    }

    if with_extra_mod {
        let mut mod_gamma = ModLoadOrderEntry::new("mod.gamma", 3, true, false);
        mod_gamma.load_after.insert(String::from("mod.alpha"));
        mod_gamma.override_domains.insert(String::from("audio/bgm"));
        operations.push(ModLoadOrderDeltaOp::insert(mod_gamma, "insert gamma mod"));
    }

    let mut findings = Vec::new();
    let mut warnings = Vec::new();

    if with_blocking_finding {
        findings.push(ModLoadOrderConflictFinding {
            kind: ModLoadOrderConflictKind::CircularDependency,
            code: String::from("E_LOAD_ORDER_CYCLE"),
            mod_id: String::from("mod.alpha"),
            related_mod_id: Some(String::from("mod.beta")),
            domain: Some(String::from("scripts/gameplay")),
            detail: String::from("circular dependency between alpha and beta"),
            blocking: true,
        });
        warnings.push(String::from("blocking cycle prevented activation"));
    } else if with_conflict_override {
        findings.push(ModLoadOrderConflictFinding {
            kind: ModLoadOrderConflictKind::OverrideDomainConflict,
            code: String::from("W_OVERRIDE_CLASH"),
            mod_id: String::from("mod.alpha"),
            related_mod_id: Some(String::from("core.base")),
            domain: Some(String::from("assets/core")),
            detail: String::from("shared override domain assets/core resolved"),
            blocking: false,
        });
        warnings.push(String::from("conflict override requires review"));
    } else if verdict == ModLoadOrderApprovalVerdict::PendingReview {
        warnings.push(String::from("pending manual review advisory"));
    }

    let preflight_audit = ModLoadOrderPreflightAudit::from_operations(
        "mod_load_order_ci",
        seq * 100,
        &operations,
        approved_override_domains,
        findings,
        warnings,
        verdict,
    )
    .expect("build preflight audit");

    ModLoadOrderDeltaPatchSnapshot::with_metadata(
        seq,
        seq,
        format!("load-order-patch-v{seq}"),
        hex_of("base_load_order"),
        hex_of(&format!("target_load_order_{seq}")),
        baseline_entries,
        operations,
        preflight_audit,
        BTreeSet::from([String::from("release"), format!("seq-{seq}")]),
        BTreeMap::from([(String::from("rev"), format!("r{seq}"))]),
    )
    .expect("build load order delta patch snapshot")
}

#[test]
fn inspect_verify_diff_audit_happy_path_and_atomic_out() {
    let dir = temp_store_dir("happy_path");
    let snap1 = make_snapshot(
        1,
        ModLoadOrderApprovalVerdict::Approved,
        false,
        false,
        false,
    );
    let snap2 = make_snapshot(
        2,
        ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride,
        true,
        false,
        true,
    );
    save_mod_load_order_delta_patch_snapshot(&dir, &snap1).expect("save snap1");
    save_mod_load_order_delta_patch_snapshot(&dir, &snap2).expect("save snap2");

    let (inspect, inspect_rendered) =
        inspect_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreInspectOptions {
            store_dir: dir.clone(),
            format: ModLoadOrderDeltaPatchStoreOutputFormat::Json,
            out_path: Some(dir.join("reports/inspect.json")),
        })
        .expect("inspect should pass");
    assert_eq!(
        inspect.integrity_status,
        ModLoadOrderDeltaPatchStoreIntegrityStatus::Healthy
    );
    assert!(inspect.active_present);
    assert!(inspect.active_valid);
    assert_eq!(inspect.valid_history_count, 2);
    assert_eq!(inspect.corrupted_history_count, 0);
    assert_eq!(
        inspect.active_summary.as_ref().map(|s| s.snapshot_seq),
        Some(2)
    );
    assert_eq!(
        inspect.active_summary.as_ref().map(|s| s.risk_level),
        Some(ModLoadOrderRiskLevel::ConflictResolved)
    );
    let inspect_json = ParsedJson::parse(&inspect_rendered).expect("valid inspect json");
    assert_eq!(
        inspect_json
            .as_object()
            .ok()
            .and_then(|o| o.get("schema_version"))
            .and_then(|v| v.as_u64().ok()),
        Some(MOD_LOAD_ORDER_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION)
    );
    assert!(dir.join("reports/inspect.json").is_file());

    let (verify, _verify_rendered) =
        verify_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreVerifyOptions {
            store_dir: dir.clone(),
            strict: true,
            target_seq: None,
            format: ModLoadOrderDeltaPatchStoreOutputFormat::Json,
            out_path: Some(dir.join("reports/verify.json")),
        })
        .expect("verify should pass");
    assert!(verify.verified);
    assert_eq!(verify.failed_file_count, 0);
    assert!(verify.valid_file_count >= 3);
    assert!(dir.join("reports/verify.json").is_file());

    let (diff, _diff_rendered) =
        diff_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreDiffOptions {
            store_dir: dir.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_risk_escalation: false,
            fail_on_conflict_override: false,
            format: ModLoadOrderDeltaPatchStoreOutputFormat::Json,
            out_path: Some(dir.join("reports/diff.json")),
        })
        .expect("diff should pass");
    assert_eq!(diff.diff.from_seq, 1);
    assert_eq!(diff.diff.to_seq, 2);
    assert!(diff.changed);
    assert!(diff.risk_escalated);
    assert!(diff.conflict_override_increased);
    assert!(dir.join("reports/diff.json").is_file());

    let (audit, _audit_rendered) =
        audit_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStoreAuditOptions {
            store_dir: dir.clone(),
            max_risk: Some(ModLoadOrderRiskLevel::ConflictResolved),
            require_approved: true,
            fail_on_blocked: true,
            fail_on_conflict_override: false,
            fail_on_warnings: false,
            format: ModLoadOrderDeltaPatchStoreOutputFormat::Json,
            out_path: Some(dir.join("reports/audit.json")),
        })
        .expect("audit should pass within conflict-resolved threshold");
    assert!(audit.policy_gate_passed);
    assert_eq!(audit.transitions.len(), 1);
    assert!(audit.gate_violations.is_empty());
    assert!(dir.join("reports/audit.json").is_file());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_gates_reject_risk_escalation_conflict_override_and_blocked_verdict() {
    let dir = temp_store_dir("policy_gates");
    let snap1 = make_snapshot(
        1,
        ModLoadOrderApprovalVerdict::Approved,
        false,
        false,
        false,
    );
    let snap2 = make_snapshot(2, ModLoadOrderApprovalVerdict::Rejected, true, true, true);
    save_mod_load_order_delta_patch_snapshot(&dir, &snap1).expect("save snap1");
    save_mod_load_order_delta_patch_snapshot(&dir, &snap2).expect("save snap2");

    let diff_risk_err = run_hub_args([
        "mod-load-order-delta-patch-store",
        "diff",
        "--store",
        dir.to_str().expect("utf8"),
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-risk-escalation",
        "--json",
    ])
    .expect_err("risk escalation should fail diff gate");
    assert_eq!(
        diff_risk_err.exit_code(),
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    );
    let parsed_diff = ParsedJson::parse(&diff_risk_err.to_string()).expect("valid diff json");
    assert_eq!(
        parsed_diff
            .as_object()
            .ok()
            .and_then(|o| o.get("risk_escalated"))
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let diff_override_err = run_hub_args([
        "mod-load-order-delta-patch-store",
        "diff",
        "--store",
        dir.to_str().expect("utf8"),
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-conflict-override",
        "--json",
    ])
    .expect_err("conflict override should fail diff gate");
    assert_eq!(
        diff_override_err.exit_code(),
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    );

    let audit_err = run_hub_args([
        "mod-load-order-delta-patch-store",
        "audit",
        "--store",
        dir.to_str().expect("utf8"),
        "--max-risk",
        "advisory",
        "--require-approved",
        "--fail-on-blocked",
        "--fail-on-warnings",
        "--fail-on-conflict-override",
        "--json",
    ])
    .expect_err("blocked snapshot must fail audit gate");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    );
    let parsed_audit = ParsedJson::parse(&audit_err.to_string()).expect("valid audit json");
    assert_eq!(
        parsed_audit
            .as_object()
            .ok()
            .and_then(|o| o.get("policy_gate_passed"))
            .and_then(|v| v.as_bool().ok()),
        Some(false)
    );
    let violations = parsed_audit
        .as_object()
        .ok()
        .and_then(|o| o.get("gate_violations"))
        .and_then(|v| v.as_array().ok())
        .expect("gate_violations array");
    assert!(violations.len() >= 4);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tamper_detection_and_strict_verify_intercept_corruption() {
    let dir = temp_store_dir("tamper");
    let snap1 = make_snapshot(
        1,
        ModLoadOrderApprovalVerdict::Approved,
        false,
        false,
        false,
    );
    let snap2 = make_snapshot(2, ModLoadOrderApprovalVerdict::Approved, false, false, true);
    save_mod_load_order_delta_patch_snapshot(&dir, &snap1).expect("save snap1");
    save_mod_load_order_delta_patch_snapshot(&dir, &snap2).expect("save snap2");

    // Tamper with history seq 1 payload without updating digest.
    let hist1 = dir
        .join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(mod_load_order_delta_patch_history_file_name(1));
    let original = fs::read_to_string(&hist1).expect("read hist1");
    let tampered = original.replacen("load-order-patch-v1", "load-order-patch-xx", 1);
    fs::write(&hist1, tampered).expect("write tampered hist1");

    let verify_err = run_hub_args([
        "mod-load-order-delta-patch-store",
        "verify",
        "--store",
        dir.to_str().expect("utf8"),
        "--json",
    ])
    .expect_err("tampered history must fail verify");
    assert_eq!(
        verify_err.exit_code(),
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    );
    let parsed_verify = ParsedJson::parse(&verify_err.to_string()).expect("valid verify json");
    assert_eq!(
        parsed_verify
            .as_object()
            .ok()
            .and_then(|o| o.get("failed_file_count"))
            .and_then(|v| v.as_u64().ok()),
        Some(1)
    );

    // Restore history 1 and create a leftover tmp file; --strict verify must flag it.
    fs::write(&hist1, &original).expect("restore hist1");
    let stray_tmp = dir.join(format!("stray{MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX}"));
    fs::write(&stray_tmp, "tmp").expect("write stray tmp");

    let strict_err = run_hub_args([
        "mod-load-order-delta-patch-store",
        "verify",
        "--store",
        dir.to_str().expect("utf8"),
        "--strict",
        "--json",
    ])
    .expect_err("strict verify must fail on residual tmp file");
    assert_eq!(
        strict_err.exit_code(),
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    );
    let _ = fs::remove_file(&stray_tmp);

    // Tamper with active snapshot; inspect must fail with corrupted exit code.
    let active_path = dir.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_raw = fs::read_to_string(&active_path).expect("read active");
    fs::write(
        &active_path,
        active_raw.replacen("load-order-patch-v2", "load-order-patch-zz", 1),
    )
    .expect("write tampered active");

    let inspect_err = run_hub_args([
        "mod-load-order-delta-patch-store",
        "inspect",
        "--store",
        dir.to_str().expect("utf8"),
        "--json",
    ])
    .expect_err("inspect must fail on tampered active");
    assert_eq!(
        inspect_err.exit_code(),
        EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prune_protects_active_snapshot_and_supports_dry_run_and_clean_tmp() {
    let dir = temp_store_dir("prune");
    for seq in 1..=5 {
        let snap = make_snapshot(
            seq,
            ModLoadOrderApprovalVerdict::Approved,
            false,
            false,
            seq % 2 == 0,
        );
        save_mod_load_order_delta_patch_snapshot(&dir, &snap).expect("save snap");
    }

    // Create 3 quarantine files and 2 leftover temp files.
    let quarantine_dir = dir.join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&quarantine_dir).expect("mkdir quarantine");
    for idx in 1..=3 {
        fs::write(
            quarantine_dir.join(format!(
                "corrupt_0{idx}{MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_SUFFIX}"
            )),
            "corrupt",
        )
        .expect("write quarantine file");
    }
    let tmp1 = dir.join(format!("active{MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX}"));
    let tmp2 = dir
        .join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(format!("stale{MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX}"));
    fs::write(&tmp1, "tmp1").expect("write tmp1");
    fs::write(&tmp2, "tmp2").expect("write tmp2");

    // Dry-run prune with max_history=2, max_quarantine=1, clean_tmp=true.
    let (dry_report, _dry_rendered) =
        prune_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: ModLoadOrderDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("dry-run prune should succeed");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.pruned_history_files.len(), 3);
    assert_eq!(dry_report.pruned_quarantine_files.len(), 2);
    assert_eq!(dry_report.cleaned_tmp_files.len(), 2);
    assert_eq!(dry_report.retained_history_count, 2);
    assert_eq!(dry_report.retained_quarantine_count, 1);
    assert_eq!(dry_report.protected_active_seq, Some(5));
    // Files must still exist after dry run.
    assert!(tmp1.is_file());
    assert!(tmp2.is_file());

    // Real prune with max_history=1 still protects active sequence 5.
    let (real_report, _real_rendered) =
        prune_mod_load_order_delta_patch_store_cli(&ModLoadOrderDeltaPatchStorePruneOptions {
            store_dir: dir.clone(),
            max_history: 1,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: ModLoadOrderDeltaPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("real prune should succeed");
    assert!(!real_report.dry_run);
    assert_eq!(real_report.protected_active_seq, Some(5));
    assert_eq!(real_report.retained_history_count, 1);
    assert_eq!(real_report.pruned_history_files.len(), 4);
    assert_eq!(real_report.pruned_quarantine_files.len(), 2);
    assert_eq!(real_report.cleaned_tmp_files.len(), 2);
    assert!(!tmp1.exists());
    assert!(!tmp2.exists());
    assert!(
        dir.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_load_order_delta_patch_history_file_name(5))
            .is_file()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn binary_e2e_exit_codes_and_byte_level_determinism() {
    let dir = temp_store_dir("binary_e2e");
    let snap1 = make_snapshot(
        1,
        ModLoadOrderApprovalVerdict::Approved,
        false,
        false,
        false,
    );
    let snap2 = make_snapshot(2, ModLoadOrderApprovalVerdict::Approved, false, false, true);
    save_mod_load_order_delta_patch_snapshot(&dir, &snap1).expect("save snap1");
    save_mod_load_order_delta_patch_snapshot(&dir, &snap2).expect("save snap2");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let store_arg = dir.to_str().expect("utf8 store path");

    // 1. Byte-level determinism across two identical JSON inspect invocations.
    let out1 = Command::new(bin)
        .args([
            "mod-load-order-delta-patch-store",
            "inspect",
            store_arg,
            "--json",
        ])
        .output()
        .expect("run inspect #1");
    let out2 = Command::new(bin)
        .args([
            "mod-load-order-delta-patch-store",
            "inspect",
            store_arg,
            "--json",
        ])
        .output()
        .expect("run inspect #2");
    assert_eq!(out1.status.code(), Some(0));
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(
        out1.stdout, out2.stdout,
        "JSON inspect output must be byte-identical"
    );

    // 2. Byte-level determinism across two RON diff invocations.
    let ron1 = Command::new(bin)
        .args([
            "mod-load-order-delta-patch-store",
            "diff",
            store_arg,
            "--from",
            "1",
            "--to",
            "2",
            "--ron",
        ])
        .output()
        .expect("run diff ron #1");
    let ron2 = Command::new(bin)
        .args([
            "mod-load-order-delta-patch-store",
            "diff",
            store_arg,
            "--from",
            "1",
            "--to",
            "2",
            "--ron",
        ])
        .output()
        .expect("run diff ron #2");
    assert_eq!(ron1.status.code(), Some(0));
    assert_eq!(
        ron1.stdout, ron2.stdout,
        "RON diff output must be byte-identical"
    );

    // 3. Not found exit code (109) for missing sequence on verify --seq.
    let missing_out = Command::new(bin)
        .args([
            "mod-load-order-delta-patch-store",
            "verify",
            store_arg,
            "--seq",
            "999",
            "--json",
        ])
        .output()
        .expect("run missing seq verify");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_NOT_FOUND))
    );
    let missing_json = String::from_utf8(missing_out.stdout).expect("utf8 stdout");
    assert!(ParsedJson::parse(&missing_json).is_ok());

    // 4. Failed exit code (110) on invalid prune config (--max-history 0).
    let invalid_prune = Command::new(bin)
        .args([
            "mod-load-order-delta-patch-store",
            "prune",
            store_arg,
            "--max-history",
            "0",
            "--json",
        ])
        .output()
        .expect("run invalid prune");
    assert_eq!(
        invalid_prune.status.code(),
        Some(i32::from(EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_FAILED))
    );
    let invalid_json = String::from_utf8(invalid_prune.stdout).expect("utf8 stdout");
    assert!(ParsedJson::parse(&invalid_json).is_ok());

    // 5. Corrupted exit code (108) on tampered active snapshot.
    let active_path = dir.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME);
    fs::write(&active_path, "not valid ron {{{").expect("corrupt active");
    let corrupt_out = Command::new(bin)
        .args([
            "mod-load-order-delta-patch-store",
            "verify",
            store_arg,
            "--json",
        ])
        .output()
        .expect("run verify on corrupt store");
    assert_eq!(
        corrupt_out.status.code(),
        Some(i32::from(EXIT_MOD_LOAD_ORDER_DELTA_PATCH_STORE_CORRUPTED))
    );
    let corrupt_json = String::from_utf8(corrupt_out.stdout).expect("utf8 stdout");
    assert!(ParsedJson::parse(&corrupt_json).is_ok());

    let _ = fs::remove_dir_all(&dir);
}
