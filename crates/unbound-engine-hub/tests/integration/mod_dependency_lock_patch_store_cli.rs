use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED, EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED,
    EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND, MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME,
    MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME, MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME,
    MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME, MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX,
    ModDependencyLockEntry, ModDependencyLockPatchSnapshot,
    ModDependencyLockPatchStoreAuditOptions, ModDependencyLockPatchStoreDiffOptions,
    ModDependencyLockPatchStoreInspectOptions, ModDependencyLockPatchStoreIntegrityStatus,
    ModDependencyLockPatchStoreOutputFormat, ModDependencyLockPatchStorePruneOptions,
    ModDependencyLockPatchStoreVerifyOptions, ModDependencyPatchOpKind,
    ModDependencyPatchOperation, ModDependencyRiskLevel, ModDependencyUpgradeAudit,
    ModDependencyUpgradeVerdict, ParsedJson, audit_mod_dependency_lock_patch_store_cli,
    diff_mod_dependency_lock_patch_store_cli, inspect_mod_dependency_lock_patch_store_cli,
    mod_dependency_lock_patch_history_file_name, parse_mod_dependency_lock_patch_snapshot_str,
    prune_mod_dependency_lock_patch_store_cli, run_hub_args,
    save_mod_dependency_lock_patch_snapshot, verify_mod_dependency_lock_patch_store_cli,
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
    patch_id: &str,
    include_dlc_add: bool,
    risk: ModDependencyRiskLevel,
    verdict: ModDependencyUpgradeVerdict,
) -> ModDependencyLockPatchSnapshot {
    let mut baseline_entries = BTreeMap::new();
    let core_entry = ModDependencyLockEntry::new(
        "core.balance",
        "1.0.0",
        digest_hex(0x11),
        false,
        BTreeSet::from(["pack.campaign".to_owned()]),
    )
    .expect("core entry");
    baseline_entries.insert(core_entry.mod_id.clone(), core_entry);

    let campaign_entry = ModDependencyLockEntry::new(
        "pack.campaign",
        "2.0.0",
        digest_hex(0x22),
        true,
        BTreeSet::new(),
    )
    .expect("campaign entry");
    baseline_entries.insert(campaign_entry.mod_id.clone(), campaign_entry);

    let mut operations = vec![
        ModDependencyPatchOperation::new(
            "core.balance",
            ModDependencyPatchOpKind::Upgrade,
            Some("1.0.0".to_owned()),
            Some("1.1.0".to_owned()),
            Some(digest_hex(0x11)),
            Some(digest_hex(0x33)),
            risk,
            "upgrade core balance pack",
        )
        .expect("upgrade op"),
    ];

    if include_dlc_add {
        operations.push(
            ModDependencyPatchOperation::new(
                "dlc.soundtrack",
                ModDependencyPatchOpKind::Add,
                None,
                Some("1.0.0".to_owned()),
                None,
                Some(digest_hex(0x44)),
                ModDependencyRiskLevel::Compatible,
                "add optional soundtrack pack",
            )
            .expect("add op"),
        );
    }

    let audit = ModDependencyUpgradeAudit::from_operations(
        "hub-release-auditor",
        1_700_000_000 + seq,
        &operations,
        verdict,
        vec![format!("audited patch {patch_id}")],
    )
    .expect("upgrade audit");

    ModDependencyLockPatchSnapshot::new(
        seq,
        patch_id,
        "1.0.0",
        digest_hex(0xaa),
        baseline_entries,
        operations,
        audit,
        BTreeSet::from(["mod-lock-patch".to_owned()]),
        BTreeMap::from([("source".to_owned(), "integration-test".to_owned())]),
    )
    .expect("valid snapshot")
}

fn seed_three_snapshots(root: &Path) {
    let s1 = build_snapshot(
        1,
        "patch-v1",
        false,
        ModDependencyRiskLevel::Compatible,
        ModDependencyUpgradeVerdict::Approve,
    );
    let s2 = build_snapshot(
        2,
        "patch-v2",
        true,
        ModDependencyRiskLevel::BreakingRisk,
        ModDependencyUpgradeVerdict::RequireManualReview,
    );
    let s3 = build_snapshot(
        3,
        "patch-v3",
        true,
        ModDependencyRiskLevel::MinorUpgrade,
        ModDependencyUpgradeVerdict::ApproveWithWarnings,
    );
    save_mod_dependency_lock_patch_snapshot(root, &s1, 16).expect("save s1");
    save_mod_dependency_lock_patch_snapshot(root, &s2, 16).expect("save s2");
    save_mod_dependency_lock_patch_snapshot(root, &s3, 16).expect("save s3");
}

#[test]
fn inspect_verify_diff_audit_happy_path_determinism_and_atomic_out() {
    let temp = TempDir::new("mdlps_happy_path");
    seed_three_snapshots(temp.path());

    let (inspect_a, json_a) =
        inspect_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreInspectOptions {
            store_dir: temp.path().to_path_buf(),
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect json a");
    let (inspect_b, json_b) =
        inspect_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreInspectOptions {
            store_dir: temp.path().to_path_buf(),
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect json b");

    assert_eq!(inspect_a, inspect_b);
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains('\r'));
    assert_eq!(
        inspect_a.integrity_status,
        ModDependencyLockPatchStoreIntegrityStatus::Healthy
    );
    assert_eq!(inspect_a.history_items.len(), 3);
    assert!(inspect_a.active_valid);
    assert!(inspect_a.backup_valid);

    let parsed_inspect = parse_json(&json_a);
    assert_eq!(json_str(&parsed_inspect, "status"), "ok");
    assert_eq!(json_u64(&parsed_inspect, "exit_code"), 0);
    assert_eq!(json_str(&parsed_inspect, "integrity_status"), "healthy");

    let (verify, verify_ron) =
        verify_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreVerifyOptions {
            store_dir: temp.path().to_path_buf(),
            strict: true,
            target_seq: None,
            format: ModDependencyLockPatchStoreOutputFormat::Ron,
            out_path: None,
        })
        .expect("strict verify");
    assert!(verify.verified);
    assert_eq!(verify.failed_file_count, 0);
    assert!(verify_ron.contains("verified: true"));
    assert!(!verify_ron.contains('\r'));

    let (diff_report, diff_json) =
        diff_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreDiffOptions {
            store_dir: temp.path().to_path_buf(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_risk_escalation: false,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("diff 1->2");
    assert!(diff_report.changed);
    assert!(diff_report.risk_escalated);
    assert_eq!(diff_report.diff.added_operation_count, 1);
    assert_eq!(diff_report.diff.modified_operation_count, 1);
    let parsed_diff = parse_json(&diff_json);
    assert!(json_bool(&parsed_diff, "changed"));
    assert!(json_bool(&parsed_diff, "risk_escalated"));

    let out_file = temp.path().join("exports/audit_report.json");
    let (audit_report, audit_json) =
        audit_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreAuditOptions {
            store_dir: temp.path().to_path_buf(),
            max_risk: Some(ModDependencyRiskLevel::MinorUpgrade),
            require_auto_applicable: true,
            fail_on_blocked: true,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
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
        .filter(|n| n.ends_with(MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn tampered_history_and_corrupted_store_return_exit_96() {
    let temp = TempDir::new("mdlps_corrupted");
    seed_three_snapshots(temp.path());

    let store_dir = temp.path().join(MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME);
    let hist2 = store_dir
        .join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME)
        .join(mod_dependency_lock_patch_history_file_name(2));
    let raw = fs::read_to_string(&hist2).expect("read hist 2");
    let tampered = raw.replace("upgrade core balance pack", "tampered rationale");
    fs::write(&hist2, tampered).expect("write tampered hist 2");

    let err =
        verify_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreVerifyOptions {
            store_dir: temp.path().to_path_buf(),
            strict: false,
            target_seq: None,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("tampered history must fail verify");
    assert_eq!(
        err.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    );

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "mod-dependency-lock-patch-store",
            "inspect",
            temp.path().to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("run binary inspect");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed = parse_json(stdout.trim());
    assert_eq!(json_str(&parsed, "integrity_status"), "corrupted");
    assert_eq!(
        json_u64(&parsed, "exit_code"),
        u64::from(EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED)
    );
}

#[test]
fn missing_targets_return_exit_97_and_gates_return_exit_96() {
    let temp = TempDir::new("mdlps_missing_and_gates");
    seed_three_snapshots(temp.path());

    let missing_dir_err =
        inspect_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreInspectOptions {
            store_dir: temp.path().join("nonexistent_store_root"),
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("missing store dir must return 97");
    assert_eq!(
        missing_dir_err.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND
    );

    let missing_seq_err =
        verify_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreVerifyOptions {
            store_dir: temp.path().to_path_buf(),
            strict: false,
            target_seq: Some(99),
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("missing seq must return 97");
    assert_eq!(
        missing_seq_err.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND
    );

    let diff_missing =
        diff_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreDiffOptions {
            store_dir: temp.path().to_path_buf(),
            from_seq: 1,
            to_seq: 42,
            fail_on_change: false,
            fail_on_risk_escalation: false,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("diff missing seq must return 97");
    assert_eq!(
        diff_missing.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_NOT_FOUND
    );

    let diff_change_err =
        diff_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreDiffOptions {
            store_dir: temp.path().to_path_buf(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: true,
            fail_on_risk_escalation: false,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("fail-on-change must block with 96");
    assert_eq!(
        diff_change_err.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    );

    let diff_risk_err =
        diff_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreDiffOptions {
            store_dir: temp.path().to_path_buf(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_risk_escalation: true,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("fail-on-risk-escalation must block with 96");
    assert_eq!(
        diff_risk_err.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    );

    let (same_diff, _) =
        diff_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreDiffOptions {
            store_dir: temp.path().to_path_buf(),
            from_seq: 2,
            to_seq: 2,
            fail_on_change: true,
            fail_on_risk_escalation: true,
            format: ModDependencyLockPatchStoreOutputFormat::Text,
            out_path: None,
        })
        .expect("identical seq diff must pass");
    assert!(!same_diff.changed);
    assert!(!same_diff.risk_escalated);

    let s4 = build_snapshot(
        4,
        "patch-v4-blocked",
        true,
        ModDependencyRiskLevel::Blocked,
        ModDependencyUpgradeVerdict::Reject,
    );
    save_mod_dependency_lock_patch_snapshot(temp.path(), &s4, 16).expect("save s4");

    let audit_gate_err =
        audit_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreAuditOptions {
            store_dir: temp.path().to_path_buf(),
            max_risk: Some(ModDependencyRiskLevel::BreakingRisk),
            require_auto_applicable: true,
            fail_on_blocked: true,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("audit gate must block with 96");
    assert_eq!(
        audit_gate_err.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    );
}

#[test]
fn prune_dry_run_and_apply_respect_retention_and_clean_tmp() {
    let temp = TempDir::new("mdlps_prune");
    seed_three_snapshots(temp.path());

    let store_dir = temp.path().join(MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME);
    let q_dir = store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME);
    fs::write(q_dir.join("q1.quarantine"), "corrupt-1").expect("write q1");
    fs::write(q_dir.join("q2.quarantine"), "corrupt-2").expect("write q2");
    fs::write(q_dir.join("q3.quarantine"), "corrupt-3").expect("write q3");
    fs::write(
        store_dir.join(format!("crash{MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX}")),
        "partial",
    )
    .expect("write tmp");

    let strict_err =
        verify_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStoreVerifyOptions {
            store_dir: temp.path().to_path_buf(),
            strict: true,
            target_seq: None,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("strict verify must flag tmp and quarantine files");
    assert_eq!(
        strict_err.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_CORRUPTED
    );

    let (dry_report, _) =
        prune_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStorePruneOptions {
            store_dir: temp.path().to_path_buf(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("dry run prune");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.pruned_history_files.len(), 1);
    assert_eq!(dry_report.pruned_quarantine_files.len(), 2);
    assert_eq!(dry_report.cleaned_tmp_files.len(), 1);

    let (apply_report, apply_json) =
        prune_mod_dependency_lock_patch_store_cli(&ModDependencyLockPatchStorePruneOptions {
            store_dir: temp.path().to_path_buf(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: ModDependencyLockPatchStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("apply prune");
    assert!(!apply_report.dry_run);
    assert_eq!(apply_report.retained_history_count, 2);
    assert_eq!(apply_report.retained_quarantine_count, 1);
    assert_eq!(apply_report.protected_active_seq, Some(3));
    let parsed = parse_json(&apply_json);
    assert_eq!(json_u64(&parsed, "retained_history_count"), 2);

    let active_text =
        fs::read_to_string(store_dir.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME))
            .expect("read active");
    let active_snap =
        parse_mod_dependency_lock_patch_snapshot_str(&active_text).expect("parse active");
    assert_eq!(active_snap.snapshot_seq, 3);
}

#[test]
fn cli_dispatch_and_invalid_args_return_exit_98() {
    let err = run_hub_args(["mod-dependency-lock-patch-store", "unknown-op", "--json"])
        .expect_err("unknown subcommand must return 98");
    assert_eq!(err.exit_code(), EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED);

    let bad_fmt = run_hub_args([
        "mod-dependency-lock-patch-store",
        "inspect",
        ".",
        "--format",
        "yaml",
    ])
    .expect_err("invalid format must return 98");
    assert_eq!(
        bad_fmt.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED
    );

    let bad_risk = run_hub_args([
        "mod-dependency-lock-patch-store",
        "audit",
        ".",
        "--max-risk",
        "extreme",
    ])
    .expect_err("invalid max-risk must return 98");
    assert_eq!(
        bad_risk.exit_code(),
        EXIT_MOD_DEPENDENCY_LOCK_PATCH_STORE_FAILED
    );

    let help = run_hub_args(["mod-dependency-lock-patch-store", "--help"]).expect("help text");
    assert!(help.contains("mod-dependency-lock-patch-store inspect"));
    assert!(help.contains("mod-dependency-lock-patch-store verify"));
    assert!(help.contains("mod-dependency-lock-patch-store diff"));
    assert!(help.contains("mod-dependency-lock-patch-store audit"));
    assert!(help.contains("mod-dependency-lock-patch-store prune"));
}
