use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED, EXIT_MOD_CAPABILITY_POLICY_STORE_FAILED,
    EXIT_MOD_CAPABILITY_POLICY_STORE_NOT_FOUND, MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME,
    MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME, MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME,
    ModCapabilityApprovalStatus, ModCapabilityBlockingFinding, ModCapabilityBudgetDelta,
    ModCapabilityDomainDelta, ModCapabilityHostApi, ModCapabilityHostApiDelta,
    ModCapabilityPatchOpKind, ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyPatchOp,
    ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyStoreAuditOptions,
    ModCapabilityPolicyStoreDiffOptions, ModCapabilityPolicyStoreInspectOptions,
    ModCapabilityPolicyStoreIntegrityStatus, ModCapabilityPolicyStoreOutputFormat,
    ModCapabilityPolicyStorePruneOptions, ModCapabilityPolicyStoreVerifyOptions,
    ModCapabilityPreflightAudit, ModCapabilityRiskLevel, ModCapabilityScopeDelta,
    ModCapabilityScriptBudget, ModCapabilitySetOpKind, audit_mod_capability_policy_store_cli,
    diff_mod_capability_policy_store_cli, inspect_mod_capability_policy_store_cli,
    mod_capability_policy_history_file_name, prune_mod_capability_policy_store_cli, run_hub_args,
    save_mod_capability_policy_patch_snapshot, verify_mod_capability_policy_store_cli,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempStoreDir {
    path: PathBuf,
}

impl TempStoreDir {
    fn new(label: &str) -> Self {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "unbound_hub_mod_cap_policy_store_{label}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempStoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn hex_digest(seed: u8) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&[seed; 32]);
    hash_to_hex(&hasher.finalize())
}

fn make_low_risk_snapshot(seq: u64, patch_id: &str) -> ModCapabilityPolicyPatchSnapshot {
    let mut entry =
        ModCapabilityPolicyBaselineEntry::new("mod.alpha", ModCapabilityScriptBudget::default());
    entry
        .fs_read_scopes
        .insert("mods/mod.alpha/data".to_owned());
    entry
        .host_capabilities
        .insert(ModCapabilityHostApi::ReadVfsAssets);

    let ops = vec![ModCapabilityPolicyPatchOp::add(
        entry,
        "add low-risk read-only mod policy",
    )];
    let audit = ModCapabilityPreflightAudit::from_operations(
        "policy.ci",
        seq,
        &ops,
        BTreeMap::new(),
        Vec::new(),
        Vec::new(),
        ModCapabilityApprovalStatus::Approved,
    )
    .expect("valid low-risk audit");

    ModCapabilityPolicyPatchSnapshot::with_metadata(
        seq,
        seq,
        patch_id,
        hex_digest(10 + seq as u8),
        hex_digest(20 + seq as u8),
        BTreeMap::new(),
        ops,
        audit,
        BTreeSet::from(["baseline".to_owned()]),
        BTreeMap::from([("track".to_owned(), "spec-293".to_owned())]),
    )
    .expect("valid low-risk snapshot")
}

fn make_high_risk_approved_snapshot(seq: u64, patch_id: &str) -> ModCapabilityPolicyPatchSnapshot {
    let mut base_entry =
        ModCapabilityPolicyBaselineEntry::new("mod.alpha", ModCapabilityScriptBudget::default());
    base_entry
        .fs_read_scopes
        .insert("mods/mod.alpha/data".to_owned());
    base_entry
        .host_capabilities
        .insert(ModCapabilityHostApi::ReadVfsAssets);

    let mut baseline = BTreeMap::new();
    baseline.insert("mod.alpha".to_owned(), base_entry);

    let modify_op = ModCapabilityPolicyPatchOp {
        mod_id: "mod.alpha".to_owned(),
        op_kind: ModCapabilityPatchOpKind::Modify,
        added_entry: None,
        removed_entry: None,
        fs_read_deltas: Vec::new(),
        fs_write_deltas: vec![ModCapabilityScopeDelta {
            op: ModCapabilitySetOpKind::Grant,
            scope: "mods/mod.alpha/cache".to_owned(),
        }],
        network_domain_deltas: vec![ModCapabilityDomainDelta {
            op: ModCapabilitySetOpKind::Grant,
            domain: "cdn.example.com".to_owned(),
        }],
        script_budget_delta: Some(ModCapabilityBudgetDelta {
            previous: ModCapabilityScriptBudget::default(),
            next: ModCapabilityScriptBudget {
                max_ops_per_tick: 150_000,
                ..ModCapabilityScriptBudget::default()
            },
        }),
        host_capability_deltas: vec![ModCapabilityHostApiDelta {
            op: ModCapabilitySetOpKind::Grant,
            capability: ModCapabilityHostApi::OutboundNetworkHttp,
        }],
        rationale: "grant audited outbound http and cache write".to_owned(),
    };

    let ops = vec![modify_op];
    let approved = BTreeMap::from([(
        "mod.alpha".to_owned(),
        BTreeSet::from([ModCapabilityHostApi::OutboundNetworkHttp]),
    )]);
    let audit = ModCapabilityPreflightAudit::from_operations(
        "security.reviewer",
        seq,
        &ops,
        approved,
        Vec::new(),
        vec!["outbound http enabled for mod.alpha".to_owned()],
        ModCapabilityApprovalStatus::ApprovedWithDangerousGrant,
    )
    .expect("valid high-risk approved audit");

    ModCapabilityPolicyPatchSnapshot::with_metadata(
        seq,
        seq,
        patch_id,
        hex_digest(20 + seq as u8),
        hex_digest(30 + seq as u8),
        baseline,
        ops,
        audit,
        BTreeSet::from(["baseline".to_owned(), "network".to_owned()]),
        BTreeMap::from([("reviewer".to_owned(), "sec-team".to_owned())]),
    )
    .expect("valid high-risk snapshot")
}

fn make_blocked_snapshot(seq: u64, patch_id: &str) -> ModCapabilityPolicyPatchSnapshot {
    let mut entry =
        ModCapabilityPolicyBaselineEntry::new("mod.gamma", ModCapabilityScriptBudget::default());
    entry
        .host_capabilities
        .insert(ModCapabilityHostApi::LoadNativePlugin);
    let ops = vec![ModCapabilityPolicyPatchOp::add(
        entry,
        "request unapproved native plugin",
    )];
    let blocking = vec![ModCapabilityBlockingFinding {
        code: "UnapprovedDangerousCapabilityElevation".to_owned(),
        mod_id: Some("mod.gamma".to_owned()),
        field: "host_capabilities".to_owned(),
        detail: "LoadNativePlugin requires explicit security sign-off".to_owned(),
    }];
    let audit = ModCapabilityPreflightAudit::from_operations(
        "policy.ci",
        seq,
        &ops,
        BTreeMap::new(),
        blocking,
        Vec::new(),
        ModCapabilityApprovalStatus::Rejected,
    )
    .expect("valid blocked audit");

    ModCapabilityPolicyPatchSnapshot::new(
        seq,
        seq,
        patch_id,
        hex_digest(40 + seq as u8),
        hex_digest(50 + seq as u8),
        BTreeMap::new(),
        ops,
        audit,
    )
    .expect("valid blocked snapshot")
}

#[test]
fn inspect_verify_diff_audit_and_out_atomic_write_happy_path() {
    let tmp = TempStoreDir::new("happy");
    let snap1 = make_low_risk_snapshot(1, "cap-patch-001");
    let snap2 = make_high_risk_approved_snapshot(2, "cap-patch-002");
    save_mod_capability_policy_patch_snapshot(&tmp.path, &snap1).expect("save snap1");
    save_mod_capability_policy_patch_snapshot(&tmp.path, &snap2).expect("save snap2");

    let out_json = tmp.path.join("reports/inspect.json");
    let (inspect_report, inspect_rendered) =
        inspect_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreInspectOptions {
            store_dir: tmp.path.clone(),
            format: ModCapabilityPolicyStoreOutputFormat::Json,
            out_path: Some(out_json.clone()),
        })
        .expect("inspect should succeed");
    assert_eq!(
        inspect_report.integrity_status,
        ModCapabilityPolicyStoreIntegrityStatus::Healthy
    );
    assert_eq!(inspect_report.valid_history_count, 2);
    assert_eq!(inspect_report.corrupted_history_count, 0);
    assert!(inspect_report.active_valid);
    assert!(!inspect_rendered.contains('\r'));
    assert_eq!(
        fs::read_to_string(&out_json).expect("read out_json"),
        inspect_rendered
    );
    let parsed_inspect = ParsedJson::parse(&inspect_rendered).expect("valid inspect JSON");
    assert_eq!(
        parsed_inspect
            .as_object()
            .ok()
            .and_then(|o| o.get("ok"))
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let (verify_report, verify_ron) =
        verify_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreVerifyOptions {
            store_dir: tmp.path.clone(),
            strict: true,
            target_seq: None,
            format: ModCapabilityPolicyStoreOutputFormat::Ron,
            out_path: None,
        })
        .expect("strict verify should succeed");
    assert!(verify_report.verified);
    assert_eq!(verify_report.failed_file_count, 0);
    assert!(verify_ron.contains("command: \"verify\""));
    assert!(!verify_ron.contains('\r'));

    let (diff_report, diff_text) =
        diff_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreDiffOptions {
            store_dir: tmp.path.clone(),
            from_seq: 1,
            to_seq: 2,
            fail_on_change: false,
            fail_on_risk_escalation: false,
            fail_on_dangerous_grant: false,
            format: ModCapabilityPolicyStoreOutputFormat::Text,
            out_path: None,
        })
        .expect("diff should succeed");
    assert!(diff_report.changed);
    assert!(diff_report.risk_escalated);
    assert!(diff_report.dangerous_grant_increased);
    assert_eq!(diff_report.diff.before_risk, ModCapabilityRiskLevel::Low);
    assert_eq!(diff_report.diff.after_risk, ModCapabilityRiskLevel::High);
    assert_eq!(diff_report.diff.dangerous_grant_delta, 1);
    assert!(diff_text.contains("mod-capability-policy-store diff"));

    let (audit_report, audit_json) =
        audit_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreAuditOptions {
            store_dir: tmp.path.clone(),
            max_risk: Some(ModCapabilityRiskLevel::High),
            require_approved: true,
            fail_on_blocked: true,
            fail_on_dangerous_grant: false,
            fail_on_warnings: false,
            format: ModCapabilityPolicyStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("audit with max-risk=high should pass");
    assert!(audit_report.policy_gate_passed);
    assert_eq!(audit_report.transitions.len(), 1);
    assert!(audit_report.transitions[0].risk_escalated);
    assert!(ParsedJson::parse(&audit_json).is_ok());
}

#[test]
fn tamper_and_policy_gates_return_corrupted_exit_code_102() {
    let tmp = TempStoreDir::new("gates");
    let snap1 = make_low_risk_snapshot(1, "cap-patch-001");
    let snap2 = make_high_risk_approved_snapshot(2, "cap-patch-002");
    save_mod_capability_policy_patch_snapshot(&tmp.path, &snap1).expect("save snap1");
    save_mod_capability_policy_patch_snapshot(&tmp.path, &snap2).expect("save snap2");

    // Diff gate failure on risk escalation
    let diff_err = diff_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreDiffOptions {
        store_dir: tmp.path.clone(),
        from_seq: 1,
        to_seq: 2,
        fail_on_change: false,
        fail_on_risk_escalation: true,
        fail_on_dangerous_grant: false,
        format: ModCapabilityPolicyStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("risk escalation gate should fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    );

    // Audit gate failure on --fail-on-warnings and --fail-on-dangerous-grant
    let audit_err = audit_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreAuditOptions {
        store_dir: tmp.path.clone(),
        max_risk: Some(ModCapabilityRiskLevel::Elevated),
        require_approved: true,
        fail_on_blocked: true,
        fail_on_dangerous_grant: true,
        fail_on_warnings: true,
        format: ModCapabilityPolicyStoreOutputFormat::Json,
        out_path: None,
    })
    .expect_err("strict audit gates should fail");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    );

    // Blocked snapshot fails --fail-on-blocked and --require-approved
    let snap3 = make_blocked_snapshot(3, "cap-patch-003");
    save_mod_capability_policy_patch_snapshot(&tmp.path, &snap3).expect("save snap3");
    let blocked_err =
        audit_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreAuditOptions {
            store_dir: tmp.path.clone(),
            max_risk: None,
            require_approved: true,
            fail_on_blocked: true,
            fail_on_dangerous_grant: false,
            fail_on_warnings: false,
            format: ModCapabilityPolicyStoreOutputFormat::Text,
            out_path: None,
        })
        .expect_err("blocked snapshot must fail audit");
    assert_eq!(
        blocked_err.exit_code(),
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    );

    // Tamper active snapshot -> verify fails with exit code 102
    let active_path = tmp.path.join(MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    let tampered = raw.replace("request unapproved native plugin", "tampered text");
    fs::write(&active_path, tampered).expect("write tampered");

    let verify_err =
        verify_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreVerifyOptions {
            store_dir: tmp.path.clone(),
            strict: false,
            target_seq: None,
            format: ModCapabilityPolicyStoreOutputFormat::Json,
            out_path: None,
        })
        .expect_err("tampered store must fail verify");
    assert_eq!(
        verify_err.exit_code(),
        EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED
    );
}

#[test]
fn prune_protects_active_cleans_tmp_and_supports_dry_run() {
    let tmp = TempStoreDir::new("prune");
    for seq in 1..=4 {
        let snap = make_low_risk_snapshot(seq, &format!("cap-patch-{seq:03}"));
        save_mod_capability_policy_patch_snapshot(&tmp.path, &snap).expect("save snap");
    }

    let qdir = tmp
        .path
        .join(MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME);
    fs::write(qdir.join("001_bad.quarantine"), "bad1").expect("write q1");
    fs::write(qdir.join("002_bad.quarantine"), "bad2").expect("write q2");
    fs::write(qdir.join("003_bad.quarantine"), "bad3").expect("write q3");
    fs::write(tmp.path.join("stale.tmp"), "tmp1").expect("write tmp1");
    fs::write(
        tmp.path
            .join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME)
            .join("partial.tmp"),
        "tmp2",
    )
    .expect("write tmp2");

    // Dry run should not delete any files
    let (dry_report, _) =
        prune_mod_capability_policy_store_cli(&ModCapabilityPolicyStorePruneOptions {
            store_dir: tmp.path.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: true,
            format: ModCapabilityPolicyStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("dry-run prune should succeed");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.protected_active_seq, Some(4));
    assert_eq!(dry_report.pruned_history_files.len(), 2);
    assert_eq!(dry_report.pruned_quarantine_files.len(), 2);
    assert_eq!(dry_report.cleaned_tmp_files.len(), 2);
    assert!(tmp.path.join("stale.tmp").exists());

    // Execute real prune
    let (real_report, _) =
        prune_mod_capability_policy_store_cli(&ModCapabilityPolicyStorePruneOptions {
            store_dir: tmp.path.clone(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: ModCapabilityPolicyStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("real prune should succeed");
    assert_eq!(real_report.retained_history_count, 2);
    assert_eq!(real_report.retained_quarantine_count, 1);
    assert!(!tmp.path.join("stale.tmp").exists());
    assert!(
        tmp.path
            .join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME)
            .join(mod_capability_policy_history_file_name(4))
            .exists()
    );
}

#[test]
fn not_found_invalid_args_and_binary_exit_codes() {
    let tmp = TempStoreDir::new("exit_codes");
    let missing = tmp.path.join("does_not_exist");

    // Missing store dir -> exit 103
    let err_missing = run_hub_args(&[
        "mod-capability-policy-store".to_owned(),
        "inspect".to_owned(),
        missing.to_string_lossy().into_owned(),
        "--json".to_owned(),
    ])
    .expect_err("missing store dir should fail");
    assert_eq!(
        err_missing.exit_code(),
        EXIT_MOD_CAPABILITY_POLICY_STORE_NOT_FOUND
    );

    // Invalid args -> exit 104
    let err_invalid = run_hub_args(&[
        "mod-capability-policy-store".to_owned(),
        "prune".to_owned(),
        tmp.path.to_string_lossy().into_owned(),
        "--max-history".to_owned(),
        "0".to_owned(),
        "--json".to_owned(),
    ])
    .expect_err("max-history 0 should fail");
    assert_eq!(
        err_invalid.exit_code(),
        EXIT_MOD_CAPABILITY_POLICY_STORE_FAILED
    );

    // Binary end-to-end exit code check (0, 102, 103, 104)
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let snap1 = make_low_risk_snapshot(1, "cap-patch-001");
    save_mod_capability_policy_patch_snapshot(&tmp.path, &snap1).expect("save snap1");

    let ok_out = Command::new(bin)
        .args([
            "mod-capability-policy-store",
            "verify",
            "--store",
            &tmp.path.to_string_lossy(),
            "--strict",
            "--json",
        ])
        .output()
        .expect("run hub binary verify");
    assert_eq!(ok_out.status.code(), Some(0));
    assert!(ParsedJson::parse(&String::from_utf8_lossy(&ok_out.stdout)).is_ok());

    let missing_out = Command::new(bin)
        .args([
            "mod-capability-policy-store",
            "verify",
            "--store",
            &tmp.path.to_string_lossy(),
            "--seq",
            "999",
            "--json",
        ])
        .output()
        .expect("run hub binary missing seq");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_MOD_CAPABILITY_POLICY_STORE_NOT_FOUND))
    );

    let invalid_out = Command::new(bin)
        .args(["mod-capability-policy-store", "unknown-action", "--json"])
        .output()
        .expect("run hub binary unknown action");
    assert_eq!(
        invalid_out.status.code(),
        Some(i32::from(EXIT_MOD_CAPABILITY_POLICY_STORE_FAILED))
    );

    // Tamper active file and verify binary returns 102
    let active_path = tmp.path.join(MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    fs::write(
        &active_path,
        raw.replace("add low-risk read-only mod policy", "tampered"),
    )
    .expect("tamper active");
    let corrupt_out = Command::new(bin)
        .args([
            "mod-capability-policy-store",
            "verify",
            "--store",
            &tmp.path.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run hub binary corrupted");
    assert_eq!(
        corrupt_out.status.code(),
        Some(i32::from(EXIT_MOD_CAPABILITY_POLICY_STORE_CORRUPTED))
    );
}

#[test]
fn cross_input_order_determinism_produces_identical_reports() {
    let tmp_a = TempStoreDir::new("det_a");
    let tmp_b = TempStoreDir::new("det_b");

    // Build equivalent snapshots inserting set/map items in opposite orders
    let mut entry_a =
        ModCapabilityPolicyBaselineEntry::new("mod.zeta", ModCapabilityScriptBudget::default());
    entry_a.fs_read_scopes.insert("mods/zeta/a".to_owned());
    entry_a.fs_read_scopes.insert("mods/zeta/b".to_owned());
    entry_a
        .host_capabilities
        .insert(ModCapabilityHostApi::ReadVfsAssets);
    entry_a
        .host_capabilities
        .insert(ModCapabilityHostApi::EmitGameplayEvents);

    let mut entry_b =
        ModCapabilityPolicyBaselineEntry::new("mod.zeta", ModCapabilityScriptBudget::default());
    entry_b.fs_read_scopes.insert("mods/zeta/b".to_owned());
    entry_b.fs_read_scopes.insert("mods/zeta/a".to_owned());
    entry_b
        .host_capabilities
        .insert(ModCapabilityHostApi::EmitGameplayEvents);
    entry_b
        .host_capabilities
        .insert(ModCapabilityHostApi::ReadVfsAssets);

    let ops_a = vec![ModCapabilityPolicyPatchOp::add(entry_a, "deterministic")];
    let ops_b = vec![ModCapabilityPolicyPatchOp::add(entry_b, "deterministic")];

    let audit_a = ModCapabilityPreflightAudit::from_operations(
        "auditor.det",
        1,
        &ops_a,
        BTreeMap::new(),
        Vec::new(),
        Vec::new(),
        ModCapabilityApprovalStatus::Approved,
    )
    .expect("audit a");
    let audit_b = ModCapabilityPreflightAudit::from_operations(
        "auditor.det",
        1,
        &ops_b,
        BTreeMap::new(),
        Vec::new(),
        Vec::new(),
        ModCapabilityApprovalStatus::Approved,
    )
    .expect("audit b");

    let mut tags_a = BTreeSet::new();
    tags_a.insert("alpha".to_owned());
    tags_a.insert("beta".to_owned());
    let mut tags_b = BTreeSet::new();
    tags_b.insert("beta".to_owned());
    tags_b.insert("alpha".to_owned());

    let mut meta_a = BTreeMap::new();
    meta_a.insert("k1".to_owned(), "v1".to_owned());
    meta_a.insert("k2".to_owned(), "v2".to_owned());
    let mut meta_b = BTreeMap::new();
    meta_b.insert("k2".to_owned(), "v2".to_owned());
    meta_b.insert("k1".to_owned(), "v1".to_owned());

    let snap_a = ModCapabilityPolicyPatchSnapshot::with_metadata(
        1,
        1,
        "cap-det-001",
        hex_digest(7),
        hex_digest(8),
        BTreeMap::new(),
        ops_a,
        audit_a,
        tags_a,
        meta_a,
    )
    .expect("snap a");
    let snap_b = ModCapabilityPolicyPatchSnapshot::with_metadata(
        1,
        1,
        "cap-det-001",
        hex_digest(7),
        hex_digest(8),
        BTreeMap::new(),
        ops_b,
        audit_b,
        tags_b,
        meta_b,
    )
    .expect("snap b");

    assert_eq!(snap_a.payload_blake3_hex, snap_b.payload_blake3_hex);
    assert_eq!(snap_a.content_blake3_hex, snap_b.content_blake3_hex);
    assert_eq!(
        snap_a.to_canonical_ron().expect("ron a"),
        snap_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        snap_a.to_canonical_json().expect("json a"),
        snap_b.to_canonical_json().expect("json b")
    );

    save_mod_capability_policy_patch_snapshot(&tmp_a.path, &snap_a).expect("save a");
    save_mod_capability_policy_patch_snapshot(&tmp_b.path, &snap_b).expect("save b");

    let (rep_a, _) =
        inspect_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreInspectOptions {
            store_dir: tmp_a.path.clone(),
            format: ModCapabilityPolicyStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect a");
    let (rep_b, _) =
        inspect_mod_capability_policy_store_cli(&ModCapabilityPolicyStoreInspectOptions {
            store_dir: tmp_b.path.clone(),
            format: ModCapabilityPolicyStoreOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect b");
    assert_eq!(rep_a.report_blake3_hex, rep_b.report_blake3_hex);
}
