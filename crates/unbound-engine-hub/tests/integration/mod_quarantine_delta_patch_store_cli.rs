use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_hub::{
    EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_VERIFY_FAILED,
    MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME, ModQuarantineDeltaBlocklistChange,
    ModQuarantineDeltaBlocklistEnforcement, ModQuarantineDeltaBlocklistRuleRecord,
    ModQuarantineDeltaBlocklistScope, ModQuarantineDeltaEntryChange, ModQuarantineDeltaEntryRecord,
    ModQuarantineDeltaOpKind, ModQuarantineDeltaPatchBuildParams, ModQuarantineDeltaPatchSnapshot,
    ModQuarantineDeltaProtectedRuleChange, ModQuarantineDeltaProtectedRuleOpKind,
    ModQuarantineDeltaReasonKind, ModQuarantineDeltaSeverity, ModQuarantineDeltaStatus,
    mod_quarantine_delta_patch_history_file_name, parse_mod_quarantine_snapshot_from_json,
    parse_mod_quarantine_snapshot_from_ron, run_hub_args, save_mod_quarantine_delta_patch_snapshot,
    serialize_mod_quarantine_snapshot_to_canonical_json,
    serialize_mod_quarantine_snapshot_to_canonical_ron,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "unbound_hub_mqdps_{label}_{}_{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_entry(entry_id: &str, mod_id: &str, locked: bool) -> ModQuarantineDeltaEntryRecord {
    let mut affected_versions = BTreeSet::new();
    affected_versions.insert(String::from("1.0.0"));
    let mut tags = BTreeSet::new();
    tags.insert(String::from("security"));
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("case"), String::from("INC-001"));
    ModQuarantineDeltaEntryRecord {
        entry_id: entry_id.to_owned(),
        mod_id: mod_id.to_owned(),
        affected_versions,
        status: ModQuarantineDeltaStatus::Active,
        severity: ModQuarantineDeltaSeverity::High,
        reason_kind: ModQuarantineDeltaReasonKind::SandboxViolation,
        reason_detail: String::from("attempted unauthorized syscall"),
        reported_by: String::from("sec-scanner"),
        locked,
        tags,
        metadata,
    }
}

fn make_rule(
    rule_id: &str,
    enforcement: ModQuarantineDeltaBlocklistEnforcement,
    permanent: bool,
) -> ModQuarantineDeltaBlocklistRuleRecord {
    let mut tags = BTreeSet::new();
    tags.insert(String::from("policy"));
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("ticket"), String::from("SEC-77"));
    ModQuarantineDeltaBlocklistRuleRecord {
        rule_id: rule_id.to_owned(),
        scope: ModQuarantineDeltaBlocklistScope::ModId,
        target_value: String::from("bad.mod"),
        enforcement,
        reason: String::from("confirmed malicious behavior"),
        issued_by: String::from("sec-admin"),
        permanent,
        tags,
        metadata,
    }
}

fn make_clean_snapshot(
    patch_id: &str,
    seq: u64,
    prev: Option<String>,
    base_epoch: u64,
    target_epoch: u64,
    with_notes: bool,
) -> ModQuarantineDeltaPatchSnapshot {
    let mut q = BTreeMap::new();
    let entry_id = format!("q-{seq:03}");
    q.insert(
        entry_id.clone(),
        ModQuarantineDeltaEntryChange {
            entry_id: entry_id.clone(),
            kind: ModQuarantineDeltaOpKind::Add,
            before: None,
            after: Some(make_entry(&entry_id, "demo.mod", false)),
        },
    );
    let mut notes = BTreeMap::new();
    if with_notes {
        notes.insert(String::from("approved_by"), String::from("sec-lead"));
    }
    ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        workspace_id: String::from("ws.prod"),
        base_revision: seq,
        target_revision: seq + 1,
        base_policy_epoch: base_epoch,
        target_policy_epoch: target_epoch,
        base_snapshot_blake3_hex: hex64('1'),
        target_snapshot_blake3_hex: hex64('2'),
        previous_snapshot_blake3_hex: prev,
        author: String::from("sec-ops"),
        reason: String::from("sync quarantine baseline"),
        quarantine_deltas: q,
        blocklist_deltas: BTreeMap::new(),
        protected_rule_deltas: BTreeMap::new(),
        approval_notes: notes,
    })
    .expect("build clean snapshot")
}

fn make_blocked_snapshot(
    patch_id: &str,
    seq: u64,
    prev: Option<String>,
) -> ModQuarantineDeltaPatchSnapshot {
    let mut q = BTreeMap::new();
    let before = make_entry("q-locked", "core.mod", true);
    let mut after = before.clone();
    after.status = ModQuarantineDeltaStatus::Released;
    q.insert(
        String::from("q-locked"),
        ModQuarantineDeltaEntryChange {
            entry_id: String::from("q-locked"),
            kind: ModQuarantineDeltaOpKind::Update,
            before: Some(before),
            after: Some(after),
        },
    );

    let mut b = BTreeMap::new();
    b.insert(
        String::from("rule-perm"),
        ModQuarantineDeltaBlocklistChange {
            rule_id: String::from("rule-perm"),
            kind: ModQuarantineDeltaOpKind::Update,
            before: Some(make_rule(
                "rule-perm",
                ModQuarantineDeltaBlocklistEnforcement::HardRevoke,
                true,
            )),
            after: Some(make_rule(
                "rule-perm",
                ModQuarantineDeltaBlocklistEnforcement::WarnOnly,
                false,
            )),
        },
    );

    let mut p = BTreeMap::new();
    p.insert(
        String::from("rule-perm"),
        ModQuarantineDeltaProtectedRuleChange {
            rule_id: String::from("rule-perm"),
            kind: ModQuarantineDeltaProtectedRuleOpKind::Remove,
        },
    );

    ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        workspace_id: String::from("ws.prod"),
        base_revision: seq,
        target_revision: seq + 1,
        base_policy_epoch: 3,
        target_policy_epoch: 2,
        base_snapshot_blake3_hex: hex64('3'),
        target_snapshot_blake3_hex: hex64('4'),
        previous_snapshot_blake3_hex: prev,
        author: String::from("sec-ops"),
        reason: String::from("emergency override"),
        quarantine_deltas: q,
        blocklist_deltas: b,
        protected_rule_deltas: p,
        approval_notes: BTreeMap::new(),
    })
    .expect("build blocked snapshot")
}

fn run_args(args: &[&str]) -> Result<String, unbound_engine_hub::HubError> {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    run_hub_args(&owned)
}

#[test]
fn inspect_verify_diff_audit_prune_end_to_end_across_formats_and_out() {
    let root = fresh_temp_dir("e2e");
    let store = root.join("store");
    let s1 = make_clean_snapshot("patch-001", 1, None, 1, 1, true);
    let s2 = make_clean_snapshot(
        "patch-002",
        2,
        Some(s1.content_blake3_hex.clone()),
        1,
        1,
        true,
    );
    save_mod_quarantine_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_quarantine_delta_patch_snapshot(&store, &s2).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // inspect in text / json / ron + --out
    let out_json = root.join("reports/inspect.json");
    let out_json_str = out_json.to_string_lossy().into_owned();
    let inspect_json = run_args(&[
        "mod-quarantine-delta-patch-store",
        "inspect",
        &store_str,
        "--json",
        "--out",
        &out_json_str,
    ])
    .expect("inspect json");
    assert!(inspect_json.contains("\"action\":\"inspect\""));
    assert!(inspect_json.contains("\"active_status\":\"valid\""));
    assert_eq!(
        fs::read_to_string(&out_json).expect("read out"),
        inspect_json
    );

    let inspect_ron = run_args(&[
        "mod-quarantine-delta-patch-store",
        "inspect",
        "--store",
        &store_str,
        "--ron",
    ])
    .expect("inspect ron");
    assert!(inspect_ron.contains("action: \"inspect\","));

    let inspect_text = run_args(&[
        "mod-quarantine-delta-patch-store",
        "inspect",
        &store_str,
        "--format",
        "text",
    ])
    .expect("inspect text");
    assert!(inspect_text.contains("history_count: 2"));

    // verify strict + contiguous + chain
    let verify_out = run_args(&[
        "mod-quarantine-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
        "--require-contiguous-sequence",
        "--require-chain",
        "--json",
    ])
    .expect("verify strict");
    assert!(verify_out.contains("\"ok\":true"));

    // diff seq 1 -> 2
    let diff_out = run_args(&[
        "mod-quarantine-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff 1->2");
    assert!(diff_out.contains("\"changed\":true"));
    assert!(diff_out.contains("\"policy_ok\":true"));

    // audit strict + require-approval-notes
    let audit_out = run_args(&[
        "mod-quarantine-delta-patch-store",
        "audit",
        &store_str,
        "--strict",
        "--require-approval-notes",
        "--ron",
    ])
    .expect("audit strict");
    assert!(audit_out.contains("ok: true,"));

    // prune dry-run vs apply (with active seq 2 protected)
    fs::create_dir_all(store.join(MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME))
        .expect("create quarantine dir");
    fs::write(
        store
            .join(MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join("broken_01.corrupt"),
        "bad",
    )
    .expect("write corrupt 1");
    fs::write(
        store
            .join(MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join("broken_02.corrupt"),
        "bad",
    )
    .expect("write corrupt 2");
    fs::write(store.join("stale.tmp"), "tmp").expect("write tmp");
    fs::write(store.join("stale.bak"), "bak").expect("write bak");

    let prune_dry = run_args(&[
        "mod-quarantine-delta-patch-store",
        "prune",
        &store_str,
        "--keep-history",
        "1",
        "--keep-quarantine",
        "1",
        "--remove-temp",
        "--remove-backup",
        "--dry-run",
        "--json",
    ])
    .expect("prune dry-run");
    assert!(prune_dry.contains("\"dry_run\":true"));
    assert!(prune_dry.contains("\"deleted_files\":[]"));
    assert!(store.join("stale.tmp").exists());

    let prune_apply = run_args(&[
        "mod-quarantine-delta-patch-store",
        "prune",
        &store_str,
        "--keep-history",
        "1",
        "--keep-quarantine",
        "1",
        "--remove-temp",
        "--remove-backup",
        "--apply",
        "--json",
    ])
    .expect("prune apply");
    assert!(prune_apply.contains("\"dry_run\":false"));
    assert!(!store.join("stale.tmp").exists());
    assert!(!store.join("stale.bak").exists());
    assert!(
        store
            .join(MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_quarantine_delta_patch_history_file_name(2))
            .exists()
    );
    assert!(
        !store
            .join(MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_quarantine_delta_patch_history_file_name(1))
            .exists()
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exit_code_138_on_tampering_broken_chain_and_strict_residuals() {
    let root = fresh_temp_dir("exit138");
    let store = root.join("store");
    let s1 = make_clean_snapshot("patch-001", 1, None, 1, 1, true);
    let s2 = make_clean_snapshot("patch-002", 2, Some(hex64('f')), 1, 1, true);
    save_mod_quarantine_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_quarantine_delta_patch_snapshot(&store, &s2).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // 断链触发 138
    let chain_err = run_args(&[
        "mod-quarantine-delta-patch-store",
        "verify",
        &store_str,
        "--require-chain",
        "--json",
    ])
    .expect_err("broken chain must fail");
    assert_eq!(
        chain_err.exit_code(),
        EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert_eq!(chain_err.exit_code(), 138);

    // 严格模式残留文件触发 138
    let store_res = root.join("store_res");
    save_mod_quarantine_delta_patch_snapshot(&store_res, &s1).expect("save s1");
    fs::write(store_res.join("leftover.tmp"), "junk").expect("write leftover");
    let res_err = run_args(&[
        "mod-quarantine-delta-patch-store",
        "verify",
        &store_res.to_string_lossy(),
        "--strict",
    ])
    .expect_err("strict residual must fail");
    assert_eq!(res_err.exit_code(), 138);

    // 篡改 active 内容触发 138
    let active_path = store.join(MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    let tampered = raw.replace("sync quarantine baseline", "tampered baseline");
    fs::write(&active_path, tampered).expect("write tampered");
    let tamper_err = run_args(&["mod-quarantine-delta-patch-store", "verify", &store_str])
        .expect_err("tampered active must fail");
    assert_eq!(tamper_err.exit_code(), 138);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exit_code_139_on_diff_and_audit_policy_violations() {
    let root = fresh_temp_dir("exit139");
    let store = root.join("store");
    let s1 = make_clean_snapshot("patch-001", 1, None, 1, 1, true);
    let s2 = make_blocked_snapshot("patch-002", 2, Some(s1.content_blake3_hex.clone()));
    save_mod_quarantine_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_quarantine_delta_patch_snapshot(&store, &s2).expect("save s2");
    let store_str = store.to_string_lossy().into_owned();

    let diff_err = run_args(&[
        "mod-quarantine-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-blocked",
        "--fail-on-policy-epoch-regression",
        "--fail-on-locked-quarantine-change",
        "--fail-on-permanent-blocklist-relaxation",
        "--fail-on-protected-rule-change",
        "--json",
    ])
    .expect_err("diff policy gates must fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );
    assert_eq!(diff_err.exit_code(), 139);

    let audit_err = run_args(&[
        "mod-quarantine-delta-patch-store",
        "audit",
        &store_str,
        "--require-approval-notes",
        "--json",
    ])
    .expect_err("audit must fail on blocked patch");
    assert_eq!(audit_err.exit_code(), 139);

    // 放行全部策略项后 audit 通过
    let audit_ok = run_args(&[
        "mod-quarantine-delta-patch-store",
        "audit",
        &store_str,
        "--allow-blocked",
        "--allow-policy-epoch-regression",
        "--allow-policy-epoch-change",
        "--allow-locked-quarantine-change",
        "--allow-permanent-blocklist-relaxation",
        "--allow-protected-rule-change",
        "--json",
    ])
    .expect("audit with explicit allow flags should pass");
    assert!(audit_ok.contains("\"ok\":true"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn exit_code_140_on_io_missing_sequence_and_bad_args_and_binary_exit_codes() {
    let root = fresh_temp_dir("exit140");
    let missing_dir = root.join("does_not_exist");

    let missing_err = run_args(&[
        "mod-quarantine-delta-patch-store",
        "inspect",
        &missing_dir.to_string_lossy(),
        "--json",
    ])
    .expect_err("missing dir must return 140");
    assert_eq!(
        missing_err.exit_code(),
        EXIT_MOD_QUARANTINE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );
    assert_eq!(missing_err.exit_code(), 140);

    let bad_action = run_args(&["mod-quarantine-delta-patch-store", "invalid-action"])
        .expect_err("unknown action must return 140");
    assert_eq!(bad_action.exit_code(), 140);

    // 验证 RON/JSON 互转 + 二进制进程退出码
    let store = root.join("bin_store");
    let s1 = make_clean_snapshot("patch-bin-1", 1, None, 1, 1, true);
    let json_text = serialize_mod_quarantine_snapshot_to_canonical_json(&s1);
    let from_json = parse_mod_quarantine_snapshot_from_json(&json_text).expect("parse json");
    let ron_text = serialize_mod_quarantine_snapshot_to_canonical_ron(&from_json);
    let from_ron = parse_mod_quarantine_snapshot_from_ron(&ron_text).expect("parse ron");
    assert_eq!(from_ron, s1);
    save_mod_quarantine_delta_patch_snapshot(&store, &s1).expect("save s1");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let ok_output = Command::new(bin)
        .args([
            "mod-quarantine-delta-patch-store",
            "verify",
            &store.to_string_lossy(),
            "--strict",
            "--json",
        ])
        .output()
        .expect("run hub binary");
    assert_eq!(ok_output.status.code(), Some(0));

    let missing_seq_output = Command::new(bin)
        .args([
            "mod-quarantine-delta-patch-store",
            "diff",
            &store.to_string_lossy(),
            "--from",
            "1",
            "--to",
            "999",
            "--json",
        ])
        .output()
        .expect("run hub binary missing seq");
    assert_eq!(missing_seq_output.status.code(), Some(140));

    let _ = fs::remove_dir_all(&root);
}
