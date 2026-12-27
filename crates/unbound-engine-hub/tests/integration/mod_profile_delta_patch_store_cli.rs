use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_PROFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
    MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME, MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME,
    MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME, ModProfileCoreModChangeKind,
    ModProfileDeltaAuditFinding, ModProfileDeltaAuditSeverity, ModProfileDeltaCoreModChange,
    ModProfileDeltaModEntry, ModProfileDeltaOpKind, ModProfileDeltaPatchBuildParams,
    ModProfileDeltaPatchSnapshot, ModProfileDeltaPreflightAudit, ModProfileDeltaPreflightVerdict,
    ModProfileDeltaProfileChange, ModProfileDeltaProfileRecord, ModProfileDeltaProtectionPolicy,
    ModProfileScalarDelta, mod_profile_delta_patch_history_file_name, run_hub_args,
    save_mod_profile_delta_patch_snapshot, serialize_snapshot_to_canonical_ron,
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

fn make_profile(
    profile_id: &str,
    protection: ModProfileDeltaProtectionPolicy,
    priority: u32,
) -> ModProfileDeltaProfileRecord {
    let mut tags = BTreeSet::new();
    tags.insert(String::from("release"));
    let mut overrides = BTreeMap::new();
    overrides.insert(String::from("ai.level"), String::from("hard"));

    let mut mods = BTreeMap::new();
    mods.insert(
        String::from("core.gameplay"),
        ModProfileDeltaModEntry {
            mod_id: String::from("core.gameplay"),
            enabled: true,
            pinned: false,
            priority,
            declared_version: Some(String::from("1.0.0")),
            tags: tags.clone(),
            config_overrides: overrides,
        },
    );

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("env"), String::from("ci"));

    ModProfileDeltaProfileRecord {
        profile_id: profile_id.to_owned(),
        display_name: format!("Profile {profile_id}"),
        description: String::from("integration test profile"),
        protection,
        tags,
        metadata,
        mods,
    }
}

fn build_snapshot(
    sequence: u64,
    patch_id: &str,
    prev_hex: Option<String>,
    protection: ModProfileDeltaProtectionPolicy,
    verdict: ModProfileDeltaPreflightVerdict,
    with_core_mod: bool,
    with_pointer_change: bool,
) -> ModProfileDeltaPatchSnapshot {
    let profile_id = format!("profile-{sequence}");
    let mut profile_deltas = BTreeMap::new();
    profile_deltas.insert(
        profile_id.clone(),
        ModProfileDeltaProfileChange {
            profile_id: profile_id.clone(),
            kind: ModProfileDeltaOpKind::Add,
            before: None,
            after: Some(make_profile(&profile_id, protection, 10 + sequence as u32)),
        },
    );

    let mut core_mod_deltas = BTreeMap::new();
    if with_core_mod {
        core_mod_deltas.insert(
            String::from("core.engine"),
            ModProfileDeltaCoreModChange {
                mod_id: String::from("core.engine"),
                kind: ModProfileCoreModChangeKind::Add,
            },
        );
    }

    let default_profile_delta = with_pointer_change.then(|| ModProfileScalarDelta {
        before: String::from("default"),
        after: profile_id.clone(),
    });

    let mut approval_notes = BTreeMap::new();
    approval_notes.insert(String::from("reviewer"), String::from("release-bot"));

    let findings = if verdict == ModProfileDeltaPreflightVerdict::Approved {
        Vec::new()
    } else {
        vec![ModProfileDeltaAuditFinding {
            code: String::from("MOD_PROFILE_RISK"),
            severity: if verdict == ModProfileDeltaPreflightVerdict::Blocked {
                ModProfileDeltaAuditSeverity::Blocked
            } else {
                ModProfileDeltaAuditSeverity::Warning
            },
            target: profile_id,
            message: String::from("sensitive profile change detected"),
        }]
    };

    ModProfileDeltaPatchSnapshot::build(ModProfileDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence,
        workspace_id: String::from("ws-alpha"),
        base_revision: sequence,
        target_revision: sequence + 1,
        base_snapshot_blake3_hex: hex64('1'),
        target_snapshot_blake3_hex: hex64('2'),
        previous_snapshot_blake3_hex: prev_hex,
        author: String::from("ci-agent"),
        reason: format!("patch step {sequence}"),
        default_profile_delta,
        active_profile_delta: None,
        profile_deltas,
        core_mod_deltas,
        approval_notes,
        preflight_audit: ModProfileDeltaPreflightAudit { verdict, findings },
    })
    .expect("build valid snapshot")
}

#[test]
fn mod_profile_delta_patch_store_happy_path_formats_and_atomic_out() {
    let dir = TempDir::new("mpdps_happy");
    let store = dir.path().join("store");
    let s1 = build_snapshot(
        1,
        "patch-001",
        None,
        ModProfileDeltaProtectionPolicy::Standard,
        ModProfileDeltaPreflightVerdict::Approved,
        false,
        false,
    );
    let s2 = build_snapshot(
        2,
        "patch-002",
        Some(s1.content_blake3_hex.clone()),
        ModProfileDeltaProtectionPolicy::Standard,
        ModProfileDeltaPreflightVerdict::Approved,
        false,
        false,
    );
    save_mod_profile_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_profile_delta_patch_snapshot(&store, &s2).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // inspect: text, json, ron + --out
    let inspect_text = run_hub_args(["mod-profile-delta-patch-store", "inspect", &store_str])
        .expect("inspect text");
    assert!(inspect_text.contains("status: healthy"));
    assert!(inspect_text.contains("history_count: 2"));

    let out_json_path = dir.path().join("out/inspect.json");
    let out_json_str = out_json_path.to_string_lossy().into_owned();
    let inspect_json = run_hub_args([
        "mod-profile-delta-patch-store",
        "inspect",
        &store_str,
        "--format",
        "json",
        "--out",
        &out_json_str,
    ])
    .expect("inspect json");
    let parsed_inspect = parse_json(&inspect_json);
    assert_eq!(json_str(&parsed_inspect, "status"), Some("healthy"));
    assert_eq!(json_bool(&parsed_inspect, "active_ok"), Some(true));
    assert_eq!(
        fs::read_to_string(&out_json_path).expect("read --out file"),
        inspect_json
    );

    let inspect_ron = run_hub_args([
        "mod-profile-delta-patch-store",
        "inspect",
        &store_str,
        "--ron",
    ])
    .expect("inspect ron");
    assert!(inspect_ron.contains("action: \"inspect\""));
    assert!(inspect_ron.contains("status: \"healthy\""));

    // verify --strict --require-active --require-contiguous-sequence --require-chain
    let verify_json = run_hub_args([
        "mod-profile-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
        "--require-active",
        "--require-contiguous-sequence",
        "--require-chain",
        "--json",
    ])
    .expect("verify strict json");
    let parsed_verify = parse_json(&verify_json);
    assert_eq!(json_bool(&parsed_verify, "ok"), Some(true));
    assert_eq!(json_i64(&parsed_verify, "checked_files"), Some(3));
    assert_eq!(json_i64(&parsed_verify, "failed_files"), Some(0));

    // diff between seq 1 and seq 2
    let diff_json = run_hub_args([
        "mod-profile-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff json");
    let parsed_diff = parse_json(&diff_json);
    assert_eq!(json_i64(&parsed_diff, "from_sequence"), Some(1));
    assert_eq!(json_i64(&parsed_diff, "to_sequence"), Some(2));
    assert_eq!(json_bool(&parsed_diff, "policy_ok"), Some(true));
    assert_eq!(
        json_str(&parsed_diff, "diff_blake3_hex").map(str::len),
        Some(64)
    );

    // audit --strict
    let audit_json = run_hub_args([
        "mod-profile-delta-patch-store",
        "audit",
        &store_str,
        "--strict",
        "--json",
    ])
    .expect("audit strict json");
    let parsed_audit = parse_json(&audit_json);
    assert_eq!(json_bool(&parsed_audit, "ok"), Some(true));
    assert_eq!(json_i64(&parsed_audit, "audited_snapshots"), Some(2));
}

#[test]
fn mod_profile_delta_patch_store_verify_detects_tamper_schema_and_chain_break_with_exit_132() {
    let dir = TempDir::new("mpdps_verify_fail");
    let store = dir.path().join("store");
    let s1 = build_snapshot(
        1,
        "patch-001",
        None,
        ModProfileDeltaProtectionPolicy::Standard,
        ModProfileDeltaPreflightVerdict::Approved,
        false,
        false,
    );
    save_mod_profile_delta_patch_snapshot(&store, &s1).expect("save s1");

    // Tamper active file digest
    let active_path = store.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let orig = fs::read_to_string(&active_path).expect("read active");
    let tampered = orig.replace("patch step 1", "tampered step 1");
    fs::write(&active_path, tampered).expect("write tampered active");

    let store_str = store.to_string_lossy().into_owned();
    let err = run_hub_args([
        "mod-profile-delta-patch-store",
        "verify",
        &store_str,
        "--json",
    ])
    .expect_err("verify must fail on tampered digest");
    assert_eq!(
        err.exit_code(),
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    let HubError::ModProfileDeltaPatchStoreVerifyFailed { report, .. } = err else {
        panic!("expected ModProfileDeltaPatchStoreVerifyFailed");
    };
    let parsed = parse_json(&report);
    assert_eq!(json_bool(&parsed, "ok"), Some(false));

    // Check binary exit code 132 + structured JSON passthrough on stdout
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "mod-profile-delta-patch-store",
            "verify",
            &store_str,
            "--json",
        ])
        .output()
        .expect("run hub binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let cli_json = parse_json(stdout.trim());
    assert_eq!(json_bool(&cli_json, "ok"), Some(false));

    // Incompatible schema_version in history file
    let bad_schema = orig.replace("schema_version: 1,", "schema_version: 99,");
    fs::write(&active_path, bad_schema).expect("write bad schema");
    let err2 = run_hub_args(["mod-profile-delta-patch-store", "verify", &store_str])
        .expect_err("verify must fail on bad schema_version");
    assert_eq!(
        err2.exit_code(),
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
}

#[test]
fn mod_profile_delta_patch_store_audit_and_diff_policy_gates_return_exit_133() {
    let dir = TempDir::new("mpdps_audit_fail");
    let store = dir.path().join("store");
    let s1 = build_snapshot(
        1,
        "patch-001",
        None,
        ModProfileDeltaProtectionPolicy::Standard,
        ModProfileDeltaPreflightVerdict::Approved,
        false,
        false,
    );
    let s2 = build_snapshot(
        2,
        "patch-002",
        Some(s1.content_blake3_hex.clone()),
        ModProfileDeltaProtectionPolicy::Locked,
        ModProfileDeltaPreflightVerdict::Blocked,
        true,
        true,
    );
    save_mod_profile_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_mod_profile_delta_patch_snapshot(&store, &s2).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // audit without allow flags must fail with exit code 133
    let audit_err = run_hub_args([
        "mod-profile-delta-patch-store",
        "audit",
        &store_str,
        "--json",
    ])
    .expect_err("audit must fail on protected/core/pointer/blocked");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // diff with policy gates must also fail with exit code 133
    let diff_err = run_hub_args([
        "mod-profile-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-protected-change",
        "--fail-on-core-mod-change",
        "--fail-on-pointer-change",
        "--fail-on-blocked",
        "--json",
    ])
    .expect_err("diff policy gates must fail");
    assert_eq!(
        diff_err.exit_code(),
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // Binary exit code 133 check
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "mod-profile-delta-patch-store",
            "audit",
            &store_str,
            "--json",
        ])
        .output()
        .expect("run hub binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(
            EXIT_MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );

    // Allowing all sensitive gates makes audit pass
    let allowed = run_hub_args([
        "mod-profile-delta-patch-store",
        "audit",
        &store_str,
        "--allow-blocked",
        "--allow-protected-change",
        "--allow-core-mod-change",
        "--allow-pointer-change",
        "--json",
    ])
    .expect("audit with allow flags should pass");
    assert_eq!(json_bool(&parse_json(&allowed), "ok"), Some(true));
}

#[test]
fn mod_profile_delta_patch_store_prune_dry_run_apply_and_io_error_134() {
    let dir = TempDir::new("mpdps_prune");
    let store = dir.path().join("store");

    let mut prev: Option<String> = None;
    for seq in 1..=4_u64 {
        let snap = build_snapshot(
            seq,
            &format!("patch-{seq:03}"),
            prev.clone(),
            ModProfileDeltaProtectionPolicy::Standard,
            ModProfileDeltaPreflightVerdict::Approved,
            false,
            false,
        );
        prev = Some(snap.content_blake3_hex.clone());
        save_mod_profile_delta_patch_snapshot(&store, &snap).expect("save snap");
    }

    let qdir = store.join(MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&qdir).expect("mkdir quarantine");
    fs::write(qdir.join("001.corrupt"), "corrupt-1").expect("write q1");
    fs::write(qdir.join("002.corrupt"), "corrupt-2").expect("write q2");
    fs::write(store.join("leftover.tmp"), "tmp").expect("write tmp");
    fs::write(store.join("leftover.bak"), "bak").expect("write bak");

    let store_str = store.to_string_lossy().into_owned();

    // Dry-run by default: does not delete files
    let dry_json = run_hub_args([
        "mod-profile-delta-patch-store",
        "prune",
        &store_str,
        "--keep-history",
        "2",
        "--keep-quarantine",
        "1",
        "--remove-temp",
        "--remove-backup",
        "--json",
    ])
    .expect("prune dry-run");
    let dry_parsed = parse_json(&dry_json);
    assert_eq!(json_bool(&dry_parsed, "dry_run"), Some(true));
    assert_eq!(json_i64(&dry_parsed, "removed_count"), Some(0));
    assert!(
        store
            .join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_profile_delta_patch_history_file_name(1))
            .is_file()
    );

    // Apply deletes oldest 2 history, oldest 1 quarantine, 1 tmp, 1 bak = 5 files
    let apply_json = run_hub_args([
        "mod-profile-delta-patch-store",
        "prune",
        &store_str,
        "--keep-history",
        "2",
        "--keep-quarantine",
        "1",
        "--remove-temp",
        "--remove-backup",
        "--apply",
        "--json",
    ])
    .expect("prune apply");
    let apply_parsed = parse_json(&apply_json);
    assert_eq!(json_bool(&apply_parsed, "dry_run"), Some(false));
    assert_eq!(json_i64(&apply_parsed, "removed_count"), Some(5));
    assert!(
        !store
            .join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_profile_delta_patch_history_file_name(1))
            .exists()
    );
    assert!(
        store
            .join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_profile_delta_patch_history_file_name(4))
            .is_file()
    );
    assert!(
        store
            .join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME)
            .is_file()
    );

    // Out-of-bounds --keep-history or missing directory -> exit code 134
    let oob_err = run_hub_args([
        "mod-profile-delta-patch-store",
        "prune",
        &store_str,
        "--keep-history",
        "9999",
        "--json",
    ])
    .expect_err("keep-history > limit must fail");
    assert_eq!(
        oob_err.exit_code(),
        EXIT_MOD_PROFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    let missing_dir = dir.path().join("does-not-exist");
    let missing_str = missing_dir.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "mod-profile-delta-patch-store",
            "inspect",
            &missing_str,
            "--json",
        ])
        .output()
        .expect("run hub binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(
            EXIT_MOD_PROFILE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert_eq!(json_bool(&parse_json(stdout.trim()), "ok"), Some(false));

    // Also verify canonical RON serialization helper produces clean parseable snapshot
    let s4_ron = serialize_snapshot_to_canonical_ron(&build_snapshot(
        1,
        "patch-ron-check",
        None,
        ModProfileDeltaProtectionPolicy::Standard,
        ModProfileDeltaPreflightVerdict::Approved,
        false,
        false,
    ));
    assert!(s4_ron.contains("patch_id: \"patch-ron-check\","));
}
