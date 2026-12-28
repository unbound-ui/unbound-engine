use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION, EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED, HubError, MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME,
    MOD_SANDBOX_AUDIT_BACKUP_SUFFIX, MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME,
    MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME, MOD_SANDBOX_AUDIT_TEMP_SUFFIX,
    ModSandboxAuditLedgerEntryRecord, ModSandboxAuditPackageKind, ModSandboxAuditPolicyPreset,
    ModSandboxAuditPolicyRecord, ModSandboxAuditQuotaMetrics, ModSandboxAuditSnapshotRecord,
    ModSandboxAuditVerdictKind, mod_sandbox_audit_history_file_name,
    parse_mod_sandbox_audit_snapshot_from_json, parse_mod_sandbox_audit_snapshot_from_ron,
    run_hub_args, save_mod_sandbox_audit_snapshot_to_store,
    serialize_mod_sandbox_audit_snapshot_to_canonical_ron,
};

use super::{TempDir, parse_json};

fn json_field<'a>(value: &'a ParsedJson, key: &str) -> Option<&'a ParsedJson> {
    value.as_object().ok()?.get(key)
}

fn json_str<'a>(value: &'a ParsedJson, key: &str) -> Option<&'a str> {
    json_field(value, key)?.as_str().ok()
}

fn json_bool(value: &ParsedJson, key: &str) -> Option<bool> {
    json_field(value, key)?.as_bool().ok()
}

fn json_u64(value: &ParsedJson, key: &str) -> Option<u64> {
    json_field(value, key)?.as_u64().ok()
}

fn json_array_len(value: &ParsedJson, key: &str) -> Option<usize> {
    Some(json_field(value, key)?.as_array().ok()?.len())
}

fn sample_digest(tag: &str) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"it-mod-sandbox-audit-store:");
    hasher.write_bytes(tag.as_bytes());
    hash_to_hex(&hasher.finalize())
}

#[expect(clippy::too_many_arguments)]
fn make_entry(
    policy: &ModSandboxAuditPolicyRecord,
    mod_id: &str,
    package_kind: ModSandboxAuditPackageKind,
    verdict: ModSandboxAuditVerdictKind,
    file_count: u64,
    total_bytes: u64,
    largest_file_bytes: u64,
    override_entry_count: u64,
    warning_count: u64,
    block_count: u64,
) -> ModSandboxAuditLedgerEntryRecord {
    let utilization = ModSandboxAuditQuotaMetrics::from_counts(
        policy,
        file_count,
        total_bytes,
        largest_file_bytes,
        3,
        override_entry_count,
    );
    let mut violation_counts = BTreeMap::new();
    if warning_count > 0 {
        violation_counts.insert("quota_warning".to_owned(), warning_count);
    }
    if block_count > 0 {
        violation_counts.insert("forbidden_extension".to_owned(), block_count);
    }
    ModSandboxAuditLedgerEntryRecord::new(
        mod_id,
        package_kind,
        verdict,
        utilization,
        warning_count,
        block_count,
        violation_counts,
        sample_digest(mod_id),
    )
    .expect("construct valid audit ledger entry")
}

fn build_clean_snapshot(
    seq: u64,
    preset: ModSandboxAuditPolicyPreset,
) -> ModSandboxAuditSnapshotRecord {
    let policy = ModSandboxAuditPolicyRecord::from_preset(preset);
    let entries = vec![
        make_entry(
            &policy,
            "mod.alpha.audio",
            ModSandboxAuditPackageKind::FullBundle,
            ModSandboxAuditVerdictKind::Pass,
            12,
            1024 * 64,
            1024 * 16,
            2,
            0,
            0,
        ),
        make_entry(
            &policy,
            "mod.beta.visuals",
            ModSandboxAuditPackageKind::DeltaPatch,
            ModSandboxAuditVerdictKind::Pass,
            24,
            1024 * 128,
            1024 * 32,
            4,
            0,
            0,
        ),
    ];
    let mut tags = BTreeSet::new();
    tags.insert(format!("release-{seq}"));
    let mut metadata = BTreeMap::new();
    metadata.insert("channel".to_owned(), "nightly".to_owned());
    ModSandboxAuditSnapshotRecord::with_metadata(seq, policy, entries, tags, metadata)
        .expect("build clean snapshot")
}

fn build_warn_and_block_snapshot(seq: u64) -> ModSandboxAuditSnapshotRecord {
    let mut policy = ModSandboxAuditPolicyRecord::standard();
    policy.max_file_count = 100;
    policy.max_total_bytes = 1024 * 1024;
    policy.max_single_file_bytes = 512 * 1024;
    let entries = vec![
        make_entry(
            &policy,
            "mod.alpha.audio",
            ModSandboxAuditPackageKind::FullBundle,
            ModSandboxAuditVerdictKind::Warn,
            80,
            700 * 1024,
            128 * 1024,
            10,
            2,
            0,
        ),
        make_entry(
            &policy,
            "mod.gamma.script",
            ModSandboxAuditPackageKind::DeltaPatch,
            ModSandboxAuditVerdictKind::Block,
            15,
            64 * 1024,
            32 * 1024,
            5,
            1,
            3,
        ),
    ];
    ModSandboxAuditSnapshotRecord::new(seq, policy, entries).expect("build warn/block snapshot")
}

fn seed_two_version_store(
    store_dir: &Path,
) -> (ModSandboxAuditSnapshotRecord, ModSandboxAuditSnapshotRecord) {
    let snap1 = build_clean_snapshot(1, ModSandboxAuditPolicyPreset::Strict);
    let snap2 = build_warn_and_block_snapshot(2);
    save_mod_sandbox_audit_snapshot_to_store(store_dir, &snap1).expect("save snap 1");
    save_mod_sandbox_audit_snapshot_to_store(store_dir, &snap2).expect("save snap 2");
    (snap1, snap2)
}

fn run_hub_bin(args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args(args)
        .output()
        .expect("execute unbound-engine-hub binary");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn mod_sandbox_audit_store_inspect_verify_and_audit_happy_path() {
    let temp = TempDir::new("mod_sandbox_audit_store_happy");
    let store_dir = temp.path().join("store");
    let snap1 = build_clean_snapshot(1, ModSandboxAuditPolicyPreset::Strict);
    let snap2 = build_clean_snapshot(2, ModSandboxAuditPolicyPreset::Strict);
    save_mod_sandbox_audit_snapshot_to_store(&store_dir, &snap1).expect("save snap1");
    save_mod_sandbox_audit_snapshot_to_store(&store_dir, &snap2).expect("save snap2");

    let store_str = store_dir.to_string_lossy().into_owned();

    // inspect (text + json)
    let text_out = run_hub_args(["mod-sandbox-audit-store", "inspect", store_str.as_str()])
        .expect("inspect text");
    assert!(text_out.contains("mod-sandbox-audit-store inspect"));
    assert!(text_out.contains("active_snapshot: seq=2"));

    let json_out = run_hub_args([
        "mod-sandbox-audit-store",
        "inspect",
        "--store",
        store_str.as_str(),
        "--json",
    ])
    .expect("inspect json");
    let parsed = parse_json(&json_out);
    assert_eq!(json_str(&parsed, "action"), Some("inspect"));
    let active_summary = json_field(&parsed, "active_summary").expect("active_summary");
    assert_eq!(json_u64(active_summary, "snapshot_seq"), Some(2));
    assert_eq!(json_u64(&parsed, "history_count"), Some(2));
    assert_eq!(json_array_len(&parsed, "quarantine_files"), Some(0));

    // verify --strict --json
    let verify_json = run_hub_args([
        "mod-sandbox-audit-store",
        "verify",
        store_str.as_str(),
        "--strict",
        "--json",
    ])
    .expect("verify strict json");
    let v_parsed = parse_json(&verify_json);
    assert_eq!(json_bool(&v_parsed, "passed"), Some(true));
    assert_eq!(json_str(&v_parsed, "status"), Some("ok"));

    // audit with strict preset & zero tolerance
    let audit_json = run_hub_args([
        "mod-sandbox-audit-store",
        "audit",
        store_str.as_str(),
        "--require-preset",
        "Strict",
        "--max-blocked-mods",
        "0",
        "--max-warned-mods",
        "0",
        "--max-peak-file-count-bps",
        "5000",
        "--json",
    ])
    .expect("audit clean store");
    let a_parsed = parse_json(&audit_json);
    assert_eq!(json_bool(&a_parsed, "passed"), Some(true));
    assert_eq!(json_array_len(&a_parsed, "gate_violations"), Some(0));
}

#[test]
fn mod_sandbox_audit_store_verify_tampered_returns_162_and_structured_json() {
    let temp = TempDir::new("mod_sandbox_audit_store_verify_162");
    let store_dir = temp.path().join("store");
    let _ = seed_two_version_store(&store_dir);

    // Tamper a concrete field in active (seq 2) so digest verification fails deterministically
    let active_path = store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME);
    let raw = fs::read_to_string(&active_path).expect("read active");
    let tampered_active = raw.replace("warning_count: 2,", "warning_count: 9,");
    assert_ne!(raw, tampered_active);
    fs::write(&active_path, tampered_active).expect("write tampered active");

    let store_str = store_dir.to_string_lossy().into_owned();
    let err = run_hub_args([
        "mod-sandbox-audit-store",
        "verify",
        store_str.as_str(),
        "--json",
    ])
    .expect_err("tampered store must fail verify");
    assert_eq!(err.exit_code(), EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED);
    assert!(matches!(
        err,
        HubError::ModSandboxAuditStoreVerifyFailed { .. }
    ));

    // Binary check: exit code 162 + structured JSON on stdout
    let (code, stdout, stderr) = run_hub_bin(&[
        "mod-sandbox-audit-store",
        "verify",
        store_str.as_str(),
        "--json",
    ]);
    assert_eq!(
        code,
        i32::from(EXIT_MOD_SANDBOX_AUDIT_STORE_VERIFY_FAILED),
        "stderr={stderr}\nstdout={stdout}"
    );
    let parsed = parse_json(&stdout);
    assert_eq!(json_bool(&parsed, "passed"), Some(false));
    assert_eq!(json_str(&parsed, "status"), Some("failed"));
}

#[test]
fn mod_sandbox_audit_store_audit_violations_return_163_and_structured_json() {
    let temp = TempDir::new("mod_sandbox_audit_store_audit_163");
    let store_dir = temp.path().join("store");
    let _ = seed_two_version_store(&store_dir);

    // Add a residual quarantine file to test quarantine zero-tolerance too
    let q_dir = store_dir.join(MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&q_dir).expect("mkdir quarantine");
    fs::write(
        q_dir.join("bad.corrupt.0123456789abcdef.quarantine"),
        "corrupt\n",
    )
    .expect("write quarantine file");

    let store_str = store_dir.to_string_lossy().into_owned();

    // Default audit triggers blocked mods + quarantine violations -> 163
    let err = run_hub_args([
        "mod-sandbox-audit-store",
        "audit",
        store_str.as_str(),
        "--require-preset",
        "Strict",
        "--max-warned-mods",
        "0",
        "--max-peak-file-count-bps",
        "5000",
        "--json",
    ])
    .expect_err("audit should fail with 163");
    assert_eq!(
        err.exit_code(),
        EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION
    );
    assert!(matches!(
        err,
        HubError::ModSandboxAuditStoreAuditViolation { .. }
    ));

    // Binary check: exit code 163 + structured JSON on stdout
    let (code, stdout, stderr) = run_hub_bin(&[
        "mod-sandbox-audit-store",
        "audit",
        store_str.as_str(),
        "--json",
    ]);
    assert_eq!(
        code,
        i32::from(EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION),
        "stderr={stderr}\nstdout={stdout}"
    );
    let parsed = parse_json(&stdout);
    assert_eq!(json_bool(&parsed, "passed"), Some(false));
    assert_eq!(json_str(&parsed, "status"), Some("failed"));
    assert!(json_array_len(&parsed, "gate_violations").unwrap_or(0) >= 2);

    // Relaxed gates + --allow-quarantine should pass
    let relaxed = run_hub_args([
        "mod-sandbox-audit-store",
        "audit",
        store_str.as_str(),
        "--max-blocked-mods",
        "2",
        "--max-warned-mods",
        "2",
        "--allow-quarantine",
        "--json",
    ])
    .expect("relaxed audit should pass");
    let r_parsed = parse_json(&relaxed);
    assert_eq!(json_bool(&r_parsed, "passed"), Some(true));
}

#[test]
fn mod_sandbox_audit_store_diff_by_seq_and_by_file_with_gate_check() {
    let temp = TempDir::new("mod_sandbox_audit_store_diff");
    let store_dir = temp.path().join("store");
    let (snap1, snap2) = seed_two_version_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();

    // Diff by sequence numbers
    let diff_json = run_hub_args([
        "mod-sandbox-audit-store",
        "diff",
        store_str.as_str(),
        "--from-seq",
        "1",
        "--to-seq",
        "2",
        "--json",
    ])
    .expect("diff by seq");
    let parsed = parse_json(&diff_json);
    assert_eq!(json_bool(&parsed, "passed"), Some(true));
    assert_eq!(json_u64(&parsed, "from_seq"), Some(1));
    assert_eq!(json_u64(&parsed, "to_seq"), Some(2));
    assert_eq!(json_bool(&parsed, "policy_changed"), Some(true));
    assert!(diff_json.contains("mod.gamma.script"));
    assert!(diff_json.contains("mod.alpha.audio"));

    // Diff with --fail-on-newly-blocked triggers 163
    let gate_err = run_hub_args([
        "mod-sandbox-audit-store",
        "diff",
        store_str.as_str(),
        "--from-seq",
        "1",
        "--to-seq",
        "2",
        "--fail-on-newly-blocked",
        "--json",
    ])
    .expect_err("diff with newly blocked gate must fail with 163");
    assert_eq!(
        gate_err.exit_code(),
        EXIT_MOD_SANDBOX_AUDIT_STORE_AUDIT_VIOLATION
    );

    // Diff by explicit snapshot files
    let file1 = temp.path().join("snap1.ron");
    let file2 = temp.path().join("snap2.ron");
    fs::write(
        &file1,
        serialize_mod_sandbox_audit_snapshot_to_canonical_ron(&snap1).expect("ser1"),
    )
    .expect("write file1");
    fs::write(
        &file2,
        serialize_mod_sandbox_audit_snapshot_to_canonical_ron(&snap2).expect("ser2"),
    )
    .expect("write file2");

    let file_diff = run_hub_args([
        "mod-sandbox-audit-store",
        "diff",
        "--from-file",
        file1.to_string_lossy().as_ref(),
        "--to-file",
        file2.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect("diff by file");
    let f_parsed = parse_json(&file_diff);
    assert_eq!(
        json_str(&f_parsed, "diff_blake3_hex"),
        json_str(&parsed, "diff_blake3_hex"),
        "diff digest must be identical between --from-seq/--to-seq and --from-file/--to-file"
    );
}

#[test]
fn mod_sandbox_audit_store_rollback_dry_run_and_apply() {
    let temp = TempDir::new("mod_sandbox_audit_store_rollback");
    let store_dir = temp.path().join("store");
    let _ = seed_two_version_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();

    // Dry-run rollback to seq 1 must not mutate active
    let dry_json = run_hub_args([
        "mod-sandbox-audit-store",
        "rollback",
        store_str.as_str(),
        "--to-seq",
        "1",
        "--dry-run",
        "--json",
    ])
    .expect("rollback dry-run");
    let dry_parsed = parse_json(&dry_json);
    assert_eq!(json_bool(&dry_parsed, "dry_run"), Some(true));
    assert_eq!(json_u64(&dry_parsed, "previous_active_seq"), Some(2));
    assert_eq!(json_u64(&dry_parsed, "restored_seq"), Some(1));

    let inspect_still_2 = run_hub_args([
        "mod-sandbox-audit-store",
        "inspect",
        store_str.as_str(),
        "--json",
    ])
    .expect("inspect after dry-run");
    let inspect_parsed = parse_json(&inspect_still_2);
    assert_eq!(
        json_u64(
            json_field(&inspect_parsed, "active_summary").expect("active_summary"),
            "snapshot_seq"
        ),
        Some(2)
    );

    // Real rollback to seq 1
    let real_json = run_hub_args([
        "mod-sandbox-audit-store",
        "rollback",
        store_str.as_str(),
        "--to-seq",
        "1",
        "--json",
    ])
    .expect("rollback apply");
    let real_parsed = parse_json(&real_json);
    assert_eq!(json_bool(&real_parsed, "dry_run"), Some(false));
    assert_eq!(json_u64(&real_parsed, "restored_seq"), Some(1));

    // Verify store is still strictly valid and active is now seq 1
    let verify_out = run_hub_args([
        "mod-sandbox-audit-store",
        "verify",
        store_str.as_str(),
        "--strict",
        "--json",
    ])
    .expect("verify after rollback");
    let v_parsed = parse_json(&verify_out);
    assert_eq!(json_bool(&v_parsed, "passed"), Some(true));
    let inspect_after = run_hub_args([
        "mod-sandbox-audit-store",
        "inspect",
        store_str.as_str(),
        "--json",
    ])
    .expect("inspect after rollback");
    let after_parsed = parse_json(&inspect_after);
    assert_eq!(
        json_u64(
            json_field(&after_parsed, "active_summary").expect("active_summary"),
            "snapshot_seq"
        ),
        Some(1)
    );
}

#[test]
fn mod_sandbox_audit_store_recover_from_corrupt_active_and_idempotency() {
    let temp = TempDir::new("mod_sandbox_audit_store_recover");
    let store_dir = temp.path().join("store");
    let (snap1, _) = seed_two_version_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();

    // Plant an orphan .tmp file, a valid .bak (snap1), and corrupt the active file
    let active_path = store_dir.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME);
    let bak_path = store_dir.join(format!(
        "{MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME}{MOD_SANDBOX_AUDIT_BACKUP_SUFFIX}"
    ));
    let tmp_path = store_dir.join(format!(
        "{MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME}{MOD_SANDBOX_AUDIT_TEMP_SUFFIX}"
    ));
    fs::write(
        &bak_path,
        serialize_mod_sandbox_audit_snapshot_to_canonical_ron(&snap1).expect("ser bak"),
    )
    .expect("write bak");
    fs::write(&tmp_path, "partial-temp-write\n").expect("write tmp");
    fs::write(&active_path, "(((NOT_VALID_RON!!!").expect("corrupt active");

    // First recover restores active from backup, quarantines corrupt active, removes .tmp
    let rec1_json = run_hub_args([
        "mod-sandbox-audit-store",
        "recover",
        store_str.as_str(),
        "--json",
    ])
    .expect("first recover");
    let rec1 = parse_json(&rec1_json);
    assert_eq!(json_bool(&rec1, "had_recovery_actions"), Some(true));
    assert_eq!(json_u64(&rec1, "active_seq"), Some(1));
    assert!(!tmp_path.exists(), "orphan .tmp must be cleaned");
    assert_eq!(json_array_len(&rec1, "quarantined_files"), Some(1));

    // Second recover must be idempotent
    let rec2_json = run_hub_args([
        "mod-sandbox-audit-store",
        "recover",
        store_str.as_str(),
        "--json",
    ])
    .expect("second recover");
    let rec2 = parse_json(&rec2_json);
    assert_eq!(json_bool(&rec2, "had_recovery_actions"), Some(false));
    assert_eq!(json_array_len(&rec2, "quarantined_files"), Some(0));
}

#[test]
fn mod_sandbox_audit_store_export_ron_and_json_deterministic_roundtrip() {
    let temp = TempDir::new("mod_sandbox_audit_store_export");
    let store_dir = temp.path().join("store");
    let (snap1, _) = seed_two_version_store(&store_dir);
    let store_str = store_dir.to_string_lossy().into_owned();

    let ron_out_path = temp.path().join("exported_seq1.ron");
    let json_out_path = temp.path().join("exported_seq1.json");

    let ron_stdout = run_hub_args([
        "mod-sandbox-audit-store",
        "export",
        store_str.as_str(),
        "--seq",
        "1",
        "--ron",
        "--out",
        ron_out_path.to_string_lossy().as_ref(),
    ])
    .expect("export ron");
    let ron_file = fs::read_to_string(&ron_out_path).expect("read exported ron");
    assert!(!ron_file.contains('\r'), "exported RON must be LF only");
    assert!(ron_file.ends_with('\n'), "exported RON must end with LF");
    assert_eq!(format!("{ron_stdout}\n"), ron_file);
    let reparsed_ron =
        parse_mod_sandbox_audit_snapshot_from_ron(&ron_file).expect("parse exported ron");
    assert_eq!(reparsed_ron, snap1);

    let json_stdout = run_hub_args([
        "mod-sandbox-audit-store",
        "export",
        store_str.as_str(),
        "--seq",
        "1",
        "--json",
        "--out",
        json_out_path.to_string_lossy().as_ref(),
    ])
    .expect("export json");
    let json_file = fs::read_to_string(&json_out_path).expect("read exported json");
    assert!(!json_file.contains('\r'), "exported JSON must be LF only");
    assert!(json_file.ends_with('\n'), "exported JSON must end with LF");
    assert_eq!(format!("{json_stdout}\n"), json_file);
    let reparsed_json =
        parse_mod_sandbox_audit_snapshot_from_json(&json_file).expect("parse exported json");
    assert_eq!(reparsed_json, snap1);

    // Determinism check: repeating export yields byte-for-byte identical output
    let ron_repeat = run_hub_args([
        "mod-sandbox-audit-store",
        "export",
        store_str.as_str(),
        "--seq",
        "1",
        "--ron",
    ])
    .expect("export ron repeat");
    assert_eq!(ron_stdout, ron_repeat);
}

#[test]
fn mod_sandbox_audit_store_io_and_format_errors_return_164() {
    let temp = TempDir::new("mod_sandbox_audit_store_io_164");
    let missing_dir = temp.path().join("does_not_exist");

    // Missing store on verify -> 164
    let err = run_hub_args([
        "mod-sandbox-audit-store",
        "verify",
        missing_dir.to_string_lossy().as_ref(),
        "--json",
    ])
    .expect_err("missing store must fail with 164");
    assert_eq!(
        err.exit_code(),
        EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR
    );
    assert!(matches!(
        err,
        HubError::ModSandboxAuditStoreIoOrFormatError { .. }
    ));

    // Rollback to nonexistent sequence -> 164
    let store_dir = temp.path().join("store");
    let _ = seed_two_version_store(&store_dir);
    let hist_path = store_dir
        .join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
        .join(mod_sandbox_audit_history_file_name(999));
    assert!(!hist_path.exists());

    let (code, stdout, stderr) = run_hub_bin(&[
        "mod-sandbox-audit-store",
        "rollback",
        store_dir.to_string_lossy().as_ref(),
        "--to-seq",
        "999",
        "--json",
    ]);
    assert_eq!(
        code,
        i32::from(EXIT_MOD_SANDBOX_AUDIT_STORE_IO_OR_FORMAT_ERROR),
        "stderr={stderr}\nstdout={stdout}"
    );
    let parsed = parse_json(&stdout);
    assert_eq!(json_u64(&parsed, "exit_code"), Some(164));
    assert_eq!(json_str(&parsed, "status"), Some("failed"));
}
