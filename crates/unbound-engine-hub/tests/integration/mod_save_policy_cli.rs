use std::fs;
use std::process::Command;

use unbound_engine_core::hash_to_hex;
use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_SAVE_POLICY_BLOCKED, EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID,
    EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR, HubError, POLICY_DIAG_PROTECTED_MOD_MISSING,
    POLICY_DIAG_QUARANTINE_READ_ONLY, POLICY_DIAG_SOFT_DEGRADE_MISSING, POLICY_DIAG_STRICT_BLOCKED,
    parse_quarantine_manifest_auto_str, run_hub_args, verify_quarantine_manifest,
};

use super::{TempDir, parse_json};

fn run_hub_bin(args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args(args)
        .output()
        .expect("execute unbound-engine-hub binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn j_field<'a>(val: &'a ParsedJson, key: &str) -> Option<&'a ParsedJson> {
    val.as_object().ok().and_then(|obj| obj.get(key))
}

fn j_u64(val: &ParsedJson, key: &str) -> Option<u64> {
    j_field(val, key).and_then(|v| v.as_u64().ok())
}

fn j_bool(val: &ParsedJson, key: &str) -> Option<bool> {
    j_field(val, key).and_then(|v| v.as_bool().ok())
}

fn j_str<'a>(val: &'a ParsedJson, key: &str) -> Option<&'a str> {
    j_field(val, key).and_then(|v| v.as_str().ok())
}

fn fp_json(mods: &[(&str, &str, u8)], vfs_seed: u8) -> String {
    let vfs_hex = hash_to_hex(&[vfs_seed; 32]);
    let mut mods_json = String::new();
    for (idx, (id, ver, seed)) in mods.iter().enumerate() {
        if idx > 0 {
            mods_json.push(',');
        }
        let sha_hex = hash_to_hex(&[*seed; 32]);
        mods_json.push_str(&format!(
            "{{\"id\":\"{id}\",\"version\":\"{ver}\",\"manifest_sha256\":\"{sha_hex}\"}}"
        ));
    }
    format!(
        "{{\"schema_version\":1,\"active_mods\":[{mods_json}],\"vfs_snapshot_blake3\":\"{vfs_hex}\"}}\n"
    )
}

fn fp_ron(mods: &[(&str, &str, u8)], vfs_seed: u8) -> String {
    let vfs_hex = hash_to_hex(&[vfs_seed; 32]);
    let mut mods_ron = String::new();
    for (id, ver, seed) in mods {
        let sha_hex = hash_to_hex(&[*seed; 32]);
        mods_ron.push_str(&format!(
            "        (id: \"{id}\", version: \"{ver}\", manifest_sha256: \"{sha_hex}\"),\n"
        ));
    }
    format!(
        "(\n    schema_version: 1,\n    active_mods: [\n{mods_ron}    ],\n    vfs_snapshot_blake3: \"{vfs_hex}\",\n)\n"
    )
}

#[test]
fn evaluate_slot_exact_match_returns_zero_and_writes_atomic_lf_output() {
    let dir = TempDir::new("mod_save_policy_exact");
    let saved_path = dir.path().join("saved.json");
    let target_path = dir.path().join("target.ron");
    let out_path = dir.path().join("nested/out_report.json");

    fs::write(
        &saved_path,
        fp_json(
            &[("core.base", "1.0.0", 0x11), ("ui.hud", "2.1.0", 0x22)],
            0xAA,
        ),
    )
    .expect("write saved");
    fs::write(
        &target_path,
        fp_ron(
            &[("core.base", "1.0.0", 0x11), ("ui.hud", "2.1.0", 0x22)],
            0xAA,
        ),
    )
    .expect("write target");

    let (code, stdout, stderr) = run_hub_bin(&[
        "mod-save-policy",
        "evaluate-slot",
        "--slot",
        "slot_clean",
        "--saved",
        saved_path.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--json",
        "--out",
        out_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}\nstdout={stdout}");
    let parsed = parse_json(&stdout);
    assert_eq!(j_u64(&parsed, "total_slots"), Some(1));
    assert_eq!(j_u64(&parsed, "allow_read_write_count"), Some(1));
    assert_eq!(j_u64(&parsed, "blocked_count"), Some(0));

    let written = fs::read_to_string(&out_path).expect("read atomic out");
    assert!(!written.contains('\r'), "output must be LF-only");
    assert_eq!(
        written.trim_end_matches('\n'),
        stdout.trim_end_matches('\n')
    );
}

#[test]
fn evaluate_slot_policy_modes_and_protected_mods_map_to_exclusive_exit_codes_150_151() {
    let dir = TempDir::new("mod_save_policy_modes");
    let saved_path = dir.path().join("saved.json");
    let target_path = dir.path().join("target.json");

    fs::write(
        &saved_path,
        fp_json(
            &[("core.base", "1.0.0", 0x11), ("opt.deco", "1.0.0", 0x22)],
            0xAA,
        ),
    )
    .expect("write saved");
    fs::write(&target_path, fp_json(&[("core.base", "1.0.0", 0x11)], 0xBB)).expect("write target");

    // 1. Strict mode -> exit 150
    let (code_strict, stdout_strict, _) = run_hub_bin(&[
        "mod-save-policy",
        "evaluate-slot",
        "--slot",
        "slot_01",
        "--saved",
        saved_path.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--policy",
        "strict",
        "--json",
    ]);
    assert_eq!(code_strict, i32::from(EXIT_MOD_SAVE_POLICY_BLOCKED));
    assert!(stdout_strict.contains(POLICY_DIAG_STRICT_BLOCKED));

    // 2. SoftDegrade mode (unprotected missing mod) -> exit 151
    let (code_soft, stdout_soft, _) = run_hub_bin(&[
        "mod-save-policy",
        "evaluate-slot",
        "--slot",
        "slot_01",
        "--saved",
        saved_path.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--policy",
        "soft-degrade",
        "--json",
    ]);
    assert_eq!(
        code_soft,
        i32::from(EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID)
    );
    let parsed_soft = parse_json(&stdout_soft);
    assert_eq!(j_u64(&parsed_soft, "allow_soft_degraded_count"), Some(1));
    assert!(stdout_soft.contains(POLICY_DIAG_SOFT_DEGRADE_MISSING));

    // 3. SoftDegrade mode with protected mod -> exit 150
    let (code_prot, stdout_prot, _) = run_hub_bin(&[
        "mod-save-policy",
        "evaluate-slot",
        "--slot",
        "slot_01",
        "--saved",
        saved_path.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--policy",
        "soft-degrade",
        "--protected-mod",
        "opt.deco",
        "--json",
    ]);
    assert_eq!(code_prot, i32::from(EXIT_MOD_SAVE_POLICY_BLOCKED));
    assert!(stdout_prot.contains(POLICY_DIAG_PROTECTED_MOD_MISSING));

    // 4. QuarantineReadOnly mode -> exit 151
    let (code_qro, stdout_qro, _) = run_hub_bin(&[
        "mod-save-policy",
        "evaluate-slot",
        "--slot",
        "slot_01",
        "--saved",
        saved_path.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--policy",
        "quarantine-read-only",
        "--json",
    ]);
    assert_eq!(
        code_qro,
        i32::from(EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID)
    );
    let parsed_qro = parse_json(&stdout_qro);
    assert_eq!(j_u64(&parsed_qro, "quarantine_read_only_count"), Some(1));
    assert!(stdout_qro.contains(POLICY_DIAG_QUARANTINE_READ_ONLY));
}

#[test]
fn evaluate_dir_quarantine_generate_verify_and_summary_end_to_end() {
    let dir = TempDir::new("mod_save_policy_dir");
    let slots_dir = dir.path().join("slots");
    fs::create_dir_all(&slots_dir).expect("mkdir slots");
    let target_path = dir.path().join("target.json");

    fs::write(&target_path, fp_json(&[("core.base", "1.0.0", 0x11)], 0xAA)).expect("write target");

    // slot_a: exact match
    fs::write(
        slots_dir.join("slot_a.json"),
        fp_json(&[("core.base", "1.0.0", 0x11)], 0xAA),
    )
    .expect("write slot_a");
    // slot_b: missing opt.dlc
    fs::write(
        slots_dir.join("slot_b.ron"),
        fp_ron(
            &[("core.base", "1.0.0", 0x11), ("opt.dlc", "1.0.0", 0x22)],
            0xBB,
        ),
    )
    .expect("write slot_b");
    // slot_c: corrupted file
    fs::write(slots_dir.join("slot_c.json"), "{ invalid json").expect("write slot_c");

    let qm_ron_path = dir.path().join("quarantine.ron");
    let report_json_path = dir.path().join("report.json");

    // evaluate-dir in soft-degrade: slot_a=RW, slot_b=SoftDegraded, slot_c=Blocked -> exit 150
    let (code_dir, stdout_dir, _) = run_hub_bin(&[
        "mod-save-policy",
        "evaluate-dir",
        slots_dir.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--policy",
        "soft-degrade",
        "--json",
        "--out",
        report_json_path.to_str().unwrap(),
    ]);
    assert_eq!(code_dir, i32::from(EXIT_MOD_SAVE_POLICY_BLOCKED));
    let parsed_dir = parse_json(&stdout_dir);
    assert_eq!(j_u64(&parsed_dir, "total_slots"), Some(3));
    assert_eq!(j_u64(&parsed_dir, "allow_read_write_count"), Some(1));
    assert_eq!(j_u64(&parsed_dir, "allow_soft_degraded_count"), Some(1));
    assert_eq!(j_u64(&parsed_dir, "blocked_count"), Some(1));

    // quarantine-generate in RON format -> writes quarantine.ron atomically
    let (code_gen, _, _) = run_hub_bin(&[
        "mod-save-policy",
        "quarantine-generate",
        "--slots-dir",
        slots_dir.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--policy",
        "soft-degrade",
        "--ron",
        "--out",
        qm_ron_path.to_str().unwrap(),
    ]);
    assert_eq!(code_gen, i32::from(EXIT_MOD_SAVE_POLICY_BLOCKED));
    let qm_raw = fs::read_to_string(&qm_ron_path).expect("read quarantine.ron");
    assert!(!qm_raw.contains('\r'));

    // quarantine-verify on generated RON manifest -> exit 0
    let (code_ver, stdout_ver, stderr_ver) = run_hub_bin(&[
        "mod-save-policy",
        "quarantine-verify",
        qm_ron_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code_ver, 0, "stderr={stderr_ver}\nstdout={stdout_ver}");
    let parsed_ver = parse_json(&stdout_ver);
    assert_eq!(j_bool(&parsed_ver, "valid"), Some(true));
    assert_eq!(j_bool(&parsed_ver, "digest_matches"), Some(true));
    assert_eq!(j_u64(&parsed_ver, "hard_blocked_count"), Some(1));

    // Tamper with quarantine manifest -> quarantine-verify returns exit 151
    let tampered_path = dir.path().join("quarantine_tampered.ron");
    let tampered_raw = qm_raw.replace("hard_blocked_count: 1", "hard_blocked_count: 2");
    fs::write(&tampered_path, tampered_raw).expect("write tampered");
    let (code_bad, stdout_bad, _) = run_hub_bin(&[
        "mod-save-policy",
        "quarantine-verify",
        tampered_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        code_bad,
        i32::from(EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID)
    );
    let parsed_bad = parse_json(&stdout_bad);
    assert_eq!(j_bool(&parsed_bad, "valid"), Some(false));
    assert_eq!(j_bool(&parsed_bad, "digest_matches"), Some(false));

    // summary subcommand in JSON format
    let (code_sum, stdout_sum, _) = run_hub_bin(&[
        "mod-save-policy",
        "summary",
        "--slots-dir",
        slots_dir.to_str().unwrap(),
        "--target",
        target_path.to_str().unwrap(),
        "--policy",
        "soft-degrade",
        "--json",
    ]);
    assert_eq!(code_sum, i32::from(EXIT_MOD_SAVE_POLICY_BLOCKED));
    let parsed_sum = parse_json(&stdout_sum);
    assert_eq!(j_u64(&parsed_sum, "total_slots"), Some(3));
    assert_eq!(j_u64(&parsed_sum, "total_quarantined"), Some(1));
    assert_eq!(
        j_str(&parsed_sum, "policy_mode"),
        Some("soft_degrade_missing")
    );
}

#[test]
fn evaluate_audit_re_evaluates_migration_audit_report_in_json_and_ron() {
    let dir = TempDir::new("mod_save_policy_audit");
    let sha1 = hash_to_hex(&[0x11; 32]);
    let vfs1 = hash_to_hex(&[0xAA; 32]);
    let vfs2 = hash_to_hex(&[0xBB; 32]);

    let audit_json = format!(
        r#"{{
  "target_fingerprint": {{
    "schema_version": 1,
    "active_mods": [
      {{"id": "core.base", "version": "1.0.0", "manifest_sha256": "{sha1}"}}
    ],
    "vfs_snapshot_blake3": "{vfs1}"
  }},
  "entries": {{
    "slot_ok": {{
      "slot_name": "slot_ok",
      "saved_fingerprint": {{
        "schema_version": 1,
        "active_mods": [
          {{"id": "core.base", "version": "1.0.0", "manifest_sha256": "{sha1}"}}
        ],
        "vfs_snapshot_blake3": "{vfs1}"
      }},
      "corrupted": false
    }},
    "slot_downgrade": {{
      "slot_name": "slot_downgrade",
      "saved_fingerprint": {{
        "schema_version": 1,
        "active_mods": [
          {{"id": "core.base", "version": "2.0.0", "manifest_sha256": "{sha1}"}}
        ],
        "vfs_snapshot_blake3": "{vfs2}"
      }},
      "corrupted": false
    }}
  }}
}}"#
    );
    let audit_path = dir.path().join("audit.json");
    fs::write(&audit_path, audit_json).expect("write audit.json");

    // In quarantine-read-only mode, downgrade becomes OpenQuarantineReadOnly -> exit 151
    let (code, stdout, _) = run_hub_bin(&[
        "mod-save-policy",
        "evaluate-audit",
        audit_path.to_str().unwrap(),
        "--policy",
        "quarantine-read-only",
        "--json",
    ]);
    assert_eq!(code, i32::from(EXIT_MOD_SAVE_POLICY_DEGRADED_OR_INVALID));
    let parsed = parse_json(&stdout);
    assert_eq!(j_u64(&parsed, "total_slots"), Some(2));
    assert_eq!(j_u64(&parsed, "allow_read_write_count"), Some(1));
    assert_eq!(j_u64(&parsed, "quarantine_read_only_count"), Some(1));
    assert_eq!(j_u64(&parsed, "blocked_count"), Some(0));

    // Verify embedded quarantine_manifest parses and verifies cleanly
    let qm_json = run_hub_args([
        "mod-save-policy",
        "quarantine-generate",
        "--audit",
        audit_path.to_str().unwrap(),
        "--policy",
        "quarantine-read-only",
        "--json",
    ])
    .expect_err("quarantine-read-only should return degraded/quarantined error");
    let HubError::ModSavePolicyDegradedOrInvalid { report, .. } = qm_json else {
        panic!("expected ModSavePolicyDegradedOrInvalid, got {qm_json:?}");
    };
    let manifest = parse_quarantine_manifest_auto_str(&report).expect("parse generated manifest");
    let verify = verify_quarantine_manifest(&manifest);
    assert!(verify.valid, "findings: {:?}", verify.findings);
}

#[test]
fn invalid_inputs_and_missing_files_return_exit_code_152() {
    let (code_missing, stdout_missing, _) = run_hub_bin(&[
        "mod-save-policy",
        "quarantine-verify",
        "/nonexistent/path/manifest.json",
        "--json",
    ]);
    assert_eq!(
        code_missing,
        i32::from(EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR)
    );
    let parsed = parse_json(&stdout_missing);
    assert_eq!(j_bool(&parsed, "ok"), Some(false));

    let (code_bad_sub, _, _) = run_hub_bin(&["mod-save-policy", "unknown-cmd", "--json"]);
    assert_eq!(
        code_bad_sub,
        i32::from(EXIT_MOD_SAVE_POLICY_IO_OR_FORMAT_ERROR)
    );
}
