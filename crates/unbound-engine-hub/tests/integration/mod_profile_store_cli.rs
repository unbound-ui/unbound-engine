use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION, EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_PROFILE_STORE_VERIFY_FAILED, HubError, MOD_PROFILE_ACTIVE_FILE_NAME,
    MOD_PROFILE_FILE_EXTENSION, MOD_PROFILE_HISTORY_DIR_NAME, MOD_PROFILE_PROFILES_DIR_NAME,
    MOD_PROFILE_QUARANTINE_DIR_NAME, ModProfileStoreDocument, ModProfileStoreEntry,
    mod_profile_history_file_name, parse_mod_profile_active_pointer_str,
    parse_mod_profile_store_document_str, run_hub_args, save_mod_profile_store_document,
    set_mod_profile_store_active_profile,
};

use super::{TempDir, parse_json};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn entry(id: &str, version: &str, enabled: bool, pinned: bool) -> ModProfileStoreEntry {
    ModProfileStoreEntry::new(id, enabled, pinned, version).expect("valid ModProfileStoreEntry")
}

fn sample_doc(
    profile_id: &str,
    name: &str,
    generation: u64,
    lockfile: Option<&str>,
    entries: Vec<ModProfileStoreEntry>,
) -> ModProfileStoreDocument {
    let mut tags = BTreeSet::new();
    tags.insert(String::from("survival"));
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("channel"), String::from("stable"));
    ModProfileStoreDocument::with_metadata(
        profile_id,
        name,
        entries,
        lockfile.map(str::to_owned),
        generation,
        tags,
        metadata,
    )
    .expect("valid ModProfileStoreDocument")
}

fn seed_three_generation_store(root: &Path) {
    let g1 = sample_doc(
        "default",
        "Default Pack",
        1,
        Some(&hex64('a')),
        vec![
            entry("core.base", "1.0.0", true, true),
            entry("ui.hud", "1.2.0", true, true),
        ],
    );
    let g2 = sample_doc(
        "default",
        "Default Pack v2",
        2,
        Some(&hex64('b')),
        vec![
            entry("ui.hud", "1.3.0", true, false),
            entry("core.base", "1.0.0", true, true),
            entry("audio.fx", "2.0.0-rc.1", true, true),
            entry("legacy.pack", "0.9.0", false, false),
        ],
    );
    let g3 = sample_doc(
        "default",
        "Default Pack v3",
        3,
        Some(&hex64('c')),
        vec![
            entry("core.base", "1.0.0", true, true),
            entry("ui.hud", "1.3.0", true, true),
        ],
    );
    save_mod_profile_store_document(root, &g1, true).expect("save g1");
    save_mod_profile_store_document(root, &g2, true).expect("save g2");
    save_mod_profile_store_document(root, &g3, true).expect("save g3");
    set_mod_profile_store_active_profile(root, "default").expect("set active default");

    let alt = sample_doc(
        "coop",
        "Coop Pack",
        1,
        Some(&hex64('d')),
        vec![entry("core.base", "1.0.0", true, true)],
    );
    save_mod_profile_store_document(root, &alt, false).expect("save coop");
}

#[test]
fn mod_profile_store_inspect_verify_diff_audit_prune_end_to_end_and_deterministic() {
    let dir = TempDir::new("mod_profile_store_e2e");
    let store = dir.path().join("mod_profiles");
    seed_three_generation_store(&store);
    let store_str = store.to_string_lossy().into_owned();

    // 1. inspect --json byte-level determinism + --out atomic write
    let inspect_out = dir.path().join("reports/inspect.json");
    let inspect_out_str = inspect_out.to_string_lossy().into_owned();
    let inspect_a = run_hub_args([
        "mod-profile-store",
        "inspect",
        &store_str,
        "--json",
        "--out",
        &inspect_out_str,
    ])
    .expect("inspect --json should succeed");
    let inspect_b = run_hub_args([
        "mod-profile-store",
        "inspect",
        "--store",
        &store_str,
        "--format",
        "json",
    ])
    .expect("second inspect --json should succeed");
    assert_eq!(
        inspect_a, inspect_b,
        "inspect JSON must be byte-deterministic"
    );
    let disk_bytes = fs::read_to_string(&inspect_out).expect("read inspect --out");
    assert_eq!(disk_bytes.trim_end(), inspect_a.trim_end());

    let inspect_parsed = parse_json(&inspect_a);
    let inspect_obj = inspect_parsed.as_object().expect("json object");
    assert_eq!(
        inspect_obj
            .get("integrity_status")
            .expect("integrity_status")
            .as_str()
            .expect("str"),
        "healthy"
    );
    assert_eq!(
        inspect_obj
            .get("active_profile_id")
            .expect("active_profile_id")
            .as_str()
            .expect("str"),
        "default"
    );
    assert_eq!(
        inspect_obj
            .get("valid_profile_count")
            .expect("valid_profile_count")
            .as_u64()
            .expect("u64"),
        2
    );

    // 2. inspect --ron and text formats
    let inspect_ron = run_hub_args(["mod-profile-store", "inspect", &store_str, "--ron"])
        .expect("inspect --ron should succeed");
    assert!(inspect_ron.contains("active_profile_id: Some(\"default\")"));
    let inspect_text = run_hub_args(["mod-profile-store", "inspect", &store_str])
        .expect("inspect text should succeed");
    assert!(inspect_text.contains("mod-profile-store inspect:"));
    assert!(inspect_text.contains("active_profile=default"));

    // 3. verify normal, --strict, and --seq
    let verify_strict = run_hub_args([
        "mod-profile-store",
        "verify",
        &store_str,
        "--strict",
        "--json",
    ])
    .expect("strict verify should pass on clean store");
    let verify_parsed = parse_json(&verify_strict);
    let verify_obj = verify_parsed.as_object().expect("verify object");
    assert!(
        verify_obj
            .get("verified")
            .expect("verified")
            .as_bool()
            .expect("bool")
    );
    let verify_seq = run_hub_args([
        "mod-profile-store",
        "verify",
        &store_str,
        "--profile",
        "default",
        "--seq",
        "2",
        "--json",
    ])
    .expect("verify --seq 2 should pass");
    assert!(verify_seq.contains("\"checked_file_count\""));

    // 4. diff --from 1 --to 2 passes without gates, fails with 115 when gates trigger
    let diff_ok = run_hub_args([
        "mod-profile-store",
        "diff",
        &store_str,
        "--profile",
        "default",
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff 1..2 should pass without gates");
    let diff_parsed = parse_json(&diff_ok);
    let diff_obj = diff_parsed.as_object().expect("diff object");
    assert!(
        diff_obj
            .get("changed")
            .expect("changed")
            .as_bool()
            .expect("bool")
    );
    assert!(
        diff_obj
            .get("order_changed")
            .expect("order_changed")
            .as_bool()
            .expect("bool")
    );
    assert!(
        diff_obj
            .get("lockfile_changed")
            .expect("lockfile_changed")
            .as_bool()
            .expect("bool")
    );
    assert!(
        diff_obj
            .get("unpin_regressed")
            .expect("unpin_regressed")
            .as_bool()
            .expect("bool")
    );

    let diff_err = run_hub_args([
        "mod-profile-store",
        "diff",
        &store_str,
        "--profile",
        "default",
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-unpin",
        "--fail-on-lockfile-change",
        "--fail-on-order-change",
        "--json",
    ])
    .expect_err("diff with unpin/lockfile/order gates must fail");
    assert_eq!(diff_err.exit_code(), EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION);
    assert!(matches!(
        diff_err,
        HubError::ModProfileStoreAuditViolation { .. }
    ));

    // 5. audit passes on clean profile default (gen 3), fails on strict policy
    let audit_ok = run_hub_args([
        "mod-profile-store",
        "audit",
        &store_str,
        "--profile",
        "default",
        "--require-active",
        "--require-lockfile",
        "--require-all-pinned",
        "--disallow-disabled",
        "--disallow-prerelease",
        "--require-mod",
        "core.base",
        "--max-enabled",
        "4",
        "--json",
    ])
    .expect("clean gen 3 active profile should pass strict audit");
    let audit_parsed = parse_json(&audit_ok);
    let audit_obj = audit_parsed.as_object().expect("audit object");
    assert!(
        audit_obj
            .get("policy_gate_passed")
            .expect("policy_gate_passed")
            .as_bool()
            .expect("bool")
    );

    let audit_fail = run_hub_args([
        "mod-profile-store",
        "audit",
        &store_str,
        "--profile",
        "default",
        "--forbid-mod",
        "ui.hud",
        "--json",
    ])
    .expect_err("forbidden mod must trigger audit violation");
    assert_eq!(
        audit_fail.exit_code(),
        EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION
    );

    // 6. prune --dry-run preserves files; real prune cleans tmp/quarantine/history while protecting active gen 3
    let q_dir = store.join(MOD_PROFILE_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&q_dir).expect("mkdir quarantine");
    fs::write(q_dir.join("001.quarantine"), "bad1").expect("write q1");
    fs::write(q_dir.join("002.quarantine"), "bad2").expect("write q2");
    fs::write(store.join("orphan.tmp"), "tmp").expect("write tmp");

    let prune_dry = run_hub_args([
        "mod-profile-store",
        "prune",
        &store_str,
        "--profile",
        "default",
        "--max-history",
        "1",
        "--max-quarantine",
        "1",
        "--clean-tmp",
        "--dry-run",
        "--json",
    ])
    .expect("prune --dry-run should succeed");
    assert!(prune_dry.contains("\"dry_run\": true"));
    assert!(
        store.join("orphan.tmp").exists(),
        "dry-run must not delete tmp"
    );

    let prune_real = run_hub_args([
        "mod-profile-store",
        "prune",
        &store_str,
        "--profile",
        "default",
        "--max-history",
        "1",
        "--max-quarantine",
        "1",
        "--clean-tmp",
        "--json",
    ])
    .expect("prune should succeed");
    let prune_parsed = parse_json(&prune_real);
    let prune_obj = prune_parsed.as_object().expect("prune object");
    assert!(
        !prune_obj
            .get("dry_run")
            .expect("dry_run")
            .as_bool()
            .expect("bool")
    );
    assert!(!store.join("orphan.tmp").exists(), "tmp must be removed");
    let retained_hist = store
        .join(MOD_PROFILE_HISTORY_DIR_NAME)
        .join("default")
        .join(mod_profile_history_file_name(2));
    assert!(
        retained_hist.is_file(),
        "newest history generation 2 must be retained"
    );
    let old_hist = store
        .join(MOD_PROFILE_HISTORY_DIR_NAME)
        .join("default")
        .join(mod_profile_history_file_name(1));
    assert!(!old_hist.exists(), "oldest history gen 1 should be pruned");
}

#[test]
fn mod_profile_store_wire_tamper_unknown_fields_and_binary_exit_codes() {
    let dir = TempDir::new("mod_profile_store_tamper_bin");
    let store = dir.path().join("mod_profiles");
    seed_three_generation_store(&store);
    let store_str = store.to_string_lossy().into_owned();
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    // 1. Binary exit code 0 on healthy verify --strict --json
    let ok_out = Command::new(bin)
        .args([
            "mod-profile-store",
            "verify",
            &store_str,
            "--strict",
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_stdout = String::from_utf8(ok_out.stdout).expect("utf8 stdout");
    let ok_json = parse_json(ok_stdout.trim());
    assert!(
        ok_json
            .as_object()
            .expect("obj")
            .get("verified")
            .expect("verified")
            .as_bool()
            .expect("bool")
    );

    // 2. Binary exit code 115 on audit violation
    let audit_out = Command::new(bin)
        .args([
            "mod-profile-store",
            "audit",
            &store_str,
            "--profile",
            "default",
            "--max-enabled",
            "1",
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        audit_out.status.code(),
        Some(i32::from(EXIT_MOD_PROFILE_STORE_AUDIT_VIOLATION))
    );
    let audit_stdout = String::from_utf8(audit_out.stdout).expect("utf8 stdout");
    let audit_json = parse_json(audit_stdout.trim());
    assert!(
        !audit_json
            .as_object()
            .expect("obj")
            .get("policy_gate_passed")
            .expect("policy_gate_passed")
            .as_bool()
            .expect("bool")
    );

    // 3. Binary exit code 116 on missing store
    let missing_store = dir.path().join("does_not_exist");
    let missing_str = missing_store.to_string_lossy().into_owned();
    let io_out = Command::new(bin)
        .args(["mod-profile-store", "inspect", &missing_str, "--json"])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        io_out.status.code(),
        Some(i32::from(EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR))
    );
    let io_stdout = String::from_utf8(io_out.stdout).expect("utf8 stdout");
    let io_json = parse_json(io_stdout.trim());
    assert_eq!(
        io_json
            .as_object()
            .expect("obj")
            .get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("u64"),
        u64::from(EXIT_MOD_PROFILE_STORE_IO_OR_FORMAT_ERROR)
    );

    // 4. Unknown field rejection in parser
    let active_path = store.join(MOD_PROFILE_ACTIVE_FILE_NAME);
    let active_raw = fs::read_to_string(&active_path).expect("read active pointer");
    assert!(parse_mod_profile_active_pointer_str(&active_raw).is_ok());
    let active_with_unknown = active_raw.replacen(")", ", unknown_extra: 1)", 1);
    assert!(
        parse_mod_profile_active_pointer_str(&active_with_unknown).is_err(),
        "unknown field in active pointer must be rejected"
    );

    let profile_path = store
        .join(MOD_PROFILE_PROFILES_DIR_NAME)
        .join(format!("default{MOD_PROFILE_FILE_EXTENSION}"));
    let profile_raw = fs::read_to_string(&profile_path).expect("read default profile");
    assert!(parse_mod_profile_store_document_str(&profile_raw).is_ok());
    let profile_with_unknown =
        profile_raw.replacen("schema_version: 1,", "schema_version: 1, rogue: true,", 1);
    assert!(
        parse_mod_profile_store_document_str(&profile_with_unknown).is_err(),
        "unknown field in profile document must be rejected"
    );

    // 5. Tamper profile content without updating content_blake3_hex -> binary exit code 114
    let tampered = profile_raw.replace("Default Pack v3", "Tampered Pack v3");
    assert_ne!(tampered, profile_raw);
    fs::write(&profile_path, tampered).expect("write tampered profile");

    let verify_out = Command::new(bin)
        .args(["mod-profile-store", "verify", &store_str, "--json"])
        .output()
        .expect("spawn hub binary");
    assert_eq!(
        verify_out.status.code(),
        Some(i32::from(EXIT_MOD_PROFILE_STORE_VERIFY_FAILED))
    );
    let verify_stdout = String::from_utf8(verify_out.stdout).expect("utf8 stdout");
    let verify_json = parse_json(verify_stdout.trim());
    assert!(
        !verify_json
            .as_object()
            .expect("obj")
            .get("verified")
            .expect("verified")
            .as_bool()
            .expect("bool")
    );
}
