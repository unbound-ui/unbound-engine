use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_MOD_QUARANTINE_CONFLICT, EXIT_MOD_QUARANTINE_CORRUPTED,
    EXIT_MOD_QUARANTINE_CRASH_SIMULATED, EXIT_MOD_QUARANTINE_NOT_FOUND,
    EXIT_MOD_QUARANTINE_ROLLED_BACK, EXIT_OK, HubError, run_hub_args,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_slot(save_root: &Path, slot_name: &str, bytes: &[u8]) {
    fs::create_dir_all(save_root).expect("create save_root");
    fs::write(save_root.join(format!("{slot_name}.ubnd")), bytes).expect("write save slot");
}

#[test]
fn quarantine_list_restore_and_purge_roundtrip() {
    let dir = TempDir::new("mod_quarantine_roundtrip");
    let save_root = dir.path().join("saves");
    let payload_alpha = b"UBND_SAVE_PAYLOAD_ALPHA_0123456789";
    write_slot(&save_root, "slot_alpha", payload_alpha);

    let exported_ron = dir.path().join("exports/catalog.ron");
    let exported_json = dir.path().join("exports/catalog.json");

    // 1. Dry-run quarantine leaves filesystem untouched
    let dry_out = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--slot",
        "slot_alpha",
        "--decision",
        "block-and-quarantine",
        "--reason",
        "MOD_POLICY_PROTECTED_MOD_MISSING",
        "--missing-mod",
        "dlc.story",
        "--sequence",
        "10",
        "--dry-run",
        "--json",
    ])
    .expect("dry-run quarantine ok");
    let dry_json = parse_json(&dry_out);
    let dry_obj = dry_json.as_object().expect("json object");
    assert_eq!(dry_obj["status"].as_str().expect("status"), "ok");
    assert!(dry_obj["dry_run"].as_bool().expect("dry_run"));
    assert_eq!(dry_obj["quarantined_count"].as_u64().expect("count"), 1);
    assert!(save_root.join("slot_alpha.ubnd").exists());
    assert!(!save_root.join("mod_quarantine/catalog.ron").exists());

    // 2. Real quarantine with catalog RON export
    let q_out = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--slot",
        "slot_alpha",
        "--decision",
        "block-and-quarantine",
        "--reason",
        "MOD_POLICY_PROTECTED_MOD_MISSING",
        "--missing-mod",
        "dlc.story",
        "--sequence",
        "10",
        "--export-catalog",
        exported_ron.to_str().expect("utf8"),
        "--catalog-format",
        "ron",
        "--json",
    ])
    .expect("quarantine ok");
    let q_json = parse_json(&q_out);
    let q_obj = q_json.as_object().expect("json object");
    assert_eq!(q_obj["status"].as_str().expect("status"), "ok");
    assert_eq!(
        q_obj["exit_code"].as_u64().expect("exit_code"),
        u64::from(EXIT_OK)
    );
    assert!(!save_root.join("slot_alpha.ubnd").exists());

    let entries = q_obj["quarantined_entries"]
        .as_object()
        .expect("quarantined_entries");
    assert_eq!(entries.len(), 1);
    let (entry_id, entry_val) = entries.iter().next().expect("one entry");
    let entry_obj = entry_val.as_object().expect("entry object");
    let content_digest = entry_obj["content_digest_hex"]
        .as_str()
        .expect("content_digest_hex")
        .to_owned();
    assert_eq!(entry_obj["slot_name"].as_str().expect("slot"), "slot_alpha");
    assert_eq!(entry_obj["status"].as_str().expect("status"), "quarantined");

    let exported_ron_bytes = fs::read(&exported_ron).expect("read exported ron");
    assert!(
        !exported_ron_bytes.contains(&b'\r'),
        "exported RON must use canonical LF only"
    );

    // 3. List with payload verification & JSON catalog export
    let list_out = run_hub_args([
        "mod-quarantine",
        "list",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--mod-id",
        "dlc.story",
        "--status",
        "quarantined",
        "--verify-payloads",
        "--out",
        exported_json.to_str().expect("utf8"),
        "--catalog-format",
        "json",
        "--json",
    ])
    .expect("list ok");
    let list_json = parse_json(&list_out);
    let list_obj = list_json.as_object().expect("list object");
    assert_eq!(list_obj["total_entries"].as_u64().expect("total"), 1);
    assert_eq!(
        list_obj["active_quarantined_count"]
            .as_u64()
            .expect("active"),
        1
    );
    assert_eq!(
        list_obj["verified_payload_count"]
            .as_u64()
            .expect("verified_payload_count"),
        1
    );
    let exported_json_text = fs::read_to_string(&exported_json).expect("read exported json");
    assert!(!exported_json_text.contains('\r'));
    let parsed_export = parse_json(&exported_json_text);
    assert_eq!(
        parsed_export.as_object().expect("export obj")["total_entries"]
            .as_u64()
            .expect("total"),
        1
    );

    // 4. Dry-run restore then real restore with expected-digest verification
    let restore_dry = run_hub_args([
        "mod-quarantine",
        "restore",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--entry",
        entry_id,
        "--expected-digest",
        &content_digest,
        "--sequence",
        "20",
        "--dry-run",
        "--json",
    ])
    .expect("dry-run restore ok");
    assert!(
        parse_json(&restore_dry).as_object().expect("obj")["dry_run"]
            .as_bool()
            .expect("dry_run")
    );
    assert!(!save_root.join("slot_alpha.ubnd").exists());

    let restore_out = run_hub_args([
        "mod-quarantine",
        "restore",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--entry",
        entry_id,
        "--expected-digest",
        &content_digest,
        "--sequence",
        "20",
        "--json",
    ])
    .expect("restore ok");
    let restore_obj = parse_json(&restore_out);
    let restored_entry = restore_obj.as_object().expect("obj")["entry"]
        .as_object()
        .expect("entry");
    assert_eq!(
        restored_entry["status"].as_str().expect("status"),
        "restored"
    );
    assert_eq!(
        restored_entry["restored_at_sequence"]
            .as_u64()
            .expect("restored_at_sequence"),
        20
    );
    assert_eq!(
        fs::read(save_root.join("slot_alpha.ubnd")).expect("read restored slot"),
        payload_alpha
    );

    // 5. Purge restored entries (dry-run then real)
    let purge_dry = run_hub_args([
        "mod-quarantine",
        "purge",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--include-restored",
        "--dry-run",
        "--json",
    ])
    .expect("purge dry-run ok");
    assert_eq!(
        parse_json(&purge_dry).as_object().expect("obj")["pruned_count"]
            .as_u64()
            .expect("pruned_count"),
        1
    );

    let purge_out = run_hub_args([
        "mod-quarantine",
        "purge",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--include-restored",
        "--json",
    ])
    .expect("purge ok");
    let purge_obj = parse_json(&purge_out);
    assert_eq!(
        purge_obj.as_object().expect("obj")["pruned_count"]
            .as_u64()
            .expect("pruned_count"),
        1
    );
    assert_eq!(
        purge_obj.as_object().expect("obj")["retained_entry_count"]
            .as_u64()
            .expect("retained"),
        0
    );
}

#[test]
fn validation_failures_conflicts_and_tampering_return_distinct_exit_codes() {
    let dir = TempDir::new("mod_quarantine_errors");
    let save_root = dir.path().join("saves");
    write_slot(&save_root, "slot_ok", b"UBND_OK_SAVE");
    write_slot(&save_root, "slot_bad", b"UBND_BAD_SAVE");

    // Non-quarantine decision rejected with CONFLICT
    let err = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--slot",
        "slot_ok",
        "--decision",
        "allow-read-write",
        "--json",
    ])
    .expect_err("must reject non-quarantine decision");
    assert_eq!(err.exit_code(), EXIT_MOD_QUARANTINE_CONFLICT);

    // Quarantine slot_bad
    let q_out = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--slot",
        "slot_bad",
        "--reason",
        "MOD_POLICY_STRICT_BLOCKED",
        "--sequence",
        "5",
        "--json",
    ])
    .expect("quarantine slot_bad");
    let entry_id = parse_json(&q_out).as_object().expect("obj")["quarantined_entries"]
        .as_object()
        .expect("entries")
        .keys()
        .next()
        .expect("entry_id")
        .clone();

    // Missing entry returns NOT_FOUND
    let err_missing = run_hub_args([
        "mod-quarantine",
        "restore",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--entry",
        "nonexistent__0000000000000000",
        "--json",
    ])
    .expect_err("missing entry must fail");
    assert_eq!(err_missing.exit_code(), EXIT_MOD_QUARANTINE_NOT_FOUND);

    // Wrong expected digest returns CORRUPTED
    let bad_digest = "0".repeat(64);
    let err_digest = run_hub_args([
        "mod-quarantine",
        "restore",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--entry",
        &entry_id,
        "--expected-digest",
        &bad_digest,
        "--json",
    ])
    .expect_err("wrong expected digest must fail");
    assert_eq!(err_digest.exit_code(), EXIT_MOD_QUARANTINE_CORRUPTED);

    // Existing target slot without --overwrite returns CONFLICT
    write_slot(&save_root, "slot_bad", b"UBND_NEW_OCCUPYING_SAVE");
    let err_conflict = run_hub_args([
        "mod-quarantine",
        "restore",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--entry",
        &entry_id,
        "--json",
    ])
    .expect_err("restore conflict must fail");
    assert_eq!(err_conflict.exit_code(), EXIT_MOD_QUARANTINE_CONFLICT);

    // Tamper quarantined payload on disk -> list --verify-payloads and restore return CORRUPTED
    let payload_path = save_root
        .join("mod_quarantine/entries")
        .join(format!("{entry_id}.ubnd"));
    fs::write(&payload_path, b"TAMPERED_BYTES").expect("tamper payload");

    let err_verify = run_hub_args([
        "mod-quarantine",
        "list",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--verify-payloads",
        "--json",
    ])
    .expect_err("tampered payload must fail verify");
    assert_eq!(err_verify.exit_code(), EXIT_MOD_QUARANTINE_CORRUPTED);

    let err_restore_tampered = run_hub_args([
        "mod-quarantine",
        "restore",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--entry",
        &entry_id,
        "--overwrite",
        "--json",
    ])
    .expect_err("tampered payload must fail restore");
    assert_eq!(
        err_restore_tampered.exit_code(),
        EXIT_MOD_QUARANTINE_CORRUPTED
    );
}

#[test]
fn fault_injection_auto_rollback_and_crash_recovery_are_idempotent() {
    let dir = TempDir::new("mod_quarantine_faults");
    let save_root = dir.path().join("saves");
    let original_bytes = b"UBND_ORIGINAL_SLOT_BYTES_FOR_CRASH_DRILL";
    write_slot(&save_root, "slot_crash", original_bytes);

    // 1. Auto-rollback fault modes preserve original slot and leave catalog clean
    for fault_mode in ["before-write", "after-write", "post-verify"] {
        let err = run_hub_args([
            "mod-quarantine",
            "quarantine",
            "--save-root",
            save_root.to_str().expect("utf8"),
            "--slot",
            "slot_crash",
            "--reason",
            "MOD_POLICY_STRICT_BLOCKED",
            "--fault",
            fault_mode,
            "--json",
        ])
        .expect_err("fault injection must roll back");
        assert_eq!(err.exit_code(), EXIT_MOD_QUARANTINE_ROLLED_BACK);
        assert_eq!(
            fs::read(save_root.join("slot_crash.ubnd")).expect("read slot"),
            original_bytes
        );
    }

    // 2. Simulated crash leaves Prepared journal; recover restores original cleanly and is idempotent
    let crash_err = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--slot",
        "slot_crash",
        "--reason",
        "MOD_POLICY_STRICT_BLOCKED",
        "--fault",
        "crash-after-write",
        "--json",
    ])
    .expect_err("crash simulation must fail");
    assert_eq!(crash_err.exit_code(), EXIT_MOD_QUARANTINE_CRASH_SIMULATED);
    let crash_report = match &crash_err {
        HubError::ModQuarantineCrashSimulated { report, .. } => parse_json(report),
        other => panic!("unexpected error variant: {other:?}"),
    };
    let journal_path = crash_report.as_object().expect("obj")["journal_path"]
        .as_str()
        .expect("journal_path")
        .to_owned();

    // Dry-run recover reports dry_run_would_roll_back
    let rec_dry = run_hub_args([
        "mod-quarantine",
        "recover",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--journal",
        &journal_path,
        "--dry-run",
        "--json",
    ])
    .expect("dry-run recover ok");
    assert_eq!(
        parse_json(&rec_dry).as_object().expect("obj")["recovered_items"]
            .as_array()
            .expect("items")[0]
            .as_object()
            .expect("item")["outcome"]
            .as_str()
            .expect("outcome"),
        "dry_run_would_roll_back"
    );

    // Real recover rolls back and cleans partial payload
    let rec_1 = run_hub_args([
        "mod-quarantine",
        "recover",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--json",
    ])
    .expect("recover 1 ok");
    let rec_1_obj = parse_json(&rec_1);
    assert_eq!(
        rec_1_obj.as_object().expect("obj")["recovered_items"]
            .as_array()
            .expect("items")[0]
            .as_object()
            .expect("item")["outcome"]
            .as_str()
            .expect("outcome"),
        "rolled_back_to_original"
    );
    assert_eq!(
        fs::read(save_root.join("slot_crash.ubnd")).expect("read recovered slot"),
        original_bytes
    );

    // Second recover is idempotent
    let rec_2 = run_hub_args([
        "mod-quarantine",
        "recover",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--json",
    ])
    .expect("recover 2 ok");
    assert_eq!(
        parse_json(&rec_2).as_object().expect("obj")["recovered_count"]
            .as_u64()
            .expect("count"),
        1
    );
    assert_eq!(
        fs::read(save_root.join("slot_crash.ubnd")).expect("read slot after idempotent recover"),
        original_bytes
    );

    // 3. Quarantine cleanly, create an existing target slot, crash during restore --overwrite, then recover previous target
    let q_out = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--slot",
        "slot_crash",
        "--reason",
        "MOD_POLICY_STRICT_BLOCKED",
        "--sequence",
        "30",
        "--json",
    ])
    .expect("quarantine ok");
    let entry_id = parse_json(&q_out).as_object().expect("obj")["quarantined_entries"]
        .as_object()
        .expect("entries")
        .keys()
        .next()
        .expect("entry_id")
        .clone();

    let existing_target = b"UBND_PREVIOUS_TARGET_SLOT_TO_PRESERVE";
    write_slot(&save_root, "slot_crash", existing_target);

    let restore_crash = run_hub_args([
        "mod-quarantine",
        "restore",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--entry",
        &entry_id,
        "--overwrite",
        "--fault",
        "crash-after-write",
        "--json",
    ])
    .expect_err("restore crash must fail");
    assert_eq!(
        restore_crash.exit_code(),
        EXIT_MOD_QUARANTINE_CRASH_SIMULATED
    );

    let _ = run_hub_args([
        "mod-quarantine",
        "recover",
        "--save-root",
        save_root.to_str().expect("utf8"),
        "--json",
    ])
    .expect("recover after restore crash ok");
    assert_eq!(
        fs::read(save_root.join("slot_crash.ubnd")).expect("previous target restored"),
        existing_target
    );
    assert_eq!(
        fs::read(
            save_root
                .join("mod_quarantine/entries")
                .join(format!("{entry_id}.ubnd"))
        )
        .expect("quarantined payload preserved"),
        original_bytes
    );
}

#[test]
fn cross_order_and_crlf_lf_inputs_produce_byte_identical_catalogs() {
    let dir = TempDir::new("mod_quarantine_determinism");
    let save_a = dir.path().join("run_a/saves");
    let save_b = dir.path().join("run_b/saves");

    for root in [&save_a, &save_b] {
        write_slot(root, "slot_alpha", b"PAYLOAD_ALPHA_111");
        write_slot(root, "slot_beta", b"PAYLOAD_BETA_222");
        write_slot(root, "slot_ok", b"PAYLOAD_OK_333");
    }

    let input_lf = dir.path().join("eval_lf.json");
    let input_crlf = dir.path().join("eval_crlf.json");

    let json_a = concat!(
        "{\n",
        "  \"entries\": [\n",
        "    {\n",
        "      \"slot_name\": \"slot_alpha\",\n",
        "      \"decision\": \"block_and_quarantine\",\n",
        "      \"reason_codes\": [\"MOD_POLICY_PROTECTED_MOD_MISSING\", \"MOD_POLICY_STRICT_BLOCKED\"],\n",
        "      \"missing_mods\": [\"dlc.alpha\", \"core.extra\"],\n",
        "      \"summary\": \"alpha blocked\"\n",
        "    },\n",
        "    {\n",
        "      \"slot_name\": \"slot_beta\",\n",
        "      \"decision\": \"open_quarantine_read_only\",\n",
        "      \"reason_codes\": [\"MOD_POLICY_QUARANTINE_READ_ONLY\"],\n",
        "      \"hash_drifted_mods\": [\"mod.visuals\"],\n",
        "      \"vfs_hash_drifted\": true,\n",
        "      \"summary\": \"beta read only\"\n",
        "    },\n",
        "    {\n",
        "      \"slot_name\": \"slot_ok\",\n",
        "      \"decision\": \"allow_read_write\",\n",
        "      \"reason_codes\": [],\n",
        "      \"summary\": \"ok\"\n",
        "    }\n",
        "  ]\n",
        "}\n"
    );

    // Reversed slot order, reversed arrays, and CRLF line endings
    let json_b = concat!(
        "{\r\n",
        "  \"entries\": [\r\n",
        "    {\r\n",
        "      \"slot_name\": \"slot_ok\",\r\n",
        "      \"decision\": \"AllowReadWrite\",\r\n",
        "      \"reason_codes\": [],\r\n",
        "      \"summary\": \"ok\"\r\n",
        "    },\r\n",
        "    {\r\n",
        "      \"slot_name\": \"slot_beta\",\r\n",
        "      \"decision\": \"OpenQuarantineReadOnly\",\r\n",
        "      \"reason_codes\": [\"MOD_POLICY_QUARANTINE_READ_ONLY\"],\r\n",
        "      \"hash_drifted_mods\": [\"mod.visuals\"],\r\n",
        "      \"vfs_hash_drifted\": true,\r\n",
        "      \"summary\": \"beta read only\"\r\n",
        "    },\r\n",
        "    {\r\n",
        "      \"slot_name\": \"slot_alpha\",\r\n",
        "      \"decision\": \"BlockAndQuarantine\",\r\n",
        "      \"reason_codes\": [\"MOD_POLICY_STRICT_BLOCKED\", \"MOD_POLICY_PROTECTED_MOD_MISSING\"],\r\n",
        "      \"missing_mods\": [\"core.extra\", \"dlc.alpha\"],\r\n",
        "      \"summary\": \"alpha blocked\"\r\n",
        "    }\r\n",
        "  ]\r\n",
        "}\r\n"
    );

    fs::write(&input_lf, json_a).expect("write eval_lf.json");
    fs::write(&input_crlf, json_b).expect("write eval_crlf.json");

    let export_a = dir.path().join("run_a/catalog.json");
    let export_b = dir.path().join("run_b/catalog.json");

    let out_a = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_a.to_str().expect("utf8"),
        "--input",
        input_lf.to_str().expect("utf8"),
        "--sequence",
        "42",
        "--export-catalog",
        export_a.to_str().expect("utf8"),
        "--catalog-format",
        "json",
        "--json",
    ])
    .expect("run a ok");
    let out_b = run_hub_args([
        "mod-quarantine",
        "quarantine",
        "--save-root",
        save_b.to_str().expect("utf8"),
        "--input",
        input_crlf.to_str().expect("utf8"),
        "--sequence",
        "42",
        "--export-catalog",
        export_b.to_str().expect("utf8"),
        "--catalog-format",
        "json",
        "--json",
    ])
    .expect("run b ok");

    let cat_ron_a = fs::read(save_a.join("mod_quarantine/catalog.ron")).expect("read cat a");
    let cat_ron_b = fs::read(save_b.join("mod_quarantine/catalog.ron")).expect("read cat b");
    assert_eq!(cat_ron_a, cat_ron_b, "catalog.ron must be byte-identical");
    assert!(!cat_ron_a.contains(&b'\r'));

    let cat_json_a = fs::read(&export_a).expect("read export a");
    let cat_json_b = fs::read(&export_b).expect("read export b");
    assert_eq!(
        cat_json_a, cat_json_b,
        "catalog.json must be byte-identical"
    );
    assert!(!cat_json_a.contains(&b'\r'));

    let digest_a = parse_json(&out_a).as_object().expect("a")["catalog_digest_hex"]
        .as_str()
        .expect("digest_a")
        .to_owned();
    let digest_b = parse_json(&out_b).as_object().expect("b")["catalog_digest_hex"]
        .as_str()
        .expect("digest_b")
        .to_owned();
    assert_eq!(digest_a, digest_b);
}

#[test]
fn subprocess_binary_propagates_mod_quarantine_exit_codes() {
    let dir = TempDir::new("mod_quarantine_bin");
    let save_root = dir.path().join("saves");
    write_slot(&save_root, "slot_bin", b"UBND_BIN_TEST");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");

    let ok_out = Command::new(bin)
        .args([
            "mod-quarantine",
            "quarantine",
            "--save-root",
            save_root.to_str().expect("utf8"),
            "--slot",
            "slot_bin",
            "--reason",
            "MOD_POLICY_STRICT_BLOCKED",
            "--json",
        ])
        .output()
        .expect("spawn hub binary");
    assert_eq!(ok_out.status.code(), Some(i32::from(EXIT_OK)));

    let missing_out = Command::new(bin)
        .args([
            "mod-quarantine",
            "restore",
            "--save-root",
            save_root.to_str().expect("utf8"),
            "--entry",
            "missing_slot__0000000000000000",
            "--json",
        ])
        .output()
        .expect("spawn hub binary for missing entry");
    assert_eq!(
        missing_out.status.code(),
        Some(i32::from(EXIT_MOD_QUARANTINE_NOT_FOUND))
    );
    let stdout = String::from_utf8(missing_out.stdout).expect("utf8 stdout");
    let parsed = parse_json(&stdout);
    assert_eq!(
        parsed.as_object().expect("obj")["error_code"]
            .as_str()
            .expect("error_code"),
        "MOD_QUARANTINE_ENTRY_NOT_FOUND"
    );
}
