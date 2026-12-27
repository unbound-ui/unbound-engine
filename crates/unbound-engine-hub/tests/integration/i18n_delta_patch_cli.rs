use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_I18N_DELTA_BASE_DRIFT, EXIT_I18N_DELTA_CONFLICT, EXIT_I18N_DELTA_RECOVERY_FAILED,
    EXIT_I18N_DELTA_ROLLED_BACK, EXIT_OK, HubError, rollback_journal_path_for, run_hub_args,
};

use crate::TempDir;

fn parse_json(text: &str) -> ParsedJson {
    ParsedJson::parse(text).unwrap_or_else(|err| panic!("invalid JSON ({err}):\n{text}"))
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, content).expect("write fixture file");
}

fn sample_base_loc_ron() -> &'static str {
    concat!(
        "(\n",
        "    schema_version: 1,\n",
        "    locale: \"en-US\",\n",
        "    metadata: (\n",
        "        domain: Some(\"game.ui\"),\n",
        "        author: Some(\"alice\"),\n",
        "        fallback_locale: Some(\"en\"),\n",
        "        revision: 1,\n",
        "        tags: [\n",
        "            \"combat\",\n",
        "            \"hud\",\n",
        "        ],\n",
        "    ),\n",
        "    entries: {\n",
        "        \"hud.health\": (\n",
        "            text: \"HP: {current}/{max}\",\n",
        "            plurals: {\n",
        "                \"one\": \"{count} heart\",\n",
        "                \"other\": \"{count} hearts\",\n",
        "            },\n",
        "            variants: {\n",
        "                \"gamepad\": \"HP {current}/{max}\",\n",
        "            },\n",
        "            context: Some(\"combat hud\"),\n",
        "        ),\n",
        "        \"menu.obsolete\": (\n",
        "            text: \"Old Entry\",\n",
        "            plurals: {},\n",
        "            variants: {},\n",
        "            context: None,\n",
        "        ),\n",
        "        \"menu.play\": (\n",
        "            text: \"Play\",\n",
        "            plurals: {},\n",
        "            variants: {},\n",
        "            context: Some(\"main menu\"),\n",
        "        ),\n",
        "    },\n",
        ")\n",
    )
}

fn sample_target_loc_ron() -> &'static str {
    concat!(
        "(\n",
        "    schema_version: 1,\n",
        "    locale: \"en-US\",\n",
        "    metadata: (\n",
        "        domain: Some(\"game.ui\"),\n",
        "        author: Some(\"bob\"),\n",
        "        fallback_locale: Some(\"en\"),\n",
        "        revision: 2,\n",
        "        tags: [\n",
        "            \"combat\",\n",
        "            \"hud\",\n",
        "            \"v2\",\n",
        "        ],\n",
        "    ),\n",
        "    entries: {\n",
        "        \"hud.health\": (\n",
        "            text: \"Health: {current}/{max}\",\n",
        "            plurals: {\n",
        "                \"one\": \"{count} HP\",\n",
        "                \"other\": \"{count} HP\",\n",
        "            },\n",
        "            variants: {\n",
        "                \"gamepad\": \"HP {current}/{max}\",\n",
        "                \"short\": \"{current}/{max}\",\n",
        "            },\n",
        "            context: Some(\"combat hud v2\"),\n",
        "        ),\n",
        "        \"menu.play\": (\n",
        "            text: \"Play\",\n",
        "            plurals: {},\n",
        "            variants: {},\n",
        "            context: Some(\"main menu\"),\n",
        "        ),\n",
        "        \"menu.settings\": (\n",
        "            text: \"Settings\",\n",
        "            plurals: {},\n",
        "            variants: {},\n",
        "            context: Some(\"main menu\"),\n",
        "        ),\n",
        "    },\n",
        ")\n",
    )
}

#[test]
fn diff_and_apply_ron_and_json_roundtrip_end_to_end() {
    let dir = TempDir::new("i18n_delta_roundtrip");
    let base_path = dir.path().join("en-US.base.loc.ron");
    let target_path = dir.path().join("en-US.target.loc.ron");
    let ron_patch_path = dir.path().join("out/en-US.loc.patch.ron");
    let json_patch_path = dir.path().join("out/en-US.loc.patch.json");

    write_file(&base_path, sample_base_loc_ron());
    write_file(&target_path, sample_target_loc_ron());

    let base_s = base_path.to_string_lossy().into_owned();
    let target_s = target_path.to_string_lossy().into_owned();
    let ron_patch_s = ron_patch_path.to_string_lossy().into_owned();
    let json_patch_s = json_patch_path.to_string_lossy().into_owned();

    // 1. Diff to canonical LF RON patch with JSON CLI report
    let diff_ron_out = run_hub_args([
        "i18n-delta-diff",
        "--base",
        &base_s,
        "--target",
        &target_s,
        "--out",
        &ron_patch_s,
        "--format",
        "json",
    ])
    .expect("diff to RON patch should succeed");
    let diff_ron_json = parse_json(&diff_ron_out);
    let diff_ron_map = diff_ron_json.as_object().expect("json object");
    assert_eq!(
        diff_ron_map
            .get("command")
            .expect("command")
            .as_str()
            .expect("str"),
        "i18n-delta-diff"
    );
    assert_eq!(
        diff_ron_map
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "ok"
    );
    assert_eq!(
        diff_ron_map
            .get("added_count")
            .expect("added_count")
            .as_u64()
            .expect("u64"),
        1
    );
    assert_eq!(
        diff_ron_map
            .get("modified_count")
            .expect("modified_count")
            .as_u64()
            .expect("u64"),
        1
    );
    assert_eq!(
        diff_ron_map
            .get("removed_count")
            .expect("removed_count")
            .as_u64()
            .expect("u64"),
        1
    );

    let ron_patch_bytes = fs::read(&ron_patch_path).expect("read ron patch");
    assert!(
        !ron_patch_bytes.contains(&b'\r'),
        "RON patch must use LF line endings only"
    );
    assert!(
        ron_patch_bytes.ends_with(b"\n"),
        "RON patch must end with trailing LF"
    );

    // 2. Diff to canonical LF JSON patch with text CLI report
    let diff_json_text = run_hub_args([
        "i18n-delta-diff",
        &base_s,
        &target_s,
        "--patch-format",
        "json",
        "--out",
        &json_patch_s,
        "--format",
        "text",
    ])
    .expect("diff to JSON patch should succeed");
    assert!(
        diff_json_text.contains("i18n-delta-diff: status=ok"),
        "text output: {diff_json_text}"
    );
    let json_patch_text = fs::read_to_string(&json_patch_path).expect("read json patch");
    assert!(
        !json_patch_text.contains('\r'),
        "JSON patch must use LF line endings only"
    );
    let _ = parse_json(&json_patch_text);

    // 3. Dry-run apply must leave target untouched
    let live_ron = dir.path().join("live/en-US.ron_apply.loc.ron");
    write_file(&live_ron, sample_base_loc_ron());
    let live_ron_s = live_ron.to_string_lossy().into_owned();
    let dry_run_out = run_hub_args([
        "i18n-delta-apply",
        "--target",
        &live_ron_s,
        "--patch",
        &ron_patch_s,
        "--dry-run",
        "--json",
    ])
    .expect("dry-run apply should succeed");
    let dry_json = parse_json(&dry_run_out);
    assert!(
        dry_json
            .as_object()
            .expect("json object")
            .get("dry_run")
            .expect("dry_run")
            .as_bool()
            .expect("bool")
    );
    assert_eq!(
        fs::read_to_string(&live_ron).expect("read live_ron after dry-run"),
        sample_base_loc_ron()
    );

    // 4. In-place apply of RON patch via compiled binary
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let apply_ron_cmd = Command::new(bin)
        .args([
            "i18n-delta-apply",
            "--target",
            &live_ron_s,
            "--patch",
            &ron_patch_s,
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub binary");
    assert_eq!(
        apply_ron_cmd.status.code(),
        Some(i32::from(EXIT_OK)),
        "expected exit 0, stdout={}, stderr={}",
        String::from_utf8_lossy(&apply_ron_cmd.stdout),
        String::from_utf8_lossy(&apply_ron_cmd.stderr)
    );
    let apply_ron_stdout = String::from_utf8(apply_ron_cmd.stdout).expect("utf-8 stdout");
    let apply_ron_json = parse_json(apply_ron_stdout.trim());
    assert_eq!(
        apply_ron_json
            .as_object()
            .expect("json object")
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "ok"
    );
    assert_eq!(
        fs::read_to_string(&live_ron).expect("read applied live_ron"),
        sample_target_loc_ron()
    );

    // Committed journal exists and recover on it returns already_committed
    let journal_path = rollback_journal_path_for(&live_ron);
    assert!(
        journal_path.is_file(),
        "committed rollback journal should exist"
    );
    let journal_s = journal_path.to_string_lossy().into_owned();
    let rec_committed = run_hub_args(["i18n-delta-recover", "--journal", &journal_s, "--json"])
        .expect("recover on committed journal should succeed");
    let rec_committed_json = parse_json(&rec_committed);
    assert_eq!(
        rec_committed_json
            .as_object()
            .expect("json object")
            .get("outcome")
            .expect("outcome")
            .as_str()
            .expect("str"),
        "already_committed"
    );

    // 5. Apply JSON patch to separate --out path and compare byte-for-byte
    let out_from_json = dir.path().join("live/en-US.from_json.loc.ron");
    let out_from_json_s = out_from_json.to_string_lossy().into_owned();
    let _ = run_hub_args([
        "i18n-delta-apply",
        "--target",
        &base_s,
        "--patch",
        &json_patch_s,
        "--out",
        &out_from_json_s,
        "--json",
    ])
    .expect("apply JSON patch with --out should succeed");
    assert_eq!(
        fs::read(&out_from_json).expect("read out_from_json"),
        sample_target_loc_ron().as_bytes()
    );
}

#[test]
fn base_drift_interception_returns_distinct_exit_code_and_preserves_target() {
    let dir = TempDir::new("i18n_delta_base_drift");
    let base_path = dir.path().join("base.loc.ron");
    let target_path = dir.path().join("target.loc.ron");
    let patch_path = dir.path().join("delta.loc.patch.ron");
    let drifted_path = dir.path().join("drifted.loc.ron");

    write_file(&base_path, sample_base_loc_ron());
    write_file(&target_path, sample_target_loc_ron());

    let base_s = base_path.to_string_lossy().into_owned();
    let target_s = target_path.to_string_lossy().into_owned();
    let patch_s = patch_path.to_string_lossy().into_owned();
    let drifted_s = drifted_path.to_string_lossy().into_owned();

    run_hub_args(["i18n-delta-diff", &base_s, &target_s, "--out", &patch_s])
        .expect("diff should succeed");

    let drifted_content = sample_base_loc_ron().replace("\"Play\"", "\"Start Game\"");
    write_file(&drifted_path, &drifted_content);

    let err = run_hub_args([
        "i18n-delta-apply",
        "--target",
        &drifted_s,
        "--patch",
        &patch_s,
        "--json",
    ])
    .expect_err("apply against drifted base must fail");
    assert_eq!(err.exit_code(), EXIT_I18N_DELTA_BASE_DRIFT);
    let HubError::I18nDeltaBaseDrift { code, report } = err else {
        panic!("expected I18nDeltaBaseDrift, got {err:?}");
    };
    assert_eq!(code, "LOC_DELTA_BASE_DIGEST_MISMATCH");
    let parsed = parse_json(&report);
    let map = parsed.as_object().expect("json object");
    assert_eq!(
        map.get("exit_code")
            .expect("exit_code")
            .as_u64()
            .expect("u64"),
        u64::from(EXIT_I18N_DELTA_BASE_DRIFT)
    );
    assert_eq!(
        map.get("error_code")
            .expect("error_code")
            .as_str()
            .expect("str"),
        "LOC_DELTA_BASE_DIGEST_MISMATCH"
    );

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "i18n-delta-apply",
            "--target",
            &drifted_s,
            "--patch",
            &patch_s,
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_I18N_DELTA_BASE_DRIFT))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let cli_json = parse_json(stdout.trim());
    assert_eq!(
        cli_json
            .as_object()
            .expect("json object")
            .get("status")
            .expect("status")
            .as_str()
            .expect("str"),
        "base_drift"
    );

    assert_eq!(
        fs::read_to_string(&drifted_path).expect("read drifted file"),
        drifted_content
    );
}

#[test]
fn conflict_interception_returns_distinct_exit_code() {
    let dir = TempDir::new("i18n_delta_conflict");
    let base_en = dir.path().join("en.loc.ron");
    let target_en = dir.path().join("en_v2.loc.ron");
    let patch_en = dir.path().join("en.loc.patch.ron");
    let zh_bundle = dir.path().join("zh.loc.ron");

    write_file(&base_en, sample_base_loc_ron());
    write_file(&target_en, sample_target_loc_ron());
    write_file(
        &zh_bundle,
        &sample_base_loc_ron().replace("\"en-US\"", "\"zh-CN\""),
    );

    let base_s = base_en.to_string_lossy().into_owned();
    let target_s = target_en.to_string_lossy().into_owned();
    let patch_s = patch_en.to_string_lossy().into_owned();
    let zh_s = zh_bundle.to_string_lossy().into_owned();

    run_hub_args(["i18n-delta-diff", &base_s, &target_s, "--out", &patch_s])
        .expect("diff should succeed");

    let err = run_hub_args([
        "i18n-delta-apply",
        "--target",
        &zh_s,
        "--patch",
        &patch_s,
        "--json",
    ])
    .expect_err("locale mismatch must fail with conflict exit code");
    assert_eq!(err.exit_code(), EXIT_I18N_DELTA_CONFLICT);
    assert!(matches!(err, HubError::I18nDeltaConflict { .. }));
}

#[test]
fn fault_injection_rolls_back_atomically_and_recover_is_idempotent() {
    let dir = TempDir::new("i18n_delta_recover");
    let base_path = dir.path().join("base.loc.ron");
    let target_path = dir.path().join("target.loc.ron");
    let patch_path = dir.path().join("delta.loc.patch.ron");
    let live_path = dir.path().join("live.loc.ron");

    write_file(&base_path, sample_base_loc_ron());
    write_file(&target_path, sample_target_loc_ron());
    write_file(&live_path, sample_base_loc_ron());

    let base_s = base_path.to_string_lossy().into_owned();
    let target_s = target_path.to_string_lossy().into_owned();
    let patch_s = patch_path.to_string_lossy().into_owned();
    let live_s = live_path.to_string_lossy().into_owned();

    run_hub_args(["i18n-delta-diff", &base_s, &target_s, "--out", &patch_s])
        .expect("diff should succeed");

    // 1. Fault injection after write must automatically roll back and return EXIT_I18N_DELTA_ROLLED_BACK
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let fault_output = Command::new(bin)
        .args([
            "i18n-delta-apply",
            "--target",
            &live_s,
            "--patch",
            &patch_s,
            "--fault",
            "after-write",
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub binary");
    assert_eq!(
        fault_output.status.code(),
        Some(i32::from(EXIT_I18N_DELTA_ROLLED_BACK)),
        "stdout={}, stderr={}",
        String::from_utf8_lossy(&fault_output.stdout),
        String::from_utf8_lossy(&fault_output.stderr)
    );
    let fault_stdout = String::from_utf8(fault_output.stdout).expect("utf-8 stdout");
    let fault_json = parse_json(fault_stdout.trim());
    assert_eq!(
        fault_json
            .as_object()
            .expect("json object")
            .get("error_code")
            .expect("error_code")
            .as_str()
            .expect("str"),
        "LOC_DELTA_ROLLED_BACK"
    );
    assert_eq!(
        fs::read_to_string(&live_path).expect("read live_path after rollback"),
        sample_base_loc_ron(),
        "automatic rollback must restore original base bundle byte-for-byte"
    );

    // 2. Simulate an interrupted crash (journal stuck in Prepared, target corrupted on disk)
    let journal_path = rollback_journal_path_for(&live_path);
    assert!(journal_path.is_file(), "rollback journal should exist");
    let journal_s = journal_path.to_string_lossy().into_owned();
    let journal_text = fs::read_to_string(&journal_path).expect("read journal");
    let prepared_journal = journal_text.replace("state: RolledBack,", "state: Prepared,");
    assert_ne!(
        journal_text, prepared_journal,
        "journal should have been in RolledBack state"
    );
    write_file(&journal_path, &prepared_journal);
    write_file(&live_path, "CORRUPTED_PARTIAL_WRITE");

    // 3. First recover restores target byte-for-byte
    let rec1 = run_hub_args(["i18n-delta-recover", "--journal", &journal_s, "--json"])
        .expect("first recover should restore target");
    let rec1_json = parse_json(&rec1);
    assert_eq!(
        rec1_json
            .as_object()
            .expect("json object")
            .get("outcome")
            .expect("outcome")
            .as_str()
            .expect("str"),
        "restored"
    );
    assert_eq!(
        fs::read_to_string(&live_path).expect("read recovered live_path"),
        sample_base_loc_ron()
    );

    // 4. Second recover is idempotent and produces identical verified digest & target bytes
    let rec2 = run_hub_args(["i18n-delta-recover", &journal_s, "--json"])
        .expect("second recover should be idempotent");
    let rec2_json = parse_json(&rec2);
    assert_eq!(
        rec2_json
            .as_object()
            .expect("json object")
            .get("outcome")
            .expect("outcome")
            .as_str()
            .expect("str"),
        "restored"
    );
    assert_eq!(
        fs::read_to_string(&live_path).expect("read live_path after second recover"),
        sample_base_loc_ron()
    );

    // 5. Corrupted rollback journal must fail with EXIT_I18N_DELTA_RECOVERY_FAILED
    write_file(
        &journal_path,
        "(\n    schema_version: 1,\n    corrupted: true\n)\n",
    );
    let bad_rec = run_hub_args(["i18n-delta-recover", "--journal", &journal_s, "--json"])
        .expect_err("corrupted journal must fail recovery");
    assert_eq!(bad_rec.exit_code(), EXIT_I18N_DELTA_RECOVERY_FAILED);
    assert!(matches!(bad_rec, HubError::I18nDeltaRecoveryFailed { .. }));
}

#[test]
fn cross_input_ordering_and_crlf_produce_byte_identical_patches_and_outputs() {
    let dir = TempDir::new("i18n_delta_determinism");

    let base_a = dir.path().join("a/base.loc.ron");
    let target_a = dir.path().join("a/target.loc.ron");
    let patch_ron_a = dir.path().join("a/patch.loc.patch.ron");
    let patch_json_a = dir.path().join("a/patch.loc.patch.json");

    let base_b = dir.path().join("b/base.loc.ron");
    let target_b = dir.path().join("b/target.loc.ron");
    let patch_ron_b = dir.path().join("b/patch.loc.patch.ron");
    let patch_json_b = dir.path().join("b/patch.loc.patch.json");

    write_file(&base_a, sample_base_loc_ron());
    write_file(&target_a, sample_target_loc_ron());

    // Semantically identical inputs with reversed entry/tag/plural order and CRLF line endings
    let base_reordered_crlf = concat!(
        "(\r\n",
        "    schema_version: 1,\r\n",
        "    locale: \"en-US\",\r\n",
        "    metadata: (\r\n",
        "        tags: [\"hud\", \"combat\"],\r\n",
        "        revision: 1,\r\n",
        "        fallback_locale: Some(\"en\"),\r\n",
        "        author: Some(\"alice\"),\r\n",
        "        domain: Some(\"game.ui\"),\r\n",
        "    ),\r\n",
        "    entries: {\r\n",
        "        \"menu.play\": (\r\n",
        "            text: \"Play\",\r\n",
        "            plurals: {},\r\n",
        "            variants: {},\r\n",
        "            context: Some(\"main menu\"),\r\n",
        "        ),\r\n",
        "        \"menu.obsolete\": (\r\n",
        "            text: \"Old Entry\",\r\n",
        "            plurals: {},\r\n",
        "            variants: {},\r\n",
        "            context: None,\r\n",
        "        ),\r\n",
        "        \"hud.health\": (\r\n",
        "            text: \"HP: {current}/{max}\",\r\n",
        "            plurals: {\r\n",
        "                \"other\": \"{count} hearts\",\r\n",
        "                \"one\": \"{count} heart\",\r\n",
        "            },\r\n",
        "            variants: {\r\n",
        "                \"gamepad\": \"HP {current}/{max}\",\r\n",
        "            },\r\n",
        "            context: Some(\"combat hud\"),\r\n",
        "        ),\r\n",
        "    },\r\n",
        ")\r\n",
    );
    let target_reordered_crlf = concat!(
        "(\r\n",
        "    schema_version: 1,\r\n",
        "    locale: \"en-US\",\r\n",
        "    metadata: (\r\n",
        "        domain: Some(\"game.ui\"),\r\n",
        "        author: Some(\"bob\"),\r\n",
        "        fallback_locale: Some(\"en\"),\r\n",
        "        revision: 2,\r\n",
        "        tags: [\"v2\", \"hud\", \"combat\"],\r\n",
        "    ),\r\n",
        "    entries: {\r\n",
        "        \"menu.settings\": (\r\n",
        "            text: \"Settings\",\r\n",
        "            plurals: {},\r\n",
        "            variants: {},\r\n",
        "            context: Some(\"main menu\"),\r\n",
        "        ),\r\n",
        "        \"hud.health\": (\r\n",
        "            text: \"Health: {current}/{max}\",\r\n",
        "            plurals: {\r\n",
        "                \"other\": \"{count} HP\",\r\n",
        "                \"one\": \"{count} HP\",\r\n",
        "            },\r\n",
        "            variants: {\r\n",
        "                \"short\": \"{current}/{max}\",\r\n",
        "                \"gamepad\": \"HP {current}/{max}\",\r\n",
        "            },\r\n",
        "            context: Some(\"combat hud v2\"),\r\n",
        "        ),\r\n",
        "        \"menu.play\": (\r\n",
        "            text: \"Play\",\r\n",
        "            plurals: {},\r\n",
        "            variants: {},\r\n",
        "            context: Some(\"main menu\"),\r\n",
        "        ),\r\n",
        "    },\r\n",
        ")\r\n",
    );
    write_file(&base_b, base_reordered_crlf);
    write_file(&target_b, target_reordered_crlf);

    let report_ron_a = run_hub_args([
        "i18n-delta-diff",
        "--base",
        &base_a.to_string_lossy(),
        "--target",
        &target_a.to_string_lossy(),
        "--out",
        &patch_ron_a.to_string_lossy(),
        "--json",
    ])
    .expect("diff A RON");
    let report_ron_b = run_hub_args([
        "i18n-delta-diff",
        "--base",
        &base_b.to_string_lossy(),
        "--target",
        &target_b.to_string_lossy(),
        "--out",
        &patch_ron_b.to_string_lossy(),
        "--json",
    ])
    .expect("diff B RON");

    assert_eq!(
        fs::read(&patch_ron_a).expect("read patch_ron_a"),
        fs::read(&patch_ron_b).expect("read patch_ron_b"),
        "RON delta patch bytes must be identical across input key ordering and CRLF/LF"
    );

    let digest_a = parse_json(&report_ron_a)
        .as_object()
        .expect("json object")
        .get("patch_digest_hex")
        .expect("patch_digest_hex A")
        .as_str()
        .expect("str")
        .to_owned();
    let digest_b = parse_json(&report_ron_b)
        .as_object()
        .expect("json object")
        .get("patch_digest_hex")
        .expect("patch_digest_hex B")
        .as_str()
        .expect("str")
        .to_owned();
    assert_eq!(digest_a, digest_b);

    let _ = run_hub_args([
        "i18n-delta-diff",
        "--base",
        &base_a.to_string_lossy(),
        "--target",
        &target_a.to_string_lossy(),
        "--patch-format",
        "json",
        "--out",
        &patch_json_a.to_string_lossy(),
    ])
    .expect("diff A JSON");
    let _ = run_hub_args([
        "i18n-delta-diff",
        "--base",
        &base_b.to_string_lossy(),
        "--target",
        &target_b.to_string_lossy(),
        "--patch-format",
        "json",
        "--out",
        &patch_json_b.to_string_lossy(),
    ])
    .expect("diff B JSON");
    assert_eq!(
        fs::read(&patch_json_a).expect("read patch_json_a"),
        fs::read(&patch_json_b).expect("read patch_json_b"),
        "JSON delta patch bytes must be identical across input key ordering and CRLF/LF"
    );

    // Apply both patches to their respective bases and verify byte-identical canonical outputs
    let applied_a = dir.path().join("a/applied.loc.ron");
    let applied_b = dir.path().join("b/applied.loc.ron");
    let _ = run_hub_args([
        "i18n-delta-apply",
        "--target",
        &base_a.to_string_lossy(),
        "--patch",
        &patch_ron_a.to_string_lossy(),
        "--out",
        &applied_a.to_string_lossy(),
    ])
    .expect("apply A");
    let _ = run_hub_args([
        "i18n-delta-apply",
        "--target",
        &base_b.to_string_lossy(),
        "--patch",
        &patch_json_b.to_string_lossy(),
        "--out",
        &applied_b.to_string_lossy(),
    ])
    .expect("apply B");
    assert_eq!(
        fs::read(&applied_a).expect("read applied_a"),
        fs::read(&applied_b).expect("read applied_b"),
        "applied bundle bytes must be identical across RON/JSON patches and reordered inputs"
    );
}
