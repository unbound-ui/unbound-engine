use std::fs;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    E_I18N_EMPTY_TRANSLATION, E_I18N_MISSING_KEY, E_I18N_PLACEHOLDER_MISMATCH,
    EXIT_I18N_AUDIT_FAILED, HubError, W_I18N_EXCESSIVE_EXPANSION, W_I18N_ORPHAN_KEY,
    parse_rfc4180_csv, run_hub_args,
};

use crate::TempDir;

#[test]
fn i18n_audit_passes_clean_catalog_including_rfc4180_multiline_and_escaped_quotes() {
    let temp = TempDir::new("i18n_audit_ok");
    let base_csv = temp.path().join("en.csv");
    let target_csv = temp.path().join("zh_cn.csv");

    fs::write(
        &base_csv,
        "\u{feff}key,value\r\n\
         dialogue.greeting,\"Hello, \"\"Hero\"\"!\nWelcome to {region}.\"\r\n\
         hud.score,Score: {0} / {max}\r\n\
         ui.confirm,Confirm\r\n",
    )
    .expect("write base csv");

    fs::write(
        &target_csv,
        "key,value\n\
         ui.confirm,确认\n\
         hud.score,得分：{0} / {max}\n\
         dialogue.greeting,\"你好，\"\"勇者\"\"！\n欢迎来到 {region}。\"\n",
    )
    .expect("write target csv");

    let base_str = base_csv.to_string_lossy().into_owned();
    let target_str = target_csv.to_string_lossy().into_owned();

    let json_a = run_hub_args([
        "i18n-audit",
        "--base",
        &base_str,
        "--target",
        &target_str,
        "--strict",
        "--json",
    ])
    .expect("clean audit must pass in strict mode");
    let json_b = run_hub_args(["i18n-audit", &base_str, &target_str, "--strict", "--json"])
        .expect("positional audit must pass identically");
    assert_eq!(
        json_a, json_b,
        "i18n-audit --json must be byte-for-byte deterministic"
    );

    let parsed = ParsedJson::parse(&json_a).expect("parse audit json");
    let obj = parsed.as_object().expect("audit root object");
    assert_eq!(obj["command"].as_str().ok(), Some("i18n-audit"));
    assert_eq!(obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(obj["exit_code"].as_u64().ok(), Some(0));
    assert_eq!(obj["base_key_count"].as_u64().ok(), Some(3));
    assert_eq!(obj["target_key_count"].as_u64().ok(), Some(3));
    assert_eq!(obj["translated_key_count"].as_u64().ok(), Some(3));
    assert_eq!(obj["coverage_permille"].as_u64().ok(), Some(1000));
    assert_eq!(obj["error_count"].as_u64().ok(), Some(0));
    assert_eq!(obj["warning_count"].as_u64().ok(), Some(0));
    assert!(
        obj["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .is_empty()
    );

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args(["i18n-audit", &base_str, &target_str, "--strict", "--json"])
        .output()
        .expect("spawn unbound-engine-hub");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn i18n_audit_detects_missing_orphan_empty_placeholder_and_expansion_and_gates_strict() {
    let temp = TempDir::new("i18n_audit_fail");
    let base_csv = temp.path().join("en.csv");
    let target_csv = temp.path().join("de.csv");

    fs::write(
        &base_csv,
        "key,value\n\
         a.missing,Missing key text\n\
         b.empty,Non-empty base text\n\
         c.placeholder,Hello {player} with {0} coins\n\
         d.expand,Play now\n",
    )
    .expect("write base csv");

    fs::write(
        &target_csv,
        "key,value\n\
         b.empty,   \n\
         c.placeholder,Hallo {wrong_name} mit {0} Muenzen\n\
         d.expand,Jetzt sofort losspielen und das Abenteuer beginnen\n\
         z.orphan,Unused legacy entry\n",
    )
    .expect("write target csv");

    let base_str = base_csv.to_string_lossy().into_owned();
    let target_str = target_csv.to_string_lossy().into_owned();

    // Without --strict, audit returns Ok with complete diagnostics.
    let non_strict = run_hub_args([
        "i18n-audit",
        "--base",
        &base_str,
        "--target",
        &target_str,
        "--max-expansion-permille",
        "1800",
        "--json",
    ])
    .expect("non-strict audit should return report without failing exit code");
    let ns_parsed = ParsedJson::parse(&non_strict).expect("parse non-strict json");
    let ns_obj = ns_parsed.as_object().expect("ns object");
    assert_eq!(ns_obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(ns_obj["error_count"].as_u64().ok(), Some(3));
    assert_eq!(ns_obj["warning_count"].as_u64().ok(), Some(2));
    assert_eq!(ns_obj["coverage_permille"].as_u64().ok(), Some(500));

    // With --strict, audit must fail with EXIT_I18N_AUDIT_FAILED and emit structured JSON.
    let err = run_hub_args([
        "i18n-audit",
        "--base",
        &base_str,
        "--target",
        &target_str,
        "--max-expansion-permille=1800",
        "--strict",
        "--json",
    ])
    .expect_err("strict audit must fail when errors exist");
    assert_eq!(err.exit_code(), EXIT_I18N_AUDIT_FAILED);
    let HubError::I18nAuditFailed { report, .. } = err else {
        panic!("expected I18nAuditFailed, got {err:?}");
    };
    let parsed = ParsedJson::parse(&report).expect("parse strict failure json");
    let obj = parsed.as_object().expect("strict object");
    assert_eq!(obj["status"].as_str().ok(), Some("failed"));
    assert_eq!(
        obj["exit_code"].as_u64().ok(),
        Some(u64::from(EXIT_I18N_AUDIT_FAILED))
    );

    let codes: Vec<&str> = obj["diagnostics"]
        .as_array()
        .expect("diagnostics array")
        .iter()
        .map(|item| {
            item.as_object()
                .expect("diag obj")
                .get("code")
                .expect("code")
                .as_str()
                .expect("code str")
        })
        .collect();
    assert!(codes.contains(&E_I18N_MISSING_KEY), "codes: {codes:?}");
    assert!(
        codes.contains(&E_I18N_EMPTY_TRANSLATION),
        "codes: {codes:?}"
    );
    assert!(
        codes.contains(&E_I18N_PLACEHOLDER_MISMATCH),
        "codes: {codes:?}"
    );
    assert!(codes.contains(&W_I18N_ORPHAN_KEY), "codes: {codes:?}");
    assert!(
        codes.contains(&W_I18N_EXCESSIVE_EXPANSION),
        "codes: {codes:?}"
    );

    // Binary process exit code check.
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "i18n-audit",
            &base_str,
            &target_str,
            "--max-expansion-permille",
            "1800",
            "--strict",
            "--json",
        ])
        .output()
        .expect("spawn unbound-engine-hub");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_I18N_AUDIT_FAILED))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let cli_json = ParsedJson::parse(stdout.trim()).expect("cli failure json");
    assert_eq!(
        cli_json.as_object().expect("obj")["status"].as_str().ok(),
        Some("failed")
    );
}

#[test]
fn i18n_diff_reports_added_removed_modified_and_fail_on_changes_gate() {
    let temp = TempDir::new("i18n_diff");
    let old_csv = temp.path().join("v1.csv");
    let new_csv = temp.path().join("v2.csv");

    fs::write(
        &old_csv,
        "key,value\n\
         common.ok,OK\n\
         menu.old,Legacy Menu\n\
         menu.play,Play\n",
    )
    .expect("write v1");
    fs::write(
        &new_csv,
        "key,value\n\
         common.ok,OK\n\
         menu.new,New Campaign\n\
         menu.play,Start Game\n",
    )
    .expect("write v2");

    let old_str = old_csv.to_string_lossy().into_owned();
    let new_str = new_csv.to_string_lossy().into_owned();

    let diff_json = run_hub_args(["i18n-diff", &old_str, &new_str, "--json"])
        .expect("i18n-diff should succeed");
    let parsed = ParsedJson::parse(&diff_json).expect("parse diff json");
    let obj = parsed.as_object().expect("diff root");

    assert_eq!(obj["command"].as_str().ok(), Some("i18n-diff"));
    assert_eq!(obj["status"].as_str().ok(), Some("ok"));
    assert_eq!(obj["has_changes"].as_bool().ok(), Some(true));
    assert_eq!(obj["added_count"].as_u64().ok(), Some(1));
    assert_eq!(obj["removed_count"].as_u64().ok(), Some(1));
    assert_eq!(obj["modified_count"].as_u64().ok(), Some(1));
    assert_eq!(obj["unchanged_count"].as_u64().ok(), Some(1));
    assert_eq!(obj["diff_blake3"].as_str().expect("diff_blake3").len(), 64);

    let err = run_hub_args([
        "i18n-diff",
        "--old",
        &old_str,
        "--new",
        &new_str,
        "--fail-on-changes",
        "--json",
    ])
    .expect_err("i18n-diff --fail-on-changes must fail when differences exist");
    assert_eq!(err.exit_code(), EXIT_I18N_AUDIT_FAILED);
}

#[test]
fn i18n_pseudo_roundtrip_preserves_placeholders_multiline_and_passes_strict_audit() {
    let temp = TempDir::new("i18n_pseudo");
    let base_csv = temp.path().join("en.csv");
    let pseudo_csv = temp.path().join("out/pseudo.csv");

    fs::write(
        &base_csv,
        "key,value\n\
         dialogue.quote,\"Press {key} for \"\"Help\"\"\nLine 2: {0}\"\n\
         hud.hp,HP {hp}/{max_hp}\n\
         menu.start,Start Adventure\n",
    )
    .expect("write base csv");

    let base_str = base_csv.to_string_lossy().into_owned();
    let pseudo_str = pseudo_csv.to_string_lossy().into_owned();

    let pseudo_json_a = run_hub_args([
        "i18n-pseudo",
        &base_str,
        "--out",
        &pseudo_str,
        "--expansion-percent",
        "40",
        "--json",
    ])
    .expect("first i18n-pseudo should succeed");
    let bytes_a = fs::read(&pseudo_csv).expect("read pseudo_a");

    let pseudo_json_b = run_hub_args([
        "i18n-pseudo",
        "--base",
        &base_str,
        &format!("--out={pseudo_str}"),
        "--expansion-percent=40",
        "--json",
    ])
    .expect("second i18n-pseudo should succeed");
    let bytes_b = fs::read(&pseudo_csv).expect("read pseudo_b");

    assert_eq!(pseudo_json_a, pseudo_json_b);
    assert_eq!(bytes_a, bytes_b);

    let parsed = ParsedJson::parse(&pseudo_json_a).expect("parse pseudo json");
    let obj = parsed.as_object().expect("pseudo obj");
    assert_eq!(obj["command"].as_str().ok(), Some("i18n-pseudo"));
    assert_eq!(obj["entry_count"].as_u64().ok(), Some(3));

    // Verify RFC 4180 CSV roundtrip of generated pseudo file.
    let csv_text = String::from_utf8(bytes_a).expect("utf-8 pseudo csv");
    let rows = parse_rfc4180_csv(&csv_text).expect("parse generated pseudo csv");
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0], vec!["key", "value"]);
    assert_eq!(rows[1][0], "dialogue.quote");
    assert!(rows[1][1].starts_with('['));
    assert!(rows[1][1].ends_with(']'));
    assert!(rows[1][1].contains("{key}"));
    assert!(rows[1][1].contains("{0}"));
    assert!(rows[1][1].contains("\""));
    assert!(rows[1][1].contains('\n'));

    // Auditing the generated pseudo CSV against base in strict mode must pass with 0 errors.
    let audit_json = run_hub_args(["i18n-audit", &base_str, &pseudo_str, "--strict", "--json"])
        .expect("pseudo CSV must pass strict audit against base");
    let audit_parsed = ParsedJson::parse(&audit_json).expect("parse audit json");
    let audit_obj = audit_parsed.as_object().expect("audit obj");
    assert_eq!(audit_obj["error_count"].as_u64().ok(), Some(0));
    assert_eq!(audit_obj["coverage_permille"].as_u64().ok(), Some(1000));
}

#[test]
fn i18n_commands_are_byte_identical_across_row_and_file_split_orders() {
    let temp = TempDir::new("i18n_order_det");
    let dir_a = temp.path().join("snap_a");
    let dir_b = temp.path().join("snap_b");
    let target_a = temp.path().join("target_a");
    let target_b = temp.path().join("target_b");
    fs::create_dir_all(&dir_a).expect("mkdir dir_a");
    fs::create_dir_all(&dir_b).expect("mkdir dir_b");
    fs::create_dir_all(&target_a).expect("mkdir target_a");
    fs::create_dir_all(&target_b).expect("mkdir target_b");

    // Snapshot A: single file, ascending key order.
    fs::write(
        dir_a.join("all.csv"),
        "key,value\n\
         alpha,Alpha {id}\n\
         beta,Beta text\n\
         gamma,Gamma {0}\n",
    )
    .expect("write dir_a/all.csv");

    // Snapshot B: split across two files in reverse order.
    fs::write(
        dir_b.join("part_z.csv"),
        "key,value\n\
         gamma,Gamma {0}\n",
    )
    .expect("write dir_b/part_z.csv");
    fs::write(
        dir_b.join("part_a.csv"),
        "key,value\n\
         beta,Beta text\n\
         alpha,Alpha {id}\n",
    )
    .expect("write dir_b/part_a.csv");

    // Target A vs Target B: identical entries in different row/file order.
    fs::write(
        target_a.join("t1.csv"),
        "key,value\n\
         alpha,阿尔法 {id}\n\
         beta,贝塔文本\n\
         gamma,伽马 {0}\n",
    )
    .expect("write target_a");
    fs::write(
        target_b.join("sub_2.csv"),
        "key,value\n\
         gamma,伽马 {0}\n\
         alpha,阿尔法 {id}\n",
    )
    .expect("write target_b/sub_2");
    fs::write(
        target_b.join("sub_1.csv"),
        "key,value\n\
         beta,贝塔文本\n",
    )
    .expect("write target_b/sub_1");

    let dir_a_str = dir_a.to_string_lossy().into_owned();
    let dir_b_str = dir_b.to_string_lossy().into_owned();
    let target_a_str = target_a.to_string_lossy().into_owned();
    let target_b_str = target_b.to_string_lossy().into_owned();

    // Diff between reordered equivalent snapshots must report zero changes and identical hashes.
    let diff_json = run_hub_args(["i18n-diff", &dir_a_str, &dir_b_str, "--json"])
        .expect("diff equivalent dirs");
    let diff_parsed = ParsedJson::parse(&diff_json).expect("parse diff");
    let diff_obj = diff_parsed.as_object().expect("diff obj");
    assert_eq!(diff_obj["has_changes"].as_bool().ok(), Some(false));
    assert_eq!(diff_obj["unchanged_count"].as_u64().ok(), Some(3));
    assert_eq!(
        diff_obj["old_snapshot_blake3"],
        diff_obj["new_snapshot_blake3"]
    );

    // Audit reports from reordered directories must share identical hashes and metrics.
    let audit_a = run_hub_args([
        "i18n-audit",
        &dir_a_str,
        &target_a_str,
        "--strict",
        "--json",
    ])
    .expect("audit A");
    let audit_b = run_hub_args([
        "i18n-audit",
        &dir_b_str,
        &target_b_str,
        "--strict",
        "--json",
    ])
    .expect("audit B");
    let obj_a = ParsedJson::parse(&audit_a).expect("parse A");
    let obj_b = ParsedJson::parse(&audit_b).expect("parse B");
    let map_a = obj_a.as_object().expect("map A");
    let map_b = obj_b.as_object().expect("map B");
    assert_eq!(map_a["base_snapshot_blake3"], map_b["base_snapshot_blake3"]);
    assert_eq!(
        map_a["target_snapshot_blake3"],
        map_b["target_snapshot_blake3"]
    );
    assert_eq!(map_a["report_blake3"], map_b["report_blake3"]);

    // Pseudo CSV output from reordered snapshots must be byte-for-byte identical.
    let out_a = temp.path().join("pseudo_a.csv");
    let out_b = temp.path().join("pseudo_b.csv");
    let out_a_str = out_a.to_string_lossy().into_owned();
    let out_b_str = out_b.to_string_lossy().into_owned();

    let pseudo_a =
        run_hub_args(["i18n-pseudo", &dir_a_str, "--out", &out_a_str, "--json"]).expect("pseudo A");
    let pseudo_b =
        run_hub_args(["i18n-pseudo", &dir_b_str, "--out", &out_b_str, "--json"]).expect("pseudo B");
    let p_a = ParsedJson::parse(&pseudo_a).expect("parse pseudo A");
    let p_b = ParsedJson::parse(&pseudo_b).expect("parse pseudo B");
    assert_eq!(
        p_a.as_object().expect("p_a")["output_blake3"],
        p_b.as_object().expect("p_b")["output_blake3"]
    );
    assert_eq!(
        fs::read(&out_a).expect("read out_a"),
        fs::read(&out_b).expect("read out_b"),
        "pseudo-localized CSV must be byte-identical regardless of input row/file ordering"
    );
}
