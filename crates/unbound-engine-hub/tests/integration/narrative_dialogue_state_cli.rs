use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use unbound_engine_hub::{
    EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED, EXIT_NARRATIVE_DIALOGUE_STATE_FAILED,
    EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND, NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME,
    NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME, NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME,
    NARRATIVE_DIALOGUE_STATE_STORE_DIR_NAME, NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX,
    NarrativeDialogueStateAuditOptions, NarrativeDialogueStateDiffOptions,
    NarrativeDialogueStateInspectOptions, NarrativeDialogueStateIntegrityStatus,
    NarrativeDialogueStateOutputFormat, NarrativeDialogueStatePruneOptions,
    NarrativeDialogueStateSnapshot, NarrativeDialogueStateVerifyOptions, NarrativeDialogueVarValue,
    ParsedJson, audit_narrative_dialogue_state_cli, diff_narrative_dialogue_state_cli,
    inspect_narrative_dialogue_state_cli, narrative_dialogue_state_history_file_name,
    parse_narrative_dialogue_state_snapshot_str, prune_narrative_dialogue_state_cli, run_hub_args,
    save_narrative_dialogue_state_snapshot, verify_narrative_dialogue_state_cli,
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

fn build_snapshot(
    seq: u64,
    tick: u64,
    chapter: &str,
    node: &str,
    affinity: i64,
    locale: &str,
) -> NarrativeDialogueStateSnapshot {
    let mut visited = BTreeSet::new();
    visited.insert(String::from("node_start"));
    visited.insert(node.to_owned());

    let mut vars = BTreeMap::new();
    vars.insert(
        String::from("affinity"),
        NarrativeDialogueVarValue::FixedPermille(affinity),
    );
    vars.insert(
        String::from("dialogue_step"),
        NarrativeDialogueVarValue::Int(seq as i64),
    );
    vars.insert(
        String::from("unlocked_codex"),
        NarrativeDialogueVarValue::Bool(seq >= 2),
    );
    vars.insert(
        String::from("active_tag"),
        NarrativeDialogueVarValue::Tag(String::from("main_arc")),
    );
    vars.insert(
        String::from("last_speaker"),
        NarrativeDialogueVarValue::Str(String::from("archivist")),
    );

    let mut tags = BTreeSet::new();
    tags.insert(String::from("checkpoint"));

    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("source"), String::from("integration-test"));

    NarrativeDialogueStateSnapshot::new(
        seq,
        tick,
        "graph_chronicle",
        chapter,
        node,
        visited,
        vars,
        locale,
        vec![String::from("en-US")],
        tags,
        metadata,
    )
    .expect("construct valid snapshot")
}

fn seed_three_snapshots(root: &Path) {
    let s1 = build_snapshot(1, 100, "ch_01", "node_start", 100, "zh-CN");
    let s2 = build_snapshot(2, 220, "ch_01", "node_gate", 450, "zh-CN");
    let s3 = build_snapshot(3, 360, "ch_02", "node_citadel", 800, "ja-JP");
    save_narrative_dialogue_state_snapshot(root, &s1, 16).expect("save s1");
    save_narrative_dialogue_state_snapshot(root, &s2, 16).expect("save s2");
    save_narrative_dialogue_state_snapshot(root, &s3, 16).expect("save s3");
}

#[test]
fn inspect_verify_diff_audit_happy_path_and_determinism() {
    let temp = TempDir::new("nds_happy_path");
    seed_three_snapshots(temp.path());

    let (inspect_a, json_a) =
        inspect_narrative_dialogue_state_cli(&NarrativeDialogueStateInspectOptions {
            store_dir: temp.path().to_path_buf(),
            format: NarrativeDialogueStateOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect json a");
    let (inspect_b, json_b) =
        inspect_narrative_dialogue_state_cli(&NarrativeDialogueStateInspectOptions {
            store_dir: temp.path().to_path_buf(),
            format: NarrativeDialogueStateOutputFormat::Json,
            out_path: None,
        })
        .expect("inspect json b");

    assert_eq!(inspect_a, inspect_b);
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains('\r'));
    assert_eq!(
        inspect_a.integrity_status,
        NarrativeDialogueStateIntegrityStatus::Healthy
    );
    assert_eq!(inspect_a.history_items.len(), 3);
    assert!(inspect_a.active_valid);
    assert!(inspect_a.backup_valid);

    let parsed_inspect = parse_json(&json_a);
    assert_eq!(json_str(&parsed_inspect, "status"), "ok");
    assert_eq!(json_u64(&parsed_inspect, "exit_code"), 0);
    assert_eq!(json_str(&parsed_inspect, "integrity_status"), "healthy");

    let (verify, verify_ron) =
        verify_narrative_dialogue_state_cli(&NarrativeDialogueStateVerifyOptions {
            store_dir: temp.path().to_path_buf(),
            strict: true,
            target_seq: None,
            format: NarrativeDialogueStateOutputFormat::Ron,
            out_path: None,
        })
        .expect("strict verify");
    assert!(verify.verified);
    assert_eq!(verify.failed_file_count, 0);
    assert!(verify_ron.contains("verified: true"));
    assert!(!verify_ron.contains('\r'));

    let (diff_report, diff_json) =
        diff_narrative_dialogue_state_cli(&NarrativeDialogueStateDiffOptions {
            store_dir: temp.path().to_path_buf(),
            from_seq: 1,
            to_seq: 3,
            fail_on_change: false,
            format: NarrativeDialogueStateOutputFormat::Json,
            out_path: None,
        })
        .expect("diff 1->3");
    assert!(diff_report.changed);
    assert!(diff_report.diff.chapter_changed);
    assert!(diff_report.diff.node_migrated);
    assert!(diff_report.diff.locale_changed);
    assert_eq!(diff_report.diff.modified_variable_count, 3);
    let parsed_diff = parse_json(&diff_json);
    assert!(json_bool(&parsed_diff, "changed"));

    let out_file = temp.path().join("exports/audit_report.json");
    let (audit_report, audit_json) =
        audit_narrative_dialogue_state_cli(&NarrativeDialogueStateAuditOptions {
            store_dir: temp.path().to_path_buf(),
            format: NarrativeDialogueStateOutputFormat::Json,
            out_path: Some(out_file.clone()),
        })
        .expect("audit with atomic out");
    assert_eq!(audit_report.transitions.len(), 2);
    assert_eq!(audit_report.corrupted_history_count, 0);
    let on_disk = fs::read_to_string(&out_file).expect("read exported audit file");
    assert!(!on_disk.contains('\r'));
    assert_eq!(
        on_disk.trim_end_matches('\n'),
        audit_json.trim_end_matches('\n')
    );
}

#[test]
fn corrupted_active_and_tampered_history_are_intercepted_with_exit_90() {
    let temp = TempDir::new("nds_corrupted");
    seed_three_snapshots(temp.path());

    let store_dir = temp.path().join(NARRATIVE_DIALOGUE_STATE_STORE_DIR_NAME);
    let hist2 = store_dir
        .join(NARRATIVE_DIALOGUE_STATE_HISTORY_DIR_NAME)
        .join(narrative_dialogue_state_history_file_name(2));
    let raw = fs::read_to_string(&hist2).expect("read hist 2");
    let tampered = raw.replace("FixedPermille(450)", "FixedPermille(9999)");
    fs::write(&hist2, tampered).expect("write tampered hist 2");

    let err = verify_narrative_dialogue_state_cli(&NarrativeDialogueStateVerifyOptions {
        store_dir: temp.path().to_path_buf(),
        strict: false,
        target_seq: None,
        format: NarrativeDialogueStateOutputFormat::Json,
        out_path: None,
    })
    .expect_err("tampered history must fail verify");
    assert_eq!(err.exit_code(), EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED);

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "narrative-dialogue-state",
            "inspect",
            temp.path().to_str().expect("utf8 path"),
            "--json",
        ])
        .output()
        .expect("run binary inspect");
    assert_eq!(
        output.status.code(),
        Some(i32::from(EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed = parse_json(stdout.trim());
    assert_eq!(json_str(&parsed, "integrity_status"), "corrupted");
    assert_eq!(
        json_u64(&parsed, "exit_code"),
        u64::from(EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED)
    );
}

#[test]
fn missing_sequence_returns_exit_91_and_diff_fail_on_change_returns_exit_90() {
    let temp = TempDir::new("nds_missing_and_regression");
    seed_three_snapshots(temp.path());

    let missing_err = verify_narrative_dialogue_state_cli(&NarrativeDialogueStateVerifyOptions {
        store_dir: temp.path().to_path_buf(),
        strict: false,
        target_seq: Some(99),
        format: NarrativeDialogueStateOutputFormat::Json,
        out_path: None,
    })
    .expect_err("missing seq must fail");
    assert_eq!(
        missing_err.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND
    );

    let diff_missing = diff_narrative_dialogue_state_cli(&NarrativeDialogueStateDiffOptions {
        store_dir: temp.path().to_path_buf(),
        from_seq: 1,
        to_seq: 42,
        fail_on_change: false,
        format: NarrativeDialogueStateOutputFormat::Json,
        out_path: None,
    })
    .expect_err("diff missing seq must fail");
    assert_eq!(
        diff_missing.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_STATE_NOT_FOUND
    );

    let diff_reg = diff_narrative_dialogue_state_cli(&NarrativeDialogueStateDiffOptions {
        store_dir: temp.path().to_path_buf(),
        from_seq: 1,
        to_seq: 2,
        fail_on_change: true,
        format: NarrativeDialogueStateOutputFormat::Json,
        out_path: None,
    })
    .expect_err("fail-on-change must block when state differs");
    assert_eq!(
        diff_reg.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED
    );

    let (same_diff, _) = diff_narrative_dialogue_state_cli(&NarrativeDialogueStateDiffOptions {
        store_dir: temp.path().to_path_buf(),
        from_seq: 2,
        to_seq: 2,
        fail_on_change: true,
        format: NarrativeDialogueStateOutputFormat::Text,
        out_path: None,
    })
    .expect("identical seq diff with fail-on-change must pass");
    assert!(!same_diff.changed);
}

#[test]
fn prune_dry_run_and_apply_respect_retention_and_clean_tmp() {
    let temp = TempDir::new("nds_prune");
    seed_three_snapshots(temp.path());

    let store_dir = temp.path().join(NARRATIVE_DIALOGUE_STATE_STORE_DIR_NAME);
    let q_dir = store_dir.join(NARRATIVE_DIALOGUE_STATE_QUARANTINE_DIR_NAME);
    fs::write(q_dir.join("q1.quarantine"), "corrupt-1").expect("write q1");
    fs::write(q_dir.join("q2.quarantine"), "corrupt-2").expect("write q2");
    fs::write(q_dir.join("q3.quarantine"), "corrupt-3").expect("write q3");
    fs::write(
        store_dir.join(format!("crash{NARRATIVE_DIALOGUE_STATE_TEMP_SUFFIX}")),
        "partial",
    )
    .expect("write tmp");

    let strict_err = verify_narrative_dialogue_state_cli(&NarrativeDialogueStateVerifyOptions {
        store_dir: temp.path().to_path_buf(),
        strict: true,
        target_seq: None,
        format: NarrativeDialogueStateOutputFormat::Json,
        out_path: None,
    })
    .expect_err("strict verify must flag tmp and quarantine files");
    assert_eq!(
        strict_err.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_STATE_CORRUPTED
    );

    let (dry_report, _) = prune_narrative_dialogue_state_cli(&NarrativeDialogueStatePruneOptions {
        store_dir: temp.path().to_path_buf(),
        max_history: 2,
        max_quarantine: 1,
        clean_tmp: true,
        dry_run: true,
        format: NarrativeDialogueStateOutputFormat::Json,
        out_path: None,
    })
    .expect("dry run prune");
    assert!(dry_report.dry_run);
    assert_eq!(dry_report.pruned_history_files.len(), 1);
    assert_eq!(dry_report.pruned_quarantine_files.len(), 2);
    assert_eq!(dry_report.cleaned_tmp_files.len(), 1);

    let (apply_report, apply_json) =
        prune_narrative_dialogue_state_cli(&NarrativeDialogueStatePruneOptions {
            store_dir: temp.path().to_path_buf(),
            max_history: 2,
            max_quarantine: 1,
            clean_tmp: true,
            dry_run: false,
            format: NarrativeDialogueStateOutputFormat::Json,
            out_path: None,
        })
        .expect("apply prune");
    assert!(!apply_report.dry_run);
    assert_eq!(apply_report.retained_history_count, 2);
    assert_eq!(apply_report.retained_quarantine_count, 1);
    assert_eq!(apply_report.protected_active_seq, Some(3));
    let parsed = parse_json(&apply_json);
    assert_eq!(json_u64(&parsed, "retained_history_count"), 2);

    let active_text = fs::read_to_string(store_dir.join(NARRATIVE_DIALOGUE_STATE_ACTIVE_FILE_NAME))
        .expect("read active");
    let active_snap = parse_narrative_dialogue_state_snapshot_str(&active_text).expect("parse");
    assert_eq!(active_snap.snapshot_seq, 3);
}

#[test]
fn cli_dispatch_and_invalid_args_return_exit_92() {
    let err = run_hub_args(["narrative-dialogue-state", "unknown-op", "--json"])
        .expect_err("unknown subcommand must fail");
    assert_eq!(err.exit_code(), EXIT_NARRATIVE_DIALOGUE_STATE_FAILED);

    let help = run_hub_args(["narrative-dialogue-state", "--help"]).expect("help text");
    assert!(help.contains("narrative-dialogue-state inspect"));
    assert!(help.contains("narrative-dialogue-state verify"));
    assert!(help.contains("narrative-dialogue-state diff"));
    assert!(help.contains("narrative-dialogue-state audit"));
    assert!(help.contains("narrative-dialogue-state prune"));
}
