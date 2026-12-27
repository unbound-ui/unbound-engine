use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use unbound_engine_hub::json::ParsedJson;
use unbound_engine_hub::{
    EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
    NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME, NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX,
    NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME,
    NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME, NarrativeDialogueDeltaAuditFinding,
    NarrativeDialogueDeltaAuditSeverity, NarrativeDialogueDeltaChoice,
    NarrativeDialogueDeltaGraphChange, NarrativeDialogueDeltaGraphRecord,
    NarrativeDialogueDeltaNode, NarrativeDialogueDeltaNodeKind, NarrativeDialogueDeltaOpKind,
    NarrativeDialogueDeltaPatchBuildParams, NarrativeDialogueDeltaPatchSnapshot,
    NarrativeDialogueDeltaPreflightAudit, NarrativeDialogueDeltaPreflightVerdict,
    NarrativeDialogueDeltaProtectionPolicy, NarrativeDialogueDeltaStringChange,
    NarrativeDialogueProtectedGraphDeltaOp, narrative_dialogue_delta_patch_history_file_name,
    parse_narrative_dialogue_snapshot_from_json, parse_narrative_dialogue_snapshot_from_ron,
    run_hub_args, save_narrative_dialogue_delta_patch_snapshot,
    serialize_narrative_dialogue_snapshot_to_canonical_json,
    serialize_narrative_dialogue_snapshot_to_canonical_ron,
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

fn make_graph(
    graph_id: &str,
    protection: NarrativeDialogueDeltaProtectionPolicy,
) -> NarrativeDialogueDeltaGraphRecord {
    let mut nodes = BTreeMap::new();
    nodes.insert(
        String::from("n_start"),
        NarrativeDialogueDeltaNode {
            node_id: String::from("n_start"),
            kind: NarrativeDialogueDeltaNodeKind::Line,
            speaker_id: Some(String::from("npc.elder")),
            text_loc_key: format!("dlg.{graph_id}.start"),
            next_node_id: Some(String::from("n_choice")),
            choices: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::from([String::from("flag_met")]),
            clear_flags: BTreeSet::new(),
            protected_mainline: protection.is_protected(),
            tags: BTreeSet::from([String::from("intro")]),
            metadata: BTreeMap::from([(String::from("scene"), String::from("village"))]),
        },
    );
    nodes.insert(
        String::from("n_choice"),
        NarrativeDialogueDeltaNode {
            node_id: String::from("n_choice"),
            kind: NarrativeDialogueDeltaNodeKind::Choice,
            speaker_id: None,
            text_loc_key: format!("dlg.{graph_id}.choice"),
            next_node_id: None,
            choices: vec![
                NarrativeDialogueDeltaChoice {
                    choice_id: String::from("c_yes"),
                    label_loc_key: format!("dlg.{graph_id}.yes"),
                    target_node_id: String::from("n_end"),
                    priority: 10,
                    required_flags: BTreeSet::from([String::from("flag_met")]),
                    forbidden_flags: BTreeSet::new(),
                    set_flags: BTreeSet::from([String::from("flag_accepted")]),
                    clear_flags: BTreeSet::new(),
                },
                NarrativeDialogueDeltaChoice {
                    choice_id: String::from("c_no"),
                    label_loc_key: format!("dlg.{graph_id}.no"),
                    target_node_id: String::from("n_end"),
                    priority: 20,
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::from([String::from("flag_accepted")]),
                    set_flags: BTreeSet::new(),
                    clear_flags: BTreeSet::new(),
                },
            ],
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            protected_mainline: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        },
    );
    nodes.insert(
        String::from("n_end"),
        NarrativeDialogueDeltaNode {
            node_id: String::from("n_end"),
            kind: NarrativeDialogueDeltaNodeKind::End,
            speaker_id: None,
            text_loc_key: format!("dlg.{graph_id}.end"),
            next_node_id: None,
            choices: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            protected_mainline: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        },
    );

    let mut protected_node_ids = BTreeSet::new();
    if protection.is_protected() {
        protected_node_ids.insert(String::from("n_start"));
    }

    NarrativeDialogueDeltaGraphRecord {
        graph_id: graph_id.to_owned(),
        display_name: format!("Graph {graph_id}"),
        description: String::from("integration test narrative graph"),
        protection,
        entry_node_id: String::from("n_start"),
        protected_node_ids,
        tags: BTreeSet::from([String::from("act1")]),
        metadata: BTreeMap::from([(String::from("env"), String::from("ci"))]),
        nodes,
    }
}

struct BuildFixtureOpts<'a> {
    sequence: u64,
    patch_id: &'a str,
    prev_hex: Option<String>,
    protection: NarrativeDialogueDeltaProtectionPolicy,
    verdict: NarrativeDialogueDeltaPreflightVerdict,
    with_mainline_policy: bool,
    with_header_change: bool,
    with_removed_protected_node: bool,
    with_approval_notes: bool,
}

fn build_snapshot(opts: BuildFixtureOpts<'_>) -> NarrativeDialogueDeltaPatchSnapshot {
    let graph_id = format!("dlg.ch{}", opts.sequence);
    let mut removed_protected_node_ids = BTreeSet::new();
    if opts.with_removed_protected_node {
        removed_protected_node_ids.insert(String::from("n_legacy_core"));
    }

    let mut graph_deltas = BTreeMap::new();
    graph_deltas.insert(
        graph_id.clone(),
        NarrativeDialogueDeltaGraphChange {
            graph_id: graph_id.clone(),
            op: NarrativeDialogueDeltaOpKind::Add,
            before_protection: None,
            after: Some(make_graph(&graph_id, opts.protection)),
            removed_protected_node_ids,
        },
    );

    let mut protected_mainline_graph_deltas = BTreeMap::new();
    if opts.with_mainline_policy {
        protected_mainline_graph_deltas.insert(
            String::from("dlg.mainline.prologue"),
            NarrativeDialogueProtectedGraphDeltaOp::Add,
        );
    }

    let default_locale_delta =
        opts.with_header_change
            .then(|| NarrativeDialogueDeltaStringChange {
                before: String::from("en-US"),
                after: String::from("zh-CN"),
            });

    let mut approval_notes = BTreeMap::new();
    if opts.with_approval_notes {
        approval_notes.insert(String::from("reviewer"), String::from("narrative-lead"));
    }

    let mut affected_locked_graph_ids = BTreeSet::new();
    if opts.protection.is_protected() {
        affected_locked_graph_ids.insert(graph_id.clone());
    }
    let mut affected_protected_node_refs = BTreeSet::new();
    if opts.with_removed_protected_node {
        affected_protected_node_refs.insert(format!("{graph_id}::n_legacy_core"));
    }

    let findings = if opts.verdict == NarrativeDialogueDeltaPreflightVerdict::Approved {
        Vec::new()
    } else {
        vec![NarrativeDialogueDeltaAuditFinding {
            code: String::from("NARRATIVE_PROTECTED_CHANGE"),
            severity: if opts.verdict == NarrativeDialogueDeltaPreflightVerdict::Rejected {
                NarrativeDialogueDeltaAuditSeverity::Error
            } else {
                NarrativeDialogueDeltaAuditSeverity::Warning
            },
            target: graph_id,
            message: String::from("sensitive narrative change detected"),
        }]
    };

    NarrativeDialogueDeltaPatchSnapshot::build(NarrativeDialogueDeltaPatchBuildParams {
        patch_id: opts.patch_id.to_owned(),
        sequence: opts.sequence,
        workspace_id: String::from("ws-narrative"),
        base_revision: opts.sequence,
        target_revision: opts.sequence + 1,
        base_snapshot_blake3_hex: hex64('1'),
        target_snapshot_blake3_hex: hex64('2'),
        previous_snapshot_blake3_hex: opts.prev_hex,
        author: String::from("ci-agent"),
        reason: format!("narrative step {}", opts.sequence),
        default_locale_delta,
        default_graph_delta: None,
        active_graph_delta: None,
        graph_deltas,
        protected_mainline_graph_deltas,
        approval_notes,
        preflight_audit: NarrativeDialogueDeltaPreflightAudit {
            verdict: opts.verdict,
            requires_locked_graph_approval: opts.protection.is_protected(),
            requires_protected_node_approval: opts.with_removed_protected_node,
            requires_mainline_policy_approval: opts.with_mainline_policy,
            affected_locked_graph_ids,
            affected_protected_node_refs,
            findings,
        },
    })
    .expect("build valid snapshot")
}

#[test]
fn narrative_dialogue_delta_patch_store_happy_path_formats_and_atomic_out() {
    let dir = TempDir::new("nddps_happy");
    let store = dir.path().join("store");

    let s1 = build_snapshot(BuildFixtureOpts {
        sequence: 1,
        patch_id: "patch-dlg-001",
        prev_hex: None,
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });
    let s2 = build_snapshot(BuildFixtureOpts {
        sequence: 2,
        patch_id: "patch-dlg-002",
        prev_hex: Some(s1.content_blake3_hex.clone()),
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });

    // Verify RON + JSON canonical roundtrip
    let ron_s1 = serialize_narrative_dialogue_snapshot_to_canonical_ron(&s1);
    assert_eq!(
        parse_narrative_dialogue_snapshot_from_ron(&ron_s1).expect("parse ron"),
        s1
    );
    let json_s2 = serialize_narrative_dialogue_snapshot_to_canonical_json(&s2);
    assert_eq!(
        parse_narrative_dialogue_snapshot_from_json(&json_s2).expect("parse json"),
        s2
    );

    save_narrative_dialogue_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_narrative_dialogue_delta_patch_snapshot(&store, &s2).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // inspect: text, json + --out, ron
    let inspect_text = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "inspect",
        &store_str,
    ])
    .expect("inspect text");
    assert!(inspect_text.contains("status: healthy"));
    assert!(inspect_text.contains("history_count: 2"));

    let out_json_path = dir.path().join("out/inspect.json");
    let out_json_str = out_json_path.to_string_lossy().into_owned();
    let inspect_json = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "inspect",
        "--store",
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
    assert_eq!(json_bool(&parsed_inspect, "chain_ok"), Some(true));
    assert_eq!(
        fs::read_to_string(&out_json_path).expect("read --out file"),
        inspect_json
    );

    let inspect_ron = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "inspect",
        &store_str,
        "--ron",
    ])
    .expect("inspect ron");
    assert!(inspect_ron.contains("action: \"inspect\""));
    assert!(inspect_ron.contains("status: \"healthy\""));

    // verify --strict --require-active --require-contiguous-sequence --require-chain
    let verify_json = run_hub_args([
        "narrative-dialogue-delta-patch-store",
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

    // diff between seq 1 and seq 2 (deterministic across repeated runs)
    let diff_json_a = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff json a");
    let diff_json_b = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--json",
    ])
    .expect("diff json b");
    assert_eq!(diff_json_a, diff_json_b);
    let parsed_diff = parse_json(&diff_json_a);
    assert_eq!(json_i64(&parsed_diff, "from_sequence"), Some(1));
    assert_eq!(json_i64(&parsed_diff, "to_sequence"), Some(2));
    assert_eq!(json_bool(&parsed_diff, "policy_ok"), Some(true));
    assert_eq!(
        json_str(&parsed_diff, "diff_blake3_hex").map(str::len),
        Some(64)
    );

    // audit --strict
    let audit_json = run_hub_args([
        "narrative-dialogue-delta-patch-store",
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
fn narrative_dialogue_delta_patch_store_verify_detects_tamper_and_chain_break_exit_135() {
    let dir = TempDir::new("nddps_verify_135");
    let store = dir.path().join("store");

    let s1 = build_snapshot(BuildFixtureOpts {
        sequence: 1,
        patch_id: "patch-dlg-001",
        prev_hex: None,
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });
    save_narrative_dialogue_delta_patch_snapshot(&store, &s1).expect("save s1");

    // 1. Tamper active file content without updating digest
    let active_path = store.join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let orig = fs::read_to_string(&active_path).expect("read active");
    let tampered = orig.replace("narrative step 1", "tampered step 1");
    fs::write(&active_path, tampered).expect("write tampered");

    let store_str = store.to_string_lossy().into_owned();
    let err = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "verify",
        &store_str,
        "--json",
    ])
    .expect_err("verify must fail on tampered digest");
    assert_eq!(
        err.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    let HubError::NarrativeDialogueDeltaPatchStoreVerifyFailed { report, .. } = err else {
        panic!("expected VerifyFailed");
    };
    let parsed = parse_json(&report);
    assert_eq!(json_bool(&parsed, "ok"), Some(false));
    assert_eq!(json_i64(&parsed, "failed_files"), Some(1));

    // 2. Restore active, add seq 2 with broken previous_snapshot_blake3_hex
    fs::write(&active_path, orig).expect("restore active");
    let s2_broken = build_snapshot(BuildFixtureOpts {
        sequence: 2,
        patch_id: "patch-dlg-002",
        prev_hex: Some(hex64('f')),
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });
    save_narrative_dialogue_delta_patch_snapshot(&store, &s2_broken).expect("save s2_broken");

    let err_chain = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "verify",
        &store_str,
        "--require-chain",
        "--json",
    ])
    .expect_err("verify --require-chain must fail on broken chain");
    assert_eq!(
        err_chain.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED
    );
}

#[test]
fn narrative_dialogue_delta_patch_store_audit_and_diff_policy_violations_exit_136() {
    let dir = TempDir::new("nddps_audit_136");
    let store = dir.path().join("store");

    let s1 = build_snapshot(BuildFixtureOpts {
        sequence: 1,
        patch_id: "patch-dlg-001",
        prev_hex: None,
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });
    let s2_sensitive = build_snapshot(BuildFixtureOpts {
        sequence: 2,
        patch_id: "patch-dlg-002",
        prev_hex: Some(s1.content_blake3_hex.clone()),
        protection: NarrativeDialogueDeltaProtectionPolicy::MainlineCore,
        verdict: NarrativeDialogueDeltaPreflightVerdict::RequiresApproval,
        with_mainline_policy: true,
        with_header_change: true,
        with_removed_protected_node: true,
        with_approval_notes: false,
    });
    save_narrative_dialogue_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_narrative_dialogue_delta_patch_snapshot(&store, &s2_sensitive).expect("save s2");

    let store_str = store.to_string_lossy().into_owned();

    // audit --strict should fail with 136
    let err_audit = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "audit",
        &store_str,
        "--strict",
        "--json",
    ])
    .expect_err("audit must fail on sensitive unapproved changes");
    assert_eq!(
        err_audit.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // audit passes when explicit waivers are granted (without --require-approval-notes)
    let audit_ok = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "audit",
        &store_str,
        "--allow-requires-approval",
        "--allow-locked-graph-change",
        "--allow-protected-node-change",
        "--allow-mainline-policy-change",
        "--allow-header-change",
        "--json",
    ])
    .expect("audit with waivers should pass");
    assert_eq!(json_bool(&parse_json(&audit_ok), "ok"), Some(true));

    // diff with policy flags should fail with 136
    let err_diff = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "2",
        "--fail-on-locked-graph-change",
        "--fail-on-protected-node-change",
        "--fail-on-mainline-policy-change",
        "--fail-on-header-change",
        "--json",
    ])
    .expect_err("diff policy gates must fail");
    assert_eq!(
        err_diff.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );
}

#[test]
fn narrative_dialogue_delta_patch_store_prune_dry_run_vs_apply_and_io_errors_exit_137() {
    let dir = TempDir::new("nddps_prune_137");
    let store = dir.path().join("store");

    let s1 = build_snapshot(BuildFixtureOpts {
        sequence: 1,
        patch_id: "patch-dlg-001",
        prev_hex: None,
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });
    let s2 = build_snapshot(BuildFixtureOpts {
        sequence: 2,
        patch_id: "patch-dlg-002",
        prev_hex: Some(s1.content_blake3_hex.clone()),
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });
    let s3 = build_snapshot(BuildFixtureOpts {
        sequence: 3,
        patch_id: "patch-dlg-003",
        prev_hex: Some(s2.content_blake3_hex.clone()),
        protection: NarrativeDialogueDeltaProtectionPolicy::Standard,
        verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
        with_mainline_policy: false,
        with_header_change: false,
        with_removed_protected_node: false,
        with_approval_notes: true,
    });
    save_narrative_dialogue_delta_patch_snapshot(&store, &s1).expect("save s1");
    save_narrative_dialogue_delta_patch_snapshot(&store, &s2).expect("save s2");
    save_narrative_dialogue_delta_patch_snapshot(&store, &s3).expect("save s3");

    // Seed quarantine, temp, and backup files
    let q_dir = store.join(NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&q_dir).expect("mkdir quarantine");
    fs::write(q_dir.join("001.corrupt"), "corrupt-a").expect("write q1");
    fs::write(q_dir.join("002.corrupt"), "corrupt-b").expect("write q2");
    fs::write(store.join("stray.tmp"), "tmp").expect("write tmp");
    fs::write(
        store.join(format!(
            "{NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX}"
        )),
        serialize_narrative_dialogue_snapshot_to_canonical_ron(&s2),
    )
    .expect("write bak");

    let store_str = store.to_string_lossy().into_owned();

    // Dry-run leaves all files intact
    let dry_json = run_hub_args([
        "narrative-dialogue-delta-patch-store",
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
    let parsed_dry = parse_json(&dry_json);
    assert_eq!(json_bool(&parsed_dry, "applied"), Some(false));
    assert!(
        store
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_dialogue_delta_patch_history_file_name(1))
            .is_file()
    );

    // Apply actually deletes
    let apply_json = run_hub_args([
        "narrative-dialogue-delta-patch-store",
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
    let parsed_apply = parse_json(&apply_json);
    assert_eq!(json_bool(&parsed_apply, "applied"), Some(true));
    assert_eq!(json_i64(&parsed_apply, "kept_history_count"), Some(1));
    assert_eq!(json_i64(&parsed_apply, "kept_quarantine_count"), Some(1));
    assert!(
        !store
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_dialogue_delta_patch_history_file_name(1))
            .is_file()
    );
    assert!(!store.join("stray.tmp").is_file());

    // Missing store directory => exit 137
    let missing = dir.path().join("does-not-exist");
    let missing_str = missing.to_string_lossy().into_owned();
    let err_missing = run_hub_args([
        "narrative-dialogue-delta-patch-store",
        "inspect",
        &missing_str,
        "--json",
    ])
    .expect_err("missing store must fail with 137");
    assert_eq!(
        err_missing.exit_code(),
        EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    // CLI binary end-to-end exit code check (0 and 137)
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let ok_status = Command::new(bin)
        .args([
            "narrative-dialogue-delta-patch-store",
            "inspect",
            &store_str,
            "--json",
        ])
        .output()
        .expect("run hub binary inspect");
    assert!(ok_status.status.success());

    let err_output = Command::new(bin)
        .args([
            "narrative-dialogue-delta-patch-store",
            "inspect",
            &missing_str,
            "--json",
        ])
        .output()
        .expect("run hub binary missing");
    assert_eq!(
        err_output.status.code(),
        Some(i32::from(
            EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );
    let stdout_str = String::from_utf8(err_output.stdout).expect("utf8 stdout");
    assert_eq!(
        json_str(&parse_json(&stdout_str), "error_code"),
        Some("STORE_DIR_NOT_FOUND")
    );
}
