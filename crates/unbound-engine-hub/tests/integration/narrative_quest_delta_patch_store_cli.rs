use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_hub::{
    EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED, HubError,
    NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME, NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX,
    NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME, NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME,
    NarrativeQuestDeltaAuditFinding, NarrativeQuestDeltaAuditSeverity,
    NarrativeQuestDeltaGraphRecord, NarrativeQuestDeltaObjective, NarrativeQuestDeltaOpKind,
    NarrativeQuestDeltaPatchBuildParams, NarrativeQuestDeltaPatchSnapshot,
    NarrativeQuestDeltaPreflightAudit, NarrativeQuestDeltaPreflightVerdict,
    NarrativeQuestDeltaProtectionPolicy, NarrativeQuestDeltaQuestChange, NarrativeQuestDeltaStage,
    NarrativeQuestDeltaStageKind, NarrativeQuestDeltaStringChange, NarrativeQuestDeltaTransition,
    NarrativeQuestProtectedDeltaOp, narrative_quest_delta_patch_history_file_name,
    parse_narrative_quest_snapshot_from_json, parse_narrative_quest_snapshot_from_ron,
    run_hub_args, save_narrative_quest_delta_patch_snapshot,
    serialize_narrative_quest_snapshot_to_canonical_json,
    serialize_narrative_quest_snapshot_to_canonical_ron,
};

use crate::{TempDir, parse_json};

fn digest_seed(seed: u8) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(&[seed; 32]);
    hash_to_hex(&h.finalize())
}

fn make_quest(
    quest_id: &str,
    protection: NarrativeQuestDeltaProtectionPolicy,
    with_protected_stage: bool,
) -> NarrativeQuestDeltaGraphRecord {
    let mut stages = BTreeMap::new();
    stages.insert(
        String::from("start"),
        NarrativeQuestDeltaStage {
            stage_id: String::from("start"),
            kind: NarrativeQuestDeltaStageKind::Start,
            title_loc_key: format!("quest.{quest_id}.start.title"),
            journal_loc_key: format!("quest.{quest_id}.start.journal"),
            objectives: vec![NarrativeQuestDeltaObjective {
                objective_id: String::from("obj_init"),
                label_loc_key: format!("quest.{quest_id}.obj_init"),
                required_count: 1,
                optional: false,
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
            }],
            transitions: vec![NarrativeQuestDeltaTransition {
                transition_id: String::from("tr_to_done"),
                target_stage_id: String::from("done"),
                priority: 1,
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::from([String::from("flag_done")]),
                clear_flags: BTreeSet::new(),
                reward_tags: BTreeSet::from([String::from("xp:50")]),
            }],
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: with_protected_stage,
            tags: BTreeSet::from([String::from("chapter1")]),
            metadata: BTreeMap::from([(String::from("team"), String::from("narrative"))]),
        },
    );
    stages.insert(
        String::from("done"),
        NarrativeQuestDeltaStage {
            stage_id: String::from("done"),
            kind: NarrativeQuestDeltaStageKind::Completed,
            title_loc_key: format!("quest.{quest_id}.done.title"),
            journal_loc_key: format!("quest.{quest_id}.done.journal"),
            objectives: Vec::new(),
            transitions: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        },
    );
    NarrativeQuestDeltaGraphRecord {
        quest_id: quest_id.to_owned(),
        title_loc_key: format!("quest.{quest_id}.title"),
        summary_loc_key: format!("quest.{quest_id}.summary"),
        protection,
        entry_stage_id: String::from("start"),
        protected_stage_ids: if with_protected_stage {
            BTreeSet::from([String::from("start")])
        } else {
            BTreeSet::new()
        },
        prerequisite_quest_ids: BTreeSet::new(),
        reward_tags: BTreeSet::from([String::from("gold:100")]),
        tags: BTreeSet::from([String::from("quest")]),
        metadata: BTreeMap::new(),
        stages,
    }
}

fn make_clean_snapshot(
    seq: u64,
    patch_id: &str,
    quest_id: &str,
    prev_hash: Option<String>,
) -> NarrativeQuestDeltaPatchSnapshot {
    let mut quest_deltas = BTreeMap::new();
    quest_deltas.insert(
        quest_id.to_owned(),
        NarrativeQuestDeltaQuestChange {
            quest_id: quest_id.to_owned(),
            op: NarrativeQuestDeltaOpKind::Add,
            before_protection: None,
            after: Some(make_quest(
                quest_id,
                NarrativeQuestDeltaProtectionPolicy::Standard,
                false,
            )),
            removed_protected_stage_ids: BTreeSet::new(),
        },
    );
    NarrativeQuestDeltaPatchSnapshot::build(NarrativeQuestDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        workspace_id: String::from("studio:quest-main"),
        base_revision: seq,
        target_revision: seq + 1,
        base_snapshot_blake3_hex: digest_seed(seq as u8),
        target_snapshot_blake3_hex: digest_seed((seq + 20) as u8),
        previous_snapshot_blake3_hex: prev_hash,
        author: String::from("writer_1"),
        reason: format!("add {quest_id}"),
        default_locale_delta: None,
        quest_deltas,
        protected_mainline_quest_deltas: BTreeMap::new(),
        approval_notes: BTreeMap::new(),
        preflight_audit: NarrativeQuestDeltaPreflightAudit {
            verdict: NarrativeQuestDeltaPreflightVerdict::Clean,
            requires_approval: false,
            locked_quest_mutations: 0,
            protected_stage_mutations: 0,
            protected_mainline_policy_changes: 0,
            findings: Vec::new(),
        },
    })
    .expect("build clean snapshot")
}

fn make_high_risk_snapshot(
    seq: u64,
    patch_id: &str,
    prev_hash: Option<String>,
    with_approval_notes: bool,
    verdict: NarrativeQuestDeltaPreflightVerdict,
) -> NarrativeQuestDeltaPatchSnapshot {
    let mut quest_deltas = BTreeMap::new();
    quest_deltas.insert(
        String::from("quest.main_01"),
        NarrativeQuestDeltaQuestChange {
            quest_id: String::from("quest.main_01"),
            op: NarrativeQuestDeltaOpKind::Update,
            before_protection: Some(NarrativeQuestDeltaProtectionPolicy::MainlineCore),
            after: Some(make_quest(
                "quest.main_01",
                NarrativeQuestDeltaProtectionPolicy::MainlineCore,
                true,
            )),
            removed_protected_stage_ids: BTreeSet::from([String::from("legacy_milestone")]),
        },
    );
    let mut approval_notes = BTreeMap::new();
    if with_approval_notes {
        approval_notes.insert(String::from("approver"), String::from("narrative_director"));
    }
    NarrativeQuestDeltaPatchSnapshot::build(NarrativeQuestDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence: seq,
        workspace_id: String::from("studio:quest-main"),
        base_revision: seq,
        target_revision: seq + 1,
        base_snapshot_blake3_hex: digest_seed(seq as u8),
        target_snapshot_blake3_hex: digest_seed((seq + 40) as u8),
        previous_snapshot_blake3_hex: prev_hash,
        author: String::from("writer_lead"),
        reason: String::from("revise mainline quest"),
        default_locale_delta: Some(NarrativeQuestDeltaStringChange {
            before: String::from("en-US"),
            after: String::from("zh-CN"),
        }),
        quest_deltas,
        protected_mainline_quest_deltas: BTreeMap::from([(
            String::from("quest.main_01"),
            NarrativeQuestProtectedDeltaOp::Add,
        )]),
        approval_notes,
        preflight_audit: NarrativeQuestDeltaPreflightAudit {
            verdict,
            requires_approval: true,
            locked_quest_mutations: 1,
            protected_stage_mutations: 1,
            protected_mainline_policy_changes: 1,
            findings: vec![NarrativeQuestDeltaAuditFinding {
                code: String::from("LOCKED_QUEST_MUTATION"),
                severity: if verdict == NarrativeQuestDeltaPreflightVerdict::Blocked {
                    NarrativeQuestDeltaAuditSeverity::Blocking
                } else {
                    NarrativeQuestDeltaAuditSeverity::Warning
                },
                target_key: Some(String::from("quest.main_01")),
                message: String::from("mainline quest modified"),
            }],
        },
    })
    .expect("build high risk snapshot")
}

#[test]
fn inspect_verify_diff_audit_and_prune_all_formats_and_out_file() {
    let dir = TempDir::new("nqdps_full");
    let store_dir = dir.path().join("narrative_quest_delta_patches");
    let store_str = store_dir.to_string_lossy().into_owned();

    let s1 = make_clean_snapshot(1, "patch_001", "quest.side_01", None);
    let s2 = make_clean_snapshot(
        2,
        "patch_002",
        "quest.side_02",
        Some(s1.content_blake3_hex.clone()),
    );
    let s3 = make_clean_snapshot(
        3,
        "patch_003",
        "quest.side_03",
        Some(s2.content_blake3_hex.clone()),
    );

    save_narrative_quest_delta_patch_snapshot(&store_dir, &s1).expect("save s1");
    save_narrative_quest_delta_patch_snapshot(&store_dir, &s2).expect("save s2");
    save_narrative_quest_delta_patch_snapshot(&store_dir, &s3).expect("save s3");

    // 1. inspect in text / json / ron + --out
    let inspect_txt = run_hub_args(["narrative-quest-delta-patch-store", "inspect", &store_str])
        .expect("inspect text");
    assert!(inspect_txt.contains("active_status=valid"));
    assert!(inspect_txt.contains("patch_id=patch_003"));

    let out_json_path = dir.path().join("reports/inspect.json");
    let out_json_str = out_json_path.to_string_lossy().into_owned();
    let inspect_json_a = run_hub_args([
        "narrative-quest-delta-patch-store",
        "inspect",
        "--store",
        &store_str,
        "--json",
        "--out",
        &out_json_str,
    ])
    .expect("inspect json");
    let inspect_json_b = run_hub_args([
        "narrative-quest-delta-patch-store",
        "inspect",
        &store_str,
        "--format",
        "json",
    ])
    .expect("inspect json b");
    assert_eq!(inspect_json_a, inspect_json_b);
    let file_json = fs::read_to_string(&out_json_path).expect("read out json");
    assert_eq!(file_json.trim_end(), inspect_json_a);
    let parsed_inspect = parse_json(&inspect_json_a);
    let inspect_obj = parsed_inspect.as_object().expect("json obj");
    assert_eq!(
        inspect_obj
            .get("active_status")
            .and_then(|v| v.as_str().ok()),
        Some("valid")
    );
    assert_eq!(
        inspect_obj
            .get("history")
            .and_then(|v| v.as_array().ok())
            .map(<[_]>::len),
        Some(2)
    );

    let inspect_ron = run_hub_args([
        "narrative-quest-delta-patch-store",
        "inspect",
        &store_str,
        "--ron",
    ])
    .expect("inspect ron");
    assert!(inspect_ron.contains("action: \"inspect\""));
    assert!(inspect_ron.contains("patch_id: \"patch_003\""));

    // 2. verify strict + chain + contiguous + require-active
    let verify_json = run_hub_args([
        "narrative-quest-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
        "--require-active",
        "--require-contiguous-sequence",
        "--require-chain",
        "--json",
    ])
    .expect("verify strict should pass");
    let parsed_verify = parse_json(&verify_json);
    let verify_obj = parsed_verify.as_object().expect("verify obj");
    assert_eq!(
        verify_obj.get("ok").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        verify_obj.get("chain_ok").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        verify_obj
            .get("valid_snapshots")
            .and_then(|v| v.as_u64().ok()),
        Some(3)
    );

    // 3. diff default (latest history -> active) in text / json / ron
    let diff_json = run_hub_args([
        "narrative-quest-delta-patch-store",
        "diff",
        &store_str,
        "--json",
    ])
    .expect("diff default");
    let diff_parsed = parse_json(&diff_json);
    let diff_obj = diff_parsed.as_object().expect("diff obj");
    assert_eq!(
        diff_obj.get("from_sequence").and_then(|v| v.as_u64().ok()),
        Some(2)
    );
    assert_eq!(
        diff_obj.get("to_sequence").and_then(|v| v.as_u64().ok()),
        Some(3)
    );
    assert_eq!(
        diff_obj.get("policy_ok").and_then(|v| v.as_bool().ok()),
        Some(true)
    );

    let diff_ron = run_hub_args([
        "narrative-quest-delta-patch-store",
        "diff",
        &store_str,
        "--from",
        "1",
        "--to",
        "active",
        "--format=ron",
    ])
    .expect("diff ron");
    assert!(diff_ron.contains("from_sequence: 1"));
    assert!(diff_ron.contains("to_sequence: 3"));

    // 4. audit clean store passes
    let audit_json = run_hub_args([
        "narrative-quest-delta-patch-store",
        "audit",
        &store_str,
        "--strict",
        "--json",
    ])
    .expect("audit clean store");
    let audit_parsed = parse_json(&audit_json);
    let audit_obj = audit_parsed.as_object().expect("audit obj");
    assert_eq!(
        audit_obj.get("ok").and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert_eq!(
        audit_obj
            .get("audited_snapshots")
            .and_then(|v| v.as_u64().ok()),
        Some(3)
    );

    // 5. prune dry-run vs apply
    fs::write(store_dir.join("stale.tmp"), "tmp").expect("write tmp");
    fs::write(
        store_dir.join(format!(
            "{NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX}"
        )),
        "bak",
    )
    .expect("write bak");
    fs::write(
        store_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join("q1.corrupt"),
        "bad1",
    )
    .expect("write q1");
    fs::write(
        store_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME)
            .join("q2.corrupt"),
        "bad2",
    )
    .expect("write q2");

    let prune_dry = run_hub_args([
        "narrative-quest-delta-patch-store",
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
    let dry_obj = parse_json(&prune_dry);
    assert_eq!(
        dry_obj
            .as_object()
            .ok()
            .and_then(|o| o.get("applied"))
            .and_then(|v| v.as_bool().ok()),
        Some(false)
    );
    assert!(store_dir.join("stale.tmp").is_file());

    let prune_apply = run_hub_args([
        "narrative-quest-delta-patch-store",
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
    let apply_obj = parse_json(&prune_apply);
    assert_eq!(
        apply_obj
            .as_object()
            .ok()
            .and_then(|o| o.get("applied"))
            .and_then(|v| v.as_bool().ok()),
        Some(true)
    );
    assert!(!store_dir.join("stale.tmp").exists());
    assert!(
        !store_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_quest_delta_patch_history_file_name(1))
            .exists()
    );
    assert!(
        store_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_quest_delta_patch_history_file_name(2))
            .is_file()
    );
}

#[test]
fn verify_rejects_tamper_broken_chain_and_strict_residuals_with_exit_141() {
    let dir = TempDir::new("nqdps_verify_fail");
    let store_dir = dir.path().join("store");
    let store_str = store_dir.to_string_lossy().into_owned();

    let s1 = make_clean_snapshot(1, "patch_001", "quest.side_01", None);
    // Deliberately break chain: wrong previous_snapshot_blake3_hex
    let s2_broken_chain =
        make_clean_snapshot(2, "patch_002", "quest.side_02", Some(digest_seed(99)));
    save_narrative_quest_delta_patch_snapshot(&store_dir, &s1).expect("save s1");
    save_narrative_quest_delta_patch_snapshot(&store_dir, &s2_broken_chain).expect("save s2");

    let err_chain = run_hub_args([
        "narrative-quest-delta-patch-store",
        "verify",
        &store_str,
        "--require-chain",
        "--json",
    ])
    .expect_err("broken chain must fail verify");
    assert_eq!(
        err_chain.exit_code(),
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED
    );
    assert!(matches!(
        err_chain,
        HubError::NarrativeQuestDeltaPatchStoreVerifyFailed { .. }
    ));

    // Fix chain, then inject strict residual `.tmp`
    let s2_ok = make_clean_snapshot(
        2,
        "patch_002",
        "quest.side_02",
        Some(s1.content_blake3_hex.clone()),
    );
    let encoded_s2 =
        serialize_narrative_quest_snapshot_to_canonical_ron(&s2_ok).expect("encode s2");
    fs::write(
        store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME),
        &encoded_s2,
    )
    .expect("overwrite active");
    fs::write(store_dir.join("leftover.tmp"), "tmp").expect("write leftover tmp");

    let err_strict = run_hub_args([
        "narrative-quest-delta-patch-store",
        "verify",
        &store_str,
        "--strict",
    ])
    .expect_err("strict verify must reject residual tmp");
    assert_eq!(
        err_strict.exit_code(),
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED
    );

    // Tamper active payload
    fs::remove_file(store_dir.join("leftover.tmp")).expect("rm tmp");
    let tampered = encoded_s2.replace("add quest.side_02", "tampered");
    fs::write(
        store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME),
        tampered,
    )
    .expect("write tampered active");

    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let output = Command::new(bin)
        .args([
            "narrative-quest-delta-patch-store",
            "verify",
            &store_str,
            "--json",
        ])
        .output()
        .expect("spawn binary");
    assert_eq!(
        output.status.code(),
        Some(i32::from(
            EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED
        ))
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let parsed = parse_json(stdout.trim());
    assert_eq!(
        parsed
            .as_object()
            .ok()
            .and_then(|o| o.get("ok"))
            .and_then(|v| v.as_bool().ok()),
        Some(false)
    );
}

#[test]
fn audit_and_diff_policy_gates_return_exit_142_and_io_errors_return_exit_143() {
    let dir = TempDir::new("nqdps_audit_diff");
    let store_dir = dir.path().join("store");
    let store_str = store_dir.to_string_lossy().into_owned();

    let s1 = make_clean_snapshot(1, "patch_001", "quest.side_01", None);
    let s2 = make_high_risk_snapshot(
        2,
        "patch_002",
        Some(s1.content_blake3_hex.clone()),
        false,
        NarrativeQuestDeltaPreflightVerdict::RequiresApproval,
    );
    save_narrative_quest_delta_patch_snapshot(&store_dir, &s1).expect("save s1");
    save_narrative_quest_delta_patch_snapshot(&store_dir, &s2).expect("save s2");

    // Audit fails by default on RequiresApproval + locked/protected/mainline/locale changes -> 142
    let audit_err = run_hub_args([
        "narrative-quest-delta-patch-store",
        "audit",
        &store_str,
        "--json",
    ])
    .expect_err("audit should fail on unapproved high risk patch");
    assert_eq!(
        audit_err.exit_code(),
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // Allowing all flags without --strict passes, but --require-approval-notes still blocks -> 142
    let notes_err = run_hub_args([
        "narrative-quest-delta-patch-store",
        "audit",
        &store_str,
        "--allow-requires-approval",
        "--allow-locked-quest-change",
        "--allow-protected-stage-change",
        "--allow-mainline-policy-change",
        "--allow-default-locale-change",
        "--require-approval-notes",
    ])
    .expect_err("audit should fail when approval notes missing");
    assert_eq!(
        notes_err.exit_code(),
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION
    );

    // Diff policy gate fails -> 142 (verify real binary exit code too)
    let bin = env!("CARGO_BIN_EXE_unbound-engine-hub");
    let diff_out = Command::new(bin)
        .args([
            "narrative-quest-delta-patch-store",
            "diff",
            &store_str,
            "--fail-on-locked-quest-change",
            "--fail-on-protected-stage-change",
            "--fail-on-mainline-policy-change",
            "--fail-on-default-locale-change",
            "--json",
        ])
        .output()
        .expect("spawn binary diff");
    assert_eq!(
        diff_out.status.code(),
        Some(i32::from(
            EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION
        ))
    );

    // Missing store dir -> 143
    let missing_dir = dir.path().join("does_not_exist");
    let missing_str = missing_dir.to_string_lossy().into_owned();
    let io_out = Command::new(bin)
        .args([
            "narrative-quest-delta-patch-store",
            "inspect",
            &missing_str,
            "--json",
        ])
        .output()
        .expect("spawn binary inspect missing");
    assert_eq!(
        io_out.status.code(),
        Some(i32::from(
            EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
        ))
    );

    // Invalid format flag -> 143
    let fmt_err = run_hub_args([
        "narrative-quest-delta-patch-store",
        "inspect",
        &store_str,
        "--format",
        "yaml",
    ])
    .expect_err("invalid format must fail with 143");
    assert_eq!(
        fmt_err.exit_code(),
        EXIT_NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR
    );

    // Deterministic RON/JSON roundtrip check on high-risk snapshot
    let ron = serialize_narrative_quest_snapshot_to_canonical_ron(&s2).expect("ron");
    let json = serialize_narrative_quest_snapshot_to_canonical_json(&s2).expect("json");
    assert_eq!(
        parse_narrative_quest_snapshot_from_ron(&ron).expect("from ron"),
        s2
    );
    assert_eq!(
        parse_narrative_quest_snapshot_from_json(&json).expect("from json"),
        s2
    );
}
