use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION, NarrativeDialogueDiffKind,
    NarrativeDialogueStateFaultInjection, NarrativeDialogueStateRecoverySource,
    NarrativeDialogueStateSnapshot, NarrativeDialogueStateStore, NarrativeDialogueStateStoreConfig,
    NarrativeDialogueStateStoreError, NarrativeDialogueVarValue,
    diff_narrative_dialogue_state_snapshots, parse_narrative_dialogue_state_snapshot_json_bytes,
    parse_narrative_dialogue_state_snapshot_json_str,
    parse_narrative_dialogue_state_snapshot_ron_bytes,
    parse_narrative_dialogue_state_snapshot_ron_str,
    to_canonical_narrative_dialogue_state_snapshot_json,
    to_canonical_narrative_dialogue_state_snapshot_json_into,
    to_canonical_narrative_dialogue_state_snapshot_ron,
    to_canonical_narrative_dialogue_state_snapshot_ron_into, validate_dialogue_identifier,
};

#[expect(clippy::too_many_arguments)]
fn build_snapshot(
    seq: u64,
    sim_tick: u64,
    graph_id: &str,
    chapter_id: &str,
    current_node: &str,
    visited: &[&str],
    vars: Vec<(&str, NarrativeDialogueVarValue)>,
    active_locale: &str,
    fallback_chain: &[&str],
) -> NarrativeDialogueStateSnapshot {
    let mut var_map = BTreeMap::new();
    for (k, v) in vars {
        var_map.insert(k.to_owned(), v);
    }
    let mut tags = BTreeSet::new();
    tags.insert(String::from("spec-297"));
    tags.insert(String::from("dialogue-state"));
    let mut metadata = BTreeMap::new();
    metadata.insert(String::from("build_channel"), String::from("deterministic"));
    metadata.insert(String::from("chapter_ref"), chapter_id.to_owned());

    NarrativeDialogueStateSnapshot::new(
        seq,
        sim_tick,
        graph_id,
        chapter_id,
        current_node,
        visited.iter().map(|s| (*s).to_owned()),
        var_map,
        active_locale,
        fallback_chain.iter().map(|s| (*s).to_owned()),
        tags,
        metadata,
    )
    .expect("build valid narrative dialogue state snapshot")
}

#[test]
fn deterministic_order_independence_and_codec_roundtrip() {
    let snap_a = build_snapshot(
        1,
        120,
        "dlg.act1.crossroads",
        "chapter.act1",
        "node.branch_left",
        &["node.entry", "node.gate", "node.branch_left"],
        vec![
            ("zeta_flag", NarrativeDialogueVarValue::Bool(true)),
            ("alpha_gold", NarrativeDialogueVarValue::Int(-42)),
            (
                "morale_ratio",
                NarrativeDialogueVarValue::FixedPermille(875),
            ),
            (
                "speaker_alias",
                NarrativeDialogueVarValue::Str(String::from("Captain \"Vey\"")),
            ),
            (
                "stance_tag",
                NarrativeDialogueVarValue::Tag(String::from("faction:watch.allied")),
            ),
        ],
        "zh-hans-cn",
        &["zh-Hans", "en-us"],
    );

    let snap_b = build_snapshot(
        1,
        120,
        "dlg.act1.crossroads",
        "chapter.act1",
        "node.branch_left",
        &["node.branch_left", "node.entry", "node.gate"],
        vec![
            (
                "stance_tag",
                NarrativeDialogueVarValue::Tag(String::from("faction:watch.allied")),
            ),
            (
                "speaker_alias",
                NarrativeDialogueVarValue::Str(String::from("Captain \"Vey\"")),
            ),
            (
                "morale_ratio",
                NarrativeDialogueVarValue::FixedPermille(875),
            ),
            ("alpha_gold", NarrativeDialogueVarValue::Int(-42)),
            ("zeta_flag", NarrativeDialogueVarValue::Bool(true)),
        ],
        "zh-Hans-CN",
        &["zh-hans", "en-US"],
    );

    assert_eq!(snap_a, snap_b);
    assert_eq!(
        snap_a.schema_version,
        NARRATIVE_DIALOGUE_STATE_SNAPSHOT_SCHEMA_VERSION
    );
    assert_eq!(snap_a.state_blake3_hex, snap_b.state_blake3_hex);
    assert_eq!(snap_a.content_blake3_hex, snap_b.content_blake3_hex);

    let ron_a = to_canonical_narrative_dialogue_state_snapshot_ron(&snap_a).expect("ron A");
    let ron_b = to_canonical_narrative_dialogue_state_snapshot_ron(&snap_b).expect("ron B");
    assert_eq!(ron_a, ron_b);
    assert!(ron_a.ends_with('\n'));
    assert!(!ron_a.contains('\r'));

    let mut reused_ron = String::with_capacity(ron_a.len() + 128);
    reused_ron.push_str("STALE_RON_BUFFER_BYTES");
    let ron_cap = reused_ron.capacity();
    to_canonical_narrative_dialogue_state_snapshot_ron_into(&snap_a, &mut reused_ron)
        .expect("ron_into");
    assert_eq!(reused_ron, ron_a);
    assert_eq!(reused_ron.capacity(), ron_cap);
    assert_eq!(
        parse_narrative_dialogue_state_snapshot_ron_bytes(ron_a.as_bytes(), "test.ron")
            .expect("parse ron bytes"),
        snap_a
    );
    assert_eq!(
        parse_narrative_dialogue_state_snapshot_ron_str(&ron_a).expect("parse ron str"),
        snap_a
    );

    let json_a = to_canonical_narrative_dialogue_state_snapshot_json(&snap_a).expect("json A");
    let json_b = to_canonical_narrative_dialogue_state_snapshot_json(&snap_b).expect("json B");
    assert_eq!(json_a, json_b);
    assert!(json_a.ends_with('\n'));
    assert!(!json_a.contains('\r'));

    let mut reused_json = String::with_capacity(json_a.len() + 128);
    reused_json.push_str("STALE_JSON_BUFFER_BYTES");
    let json_cap = reused_json.capacity();
    to_canonical_narrative_dialogue_state_snapshot_json_into(&snap_a, &mut reused_json)
        .expect("json_into");
    assert_eq!(reused_json, json_a);
    assert_eq!(reused_json.capacity(), json_cap);
    assert_eq!(
        parse_narrative_dialogue_state_snapshot_json_bytes(json_a.as_bytes(), "test.json")
            .expect("parse json bytes"),
        snap_a
    );
    assert_eq!(
        parse_narrative_dialogue_state_snapshot_json_str(&json_a).expect("parse json str"),
        snap_a
    );
}

#[test]
fn atomic_save_fault_injection_rollback_and_ring_pruning() {
    let dir = TempDir::new().expect("tempdir");
    let store = NarrativeDialogueStateStore::with_config(
        dir.path(),
        NarrativeDialogueStateStoreConfig {
            max_history: 3,
            max_quarantine_files: 4,
        },
    )
    .expect("store");

    let s1 = build_snapshot(
        1,
        10,
        "dlg.main",
        "ch.01",
        "node.start",
        &["node.start"],
        vec![("trust", NarrativeDialogueVarValue::Int(1))],
        "en-US",
        &["en"],
    );
    let rep1 = store.save_snapshot(&s1).expect("save s1");
    assert_eq!(rep1.previous_active_seq, None);
    assert_eq!(rep1.saved_seq, 1);
    assert!(rep1.pruned_sequences.is_empty());

    let dup_err = store
        .save_snapshot(&s1)
        .expect_err("non-monotonic rejected");
    assert!(matches!(
        dup_err,
        NarrativeDialogueStateStoreError::NonMonotonicSequence {
            current: 1,
            proposed: 1
        }
    ));

    let s2 = build_snapshot(
        2,
        20,
        "dlg.main",
        "ch.01",
        "node.tavern",
        &["node.start", "node.tavern"],
        vec![
            ("trust", NarrativeDialogueVarValue::Int(5)),
            ("has_key", NarrativeDialogueVarValue::Bool(true)),
        ],
        "zh-Hans",
        &["zh-Hans", "en-US"],
    );

    let err_before = store
        .save_snapshot_with_fault(&s2, NarrativeDialogueStateFaultInjection::FailBeforeReplace)
        .expect_err("fail before replace");
    assert!(matches!(
        err_before,
        NarrativeDialogueStateStoreError::RolledBack { .. }
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("some")
            .snapshot_seq,
        1
    );
    assert!(matches!(
        store.load_history_sequence(2),
        Err(NarrativeDialogueStateStoreError::SnapshotNotFound { sequence: 2 })
    ));

    let err_during = store
        .save_snapshot_with_fault(
            &s2,
            NarrativeDialogueStateFaultInjection::FailDuringReplaceRollback,
        )
        .expect_err("fail during replace");
    assert!(matches!(
        err_during,
        NarrativeDialogueStateStoreError::RolledBack { .. }
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("some")
            .snapshot_seq,
        1
    );

    store.save_snapshot(&s2).expect("save s2");

    let s3 = build_snapshot(
        3,
        30,
        "dlg.main",
        "ch.02",
        "node.bridge",
        &["node.start", "node.tavern", "node.bridge"],
        vec![
            ("trust", NarrativeDialogueVarValue::Int(8)),
            ("has_key", NarrativeDialogueVarValue::Bool(true)),
            (
                "ally_tag",
                NarrativeDialogueVarValue::Tag(String::from("ally:ranger")),
            ),
        ],
        "ja-JP",
        &["ja", "en-US"],
    );
    store.save_snapshot(&s3).expect("save s3");

    let s4 = build_snapshot(
        4,
        40,
        "dlg.main",
        "ch.02",
        "node.citadel",
        &["node.start", "node.tavern", "node.bridge", "node.citadel"],
        vec![
            ("trust", NarrativeDialogueVarValue::Int(12)),
            (
                "ally_tag",
                NarrativeDialogueVarValue::Tag(String::from("ally:paladin")),
            ),
        ],
        "ja-JP",
        &["ja", "en-US"],
    );
    let rep4 = store.save_snapshot(&s4).expect("save s4");
    assert_eq!(rep4.pruned_sequences, vec![1]);
    assert_eq!(rep4.retained_history_count, 3);
    assert!(matches!(
        store.load_history_sequence(1),
        Err(NarrativeDialogueStateStoreError::SnapshotNotFound { sequence: 1 })
    ));

    let history = store.list_history().expect("list history");
    let seqs: Vec<u64> = history.iter().map(|item| item.snapshot_seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);

    let rb_fail = store
        .rollback_to_sequence_with_fault(
            2,
            NarrativeDialogueStateFaultInjection::FailDuringReplaceRollback,
        )
        .expect_err("rollback fault");
    assert!(matches!(
        rb_fail,
        NarrativeDialogueStateStoreError::RolledBack { .. }
    ));
    assert_eq!(
        store
            .load_active()
            .expect("active")
            .expect("some")
            .snapshot_seq,
        4
    );

    let rb_ok = store.rollback_to_sequence(2).expect("rollback to 2");
    assert_eq!(rb_ok.previous_active_seq, Some(4));
    assert_eq!(rb_ok.restored_seq, 2);
    assert_eq!(rb_ok.current_node_id, "node.tavern");
    assert_eq!(store.load_active().expect("active").expect("some"), s2);
}

#[test]
fn tamper_quarantine_and_tiered_degraded_recovery() {
    let dir = TempDir::new().expect("tempdir");
    let store = NarrativeDialogueStateStore::with_config(
        dir.path(),
        NarrativeDialogueStateStoreConfig {
            max_history: 4,
            max_quarantine_files: 2,
        },
    )
    .expect("store");

    let s1 = build_snapshot(
        1,
        10,
        "dlg.epilogue",
        "ch.final",
        "node.court",
        &["node.court"],
        vec![("verdict", NarrativeDialogueVarValue::Int(1))],
        "en-US",
        &["en"],
    );
    let s2 = build_snapshot(
        2,
        20,
        "dlg.epilogue",
        "ch.final",
        "node.harbor",
        &["node.court", "node.harbor"],
        vec![("verdict", NarrativeDialogueVarValue::Int(2))],
        "en-US",
        &["en"],
    );
    let s3 = build_snapshot(
        3,
        30,
        "dlg.epilogue",
        "ch.final",
        "node.horizon",
        &["node.court", "node.harbor", "node.horizon"],
        vec![("verdict", NarrativeDialogueVarValue::Int(3))],
        "en-US",
        &["en"],
    );

    store.save_snapshot(&s1).expect("save s1");
    store.save_snapshot(&s2).expect("save s2");

    let crash = store
        .save_snapshot_with_fault(
            &s3,
            NarrativeDialogueStateFaultInjection::SimulateHalfWriteCrash,
        )
        .expect_err("simulate crash");
    assert!(matches!(
        crash,
        NarrativeDialogueStateStoreError::CrashSimulated { .. }
    ));

    let safe1 = store.load_active_safe().expect("safe load from .bak");
    let rep1 = safe1.recovery_report.expect("recovery report");
    assert_eq!(
        rep1.active_recovery_source,
        NarrativeDialogueStateRecoverySource::BackupFile
    );
    assert_eq!(rep1.active_seq, Some(2));
    assert!(!rep1.removed_temp_files.is_empty());
    assert_eq!(rep1.quarantined_files.len(), 1);
    assert_eq!(safe1.snapshot.expect("restored s2"), s2);

    let rep_idempotent = store.recover().expect("idempotent recover");
    assert!(!rep_idempotent.had_repairs());
    assert_eq!(
        rep_idempotent.active_recovery_source,
        NarrativeDialogueStateRecoverySource::PrimaryIntact
    );

    let active_path = store.active_snapshot_path();
    let tampered = fs::read_to_string(&active_path)
        .expect("read active")
        .replace("node.harbor", "node.tampered");
    fs::write(&active_path, tampered).expect("write tampered active");

    let safe2 = store
        .load_active_safe()
        .expect("safe load falls back to latest valid history");
    let rep2 = safe2.recovery_report.expect("recovery report 2");
    assert_eq!(
        rep2.active_recovery_source,
        NarrativeDialogueStateRecoverySource::LatestValidHistory
    );
    assert_eq!(rep2.active_seq, Some(3));
    assert_eq!(safe2.snapshot.expect("restored s3"), s3);

    fs::write(&active_path, "CORRUPTED_ACTIVE_BYTES").expect("corrupt active");
    for seq in [1_u64, 2, 3] {
        let hp = store.history_snapshot_path(seq);
        if hp.exists() {
            fs::write(&hp, format!("CORRUPTED_HISTORY_{seq}")).expect("corrupt history");
        }
    }

    let safe3 = store
        .load_active_safe()
        .expect("safe load degrades to empty when all files corrupted");
    let rep3 = safe3.recovery_report.expect("recovery report 3");
    assert_eq!(
        rep3.active_recovery_source,
        NarrativeDialogueStateRecoverySource::DegradedToEmpty
    );
    assert_eq!(rep3.active_seq, None);
    assert!(safe3.snapshot.is_none());
    assert!(store.list_quarantined_files().expect("q list").len() <= 2);

    let rep4 = store.recover().expect("recover on empty state");
    assert!(!rep4.had_repairs());
    assert_eq!(
        rep4.active_recovery_source,
        NarrativeDialogueStateRecoverySource::Empty
    );
}

#[test]
fn snapshot_diff_captures_variables_and_branch_migration() {
    let before = build_snapshot(
        1,
        100,
        "dlg.quest.tower",
        "ch.01",
        "node.door",
        &["node.entry", "node.door", "node.secret_side"],
        vec![
            ("gold", NarrativeDialogueVarValue::Int(100)),
            ("has_pass", NarrativeDialogueVarValue::Bool(false)),
            (
                "old_clue",
                NarrativeDialogueVarValue::Str(String::from("note")),
            ),
            ("affinity", NarrativeDialogueVarValue::FixedPermille(500)),
        ],
        "en-US",
        &["en"],
    );
    let after = build_snapshot(
        2,
        250,
        "dlg.quest.tower",
        "ch.02",
        "node.summit",
        &["node.entry", "node.door", "node.stairs", "node.summit"],
        vec![
            ("gold", NarrativeDialogueVarValue::Int(100)),
            ("has_pass", NarrativeDialogueVarValue::Bool(true)),
            ("affinity", NarrativeDialogueVarValue::FixedPermille(850)),
            (
                "ending_tag",
                NarrativeDialogueVarValue::Tag(String::from("ending:mercy")),
            ),
        ],
        "zh-Hans-CN",
        &["zh-Hans", "en-US"],
    );

    let diff_a = diff_narrative_dialogue_state_snapshots(&before, &after).expect("diff A");
    let diff_b = diff_narrative_dialogue_state_snapshots(&before, &after).expect("diff B");
    assert_eq!(diff_a, diff_b);
    assert!(!diff_a.is_empty());
    assert!(!diff_a.graph_changed);
    assert!(diff_a.chapter_changed);
    assert!(diff_a.node_migrated);
    assert_eq!(diff_a.from_node_id, "node.door");
    assert_eq!(diff_a.to_node_id, "node.summit");
    assert_eq!(
        diff_a.newly_visited_nodes,
        BTreeSet::from([String::from("node.stairs"), String::from("node.summit")])
    );
    assert_eq!(
        diff_a.unvisited_nodes,
        BTreeSet::from([String::from("node.secret_side")])
    );
    assert!(diff_a.locale_changed);
    assert!(diff_a.locale_fallback_chain_changed);
    assert_eq!(diff_a.added_variable_count, 1);
    assert_eq!(diff_a.removed_variable_count, 1);
    assert_eq!(diff_a.modified_variable_count, 2);
    assert_eq!(diff_a.unchanged_variable_count, 1);

    let kinds: BTreeMap<&str, NarrativeDialogueDiffKind> = diff_a
        .variable_diffs
        .iter()
        .map(|d| (d.key.as_str(), d.kind))
        .collect();
    assert_eq!(
        kinds.get("ending_tag"),
        Some(&NarrativeDialogueDiffKind::Added)
    );
    assert_eq!(
        kinds.get("old_clue"),
        Some(&NarrativeDialogueDiffKind::Removed)
    );
    assert_eq!(
        kinds.get("has_pass"),
        Some(&NarrativeDialogueDiffKind::Modified)
    );
    assert_eq!(
        kinds.get("affinity"),
        Some(&NarrativeDialogueDiffKind::Modified)
    );

    let self_diff = diff_narrative_dialogue_state_snapshots(&before, &before).expect("self diff");
    assert!(self_diff.is_empty());
}

#[test]
fn strict_validation_rejects_malformed_inputs_and_json_floats() {
    assert!(matches!(
        validate_dialogue_identifier("graph_id", ""),
        Err(NarrativeDialogueStateStoreError::InvalidIdentifier { .. })
    ));
    assert!(matches!(
        validate_dialogue_identifier("graph_id", "../bad"),
        Err(NarrativeDialogueStateStoreError::InvalidIdentifier { .. })
    ));
    assert!(matches!(
        validate_dialogue_identifier("graph_id", "dir/node"),
        Err(NarrativeDialogueStateStoreError::InvalidIdentifier { .. })
    ));

    let dup_fallback = NarrativeDialogueStateSnapshot::new(
        1,
        0,
        "dlg.test",
        "ch.01",
        "node.a",
        [],
        BTreeMap::new(),
        "en-US",
        [String::from("zh-Hans"), String::from("zh-hans")],
        BTreeSet::new(),
        BTreeMap::new(),
    );
    assert!(matches!(
        dup_fallback,
        Err(NarrativeDialogueStateStoreError::DuplicateFallbackLocale { .. })
    ));

    let bad_float_json = r#"{
  "schema_version": 1,
  "snapshot_seq": 1.5
}"#;
    assert!(matches!(
        parse_narrative_dialogue_state_snapshot_json_str(bad_float_json),
        Err(NarrativeDialogueStateStoreError::JsonCodec { .. })
    ));

    let unknown_field_json = r#"{
  "schema_version": 1,
  "extra_unknown": true
}"#;
    assert!(matches!(
        parse_narrative_dialogue_state_snapshot_json_str(unknown_field_json),
        Err(NarrativeDialogueStateStoreError::JsonCodec { .. })
    ));
}
