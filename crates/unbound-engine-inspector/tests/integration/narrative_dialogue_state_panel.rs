use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    NARRATIVE_DIALOGUE_STATE_BPS_SCALE, NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION,
    NarrativeDialogueAlertKind, NarrativeDialogueDiffKind, NarrativeDialogueHealthStatus,
    NarrativeDialogueIntegrityStatus, NarrativeDialoguePanelSeverity,
    NarrativeDialogueQuarantineInput, NarrativeDialogueRecoveryInput,
    NarrativeDialogueRecoverySourceView, NarrativeDialogueSortOrder, NarrativeDialogueStateFilter,
    NarrativeDialogueStatePanel, NarrativeDialogueStatePanelInput,
    NarrativeDialogueStatePanelSnapshot, NarrativeDialogueStateRecordInput,
    NarrativeDialogueVarTypeView, NarrativeDialogueVarValueView,
    NarrativeDialogueVariableSortOrder, classify_narrative_dialogue_alert_severity,
    classify_narrative_dialogue_integrity_severity,
};

fn make_snapshot_seq1() -> NarrativeDialogueStateRecordInput {
    let mut variables = BTreeMap::new();
    variables.insert(
        String::from("trust_level"),
        NarrativeDialogueVarValueView::Int(10),
    );
    variables.insert(
        String::from("met_guard"),
        NarrativeDialogueVarValueView::Bool(true),
    );
    variables.insert(
        String::from("player_title"),
        NarrativeDialogueVarValueView::Str(String::from("Wayfarer")),
    );
    variables.insert(
        String::from("reputation_ratio"),
        NarrativeDialogueVarValueView::FixedPermille(500),
    );
    variables.insert(
        String::from("faction_stance"),
        NarrativeDialogueVarValueView::Tag(String::from("faction:neutral")),
    );

    NarrativeDialogueStateRecordInput {
        snapshot_seq: 1,
        sim_tick: 100,
        graph_id: String::from("dlg.act1.gate"),
        chapter_id: String::from("chapter.01"),
        current_node_id: String::from("node.entry"),
        visited_nodes: BTreeSet::from([String::from("node.entry")]),
        variables,
        active_locale: String::from("en-US"),
        locale_fallback_chain: vec![String::from("en-US")],
        tags: BTreeSet::from([String::from("act1"), String::from("baseline")]),
        metadata: BTreeMap::from([(String::from("source"), String::from("autosave"))]),
        state_blake3_hex: String::from(
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        content_blake3_hex: String::from(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        state_digest_verified: true,
        content_digest_verified: true,
        quarantined: false,
    }
}

fn make_snapshot_seq2() -> NarrativeDialogueStateRecordInput {
    let mut variables = BTreeMap::new();
    variables.insert(
        String::from("trust_level"),
        NarrativeDialogueVarValueView::Int(25),
    );
    variables.insert(
        String::from("met_guard"),
        NarrativeDialogueVarValueView::Bool(true),
    );
    variables.insert(
        String::from("reputation_ratio"),
        NarrativeDialogueVarValueView::FixedPermille(750),
    );
    variables.insert(
        String::from("faction_stance"),
        NarrativeDialogueVarValueView::Tag(String::from("faction:guild.friendly")),
    );
    variables.insert(
        String::from("unlocked_secret"),
        NarrativeDialogueVarValueView::Bool(true),
    );
    variables.insert(
        String::from("companion_note"),
        NarrativeDialogueVarValueView::Str(String::from("Spoke with captain")),
    );

    NarrativeDialogueStateRecordInput {
        snapshot_seq: 2,
        sim_tick: 240,
        graph_id: String::from("dlg.act1.gate"),
        chapter_id: String::from("chapter.01"),
        current_node_id: String::from("node.captain_choice"),
        visited_nodes: BTreeSet::from([
            String::from("node.entry"),
            String::from("node.guard_check"),
            String::from("node.captain_choice"),
        ]),
        variables,
        active_locale: String::from("zh-Hans"),
        locale_fallback_chain: vec![String::from("zh-Hans"), String::from("en-US")],
        tags: BTreeSet::from([String::from("act1"), String::from("branch_a")]),
        metadata: BTreeMap::from([(String::from("source"), String::from("choice"))]),
        state_blake3_hex: String::from(
            "2222222222222222222222222222222222222222222222222222222222222222",
        ),
        content_blake3_hex: String::from(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
        state_digest_verified: true,
        content_digest_verified: true,
        quarantined: false,
    }
}

fn make_snapshot_seq3_chapter2() -> NarrativeDialogueStateRecordInput {
    let mut variables = BTreeMap::new();
    variables.insert(
        String::from("trust_level"),
        NarrativeDialogueVarValueView::Int(30),
    );
    variables.insert(
        String::from("shrine_blessing"),
        NarrativeDialogueVarValueView::Tag(String::from("buff:lunar")),
    );

    NarrativeDialogueStateRecordInput {
        snapshot_seq: 3,
        sim_tick: 410,
        graph_id: String::from("dlg.act2.shrine"),
        chapter_id: String::from("chapter.02"),
        current_node_id: String::from("node.shrine_altar"),
        visited_nodes: BTreeSet::from([
            String::from("node.shrine_entry"),
            String::from("node.shrine_altar"),
        ]),
        variables,
        active_locale: String::from("ja-JP"),
        locale_fallback_chain: vec![String::from("ja-JP"), String::from("en-US")],
        tags: BTreeSet::from([String::from("act2")]),
        metadata: BTreeMap::new(),
        state_blake3_hex: String::from(
            "3333333333333333333333333333333333333333333333333333333333333333",
        ),
        content_blake3_hex: String::from(
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        ),
        state_digest_verified: true,
        content_digest_verified: true,
        quarantined: false,
    }
}

fn make_snapshot_seq5_tampered() -> NarrativeDialogueStateRecordInput {
    let mut variables = BTreeMap::new();
    variables.insert(
        String::from("trust_level"),
        NarrativeDialogueVarValueView::Int(999),
    );

    NarrativeDialogueStateRecordInput {
        snapshot_seq: 5,
        sim_tick: 500,
        graph_id: String::from("dlg.act2.shrine"),
        chapter_id: String::from("chapter.02"),
        current_node_id: String::from("node.missing_from_visited"),
        visited_nodes: BTreeSet::from([String::from("node.shrine_entry")]),
        variables,
        active_locale: String::from("zh-Hans"),
        locale_fallback_chain: vec![String::from("zh-Hans"), String::from("zh-Hans")],
        tags: BTreeSet::from([String::from("corrupt")]),
        metadata: BTreeMap::new(),
        state_blake3_hex: String::from(
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        ),
        content_blake3_hex: String::from(
            "badc0ffebadc0ffebadc0ffebadc0ffebadc0ffebadc0ffebadc0ffebadc0ffe",
        ),
        state_digest_verified: false,
        content_digest_verified: false,
        quarantined: false,
    }
}

#[test]
fn narrative_dialogue_state_panel_full_projection_diff_and_healthy_metrics() {
    let input = NarrativeDialogueStatePanelInput::new()
        .with_active_sequence(Some(2))
        .with_snapshots(vec![make_snapshot_seq1(), make_snapshot_seq2()])
        .with_max_history_limit(16);

    let snapshot =
        NarrativeDialogueStatePanel::project(&input).expect("project healthy dialogue states");
    assert_eq!(
        snapshot.schema_version,
        NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION
    );
    assert_eq!(snapshot.active_sequence, Some(2));
    assert!(snapshot.verify_state_hash());

    assert_eq!(snapshot.snapshots.len(), 2);
    let active = &snapshot.snapshots[0];
    assert_eq!(active.snapshot_seq, 2);
    assert!(active.is_active);
    assert_eq!(active.graph_id, "dlg.act1.gate");
    assert_eq!(active.chapter_id, "chapter.01");
    assert_eq!(active.current_node_id, "node.captain_choice");
    assert!(active.current_node_visited);
    assert_eq!(active.visited_node_count, 3);
    assert_eq!(active.total_variable_count, 6);
    assert_eq!(active.displayed_variable_count, 6);
    assert_eq!(active.active_locale, "zh-Hans");
    assert_eq!(
        active.locale_fallback_chain,
        vec![String::from("zh-Hans"), String::from("en-US")]
    );
    assert_eq!(
        active.integrity_status,
        NarrativeDialogueIntegrityStatus::Valid
    );
    assert_eq!(active.variable_type_counts.get("Int"), Some(&1));
    assert_eq!(active.variable_type_counts.get("Bool"), Some(&2));
    assert_eq!(active.variable_type_counts.get("Str"), Some(&1));
    assert_eq!(active.variable_type_counts.get("FixedPermille"), Some(&1));
    assert_eq!(active.variable_type_counts.get("Tag"), Some(&1));

    assert_eq!(snapshot.summary.total_snapshot_count, 2);
    assert_eq!(snapshot.summary.valid_snapshot_count, 2);
    assert_eq!(snapshot.summary.anomalous_snapshot_count, 0);
    assert_eq!(snapshot.summary.tampered_snapshot_count, 0);
    assert_eq!(snapshot.summary.oldest_sequence, Some(1));
    assert_eq!(snapshot.summary.latest_sequence, Some(2));
    assert_eq!(snapshot.summary.active_variable_count, 6);
    assert_eq!(snapshot.summary.active_visited_node_count, 3);
    assert_eq!(snapshot.summary.history_utilization_bps, Some(1_250));
    assert_eq!(
        snapshot.summary.digest_integrity_bps,
        NARRATIVE_DIALOGUE_STATE_BPS_SCALE
    );
    assert_eq!(
        snapshot.summary.valid_snapshot_bps,
        NARRATIVE_DIALOGUE_STATE_BPS_SCALE
    );
    assert_eq!(
        snapshot.summary.health_status,
        NarrativeDialogueHealthStatus::Healthy
    );
    assert_eq!(snapshot.summary.health_score_permille, 1000);

    let diff = snapshot
        .version_diff
        .as_ref()
        .expect("auto diff seq 1 -> seq 2");
    assert_eq!(diff.from_seq, 1);
    assert_eq!(diff.to_seq, 2);
    assert_eq!(diff.sim_tick_delta, 140);
    assert!(!diff.graph_changed);
    assert!(!diff.chapter_changed);
    assert!(diff.node_migrated);
    assert_eq!(diff.from_node_id, "node.entry");
    assert_eq!(diff.to_node_id, "node.captain_choice");
    assert_eq!(
        diff.newly_visited_nodes,
        vec![
            String::from("node.captain_choice"),
            String::from("node.guard_check")
        ]
    );
    assert!(diff.unvisited_nodes.is_empty());
    assert!(diff.locale_changed);
    assert_eq!(diff.from_locale, "en-US");
    assert_eq!(diff.to_locale, "zh-Hans");
    assert!(diff.locale_fallback_chain_changed);
    assert_eq!(diff.added_variable_count, 2);
    assert_eq!(diff.removed_variable_count, 1);
    assert_eq!(diff.modified_variable_count, 3);
    assert_eq!(diff.unchanged_variable_count, 1);
    assert!(!diff.is_empty());
    assert_eq!(diff.diff_blake3_hex.len(), 64);
}

#[test]
fn narrative_dialogue_state_panel_alerts_tamper_quarantine_and_severity_classification() {
    assert_eq!(
        classify_narrative_dialogue_alert_severity(NarrativeDialogueAlertKind::SequenceGapDetected),
        NarrativeDialoguePanelSeverity::Info
    );
    assert_eq!(
        classify_narrative_dialogue_alert_severity(NarrativeDialogueAlertKind::EmptyFallbackChain),
        NarrativeDialoguePanelSeverity::Warning
    );
    assert_eq!(
        classify_narrative_dialogue_alert_severity(
            NarrativeDialogueAlertKind::CurrentNodeNotVisited
        ),
        NarrativeDialoguePanelSeverity::Error
    );
    assert_eq!(
        classify_narrative_dialogue_alert_severity(NarrativeDialogueAlertKind::StateDigestMismatch),
        NarrativeDialoguePanelSeverity::Critical
    );
    assert_eq!(
        classify_narrative_dialogue_integrity_severity(NarrativeDialogueIntegrityStatus::Valid),
        NarrativeDialoguePanelSeverity::Info
    );
    assert_eq!(
        classify_narrative_dialogue_integrity_severity(
            NarrativeDialogueIntegrityStatus::StructuralAnomaly
        ),
        NarrativeDialoguePanelSeverity::Error
    );
    assert_eq!(
        classify_narrative_dialogue_integrity_severity(NarrativeDialogueIntegrityStatus::Tampered),
        NarrativeDialoguePanelSeverity::Critical
    );

    let input = NarrativeDialogueStatePanelInput::new()
        .with_active_sequence(Some(5))
        .with_snapshots(vec![
            make_snapshot_seq1(),
            make_snapshot_seq2(),
            make_snapshot_seq2(),
            make_snapshot_seq3_chapter2(),
            make_snapshot_seq5_tampered(),
        ])
        .with_quarantined_records(vec![NarrativeDialogueQuarantineInput {
            sequence: Some(4),
            original_path: String::from("history/seq_00000000000000000004.narrative_dialogue.ron"),
            quarantined_path: String::from("quarantine/seq_4.corrupt.quarantine"),
            raw_blake3_hex: String::from("deadbeef"),
            error_code: String::from("NDS_INTEGRITY_MISMATCH"),
            reason: String::from("state_blake3_hex tampered on disk"),
        }])
        .with_recovery(NarrativeDialogueRecoveryInput {
            active_recovery_source: NarrativeDialogueRecoverySourceView::BackupFile,
            active_seq: Some(5),
            removed_temp_files: vec![String::from("active.tmp")],
            cleaned_backups: vec![String::from("history/seq_2.bak")],
            restored_history_sequences: vec![2],
            quarantined_files: Vec::new(),
            pruned_quarantine_files: Vec::new(),
        });

    let snapshot =
        NarrativeDialogueStatePanel::project(&input).expect("project tampered dialogue states");
    assert_eq!(
        snapshot.summary.health_status,
        NarrativeDialogueHealthStatus::Unhealthy
    );
    assert!(snapshot.summary.health_score_permille < 1000);
    assert_eq!(
        snapshot.summary.highest_severity,
        Some(NarrativeDialoguePanelSeverity::Critical)
    );
    assert_eq!(snapshot.summary.valid_snapshot_count, 3);
    assert_eq!(snapshot.summary.anomalous_snapshot_count, 1);
    assert_eq!(snapshot.summary.tampered_snapshot_count, 1);
    assert_eq!(snapshot.summary.digest_integrity_bps, 7_500);
    assert_eq!(snapshot.summary.valid_snapshot_bps, 7_500);
    assert_eq!(snapshot.summary.quarantined_record_count, 1);
    assert_eq!(snapshot.summary.removed_temp_file_count, 1);
    assert_eq!(snapshot.summary.cleaned_backup_count, 1);
    assert_eq!(snapshot.summary.restored_history_count, 1);

    let kinds: BTreeSet<NarrativeDialogueAlertKind> =
        snapshot.alerts.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&NarrativeDialogueAlertKind::DuplicateSnapshotSequence));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::SequenceGapDetected));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::ActiveSnapshotCompromised));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::StateDigestMismatch));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::ContentDigestMismatch));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::CurrentNodeNotVisited));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::DuplicateFallbackLocale));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::QuarantinedArtifactRecord));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::RecoveryRestoredFromFallback));
    assert!(kinds.contains(&NarrativeDialogueAlertKind::RecoveryArtifactsCleaned));
}

#[test]
fn narrative_dialogue_state_panel_multidimensional_filtering_sorting_and_arbitrary_diff() {
    let input = NarrativeDialogueStatePanelInput::new()
        .with_active_sequence(Some(2))
        .with_snapshots(vec![
            make_snapshot_seq1(),
            make_snapshot_seq2(),
            make_snapshot_seq3_chapter2(),
            make_snapshot_seq5_tampered(),
        ]);

    let mut panel = NarrativeDialogueStatePanel::from_input(&input).expect("init panel");

    let by_asc = panel
        .apply_filter(
            NarrativeDialogueStateFilter::new()
                .with_sort_order(NarrativeDialogueSortOrder::SequenceAsc),
        )
        .snapshots
        .iter()
        .map(|r| r.snapshot_seq)
        .collect::<Vec<_>>();
    assert_eq!(by_asc, vec![1, 2, 3, 5]);

    let by_chapter = panel
        .apply_filter(
            NarrativeDialogueStateFilter::new()
                .with_sort_order(NarrativeDialogueSortOrder::ChapterNodeAsc),
        )
        .snapshots
        .iter()
        .map(|r| r.snapshot_seq)
        .collect::<Vec<_>>();
    assert_eq!(by_chapter, vec![2, 1, 5, 3]);

    let by_vars = panel
        .apply_filter(
            NarrativeDialogueStateFilter::new()
                .with_sort_order(NarrativeDialogueSortOrder::VariableCountDesc),
        )
        .snapshots
        .iter()
        .map(|r| r.snapshot_seq)
        .collect::<Vec<_>>();
    assert_eq!(by_vars, vec![2, 1, 3, 5]);

    let by_visited = panel
        .apply_filter(
            NarrativeDialogueStateFilter::new()
                .with_sort_order(NarrativeDialogueSortOrder::VisitedNodeCountDesc),
        )
        .snapshots
        .iter()
        .map(|r| r.snapshot_seq)
        .collect::<Vec<_>>();
    assert_eq!(by_visited, vec![2, 3, 5, 1]);

    let by_risk = panel
        .apply_filter(
            NarrativeDialogueStateFilter::new()
                .with_sort_order(NarrativeDialogueSortOrder::IntegrityRiskDesc),
        )
        .snapshots
        .iter()
        .map(|r| r.snapshot_seq)
        .collect::<Vec<_>>();
    assert_eq!(by_risk, vec![5, 3, 2, 1]);

    let filtered_chapter_node = panel.apply_filter(
        NarrativeDialogueStateFilter::new()
            .with_chapter_id_filter("CHAPTER.01")
            .with_node_id_filter("node.guard_check"),
    );
    assert_eq!(filtered_chapter_node.snapshots.len(), 1);
    assert_eq!(filtered_chapter_node.snapshots[0].snapshot_seq, 2);

    let filtered_var_type = panel.apply_filter(
        NarrativeDialogueStateFilter::new()
            .with_variable_type_filter(NarrativeDialogueVarTypeView::FixedPermille)
            .with_variable_name_filter("reputation")
            .with_variable_sort_order(NarrativeDialogueVariableSortOrder::TypeThenKeyAsc),
    );
    assert_eq!(filtered_var_type.snapshots.len(), 2);
    assert!(filtered_var_type.snapshots.iter().all(|s| {
        s.displayed_variable_count == 1
            && s.variables[0].key == "reputation_ratio"
            && s.variables[0].var_type == NarrativeDialogueVarTypeView::FixedPermille
    }));

    let filtered_tampered = panel.apply_filter(
        NarrativeDialogueStateFilter::new()
            .with_only_anomalous_or_tampered(true)
            .with_integrity_status_filter(NarrativeDialogueIntegrityStatus::Tampered)
            .with_min_alert_severity(NarrativeDialoguePanelSeverity::Critical),
    );
    assert_eq!(filtered_tampered.snapshots.len(), 1);
    assert_eq!(filtered_tampered.snapshots[0].snapshot_seq, 5);
    assert!(
        filtered_tampered
            .alerts
            .iter()
            .all(|a| a.severity == NarrativeDialoguePanelSeverity::Critical)
    );

    let filtered_diff = panel.apply_filter(
        NarrativeDialogueStateFilter::new()
            .with_diff_kind_filter(NarrativeDialogueDiffKind::Added)
            .with_search_query("secret"),
    );
    let diff = filtered_diff
        .version_diff
        .as_ref()
        .expect("filtered version diff");
    assert_eq!(diff.variable_diffs.len(), 1);
    assert_eq!(diff.variable_diffs[0].key, "unlocked_secret");

    let _ = panel.reset_filter();
    assert!(panel.filter().is_unfiltered());
    assert_eq!(panel.snapshot().snapshots.len(), 4);

    let cross_chapter = panel
        .set_compare_pair(1, 3)
        .expect("compare seq 1 and seq 3");
    let diff_1_3 = cross_chapter
        .version_diff
        .as_ref()
        .expect("diff seq 1 -> seq 3");
    assert_eq!(diff_1_3.from_seq, 1);
    assert_eq!(diff_1_3.to_seq, 3);
    assert!(diff_1_3.graph_changed);
    assert!(diff_1_3.chapter_changed);
    assert!(diff_1_3.node_migrated);
    assert!(diff_1_3.locale_changed);
    assert_eq!(diff_1_3.from_locale, "en-US");
    assert_eq!(diff_1_3.to_locale, "ja-JP");
    assert!(cross_chapter.verify_state_hash());

    assert!(panel.compare_sequences(1, 999).is_err());
}

#[test]
fn narrative_dialogue_state_panel_cross_input_order_determinism() {
    let input_a = NarrativeDialogueStatePanelInput::new()
        .with_active_sequence(Some(2))
        .with_snapshots(vec![
            make_snapshot_seq1(),
            make_snapshot_seq2(),
            make_snapshot_seq3_chapter2(),
            make_snapshot_seq5_tampered(),
        ])
        .with_recovery(NarrativeDialogueRecoveryInput {
            active_recovery_source: NarrativeDialogueRecoverySourceView::PrimaryIntact,
            active_seq: Some(2),
            removed_temp_files: vec![String::from("a.tmp"), String::from("b.tmp")],
            cleaned_backups: vec![String::from("x.bak"), String::from("y.bak")],
            restored_history_sequences: vec![1, 2],
            quarantined_files: Vec::new(),
            pruned_quarantine_files: Vec::new(),
        });

    let input_b = NarrativeDialogueStatePanelInput::new()
        .with_active_sequence(Some(2))
        .with_snapshots(vec![
            make_snapshot_seq5_tampered(),
            make_snapshot_seq3_chapter2(),
            make_snapshot_seq2(),
            make_snapshot_seq1(),
        ])
        .with_recovery(NarrativeDialogueRecoveryInput {
            active_recovery_source: NarrativeDialogueRecoverySourceView::PrimaryIntact,
            active_seq: Some(2),
            removed_temp_files: vec![String::from("b.tmp"), String::from("a.tmp")],
            cleaned_backups: vec![String::from("y.bak"), String::from("x.bak")],
            restored_history_sequences: vec![2, 1],
            quarantined_files: Vec::new(),
            pruned_quarantine_files: Vec::new(),
        });

    let snap_a = NarrativeDialogueStatePanel::project(&input_a).expect("project a");
    let snap_b = NarrativeDialogueStatePanel::project(&input_b).expect("project b");

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
    assert_eq!(
        snap_a.to_canonical_ron().expect("ron a"),
        snap_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        snap_a.to_canonical_json().expect("json a"),
        snap_b.to_canonical_json().expect("json b")
    );
}

#[test]
fn narrative_dialogue_state_panel_ron_json_roundtrip_tamper_detection_and_into_buffer_parity() {
    let input = NarrativeDialogueStatePanelInput::new()
        .with_active_sequence(Some(2))
        .with_snapshots(vec![make_snapshot_seq1(), make_snapshot_seq2()])
        .with_max_history_limit(8);

    let panel = NarrativeDialogueStatePanel::from_input(&input).expect("init panel");
    let snap = panel.snapshot();

    let ron = panel.to_canonical_ron().expect("to_canonical_ron");
    assert!(!ron.contains('\r'));
    assert!(ron.ends_with('\n'));
    let parsed_ron = NarrativeDialogueStatePanelSnapshot::from_ron_str(&ron).expect("from_ron_str");
    assert_eq!(&parsed_ron, snap);

    let tampered_ron = ron.replacen("node.captain_choice", "node.evil_tamper", 1);
    assert_ne!(tampered_ron, ron);
    assert!(NarrativeDialogueStatePanelSnapshot::from_ron_str(&tampered_ron).is_err());

    let json_pretty = panel.to_canonical_json().expect("to_canonical_json");
    assert!(!json_pretty.contains('\r'));
    assert!(json_pretty.ends_with('\n'));
    let parsed_json =
        NarrativeDialogueStatePanelSnapshot::from_json_str(&json_pretty).expect("from_json_str");
    assert_eq!(&parsed_json, snap);

    let json_compact = panel
        .to_deterministic_json(false)
        .expect("to_deterministic_json compact");
    assert!(!json_compact.contains('\r'));
    assert!(json_compact.ends_with('\n'));
    let parsed_compact = NarrativeDialogueStatePanelSnapshot::from_json_str(&json_compact)
        .expect("from_json_str compact");
    assert_eq!(&parsed_compact, snap);

    let tampered_json = json_pretty.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1);
    assert!(NarrativeDialogueStatePanelSnapshot::from_json_str(&tampered_json).is_err());

    let summary_text = panel.one_click_diagnostic_summary();
    assert!(!summary_text.contains('\r'));
    assert!(summary_text.contains("Narrative Dialogue State & Variable Snapshot Summary"));
    assert!(summary_text.contains("active_branch: graph=dlg.act1.gate"));
    assert!(summary_text.contains("diff[1->2]"));

    let mut ron_buf = String::with_capacity(ron.len() + 256);
    let ron_cap_before = ron_buf.capacity();
    ron_buf.push_str("stale_prefix");
    panel
        .to_canonical_ron_into(&mut ron_buf)
        .expect("to_canonical_ron_into");
    assert_eq!(ron_buf, ron);
    assert_eq!(ron_buf.capacity(), ron_cap_before);

    let mut json_buf = String::with_capacity(json_pretty.len() + 256);
    let json_cap_before = json_buf.capacity();
    json_buf.push_str("stale_json");
    panel
        .to_canonical_json_into(&mut json_buf)
        .expect("to_canonical_json_into");
    assert_eq!(json_buf, json_pretty);
    assert_eq!(json_buf.capacity(), json_cap_before);

    let mut compact_buf = String::with_capacity(json_compact.len() + 256);
    let compact_cap_before = compact_buf.capacity();
    compact_buf.push_str("stale_compact");
    panel
        .to_deterministic_json_into(&mut compact_buf, false)
        .expect("to_deterministic_json_into");
    assert_eq!(compact_buf, json_compact);
    assert_eq!(compact_buf.capacity(), compact_cap_before);

    let mut summary_buf = String::with_capacity(summary_text.len() + 128);
    let summary_cap_before = summary_buf.capacity();
    summary_buf.push_str("old_summary");
    panel.one_click_diagnostic_summary_into(&mut summary_buf);
    assert_eq!(summary_buf, summary_text);
    assert_eq!(summary_buf.capacity(), summary_cap_before);
}

#[cfg(feature = "debug-overlay")]
#[test]
fn narrative_dialogue_state_panel_bridges_persist_snapshots_and_recovery_report() {
    use unbound_engine_persist::{
        NarrativeDialogueStateRecoveryReport, NarrativeDialogueStateRecoverySource,
        NarrativeDialogueStateSnapshot, NarrativeDialogueVarValue,
    };

    let mut vars = BTreeMap::new();
    vars.insert(
        String::from("trust_level"),
        NarrativeDialogueVarValue::Int(42),
    );
    vars.insert(
        String::from("met_guard"),
        NarrativeDialogueVarValue::Bool(true),
    );
    vars.insert(
        String::from("reputation_ratio"),
        NarrativeDialogueVarValue::FixedPermille(875),
    );
    vars.insert(
        String::from("faction_stance"),
        NarrativeDialogueVarValue::Tag(String::from("faction:guild.ally")),
    );

    let snap = NarrativeDialogueStateSnapshot::new(
        1,
        360,
        "dlg.act1.gate",
        "chapter.01",
        "node.gate_open",
        [String::from("node.entry"), String::from("node.gate_open")],
        vars,
        "zh-Hans",
        [String::from("zh-Hans"), String::from("en-US")],
        BTreeSet::from([String::from("act1")]),
        BTreeMap::from([(String::from("source"), String::from("persist"))]),
    )
    .expect("valid persist dialogue snapshot");

    let recovery = NarrativeDialogueStateRecoveryReport {
        active_recovery_source: NarrativeDialogueStateRecoverySource::PrimaryIntact,
        active_seq: Some(1),
        removed_temp_files: vec![String::from("active.tmp")],
        cleaned_backups: Vec::new(),
        restored_history_sequences: Vec::new(),
        quarantined_files: Vec::new(),
        pruned_quarantine_files: Vec::new(),
    };

    let input = NarrativeDialogueStatePanelInput::new()
        .with_active_sequence(Some(1))
        .with_snapshots(vec![NarrativeDialogueStateRecordInput::from(&snap)])
        .with_recovery(NarrativeDialogueRecoveryInput::from(&recovery));

    let projected =
        NarrativeDialogueStatePanel::project(&input).expect("project bridged persist snapshot");
    assert_eq!(projected.snapshots.len(), 1);
    assert!(projected.snapshots[0].state_digest_verified);
    assert!(projected.snapshots[0].content_digest_verified);
    assert_eq!(
        projected.snapshots[0].integrity_status,
        NarrativeDialogueIntegrityStatus::Valid
    );
    assert_eq!(projected.snapshots[0].total_variable_count, 4);
    assert_eq!(projected.summary.removed_temp_file_count, 1);
    assert_eq!(
        projected.summary.health_status,
        NarrativeDialogueHealthStatus::Healthy
    );
    assert!(projected.verify_state_hash());
}
