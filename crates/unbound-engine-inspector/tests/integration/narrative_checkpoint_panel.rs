use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    NARRATIVE_CHECKPOINT_BPS_SCALE, NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION,
    NarrativeCheckpointAlertKind, NarrativeCheckpointAnchorInput, NarrativeCheckpointDiffKind,
    NarrativeCheckpointFilter, NarrativeCheckpointHealthStatus, NarrativeCheckpointLifecycleStatus,
    NarrativeCheckpointOrphanAuditInput, NarrativeCheckpointPanel, NarrativeCheckpointPanelInput,
    NarrativeCheckpointPanelSeverity, NarrativeCheckpointPanelSnapshot,
    NarrativeCheckpointQuarantineInput, NarrativeCheckpointRecordInput,
    NarrativeCheckpointRecoveryInput, NarrativeCheckpointRollbackReadiness,
    NarrativeCheckpointSortOrder, NarrativeOrphanAnchorPolicyView,
    classify_narrative_checkpoint_alert_severity, classify_narrative_checkpoint_status_severity,
};

fn make_anchor(
    anchor_key: &str,
    graph_id: &str,
    node_id: &str,
    visit_count: u64,
) -> NarrativeCheckpointAnchorInput {
    NarrativeCheckpointAnchorInput {
        anchor_key: String::from(anchor_key),
        graph_id: String::from(graph_id),
        node_id: String::from(node_id),
        visit_count,
    }
}

fn make_orphan(
    anchor_key: &str,
    previous_graph_id: &str,
    previous_node_id: &str,
    resolved_node_id: Option<&str>,
    policy_applied: NarrativeOrphanAnchorPolicyView,
    reason: &str,
) -> NarrativeCheckpointOrphanAuditInput {
    NarrativeCheckpointOrphanAuditInput {
        anchor_key: String::from(anchor_key),
        previous_graph_id: String::from(previous_graph_id),
        previous_node_id: String::from(previous_node_id),
        resolved_node_id: resolved_node_id.map(String::from),
        policy_applied,
        reason: String::from(reason),
    }
}

fn make_checkpoint_gen1() -> NarrativeCheckpointRecordInput {
    NarrativeCheckpointRecordInput {
        generation: 1,
        sim_tick: 120,
        lifecycle_status: NarrativeCheckpointLifecycleStatus::Committed,
        active_locale: String::from("en-US"),
        locale_bundle_blake3_hex: String::from("bundle_en_v1"),
        orphan_reanchor_policy: NarrativeOrphanAnchorPolicyView::FallbackToLastSafe,
        anchors: vec![
            make_anchor("main_quest", "chapter_1", "intro_camp", 2),
            make_anchor("side_smith", "blacksmith", "forge_greet", 1),
        ],
        orphan_audit_entries: Vec::new(),
        tags: BTreeSet::from([String::from("baseline"), String::from("ch1")]),
        metadata: BTreeMap::from([(String::from("trigger"), String::from("boot"))]),
        content_blake3_hex: String::from("cp_digest_gen1"),
        digest_verified: true,
        restored_from_generation: None,
    }
}

fn make_checkpoint_gen2() -> NarrativeCheckpointRecordInput {
    NarrativeCheckpointRecordInput {
        generation: 2,
        sim_tick: 240,
        lifecycle_status: NarrativeCheckpointLifecycleStatus::Active,
        active_locale: String::from("zh-CN"),
        locale_bundle_blake3_hex: String::from("bundle_zh_v2"),
        orphan_reanchor_policy: NarrativeOrphanAnchorPolicyView::FallbackToLastSafe,
        anchors: vec![
            make_anchor("main_quest", "chapter_1", "forest_gate", 5),
            make_anchor("side_smith", "blacksmith", "forge_greet", 1),
            make_anchor("tavern_rumor", "tavern", "bartender_hint", 1),
        ],
        orphan_audit_entries: vec![make_orphan(
            "main_quest",
            "chapter_1",
            "removed_bridge",
            Some("forest_gate"),
            NarrativeOrphanAnchorPolicyView::FallbackToLastSafe,
            "node removed during hot reload; re-anchored to last safe node",
        )],
        tags: BTreeSet::from([String::from("hot-reload"), String::from("ch1")]),
        metadata: BTreeMap::from([(String::from("trigger"), String::from("locale_switch"))]),
        content_blake3_hex: String::from("cp_digest_gen2"),
        digest_verified: true,
        restored_from_generation: None,
    }
}

fn make_checkpoint_gen3_rolled_back() -> NarrativeCheckpointRecordInput {
    NarrativeCheckpointRecordInput {
        generation: 3,
        sim_tick: 300,
        lifecycle_status: NarrativeCheckpointLifecycleStatus::RolledBack,
        active_locale: String::from("en-US"),
        locale_bundle_blake3_hex: String::from("bundle_en_v1"),
        orphan_reanchor_policy: NarrativeOrphanAnchorPolicyView::FallbackToEntry,
        anchors: vec![make_anchor("main_quest", "chapter_1", "intro_camp", 2)],
        orphan_audit_entries: Vec::new(),
        tags: BTreeSet::from([String::from("rollback")]),
        metadata: BTreeMap::from([(String::from("restored_from_generation"), String::from("1"))]),
        content_blake3_hex: String::from("cp_digest_gen3"),
        digest_verified: true,
        restored_from_generation: Some(1),
    }
}

fn make_checkpoint_gen5_quarantined_corrupt() -> NarrativeCheckpointRecordInput {
    NarrativeCheckpointRecordInput {
        generation: 5,
        sim_tick: 450,
        lifecycle_status: NarrativeCheckpointLifecycleStatus::Quarantined,
        active_locale: String::from("ja-JP"),
        locale_bundle_blake3_hex: String::from("bundle_ja_v5"),
        orphan_reanchor_policy: NarrativeOrphanAnchorPolicyView::FailHard,
        anchors: vec![make_anchor("main_quest", "chapter_2", "shrine_entry", 3)],
        orphan_audit_entries: vec![make_orphan(
            "side_shrine",
            "chapter_2",
            "deleted_altar",
            None,
            NarrativeOrphanAnchorPolicyView::FailHard,
            "strict policy rejected missing node",
        )],
        tags: BTreeSet::from([String::from("corrupt")]),
        metadata: BTreeMap::new(),
        content_blake3_hex: String::from("cp_digest_gen5_tampered"),
        digest_verified: false,
        restored_from_generation: None,
    }
}

#[test]
fn narrative_checkpoint_panel_full_projection_diff_and_healthy_metrics() {
    let input = NarrativeCheckpointPanelInput::new()
        .with_active_generation(Some(2))
        .with_checkpoints(vec![make_checkpoint_gen1(), make_checkpoint_gen2()])
        .with_max_checkpoints_limit(16);

    let snapshot = NarrativeCheckpointPanel::project(&input).expect("project healthy checkpoints");
    assert_eq!(
        snapshot.schema_version,
        NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION
    );
    assert_eq!(snapshot.active_generation, Some(2));
    assert!(snapshot.verify_state_hash());

    assert_eq!(snapshot.checkpoints.len(), 2);
    assert_eq!(snapshot.checkpoints[0].generation, 2);
    assert!(snapshot.checkpoints[0].is_active);
    assert_eq!(
        snapshot.checkpoints[0].lifecycle_status,
        NarrativeCheckpointLifecycleStatus::Active
    );
    assert!(!snapshot.checkpoints[0].rollback_eligible);
    assert_eq!(
        snapshot.checkpoints[0].anchor_survival_bps,
        NARRATIVE_CHECKPOINT_BPS_SCALE
    );
    assert_eq!(snapshot.checkpoints[0].graph_count, 3);
    assert_eq!(snapshot.checkpoints[0].total_visit_count, 7);

    assert_eq!(snapshot.checkpoints[1].generation, 1);
    assert!(!snapshot.checkpoints[1].is_active);
    assert_eq!(
        snapshot.checkpoints[1].lifecycle_status,
        NarrativeCheckpointLifecycleStatus::Committed
    );
    assert!(snapshot.checkpoints[1].rollback_eligible);

    assert_eq!(snapshot.summary.total_checkpoint_count, 2);
    assert_eq!(snapshot.summary.active_count, 1);
    assert_eq!(snapshot.summary.committed_count, 1);
    assert_eq!(snapshot.summary.rolled_back_count, 0);
    assert_eq!(snapshot.summary.quarantined_checkpoint_count, 0);
    assert_eq!(snapshot.summary.valid_digest_count, 2);
    assert_eq!(snapshot.summary.invalid_digest_count, 0);
    assert_eq!(snapshot.summary.rollback_eligible_count, 1);
    assert_eq!(snapshot.summary.oldest_generation, Some(1));
    assert_eq!(snapshot.summary.latest_generation, Some(2));
    assert_eq!(snapshot.summary.ring_utilization_bps, Some(1_250));
    assert_eq!(
        snapshot.summary.commit_success_bps,
        NARRATIVE_CHECKPOINT_BPS_SCALE
    );
    assert_eq!(
        snapshot.summary.digest_integrity_bps,
        NARRATIVE_CHECKPOINT_BPS_SCALE
    );
    assert_eq!(
        snapshot.summary.reanchor_success_bps,
        NARRATIVE_CHECKPOINT_BPS_SCALE
    );
    assert_eq!(
        snapshot.summary.health_status,
        NarrativeCheckpointHealthStatus::Healthy
    );
    assert_eq!(snapshot.summary.health_score_permille, 1000);

    let diff = snapshot
        .version_diff
        .as_ref()
        .expect("auto diff gen 1 -> gen 2");
    assert_eq!(diff.from_generation, 1);
    assert_eq!(diff.to_generation, 2);
    assert_eq!(diff.sim_tick_delta, 120);
    assert!(diff.locale_changed);
    assert_eq!(diff.from_locale, "en-US");
    assert_eq!(diff.to_locale, "zh-CN");
    assert!(diff.locale_bundle_changed);
    assert!(!diff.policy_changed);
    assert_eq!(diff.added_anchor_count, 1);
    assert_eq!(diff.removed_anchor_count, 0);
    assert_eq!(diff.modified_anchor_count, 1);
    assert_eq!(diff.unchanged_anchor_count, 1);
    assert_eq!(diff.orphan_audit_count_delta, 1);
    assert_eq!(diff.added_tags, vec![String::from("hot-reload")]);
    assert_eq!(diff.removed_tags, vec![String::from("baseline")]);
    assert!(!diff.is_empty());
    assert_eq!(diff.diff_blake3_hex.len(), 64);

    let preflight = snapshot
        .rollback_preflight
        .as_ref()
        .expect("auto preflight to gen 1");
    assert_eq!(preflight.target_generation, 1);
    assert_eq!(
        preflight.readiness,
        NarrativeCheckpointRollbackReadiness::ReadyWithWarnings
    );
    assert!(preflight.readiness.is_executable());
    assert!(preflight.blocking_reasons.is_empty());
    assert!(preflight.locale_changes);
    assert!(preflight.locale_bundle_changes);
    assert!(preflight.sim_tick_regresses);
    assert_eq!(preflight.removed_anchor_count, 1);
    assert_eq!(preflight.modified_anchor_count, 1);
    assert_eq!(preflight.affected_anchor_count, 2);
}

#[test]
fn narrative_checkpoint_panel_alerts_quarantine_and_severity_classification() {
    assert_eq!(
        classify_narrative_checkpoint_alert_severity(
            NarrativeCheckpointAlertKind::GenerationGapDetected
        ),
        NarrativeCheckpointPanelSeverity::Info
    );
    assert_eq!(
        classify_narrative_checkpoint_alert_severity(
            NarrativeCheckpointAlertKind::UnresolvedOrphanAnchor
        ),
        NarrativeCheckpointPanelSeverity::Warning
    );
    assert_eq!(
        classify_narrative_checkpoint_alert_severity(
            NarrativeCheckpointAlertKind::QuarantinedCheckpointRecord
        ),
        NarrativeCheckpointPanelSeverity::Error
    );
    assert_eq!(
        classify_narrative_checkpoint_alert_severity(
            NarrativeCheckpointAlertKind::CheckpointDigestMismatch
        ),
        NarrativeCheckpointPanelSeverity::Critical
    );
    assert_eq!(
        classify_narrative_checkpoint_status_severity(NarrativeCheckpointLifecycleStatus::Active),
        NarrativeCheckpointPanelSeverity::Info
    );
    assert_eq!(
        classify_narrative_checkpoint_status_severity(
            NarrativeCheckpointLifecycleStatus::RolledBack
        ),
        NarrativeCheckpointPanelSeverity::Warning
    );
    assert_eq!(
        classify_narrative_checkpoint_status_severity(
            NarrativeCheckpointLifecycleStatus::Quarantined
        ),
        NarrativeCheckpointPanelSeverity::Error
    );

    let input = NarrativeCheckpointPanelInput::new()
        .with_active_generation(Some(2))
        .with_checkpoints(vec![
            make_checkpoint_gen1(),
            make_checkpoint_gen2(),
            make_checkpoint_gen2(),
            make_checkpoint_gen3_rolled_back(),
            make_checkpoint_gen5_quarantined_corrupt(),
        ])
        .with_quarantined_records(vec![NarrativeCheckpointQuarantineInput {
            generation: Some(5),
            original_path: String::from("checkpoints/gen_00000005.checkpoint.ron"),
            quarantined_path: String::from("quarantine/gen_00000005.checkpoint.ron"),
            raw_blake3_hex: String::from("deadbeef"),
            error_code: String::from("DIGEST_MISMATCH"),
            reason: String::from("content_blake3_hex tampered"),
        }])
        .with_recovery(NarrativeCheckpointRecoveryInput {
            removed_temp_files: vec![String::from("checkpoints/gen_00000006.checkpoint.ron.tmp")],
            restored_checkpoints: vec![2],
            index_restored: true,
            cleaned_backups: vec![String::from("checkpoint_index.ron.bak")],
            removed_corrupted_or_orphaned_files: vec![String::from(
                "checkpoints/gen_00000006.checkpoint.ron",
            )],
        })
        .with_rollback_target(5);

    let snapshot = NarrativeCheckpointPanel::project(&input).expect("project degraded/unhealthy");
    assert_eq!(
        snapshot.summary.health_status,
        NarrativeCheckpointHealthStatus::Unhealthy
    );
    assert!(snapshot.summary.health_score_permille < 1000);
    assert_eq!(
        snapshot.summary.highest_severity,
        Some(NarrativeCheckpointPanelSeverity::Critical)
    );
    assert_eq!(snapshot.summary.active_count, 1);
    assert_eq!(snapshot.summary.committed_count, 1);
    assert_eq!(snapshot.summary.rolled_back_count, 1);
    assert_eq!(snapshot.summary.quarantined_checkpoint_count, 1);
    assert_eq!(snapshot.summary.valid_digest_count, 3);
    assert_eq!(snapshot.summary.invalid_digest_count, 1);
    assert_eq!(snapshot.summary.commit_success_bps, 7_500);
    assert_eq!(snapshot.summary.digest_integrity_bps, 7_500);
    assert_eq!(snapshot.summary.reanchor_success_bps, 5_000);
    assert_eq!(snapshot.summary.quarantined_record_count, 2);
    assert_eq!(snapshot.summary.removed_temp_file_count, 1);
    assert_eq!(snapshot.summary.cleaned_backup_count, 1);
    assert_eq!(snapshot.summary.restored_checkpoint_count, 1);
    assert!(snapshot.summary.index_restored);

    let kinds: BTreeSet<NarrativeCheckpointAlertKind> =
        snapshot.alerts.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::DuplicateCheckpointGeneration));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::GenerationGapDetected));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::CheckpointDigestMismatch));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::QuarantinedCheckpointRecord));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::UnresolvedOrphanAnchor));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::FailHardOrphanPolicyActive));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::RollbackBlocked));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::RecoveryIndexRestored));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::RecoveryCheckpointsRestored));
    assert!(kinds.contains(&NarrativeCheckpointAlertKind::RecoveryArtifactsCleaned));

    let preflight = snapshot
        .rollback_preflight
        .as_ref()
        .expect("blocked rollback preflight");
    assert_eq!(
        preflight.readiness,
        NarrativeCheckpointRollbackReadiness::Blocked
    );
    assert!(!preflight.readiness.is_executable());
    assert_eq!(preflight.blocking_reasons.len(), 2);
}

#[test]
fn narrative_checkpoint_panel_multidimensional_filtering_sorting_and_preflight_variants() {
    let input = NarrativeCheckpointPanelInput::new()
        .with_active_generation(Some(2))
        .with_checkpoints(vec![
            make_checkpoint_gen1(),
            make_checkpoint_gen2(),
            make_checkpoint_gen3_rolled_back(),
            make_checkpoint_gen5_quarantined_corrupt(),
        ]);

    let mut panel = NarrativeCheckpointPanel::from_input(&input).expect("init panel");

    let by_asc = panel
        .apply_filter(
            NarrativeCheckpointFilter::new()
                .with_sort_order(NarrativeCheckpointSortOrder::GenerationAsc),
        )
        .checkpoints
        .iter()
        .map(|r| r.generation)
        .collect::<Vec<_>>();
    assert_eq!(by_asc, vec![1, 2, 3, 5]);

    let by_tick = panel
        .apply_filter(
            NarrativeCheckpointFilter::new()
                .with_sort_order(NarrativeCheckpointSortOrder::SimTickDesc),
        )
        .checkpoints
        .iter()
        .map(|r| r.generation)
        .collect::<Vec<_>>();
    assert_eq!(by_tick, vec![5, 3, 2, 1]);

    let by_anchors = panel
        .apply_filter(
            NarrativeCheckpointFilter::new()
                .with_sort_order(NarrativeCheckpointSortOrder::AnchorCountDesc),
        )
        .checkpoints
        .iter()
        .map(|r| r.generation)
        .collect::<Vec<_>>();
    assert_eq!(by_anchors, vec![2, 1, 5, 3]);

    let by_orphans = panel
        .apply_filter(
            NarrativeCheckpointFilter::new()
                .with_sort_order(NarrativeCheckpointSortOrder::OrphanAuditCountDesc),
        )
        .checkpoints
        .iter()
        .map(|r| r.generation)
        .collect::<Vec<_>>();
    assert_eq!(by_orphans, vec![5, 2, 3, 1]);

    let by_status = panel
        .apply_filter(
            NarrativeCheckpointFilter::new()
                .with_sort_order(NarrativeCheckpointSortOrder::LifecycleStatusAsc),
        )
        .checkpoints
        .iter()
        .map(|r| r.generation)
        .collect::<Vec<_>>();
    assert_eq!(by_status, vec![2, 1, 3, 5]);

    let filtered_locale = panel.apply_filter(
        NarrativeCheckpointFilter::new()
            .with_locale_filter("ZH-cn")
            .with_only_active(true),
    );
    assert_eq!(filtered_locale.checkpoints.len(), 1);
    assert_eq!(filtered_locale.checkpoints[0].generation, 2);

    let filtered_rollback = panel.apply_filter(
        NarrativeCheckpointFilter::new()
            .with_only_rollback_eligible(true)
            .with_generation_range(Some(1), Some(3)),
    );
    let eligible_gens: Vec<u64> = filtered_rollback
        .checkpoints
        .iter()
        .map(|r| r.generation)
        .collect();
    assert_eq!(eligible_gens, vec![3, 1]);

    let filtered_corrupt = panel.apply_filter(
        NarrativeCheckpointFilter::new()
            .with_status_filter(NarrativeCheckpointLifecycleStatus::Quarantined)
            .with_policy_filter(NarrativeOrphanAnchorPolicyView::FailHard)
            .with_only_digest_invalid(true)
            .with_only_with_orphans(true)
            .with_tag_filter("corrupt")
            .with_min_alert_severity(NarrativeCheckpointPanelSeverity::Critical),
    );
    assert_eq!(filtered_corrupt.checkpoints.len(), 1);
    assert_eq!(filtered_corrupt.checkpoints[0].generation, 5);
    assert!(
        filtered_corrupt
            .alerts
            .iter()
            .all(|a| a.severity == NarrativeCheckpointPanelSeverity::Critical)
    );

    let filtered_diff = panel.apply_filter(
        NarrativeCheckpointFilter::new()
            .with_diff_kind_filter(NarrativeCheckpointDiffKind::Added)
            .with_search_query("tavern"),
    );
    let diff = filtered_diff
        .version_diff
        .as_ref()
        .expect("filtered version diff");
    assert_eq!(diff.anchor_diffs.len(), 1);
    assert_eq!(diff.anchor_diffs[0].anchor_key, "tavern_rumor");

    let _ = panel.reset_filter();
    assert!(panel.filter().is_unfiltered());
    assert_eq!(panel.snapshot().checkpoints.len(), 4);

    let noop = panel.preflight_rollback(2);
    assert_eq!(
        noop.readiness,
        NarrativeCheckpointRollbackReadiness::NoOpAlreadyActive
    );
    assert!(!noop.readiness.is_executable());

    let missing = panel.preflight_rollback(99);
    assert_eq!(
        missing.readiness,
        NarrativeCheckpointRollbackReadiness::Blocked
    );
    assert!(missing.target_content_blake3_hex.is_none());

    let zero = panel.preflight_rollback(0);
    assert_eq!(
        zero.readiness,
        NarrativeCheckpointRollbackReadiness::Blocked
    );

    let updated = panel
        .set_compare_pair(1, 3)
        .expect("compare gen 1 and gen 3");
    assert_eq!(
        updated
            .version_diff
            .as_ref()
            .map(|d| (d.from_generation, d.to_generation)),
        Some((1, 3))
    );
    assert!(updated.verify_state_hash());

    let after_target = panel.set_rollback_target(3);
    assert_eq!(
        after_target
            .rollback_preflight
            .as_ref()
            .map(|p| p.target_generation),
        Some(3)
    );
    assert!(after_target.verify_state_hash());
}

#[test]
fn narrative_checkpoint_panel_cross_input_order_determinism() {
    let mut cp2_reversed = make_checkpoint_gen2();
    cp2_reversed.anchors.reverse();

    let input_a = NarrativeCheckpointPanelInput::new()
        .with_active_generation(Some(2))
        .with_checkpoints(vec![
            make_checkpoint_gen1(),
            make_checkpoint_gen2(),
            make_checkpoint_gen3_rolled_back(),
            make_checkpoint_gen5_quarantined_corrupt(),
        ])
        .with_quarantined_records(vec![
            NarrativeCheckpointQuarantineInput {
                generation: Some(5),
                original_path: String::from("checkpoints/gen_5.ron"),
                quarantined_path: String::from("quarantine/gen_5.ron"),
                raw_blake3_hex: String::from("aaa"),
                error_code: String::from("DIGEST_MISMATCH"),
                reason: String::from("bad digest"),
            },
            NarrativeCheckpointQuarantineInput {
                generation: Some(4),
                original_path: String::from("checkpoints/gen_4.ron"),
                quarantined_path: String::from("quarantine/gen_4.ron"),
                raw_blake3_hex: String::from("bbb"),
                error_code: String::from("PARSE_ERROR"),
                reason: String::from("truncated"),
            },
        ])
        .with_recovery(NarrativeCheckpointRecoveryInput {
            removed_temp_files: vec![String::from("a.tmp"), String::from("b.tmp")],
            restored_checkpoints: vec![1, 2],
            index_restored: true,
            cleaned_backups: vec![String::from("x.bak"), String::from("y.bak")],
            removed_corrupted_or_orphaned_files: vec![
                String::from("orphan_1.ron"),
                String::from("orphan_2.ron"),
            ],
        });

    let input_b = NarrativeCheckpointPanelInput::new()
        .with_active_generation(Some(2))
        .with_checkpoints(vec![
            make_checkpoint_gen5_quarantined_corrupt(),
            make_checkpoint_gen3_rolled_back(),
            cp2_reversed,
            make_checkpoint_gen1(),
        ])
        .with_quarantined_records(vec![
            NarrativeCheckpointQuarantineInput {
                generation: Some(4),
                original_path: String::from("checkpoints/gen_4.ron"),
                quarantined_path: String::from("quarantine/gen_4.ron"),
                raw_blake3_hex: String::from("bbb"),
                error_code: String::from("PARSE_ERROR"),
                reason: String::from("truncated"),
            },
            NarrativeCheckpointQuarantineInput {
                generation: Some(5),
                original_path: String::from("checkpoints/gen_5.ron"),
                quarantined_path: String::from("quarantine/gen_5.ron"),
                raw_blake3_hex: String::from("aaa"),
                error_code: String::from("DIGEST_MISMATCH"),
                reason: String::from("bad digest"),
            },
        ])
        .with_recovery(NarrativeCheckpointRecoveryInput {
            removed_temp_files: vec![String::from("b.tmp"), String::from("a.tmp")],
            restored_checkpoints: vec![2, 1],
            index_restored: true,
            cleaned_backups: vec![String::from("y.bak"), String::from("x.bak")],
            removed_corrupted_or_orphaned_files: vec![
                String::from("orphan_2.ron"),
                String::from("orphan_1.ron"),
            ],
        });

    let snap_a = NarrativeCheckpointPanel::project(&input_a).expect("project a");
    let snap_b = NarrativeCheckpointPanel::project(&input_b).expect("project b");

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
fn narrative_checkpoint_panel_ron_json_roundtrip_tamper_detection_and_into_buffer_parity() {
    let input = NarrativeCheckpointPanelInput::new()
        .with_active_generation(Some(2))
        .with_checkpoints(vec![make_checkpoint_gen1(), make_checkpoint_gen2()])
        .with_max_checkpoints_limit(8);

    let panel = NarrativeCheckpointPanel::from_input(&input).expect("init panel");
    let snap = panel.snapshot();

    let ron = panel.to_canonical_ron().expect("to_canonical_ron");
    assert!(!ron.contains('\r'));
    assert!(ron.ends_with('\n'));
    let parsed_ron = NarrativeCheckpointPanelSnapshot::from_ron_str(&ron).expect("from_ron_str");
    assert_eq!(&parsed_ron, snap);

    let tampered_ron = ron.replacen("cp_digest_gen2", "cp_digest_evil", 1);
    assert_ne!(tampered_ron, ron);
    assert!(NarrativeCheckpointPanelSnapshot::from_ron_str(&tampered_ron).is_err());

    let json_pretty = panel.to_canonical_json().expect("to_canonical_json");
    assert!(!json_pretty.contains('\r'));
    assert!(json_pretty.ends_with('\n'));
    let parsed_json =
        NarrativeCheckpointPanelSnapshot::from_json_str(&json_pretty).expect("from_json_str");
    assert_eq!(&parsed_json, snap);

    let json_compact = panel
        .to_deterministic_json(false)
        .expect("to_deterministic_json compact");
    assert!(!json_compact.contains('\r'));
    assert!(json_compact.ends_with('\n'));
    let parsed_compact = NarrativeCheckpointPanelSnapshot::from_json_str(&json_compact)
        .expect("from_json_str compact");
    assert_eq!(&parsed_compact, snap);

    let tampered_json = json_pretty.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1);
    assert!(NarrativeCheckpointPanelSnapshot::from_json_str(&tampered_json).is_err());

    let summary_text = panel.one_click_diagnostic_summary();
    assert!(!summary_text.contains('\r'));
    assert!(summary_text.contains("Narrative & Localization Hot-Reload Checkpoint Summary"));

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
fn narrative_checkpoint_panel_bridges_persist_records_and_recovery_report() {
    use unbound_engine_persist::{
        NarrativeAnchorState, NarrativeCheckpointRecord, NarrativeCheckpointRecoveryReport,
        OrphanAnchorAuditEntry, OrphanAnchorPolicy,
    };

    let anchors = BTreeMap::from([(
        String::from("quest_intro"),
        NarrativeAnchorState::new("act1", "village_square", 4).expect("valid anchor"),
    )]);
    let orphan = OrphanAnchorAuditEntry::new(
        "side_guard",
        "act1",
        "old_gate",
        Some(String::from("village_square")),
        OrphanAnchorPolicy::FallbackToLastSafe,
        "re-anchored after hot reload",
    )
    .expect("valid orphan audit");

    let bundle_digest = "a".repeat(64);
    let record = NarrativeCheckpointRecord::new(
        1,
        600,
        anchors,
        "zh-CN",
        bundle_digest,
        OrphanAnchorPolicy::FallbackToLastSafe,
        vec![orphan],
    )
    .expect("valid persist checkpoint record");

    let recovery = NarrativeCheckpointRecoveryReport {
        removed_temp_files: vec![String::from("checkpoints/gen_2.tmp")],
        restored_checkpoints: Vec::new(),
        index_restored: false,
        cleaned_backups: Vec::new(),
        removed_corrupted_or_orphaned_files: Vec::new(),
    };

    let input = NarrativeCheckpointPanelInput::new()
        .with_active_generation(Some(1))
        .with_checkpoints(vec![NarrativeCheckpointRecordInput::from(&record)])
        .with_recovery(NarrativeCheckpointRecoveryInput::from(&recovery));

    let snapshot = NarrativeCheckpointPanel::project(&input).expect("project bridged persist data");
    assert_eq!(snapshot.checkpoints.len(), 1);
    assert!(snapshot.checkpoints[0].digest_verified);
    assert_eq!(snapshot.checkpoints[0].active_locale, "zh-CN");
    assert_eq!(snapshot.checkpoints[0].anchor_count, 1);
    assert_eq!(snapshot.checkpoints[0].orphan_audit_count, 1);
    assert_eq!(snapshot.summary.removed_temp_file_count, 1);
    assert_eq!(
        snapshot.summary.health_status,
        NarrativeCheckpointHealthStatus::Healthy
    );
    assert!(snapshot.verify_state_hash());
}
