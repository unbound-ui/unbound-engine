use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE, NARRATIVE_MEDIA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
    NarrativeMediaAssetVariantDeltaInput, NarrativeMediaAuditFindingInput,
    NarrativeMediaDeltaAssetVariantKindView, NarrativeMediaDeltaAuditStatusView,
    NarrativeMediaDeltaCategoryView, NarrativeMediaDeltaEntrySortOrder,
    NarrativeMediaDeltaLayerTierView, NarrativeMediaDeltaOpKindView,
    NarrativeMediaDeltaPatchAlertKind, NarrativeMediaDeltaPatchDiffKindView,
    NarrativeMediaDeltaPatchFilter, NarrativeMediaDeltaPatchHealthStatus,
    NarrativeMediaDeltaPatchPanel, NarrativeMediaDeltaPatchPanelInput,
    NarrativeMediaDeltaPatchPanelSnapshot, NarrativeMediaDeltaPatchQuarantineInput,
    NarrativeMediaDeltaPatchRecoveryInput, NarrativeMediaDeltaPatchRecoverySourceView,
    NarrativeMediaDeltaPatchSeverity, NarrativeMediaDeltaPatchSnapshotInput,
    NarrativeMediaDeltaPatchSortOrder, NarrativeMediaDeltaRiskTransitionKind,
    NarrativeMediaLocaleCoverageInput, NarrativeMediaPreflightAuditInput,
    NarrativeMediaSubtitleDeltaInput, NarrativeMediaVoiceoverDeltaInput,
    classify_narrative_media_audit_severity, classify_narrative_media_delta_alert_severity,
    classify_narrative_media_recovery_severity, diff_narrative_media_delta_patch_snapshots,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn build_snapshot_v1() -> NarrativeMediaDeltaPatchSnapshotInput {
    let mut locale_coverage = BTreeMap::new();
    locale_coverage.insert(
        "en-US".to_owned(),
        NarrativeMediaLocaleCoverageInput {
            locale: "en-US".to_owned(),
            total_lines: 20,
            voiceover_covered_lines: 20,
            subtitle_covered_lines: 20,
            variant_covered_entries: 6,
            voiceover_coverage_bps: 10_000,
            subtitle_coverage_bps: 10_000,
            net_added_bytes: 8_192,
            net_removed_bytes: 1_024,
            content_blake3_hex: hex64('1'),
        },
    );
    locale_coverage.insert(
        "zh-CN".to_owned(),
        NarrativeMediaLocaleCoverageInput {
            locale: "zh-CN".to_owned(),
            total_lines: 20,
            voiceover_covered_lines: 18,
            subtitle_covered_lines: 20,
            variant_covered_entries: 5,
            voiceover_coverage_bps: 9_000,
            subtitle_coverage_bps: 10_000,
            net_added_bytes: 12_288,
            net_removed_bytes: 512,
            content_blake3_hex: hex64('2'),
        },
    );

    let payload_hex = hex64('a');
    let content_hex = hex64('b');

    NarrativeMediaDeltaPatchSnapshotInput {
        schema_version: 1,
        snapshot_seq: 1,
        logical_patch_version: 1,
        patch_id: "nmdp-ch1-v1".to_owned(),
        base_default_locale: "en-US".to_owned(),
        target_default_locale: "en-US".to_owned(),
        base_manifest_blake3_hex: hex64('0'),
        target_manifest_blake3_hex: hex64('1'),
        voiceover_deltas: vec![
            NarrativeMediaVoiceoverDeltaInput {
                line_id: "ch1.scene1.line01".to_owned(),
                locale: "zh-CN".to_owned(),
                op_kind: NarrativeMediaDeltaOpKindView::Add,
                layer_tier: NarrativeMediaDeltaLayerTierView::Patch,
                previous_audio_path: None,
                next_audio_path: Some("audio/vo/zh-CN/ch1_s1_l01.ogg".to_owned()),
                previous_audio_blake3_hex: None,
                next_audio_blake3_hex: Some(hex64('3')),
                previous_byte_len: 0,
                next_byte_len: 6_144,
                previous_duration_ms: 0,
                next_duration_ms: 3_200,
                previous_lip_sync_cues: 0,
                next_lip_sync_cues: 10,
            },
            NarrativeMediaVoiceoverDeltaInput {
                line_id: "ch1.scene1.line02".to_owned(),
                locale: "en-US".to_owned(),
                op_kind: NarrativeMediaDeltaOpKindView::Modify,
                layer_tier: NarrativeMediaDeltaLayerTierView::Base,
                previous_audio_path: Some("audio/vo/en-US/ch1_s1_l02_old.ogg".to_owned()),
                next_audio_path: Some("audio/vo/en-US/ch1_s1_l02_new.ogg".to_owned()),
                previous_audio_blake3_hex: Some(hex64('4')),
                next_audio_blake3_hex: Some(hex64('5')),
                previous_byte_len: 4_096,
                next_byte_len: 5_120,
                previous_duration_ms: 2_800,
                next_duration_ms: 3_100,
                previous_lip_sync_cues: 7,
                next_lip_sync_cues: 9,
            },
        ],
        subtitle_deltas: vec![NarrativeMediaSubtitleDeltaInput {
            line_id: "ch1.scene1.line01".to_owned(),
            locale: "zh-CN".to_owned(),
            op_kind: NarrativeMediaDeltaOpKindView::Add,
            previous_subtitle_key: None,
            next_subtitle_key: Some("sub.ch1.s1.l01".to_owned()),
            previous_text_blake3_hex: None,
            next_text_blake3_hex: Some(hex64('6')),
            previous_cue_count: 0,
            next_cue_count: 2,
            previous_duration_ms: 0,
            next_duration_ms: 3_200,
        }],
        asset_variant_deltas: vec![NarrativeMediaAssetVariantDeltaInput {
            variant_id: "portrait.protagonist.smile".to_owned(),
            locale: "zh-CN".to_owned(),
            variant_kind: NarrativeMediaDeltaAssetVariantKindView::Portrait,
            op_kind: NarrativeMediaDeltaOpKindView::Add,
            layer_tier: NarrativeMediaDeltaLayerTierView::Patch,
            previous_asset_path: None,
            next_asset_path: Some("textures/portraits/zh-CN/protagonist_smile.png".to_owned()),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some(hex64('7')),
            previous_byte_len: 0,
            next_byte_len: 16_384,
        }],
        locale_coverage,
        preflight_audit: NarrativeMediaPreflightAuditInput {
            auditor: "release-bot".to_owned(),
            audit_logical_tick: 100,
            audit_status: NarrativeMediaDeltaAuditStatusView::Passed,
            voiceover_delta_count: 2,
            subtitle_delta_count: 1,
            asset_variant_delta_count: 1,
            affected_locale_count: 2,
            blocking_issue_count: 0,
            warning_count: 0,
            blocking_issues: Vec::new(),
            warnings: Vec::new(),
        },
        tags: BTreeSet::from(["ch1".to_owned(), "stable".to_owned()]),
        metadata: BTreeMap::from([("build".to_owned(), "1001".to_owned())]),
        payload_blake3_hex: payload_hex.clone(),
        content_blake3_hex: content_hex.clone(),
        expected_payload_blake3_hex: Some(payload_hex),
        expected_content_blake3_hex: Some(content_hex),
    }
}

fn build_snapshot_v2_regressed() -> NarrativeMediaDeltaPatchSnapshotInput {
    let mut snap = build_snapshot_v1();
    snap.snapshot_seq = 2;
    snap.logical_patch_version = 2;
    snap.patch_id = "nmdp-ch1-v2-hotfix".to_owned();
    snap.target_manifest_blake3_hex = hex64('9');

    // Add a ja-JP cutscene variant with invalid path & invalid digest
    snap.asset_variant_deltas
        .push(NarrativeMediaAssetVariantDeltaInput {
            variant_id: "cutscene.ch1.boss_intro".to_owned(),
            locale: "ja-JP".to_owned(),
            variant_kind: NarrativeMediaDeltaAssetVariantKindView::Cutscene,
            op_kind: NarrativeMediaDeltaOpKindView::Add,
            layer_tier: NarrativeMediaDeltaLayerTierView::Mod,
            previous_asset_path: None,
            next_asset_path: Some("../illegal/boss_intro.webm".to_owned()),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some("bad_digest".to_owned()),
            previous_byte_len: 0,
            next_byte_len: 65_536,
        });

    // Remove a subtitle entry cleanly
    snap.subtitle_deltas.push(NarrativeMediaSubtitleDeltaInput {
        line_id: "ch1.scene1.line03".to_owned(),
        locale: "en-US".to_owned(),
        op_kind: NarrativeMediaDeltaOpKindView::Remove,
        previous_subtitle_key: Some("sub.ch1.s1.l03".to_owned()),
        next_subtitle_key: None,
        previous_text_blake3_hex: Some(hex64('8')),
        next_text_blake3_hex: None,
        previous_cue_count: 1,
        next_cue_count: 0,
        previous_duration_ms: 1_500,
        next_duration_ms: 0,
    });

    snap.locale_coverage.insert(
        "ja-JP".to_owned(),
        NarrativeMediaLocaleCoverageInput {
            locale: "ja-JP".to_owned(),
            total_lines: 20,
            voiceover_covered_lines: 10,
            subtitle_covered_lines: 15,
            variant_covered_entries: 2,
            voiceover_coverage_bps: 5_000,
            subtitle_coverage_bps: 7_500,
            net_added_bytes: 65_536,
            net_removed_bytes: 0,
            content_blake3_hex: hex64('c'),
        },
    );

    snap.preflight_audit = NarrativeMediaPreflightAuditInput {
        auditor: "security-gate".to_owned(),
        audit_logical_tick: 250,
        audit_status: NarrativeMediaDeltaAuditStatusView::Failed,
        voiceover_delta_count: 2,
        subtitle_delta_count: 2,
        asset_variant_delta_count: 2,
        affected_locale_count: 3,
        blocking_issue_count: 1,
        warning_count: 1,
        blocking_issues: vec![NarrativeMediaAuditFindingInput {
            code: "E_PATH_TRAVERSAL".to_owned(),
            locale: Some("ja-JP".to_owned()),
            target_id: "cutscene.ch1.boss_intro".to_owned(),
            detail: "virtual path escapes sandbox root".to_owned(),
        }],
        warnings: vec!["ja-JP voiceover coverage below 80%".to_owned()],
    };
    snap.tags.insert("hotfix".to_owned());
    snap.metadata.insert("build".to_owned(), "1002".to_owned());
    // Trigger layer-2 envelope tamper mismatch
    snap.expected_content_blake3_hex = Some(hex64('f'));
    snap
}

#[test]
fn e2e_health_projection_alert_classification_and_classifiers() {
    assert_eq!(
        classify_narrative_media_audit_severity(NarrativeMediaDeltaAuditStatusView::Passed),
        NarrativeMediaDeltaPatchSeverity::Info
    );
    assert_eq!(
        classify_narrative_media_audit_severity(NarrativeMediaDeltaAuditStatusView::Pending),
        NarrativeMediaDeltaPatchSeverity::Warning
    );
    assert_eq!(
        classify_narrative_media_audit_severity(NarrativeMediaDeltaAuditStatusView::Failed),
        NarrativeMediaDeltaPatchSeverity::Critical
    );
    assert_eq!(
        classify_narrative_media_recovery_severity(
            NarrativeMediaDeltaPatchRecoverySourceView::PrimaryIntact
        ),
        NarrativeMediaDeltaPatchSeverity::Info
    );
    assert_eq!(
        classify_narrative_media_recovery_severity(
            NarrativeMediaDeltaPatchRecoverySourceView::BackupFile
        ),
        NarrativeMediaDeltaPatchSeverity::Warning
    );
    assert_eq!(
        classify_narrative_media_recovery_severity(
            NarrativeMediaDeltaPatchRecoverySourceView::LatestValidHistory
        ),
        NarrativeMediaDeltaPatchSeverity::Error
    );
    assert_eq!(
        classify_narrative_media_recovery_severity(
            NarrativeMediaDeltaPatchRecoverySourceView::DegradedToEmpty
        ),
        NarrativeMediaDeltaPatchSeverity::Critical
    );
    assert_eq!(
        classify_narrative_media_delta_alert_severity(
            NarrativeMediaDeltaPatchAlertKind::PayloadDigestMismatch
        ),
        NarrativeMediaDeltaPatchSeverity::Critical
    );

    let recovery = NarrativeMediaDeltaPatchRecoveryInput {
        active_recovery_source: NarrativeMediaDeltaPatchRecoverySourceView::BackupFile,
        active_seq: Some(2),
        removed_temp_files: vec!["active_patch.nmdp.ron.tmp".to_owned()],
        quarantined_files: vec![NarrativeMediaDeltaPatchQuarantineInput {
            original_path: "narrative_media_delta_patches\\active_patch.nmdp.ron".to_owned(),
            quarantined_path: "narrative_media_delta_patches\\quarantine\\active.corrupt"
                .to_owned(),
            reason: "truncated RON payload".to_owned(),
        }],
        pruned_quarantine_files: Vec::new(),
    };

    let input = NarrativeMediaDeltaPatchPanelInput::new()
        .with_snapshots([build_snapshot_v1(), build_snapshot_v2_regressed()])
        .with_active_snapshot_seq(2)
        .with_recovery(recovery)
        .with_retention_limits(2, 1)
        .with_compare_pair(1, 2);

    let panel = NarrativeMediaDeltaPatchPanel::from_input(&input);
    let snap = panel.snapshot();

    assert_eq!(
        snap.schema_version,
        NARRATIVE_MEDIA_DELTA_PATCH_PANEL_SCHEMA_VERSION
    );
    assert_eq!(NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE, 10_000);
    assert_eq!(
        snap.summary.health,
        NarrativeMediaDeltaPatchHealthStatus::Critical
    );
    assert_eq!(snap.summary.total_snapshot_count, 2);
    assert_eq!(snap.summary.visible_snapshot_count, 2);
    assert_eq!(snap.summary.active_snapshot_seq, Some(2));
    assert_eq!(
        snap.summary.active_patch_id.as_deref(),
        Some("nmdp-ch1-v2-hotfix")
    );
    assert_eq!(snap.summary.passed_audit_bps, 5_000);
    assert_eq!(snap.summary.digest_verified_bps, 5_000);
    assert_eq!(snap.summary.risk_exposure_bps, 5_000);
    assert_eq!(snap.summary.distinct_locale_count, 3);
    assert_eq!(snap.summary.category_summaries.len(), 3);
    assert_eq!(snap.summary.locale_summaries.len(), 3);
    assert_eq!(
        snap.quarantined_files[0].original_path,
        "narrative_media_delta_patches/active_patch.nmdp.ron"
    );

    let alert_kinds: BTreeSet<NarrativeMediaDeltaPatchAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::AuditFailed));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::BlockingFindingDetected));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::MissingMediaReference));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::InvalidMediaDigest));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::EnvelopeDigestMismatch));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::RecoveryFromBackupFile));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::QuarantinedCorruptFiles));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::HistoryRetentionAtLimit));
    assert!(alert_kinds.contains(&NarrativeMediaDeltaPatchAlertKind::QuarantineRetentionAtLimit));
    assert!(snap.verify_state_hash());

    let diag = snap.one_click_diagnostic_summary();
    assert!(diag.contains("[NarrativeMediaDeltaPatchPanel] health=critical"));
    assert!(diag.contains("state_hash="));
    assert!(!diag.contains('\r'));
}

#[test]
fn e2e_multidimensional_filtering_stable_sorting_and_version_diff_risk_transition() {
    let input = NarrativeMediaDeltaPatchPanelInput::new()
        .with_snapshots([build_snapshot_v1(), build_snapshot_v2_regressed()])
        .with_active_snapshot_seq(2);
    let mut panel = NarrativeMediaDeltaPatchPanel::from_input(&input);

    // Filter by locale ja-JP + AssetVariant + Add
    let filtered = panel.apply_filter(
        NarrativeMediaDeltaPatchFilter::new()
            .with_locale("ja-jp")
            .with_media_category(NarrativeMediaDeltaCategoryView::AssetVariant)
            .with_op_kind(NarrativeMediaDeltaOpKindView::Add)
            .with_missing_ref_only(true)
            .with_entry_sort(NarrativeMediaDeltaEntrySortOrder::MissingRefFirst),
    );
    assert_eq!(filtered.snapshots.len(), 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(filtered.snapshots[0].entries.len(), 1);
    assert_eq!(
        filtered.snapshots[0].entries[0].target_id,
        "cutscene.ch1.boss_intro"
    );
    assert!(filtered.snapshots[0].entries[0].has_missing_media_ref);
    assert!(filtered.snapshots[0].entries[0].has_invalid_digest);

    // Reset filter and sort snapshots by SequenceAsc vs SeverityDesc
    let _ = panel.reset_filter();
    let asc = panel.apply_filter(
        NarrativeMediaDeltaPatchFilter::new()
            .with_snapshot_sort(NarrativeMediaDeltaPatchSortOrder::SequenceAsc),
    );
    assert_eq!(
        asc.snapshots
            .iter()
            .map(|s| s.snapshot_seq)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );

    let sev = panel.apply_filter(
        NarrativeMediaDeltaPatchFilter::new()
            .with_snapshot_sort(NarrativeMediaDeltaPatchSortOrder::SeverityDesc),
    );
    assert_eq!(
        sev.snapshots
            .iter()
            .map(|s| s.snapshot_seq)
            .collect::<Vec<_>>(),
        vec![2, 1]
    );

    // Version diff 1 -> 2 should detect regression; 2 -> 1 should detect improvement
    let diff_forward = panel
        .compare_versions(1, 2)
        .expect("compare versions 1 -> 2");
    assert!(diff_forward.has_risk_regression());
    assert_eq!(
        diff_forward.risk_transition.risk_transition,
        NarrativeMediaDeltaRiskTransitionKind::Regressed
    );
    assert_eq!(diff_forward.risk_transition.blocking_issue_delta, 1);
    assert_eq!(diff_forward.risk_transition.missing_ref_delta, 1);
    assert!(diff_forward.risk_transition.tampered_introduced);
    assert!(diff_forward.entry_diffs.iter().any(|d| {
        d.target_id == "cutscene.ch1.boss_intro"
            && d.diff_kind == NarrativeMediaDeltaPatchDiffKindView::Added
            && d.missing_ref_introduced
    }));
    assert!(diff_forward.locale_coverage_diffs.iter().any(|d| {
        d.locale == "ja-JP" && d.diff_kind == NarrativeMediaDeltaPatchDiffKindView::Added
    }));
    assert!(diff_forward.added_tags.contains("hotfix"));
    assert!(diff_forward.changed_metadata_keys.contains("build"));

    let diff_backward = panel
        .compare_patch_ids("nmdp-ch1-v2-hotfix", "nmdp-ch1-v1")
        .expect("compare patch ids 2 -> 1");
    assert!(!diff_backward.has_risk_regression());
    assert_eq!(
        diff_backward.risk_transition.risk_transition,
        NarrativeMediaDeltaRiskTransitionKind::Improved
    );
    assert!(diff_backward.risk_transition.tampered_resolved);

    // Self-diff is empty
    let row_v1 = panel
        .unfiltered_snapshot()
        .snapshots
        .iter()
        .find(|r| r.snapshot_seq == 1)
        .expect("seq 1");
    let self_diff = diff_narrative_media_delta_patch_snapshots(row_v1, row_v1);
    assert!(self_diff.is_empty());

    // set_compare_pair refreshes state hash cleanly
    let hash_before = panel.snapshot().state_hash_blake3_hex.clone();
    assert!(panel.set_compare_pair(1, 2).is_some());
    assert_ne!(panel.snapshot().state_hash_blake3_hex, hash_before);
    assert!(panel.snapshot().verify_state_hash());
}

#[test]
fn e2e_cross_order_determinism_and_ron_json_buffer_reuse_roundtrip() {
    let v1 = build_snapshot_v1();
    let v2 = build_snapshot_v2_regressed();

    let mut v1_shuffled = v1.clone();
    v1_shuffled.voiceover_deltas.reverse();

    let mut v2_shuffled = v2.clone();
    v2_shuffled.voiceover_deltas.reverse();
    v2_shuffled.subtitle_deltas.reverse();
    v2_shuffled.asset_variant_deltas.reverse();

    let input_a = NarrativeMediaDeltaPatchPanelInput::new()
        .with_snapshots([v1, v2])
        .with_compare_pair(1, 2);
    let input_b = NarrativeMediaDeltaPatchPanelInput::new()
        .with_snapshots([v2_shuffled, v1_shuffled])
        .with_compare_pair(1, 2);

    let panel_a = NarrativeMediaDeltaPatchPanel::from_input(&input_a);
    let panel_b = NarrativeMediaDeltaPatchPanel::from_input(&input_b);

    assert_eq!(panel_a.snapshot(), panel_b.snapshot());
    assert_eq!(
        panel_a.snapshot().state_hash_blake3_hex,
        panel_b.snapshot().state_hash_blake3_hex
    );

    let mut buf = String::from("garbage-prefix");
    panel_a
        .to_canonical_ron_into(&mut buf)
        .expect("ron serialize into");
    assert_eq!(buf, panel_b.to_canonical_ron().expect("ron b"));
    assert_eq!(
        NarrativeMediaDeltaPatchPanelSnapshot::from_ron_str(&buf).expect("ron parse"),
        *panel_a.snapshot()
    );

    panel_a
        .to_deterministic_json_into(&mut buf)
        .expect("json pretty into");
    assert_eq!(buf, panel_b.to_deterministic_json().expect("json pretty b"));
    assert_eq!(
        NarrativeMediaDeltaPatchPanelSnapshot::from_json_str(&buf).expect("json pretty parse"),
        *panel_a.snapshot()
    );

    panel_a
        .to_canonical_json_into(&mut buf)
        .expect("json compact into");
    assert_eq!(buf, panel_b.to_canonical_json().expect("json compact b"));
    assert_eq!(
        NarrativeMediaDeltaPatchPanelSnapshot::from_json_str(&buf).expect("json compact parse"),
        *panel_a.snapshot()
    );

    // Tampered RON & JSON must be rejected
    let tampered_ron = buf.replace("nmdp-ch1-v2-hotfix", "nmdp-ch1-v9-fake");
    assert!(NarrativeMediaDeltaPatchPanelSnapshot::from_json_str(&tampered_ron).is_err());

    let ron_str = panel_a.to_canonical_ron().expect("ron str");
    let tampered_schema = ron_str.replace("schema_version: 1", "schema_version: 99");
    assert!(NarrativeMediaDeltaPatchPanelSnapshot::from_ron_str(&tampered_schema).is_err());
}

#[cfg(feature = "debug-overlay")]
#[test]
fn e2e_debug_overlay_readonly_bridge_multi_version_and_recovery_conversion() {
    use unbound_engine_persist::narrative_media_delta_patch_store::{
        NarrativeMediaAssetVariantDelta, NarrativeMediaDeltaAssetVariantKind,
        NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaLayerTier, NarrativeMediaDeltaOpKind,
        NarrativeMediaDeltaPatchFaultInjection, NarrativeMediaDeltaPatchSnapshot,
        NarrativeMediaDeltaPatchStore, NarrativeMediaDeltaPreflightAudit,
        NarrativeMediaLocaleCoverageDelta, NarrativeMediaSubtitleTrackDelta,
        NarrativeMediaVoiceoverTrackDelta,
    };

    let dir = std::env::temp_dir().join(format!(
        "unbound_nmdp_panel_it_bridge_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = NarrativeMediaDeltaPatchStore::new(&dir);

    let make_persist_snap = |seq: u64, patch_id: &str| {
        let vo = vec![NarrativeMediaVoiceoverTrackDelta {
            line_id: format!("ch1.line.{seq:03}"),
            locale: "zh-CN".to_owned(),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_audio_path: None,
            next_audio_path: Some(format!("audio/vo/zh-CN/line_{seq:03}.ogg")),
            previous_audio_blake3_hex: None,
            next_audio_blake3_hex: Some(hex64('1')),
            previous_byte_len: 0,
            next_byte_len: 4_096 * seq,
            previous_duration_ms: 0,
            next_duration_ms: 2_000,
            previous_lip_sync_cues: 0,
            next_lip_sync_cues: 5,
        }];
        let sub = vec![NarrativeMediaSubtitleTrackDelta {
            line_id: format!("ch1.line.{seq:03}"),
            locale: "zh-CN".to_owned(),
            op_kind: NarrativeMediaDeltaOpKind::Add,
            previous_subtitle_key: None,
            next_subtitle_key: Some(format!("sub.ch1.line.{seq:03}")),
            previous_text_blake3_hex: None,
            next_text_blake3_hex: Some(hex64('2')),
            previous_cue_count: 0,
            next_cue_count: 2,
            previous_duration_ms: 0,
            next_duration_ms: 2_000,
        }];
        let var = vec![NarrativeMediaAssetVariantDelta {
            variant_id: format!("portrait.hero.pose{seq}"),
            locale: "zh-CN".to_owned(),
            variant_kind: NarrativeMediaDeltaAssetVariantKind::Portrait,
            op_kind: NarrativeMediaDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_asset_path: None,
            next_asset_path: Some(format!("textures/portraits/zh-CN/pose_{seq}.png")),
            previous_asset_blake3_hex: None,
            next_asset_blake3_hex: Some(hex64('3')),
            previous_byte_len: 0,
            next_byte_len: 8_192,
        }];
        let mut cov = BTreeMap::new();
        cov.insert(
            "zh-CN".to_owned(),
            NarrativeMediaLocaleCoverageDelta::new(
                "zh-CN",
                10,
                10,
                10,
                seq as u32,
                12_288,
                0,
                hex64('4'),
            )
            .expect("valid cov"),
        );
        let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
            "it-auditor",
            10 * seq,
            &vo,
            &sub,
            &var,
            &cov,
            Vec::new(),
            Vec::new(),
            NarrativeMediaDeltaAuditStatus::Passed,
        )
        .expect("valid audit");

        NarrativeMediaDeltaPatchSnapshot::with_metadata(
            seq,
            seq,
            patch_id,
            "en-US",
            "en-US",
            hex64('a'),
            hex64('b'),
            vo,
            sub,
            var,
            cov,
            audit,
            BTreeSet::from(["it".to_owned()]),
            BTreeMap::new(),
        )
        .expect("valid persist snapshot")
    };

    let s1 = make_persist_snap(1, "nmdp-it-v1");
    let s2 = make_persist_snap(2, "nmdp-it-v2");
    store.save_snapshot(&s1).expect("save v1");
    store.save_snapshot(&s2).expect("save v2");

    let panel = NarrativeMediaDeltaPatchPanel::from_persist_store_readonly(&store)
        .expect("readonly load from persist store");
    assert_eq!(panel.snapshot().summary.total_snapshot_count, 2);
    assert_eq!(panel.snapshot().summary.active_snapshot_seq, Some(2));
    assert_eq!(
        panel.snapshot().summary.digest_verified_bps,
        NARRATIVE_MEDIA_DELTA_PATCH_PANEL_BPS_SCALE
    );
    let diff = panel
        .compare_versions(1, 2)
        .expect("compare persisted v1 -> v2");
    assert!(!diff.is_empty());
    assert!(!diff.has_risk_regression());

    // Simulate half-write crash, recover via store, and attach recovery report to panel input
    let s3 = make_persist_snap(3, "nmdp-it-v3");
    let _ = store.save_snapshot_with_fault(
        &s3,
        NarrativeMediaDeltaPatchFaultInjection::SimulateHalfWriteCrash,
    );
    let safe_outcome = store.load_active_safe().expect("safe load after crash");
    let recovery_report = safe_outcome
        .recovery_report
        .expect("recovery report present");
    let input_with_recovery =
        NarrativeMediaDeltaPatchPanelInput::from_persist_store_readonly(&store)
            .expect("readonly load after recovery")
            .with_recovery(NarrativeMediaDeltaPatchRecoveryInput::from(
                &recovery_report,
            ));
    let recovered_panel = NarrativeMediaDeltaPatchPanel::from_input(&input_with_recovery);
    assert_eq!(
        recovered_panel.snapshot().summary.recovery_source,
        Some(NarrativeMediaDeltaPatchRecoverySourceView::BackupFile)
    );
    assert!(
        recovered_panel
            .snapshot()
            .alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaDeltaPatchAlertKind::RecoveryFromBackupFile)
    );

    let _ = std::fs::remove_dir_all(&dir);
}
