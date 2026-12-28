use std::collections::BTreeMap;

use unbound_engine_assets::i18n_subtitle_timing_delta_patch::{
    I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION, I18nSubtitleTimingApplyOptions,
    I18nSubtitleTimingSnapshot, I18nSubtitleTimingSnapshotBuilder, SubtitleCueEntry,
    SubtitleTimingLineEntry, SubtitleTrackTimingSpec, plan_i18n_subtitle_timing_delta,
};
use unbound_engine_assets::narrative_media_bundle::{LipSyncCue, LipSyncViseme};
use unbound_engine_inspector::i18n_subtitle_timing_delta_patch_panel::{
    I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE, I18nSubtitleTimingDeltaEntryDomainView,
    I18nSubtitleTimingDeltaEntrySortOrder, I18nSubtitleTimingDeltaPatchAlertKind,
    I18nSubtitleTimingDeltaPatchFilter, I18nSubtitleTimingDeltaPatchHealthStatus,
    I18nSubtitleTimingDeltaPatchPanel, I18nSubtitleTimingDeltaPatchPanelInput,
    I18nSubtitleTimingDeltaPatchSeverity, I18nSubtitleTimingDeltaPatchSnapshotInput,
    I18nSubtitleTimingDeltaPatchSortOrder, I18nSubtitleTimingDeltaPreflightVerdictView,
    diff_i18n_subtitle_timing_delta_patch_snapshots,
    simulate_i18n_subtitle_timing_delta_apply_and_rollback,
    upstream_subtitle_timing_delta_schema_version,
};

fn make_track(locale: &str, char_count: u32) -> SubtitleTrackTimingSpec {
    let mut track = SubtitleTrackTimingSpec::new(locale, 5_000);
    track.subtitle_cues.push(SubtitleCueEntry::new(
        100,
        2_100,
        format!("sub.{locale}.001"),
        1,
        char_count,
    ));
    track.lip_sync_cues.push(LipSyncCue {
        at_ms: 150,
        duration_ms: 250,
        viseme: LipSyncViseme::AA,
        weight_permille: 800,
    });
    track
}

fn make_line(line_key: &str, scene_id: &str, locales: &[(&str, u32)]) -> SubtitleTimingLineEntry {
    let mut tracks = BTreeMap::new();
    for &(locale, chars) in locales {
        tracks.insert(locale.to_owned(), make_track(locale, chars));
    }
    SubtitleTimingLineEntry {
        line_key: line_key.to_owned(),
        scene_id: scene_id.to_owned(),
        speaker_id: Some("narrator".to_owned()),
        tracks,
    }
}

fn build_baseline_snapshot() -> I18nSubtitleTimingSnapshot {
    I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
        .with_revision(1)
        .protect_scene("scene.opening")
        .lock_locale("en-US")
        .insert_line(make_line(
            "dlg.opening.001",
            "scene.opening",
            &[("en-US", 20)],
        ))
        .insert_line(make_line(
            "dlg.tavern.001",
            "scene.tavern",
            &[("en-US", 18), ("ja-JP", 16)],
        ))
        .build()
        .expect("baseline snapshot should build")
}

#[test]
fn protected_scene_and_locked_locale_gates_block_and_allow_with_approval() {
    assert_eq!(
        upstream_subtitle_timing_delta_schema_version(),
        I18N_SUBTITLE_TIMING_DELTA_SCHEMA_VERSION
    );

    let base = build_baseline_snapshot();
    let default_opts = I18nSubtitleTimingApplyOptions::default();

    // 1. Mutate protected scene `scene.opening` + locked locale `en-US`
    let target_protected = I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
        .with_revision(2)
        .protect_scene("scene.opening")
        .lock_locale("en-US")
        .insert_line(make_line(
            "dlg.opening.001",
            "scene.opening",
            &[("en-US", 24), ("fr-FR", 18)],
        ))
        .insert_line(make_line(
            "dlg.tavern.001",
            "scene.tavern",
            &[("en-US", 18), ("ja-JP", 16)],
        ))
        .build()
        .expect("protected target should build");

    let patch =
        plan_i18n_subtitle_timing_delta("patch-prot-scene-locale", &base, &target_protected)
            .expect("plan protected patch");

    let blocked_sim =
        simulate_i18n_subtitle_timing_delta_apply_and_rollback(&base, &patch, &default_opts);
    assert!(!blocked_sim.simulated_applied);
    assert!(blocked_sim.protected_gate_blocked);
    assert!(
        blocked_sim
            .touches_protected_scenes
            .contains("scene.opening")
    );
    assert!(blocked_sim.touches_locked_locales.contains("en-US"));
    assert_eq!(
        blocked_sim.verdict,
        I18nSubtitleTimingDeltaPreflightVerdictView::Blocked
    );

    let panel_blocked = I18nSubtitleTimingDeltaPatchPanel::from_assets_patch(
        &patch,
        Some(&base),
        1,
        "alice",
        "update opening scene",
        &default_opts,
    );
    let snap_blocked = panel_blocked.snapshot();
    assert_eq!(
        snap_blocked.summary.health_status,
        I18nSubtitleTimingDeltaPatchHealthStatus::Blocked
    );
    assert!(snap_blocked.summary.protected_scene_mutations >= 1);
    assert!(snap_blocked.summary.locked_locale_mutations >= 1);
    assert!(
        snap_blocked
            .alerts
            .iter()
            .any(|a| { a.kind == I18nSubtitleTimingDeltaPatchAlertKind::ProtectedSceneMutation })
    );
    assert!(
        snap_blocked
            .alerts
            .iter()
            .any(|a| { a.kind == I18nSubtitleTimingDeltaPatchAlertKind::LockedLocaleMutation })
    );
    assert!(snap_blocked.alerts.iter().any(|a| {
        a.kind == I18nSubtitleTimingDeltaPatchAlertKind::ApprovalGateUnmet
            && a.severity == I18nSubtitleTimingDeltaPatchSeverity::Critical
    }));

    // 2. With explicit approval token for both protected scene & locked locale, simulation succeeds
    let approved_opts =
        I18nSubtitleTimingApplyOptions::with_approval("APPROVE-297-SUBTITLE", true, true);
    let ok_sim =
        simulate_i18n_subtitle_timing_delta_apply_and_rollback(&base, &patch, &approved_opts);
    assert!(ok_sim.simulated_applied);
    assert!(ok_sim.rollback_succeeded);
    assert!(ok_sim.rollback_roundtrip_exact);
    assert!(!ok_sim.protected_gate_blocked);
}

#[test]
fn tamper_detection_audit_chain_pagination_diff_and_deterministic_exports() {
    let base = build_baseline_snapshot();
    let target_v2 = I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
        .with_revision(2)
        .protect_scene("scene.opening")
        .lock_locale("en-US")
        .insert_line(make_line(
            "dlg.opening.001",
            "scene.opening",
            &[("en-US", 20)],
        ))
        .insert_line(make_line(
            "dlg.tavern.001",
            "scene.tavern",
            &[("en-US", 18), ("ja-JP", 16), ("ko-KR", 18)],
        ))
        .build()
        .expect("v2 snapshot");

    let target_v3 = I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
        .with_revision(3)
        .protect_scene("scene.opening")
        .lock_locale("en-US")
        .insert_line(make_line(
            "dlg.opening.001",
            "scene.opening",
            &[("en-US", 20)],
        ))
        .insert_line(make_line(
            "dlg.tavern.001",
            "scene.tavern",
            &[("en-US", 18), ("ja-JP", 16), ("ko-KR", 18), ("fr-FR", 20)],
        ))
        .build()
        .expect("v3 snapshot");

    let target_v4 = I18nSubtitleTimingSnapshotBuilder::new("ws.i18n.subtitle", "en-US")
        .with_revision(4)
        .protect_scene("scene.opening")
        .lock_locale("en-US")
        .insert_line(make_line(
            "dlg.opening.001",
            "scene.opening",
            &[("en-US", 20)],
        ))
        .insert_line(make_line(
            "dlg.tavern.001",
            "scene.tavern",
            &[
                ("en-US", 18),
                ("ja-JP", 16),
                ("ko-KR", 18),
                ("fr-FR", 20),
                ("de-DE", 22),
            ],
        ))
        .build()
        .expect("v4 snapshot");

    let patch1 = plan_i18n_subtitle_timing_delta("patch-001", &base, &target_v2).expect("patch1");
    let patch2 =
        plan_i18n_subtitle_timing_delta("patch-002", &target_v2, &target_v3).expect("patch2");
    let patch3 =
        plan_i18n_subtitle_timing_delta("patch-003", &target_v3, &target_v4).expect("patch3");
    let opts = I18nSubtitleTimingApplyOptions::default();

    let mut snap1 = I18nSubtitleTimingDeltaPatchSnapshotInput::from_assets_patch(
        &patch1,
        Some(&base),
        1,
        "alice",
        "add ko-KR track",
        &opts,
    );
    let mut snap2 = I18nSubtitleTimingDeltaPatchSnapshotInput::from_assets_patch(
        &patch2,
        Some(&target_v2),
        2,
        "bob",
        "add fr-FR track",
        &opts,
    );
    snap2.prev_audit_hash = Some(snap1.audit_hash.clone());

    let mut snap3 = I18nSubtitleTimingDeltaPatchSnapshotInput::from_assets_patch(
        &patch3,
        Some(&target_v3),
        3,
        "carol",
        "add de-DE track",
        &opts,
    );
    snap3.prev_audit_hash = Some(snap2.audit_hash.clone());

    // Input order independence: [1,2,3] vs [3,1,2] must produce identical state_hash & exports
    let mut panel_abc =
        I18nSubtitleTimingDeltaPatchPanel::from_input(&I18nSubtitleTimingDeltaPatchPanelInput {
            active_sequence: Some(3),
            snapshots: vec![snap1.clone(), snap2.clone(), snap3.clone()],
            recovery: None,
            quarantine_files: Vec::new(),
        });
    let panel_cab =
        I18nSubtitleTimingDeltaPatchPanel::from_input(&I18nSubtitleTimingDeltaPatchPanelInput {
            active_sequence: Some(3),
            snapshots: vec![snap3.clone(), snap1.clone(), snap2.clone()],
            recovery: None,
            quarantine_files: Vec::new(),
        });
    assert_eq!(
        panel_abc.snapshot().state_hash,
        panel_cab.snapshot().state_hash
    );
    assert!(panel_abc.snapshot().verify_state_hash());
    assert_eq!(
        panel_abc.snapshot().summary.integrity_pass_bps,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(
        panel_abc.snapshot().summary.health_status,
        I18nSubtitleTimingDeltaPatchHealthStatus::Healthy
    );

    // Pagination check: page_size=2, page_index=0 -> 2 items; page_index=1 -> 1 item
    panel_abc.set_filter(I18nSubtitleTimingDeltaPatchFilter {
        page_index: 0,
        page_size: Some(2),
        patch_sort: I18nSubtitleTimingDeltaPatchSortOrder::SequenceDesc,
        ..I18nSubtitleTimingDeltaPatchFilter::default()
    });
    assert_eq!(panel_abc.snapshot().snapshots.len(), 2);
    assert_eq!(panel_abc.snapshot().pagination.total_matched_patches, 3);
    assert_eq!(panel_abc.snapshot().pagination.total_pages, 2);
    assert!(!panel_abc.snapshot().pagination.has_prev_page);
    assert!(panel_abc.snapshot().pagination.has_next_page);

    panel_abc.set_filter(I18nSubtitleTimingDeltaPatchFilter {
        page_index: 1,
        page_size: Some(2),
        patch_sort: I18nSubtitleTimingDeltaPatchSortOrder::SequenceDesc,
        ..I18nSubtitleTimingDeltaPatchFilter::default()
    });
    assert_eq!(panel_abc.snapshot().snapshots.len(), 1);
    assert_eq!(panel_abc.snapshot().snapshots[0].sequence, 1);
    assert!(panel_abc.snapshot().pagination.has_prev_page);
    assert!(!panel_abc.snapshot().pagination.has_next_page);
    panel_abc.reset_filter();

    // Deterministic RON / JSON exports with LF endings & buffer reuse
    let mut ron_ab = String::from("dirty-prefix");
    let mut ron_ba = String::new();
    panel_abc.export_ron_into(&mut ron_ab).expect("ron ab");
    panel_cab.export_ron_into(&mut ron_ba).expect("ron ba");
    assert_eq!(ron_ab, ron_ba);
    assert!(!ron_ab.contains('\r'));
    assert!(ron_ab.ends_with('\n'));

    let mut json_ab = String::from("dirty-prefix");
    let mut json_ba = String::new();
    panel_abc.export_json_into(&mut json_ab).expect("json ab");
    panel_cab.export_json_into(&mut json_ba).expect("json ba");
    assert_eq!(json_ab, json_ba);
    assert!(!json_ab.contains('\r'));
    assert!(json_ab.ends_with('\n'));

    // Version diff & digest verification
    let diff = panel_abc
        .compare_sequences(1, 2)
        .expect("compare sequences 1 and 2");
    assert!(diff.verify_diff_digest());
    assert_eq!(diff.left_sequence, 1);
    assert_eq!(diff.right_sequence, 2);
    assert!(diff.added_entries >= 1);
    assert!(diff.removed_entries >= 1);
    let diff_direct = diff_i18n_subtitle_timing_delta_patch_snapshots(
        &panel_abc.unfiltered_snapshot().snapshots[2],
        &panel_abc.unfiltered_snapshot().snapshots[1],
    );
    assert_eq!(diff, diff_direct);

    // Validation report digest verification
    let report = panel_abc.export_validation_report();
    assert!(report.passed);
    assert!(report.verify_report_digest());

    // Tamper snap1 content_blake3_hex and break snap2 prev_audit_hash chain
    snap1.content_blake3_hex = "00".repeat(32);
    snap2.prev_audit_hash = Some("ff".repeat(32));
    let mut tampered_panel =
        I18nSubtitleTimingDeltaPatchPanel::from_input(&I18nSubtitleTimingDeltaPatchPanelInput {
            active_sequence: Some(2),
            snapshots: vec![snap1, snap2],
            recovery: None,
            quarantine_files: Vec::new(),
        });
    assert_eq!(tampered_panel.snapshot().summary.tampered_snapshots, 1);
    assert_eq!(tampered_panel.snapshot().summary.audit_chain_breaks, 1);
    assert_eq!(
        tampered_panel.snapshot().summary.health_status,
        I18nSubtitleTimingDeltaPatchHealthStatus::Blocked
    );
    assert!(!tampered_panel.export_validation_report().passed);

    // Filter only_tampered + scene/locale + custom sort order
    tampered_panel.set_filter(I18nSubtitleTimingDeltaPatchFilter {
        only_tampered: true,
        scene_id: Some("scene.tavern".to_owned()),
        patch_sort: I18nSubtitleTimingDeltaPatchSortOrder::SequenceAsc,
        entry_sort: I18nSubtitleTimingDeltaEntrySortOrder::DomainAndKeyAsc,
        ..I18nSubtitleTimingDeltaPatchFilter::default()
    });
    assert_eq!(tampered_panel.snapshot().snapshots.len(), 2);
    assert_eq!(tampered_panel.snapshot().snapshots[0].sequence, 1);
    assert_eq!(tampered_panel.snapshot().snapshots[1].sequence, 2);
    assert!(
        tampered_panel.snapshot().snapshots[0]
            .entries
            .iter()
            .any(|e| e.domain == I18nSubtitleTimingDeltaEntryDomainView::SubtitleTrack)
    );

    let summary_text = tampered_panel.one_click_diagnostic_summary();
    assert!(summary_text.contains("i18n_subtitle_timing_delta_patch_panel"));
    assert!(summary_text.contains("status=blocked"));
}

#[cfg(feature = "debug-overlay")]
mod debug_overlay_bridge_tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use unbound_engine_persist::i18n_subtitle_timing_delta_patch_store::{
        I18nSubtitleCueSpec as PersistCueSpec, I18nSubtitleLipSyncCueSpec as PersistLipCueSpec,
        I18nSubtitleLipSyncViseme as PersistViseme,
        I18nSubtitleTimingBaselineSnapshot as PersistBaselineSnapshot,
        I18nSubtitleTimingDeltaPatchFaultInjection, I18nSubtitleTimingDeltaPatchSnapshot,
        I18nSubtitleTimingDeltaPatchStore, I18nSubtitleTimingLineSpec as PersistLineSpec,
        I18nSubtitleTrackTimingSpec as PersistTrackSpec,
    };

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_store_dir(tag: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "unbound_inspector_subtitle_panel_{tag}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn persist_track(locale: &str, chars: u32) -> PersistTrackSpec {
        let mut track = PersistTrackSpec::new(locale, 5_000);
        track.subtitle_cues.push(PersistCueSpec::new(
            100,
            2_100,
            format!("sub.{locale}.001"),
            1,
            chars,
        ));
        track
            .lip_sync_cues
            .push(PersistLipCueSpec::new(150, 250, PersistViseme::AA, 800));
        track
    }

    fn build_persist_baseline(revision: u64, extra_locales: &[&str]) -> PersistBaselineSnapshot {
        let mut protected_scene_ids = BTreeSet::new();
        protected_scene_ids.insert("scene.opening".to_owned());
        let mut locked_locales = BTreeSet::new();
        locked_locales.insert("en-US".to_owned());

        let mut tracks = BTreeMap::new();
        tracks.insert("en-US".to_owned(), persist_track("en-US", 18));
        tracks.insert("ja-JP".to_owned(), persist_track("ja-JP", 16));
        for &loc in extra_locales {
            tracks.insert(loc.to_owned(), persist_track(loc, 18));
        }

        let mut lines = BTreeMap::new();
        lines.insert(
            "dlg.tavern.001".to_owned(),
            PersistLineSpec {
                line_key: "dlg.tavern.001".to_owned(),
                scene_id: "scene.tavern".to_owned(),
                speaker_id: Some("narrator".to_owned()),
                tracks,
            },
        );

        PersistBaselineSnapshot {
            workspace_id: "ws.i18n.subtitle".to_owned(),
            default_locale: "en-US".to_owned(),
            revision,
            protected_scene_ids,
            locked_locales,
            lines,
        }
    }

    #[test]
    fn readonly_persist_store_bridge_and_recovery_reporting() {
        let dir = temp_store_dir("bridge");
        let store = I18nSubtitleTimingDeltaPatchStore::open(&dir).expect("open store");

        let base_v1 = build_persist_baseline(1, &[]);
        let base_v2 = build_persist_baseline(2, &["ko-KR"]);
        let snap1 = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-001",
            1,
            "alice",
            "add ko-KR subtitle track",
            None,
            &base_v1,
            &base_v2,
            BTreeMap::new(),
        )
        .expect("build snap1");
        store.save_snapshot(&snap1).expect("save snap1");

        // Trigger a simulated half-write crash for snap2, then recover cleanly
        let base_v3 = build_persist_baseline(3, &["ko-KR", "fr-FR"]);
        let snap2 = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-002",
            2,
            "bob",
            "add fr-FR subtitle track",
            Some(snap1.audit_hash.clone()),
            &base_v2,
            &base_v3,
            BTreeMap::new(),
        )
        .expect("build snap2");

        let fault_res = store.save_snapshot_with_fault(
            &snap2,
            I18nSubtitleTimingDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        );
        assert!(fault_res.is_err());

        let recovery = store.recover().expect("recover store");
        let panel = I18nSubtitleTimingDeltaPatchPanel::from_persist_store_with_recovery_readonly(
            &store,
            Some(&recovery),
        )
        .expect("readonly bridge with recovery");

        let snap = panel.snapshot();
        assert_eq!(snap.active_sequence, Some(1));
        assert_eq!(snap.snapshots.len(), 1);
        assert!(snap.verify_state_hash());
        assert_eq!(snap.snapshots[0].patch_id, "patch-001");
        assert!(snap.snapshots[0].content_digest_valid);
        assert!(snap.snapshots[0].audit_hash_valid);

        // Save snap2 cleanly and verify multi-sequence read-only bridge.
        // Because the earlier simulated half-write crash quarantined a corrupt artifact,
        // the panel accurately reflects `Degraded` when quarantine files remain present.
        store.save_snapshot(&snap2).expect("save snap2 cleanly");
        let panel2 = I18nSubtitleTimingDeltaPatchPanel::from_persist_store_readonly(&store)
            .expect("readonly bridge");
        assert_eq!(panel2.snapshot().active_sequence, Some(2));
        assert_eq!(panel2.snapshot().snapshots.len(), 2);
        assert!(panel2.snapshot().summary.quarantine_count >= 1);
        assert_eq!(
            panel2.snapshot().summary.health_status,
            I18nSubtitleTimingDeltaPatchHealthStatus::Degraded
        );
        let diff = panel2.compare_sequences(1, 2).expect("diff 1 vs 2");
        assert!(diff.verify_diff_digest());

        // Verify a clean store with zero quarantined files reports `Healthy`.
        let clean_dir = temp_store_dir("clean_bridge");
        let clean_store = I18nSubtitleTimingDeltaPatchStore::open(&clean_dir).expect("open clean");
        clean_store.save_snapshot(&snap1).expect("save clean snap1");
        clean_store.save_snapshot(&snap2).expect("save clean snap2");
        let clean_panel =
            I18nSubtitleTimingDeltaPatchPanel::from_persist_store_readonly(&clean_store)
                .expect("clean readonly bridge");
        assert_eq!(clean_panel.snapshot().summary.quarantine_count, 0);
        assert_eq!(
            clean_panel.snapshot().summary.health_status,
            I18nSubtitleTimingDeltaPatchHealthStatus::Healthy
        );

        let _ = std::fs::remove_dir_all(&clean_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
