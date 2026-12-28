use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION, I18nSubtitleCueSpec,
    I18nSubtitleLipSyncCueSpec, I18nSubtitleLipSyncViseme, I18nSubtitleTimingBaselineSnapshot,
    I18nSubtitleTimingDeltaApprovalOptions, I18nSubtitleTimingDeltaPatchFaultInjection,
    I18nSubtitleTimingDeltaPatchRecoverySource, I18nSubtitleTimingDeltaPatchSnapshot,
    I18nSubtitleTimingDeltaPatchStore, I18nSubtitleTimingDeltaPatchStoreConfig,
    I18nSubtitleTimingDeltaPatchStoreError, I18nSubtitleTimingDeltaPreflightVerdict,
    I18nSubtitleTimingLineSpec, I18nSubtitleTrackTimingSpec,
    apply_i18n_subtitle_timing_delta_patch_to_baseline,
    apply_i18n_subtitle_timing_delta_patch_to_baseline_with_options,
    diff_i18n_subtitle_timing_delta_patch_snapshots,
    parse_i18n_subtitle_timing_delta_patch_json_bytes,
    parse_i18n_subtitle_timing_delta_patch_json_str,
    parse_i18n_subtitle_timing_delta_patch_ron_bytes,
    parse_i18n_subtitle_timing_delta_patch_ron_str,
    to_canonical_i18n_subtitle_timing_delta_patch_json,
    to_canonical_i18n_subtitle_timing_delta_patch_json_into,
    to_canonical_i18n_subtitle_timing_delta_patch_ron,
    to_canonical_i18n_subtitle_timing_delta_patch_ron_into,
};

fn make_track(
    locale: &str,
    duration_ms: u32,
    key_prefix: &str,
    viseme: I18nSubtitleLipSyncViseme,
) -> I18nSubtitleTrackTimingSpec {
    let mut track = I18nSubtitleTrackTimingSpec::new(locale, duration_ms);
    track.subtitle_cues.push(I18nSubtitleCueSpec::new(
        100,
        1400,
        format!("{key_prefix}.01"),
        1,
        18,
    ));
    track.subtitle_cues.push(I18nSubtitleCueSpec::new(
        1500,
        2800,
        format!("{key_prefix}.02"),
        2,
        22,
    ));
    track
        .lip_sync_cues
        .push(I18nSubtitleLipSyncCueSpec::new(120, 240, viseme, 750));
    track.lip_sync_cues.push(I18nSubtitleLipSyncCueSpec::new(
        1520,
        300,
        I18nSubtitleLipSyncViseme::OH,
        900,
    ));
    track
}

fn sample_baseline() -> I18nSubtitleTimingBaselineSnapshot {
    let mut lines = BTreeMap::new();

    let mut intro_tracks = BTreeMap::new();
    intro_tracks.insert(
        String::from("en-US"),
        make_track("en-US", 3200, "sub.intro.a", I18nSubtitleLipSyncViseme::AA),
    );
    intro_tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", 3200, "sub.intro.a", I18nSubtitleLipSyncViseme::EE),
    );
    lines.insert(
        String::from("dlg.intro.01"),
        I18nSubtitleTimingLineSpec {
            line_key: String::from("dlg.intro.01"),
            scene_id: String::from("scene_intro"),
            speaker_id: Some(String::from("npc_mentor")),
            tracks: intro_tracks,
        },
    );

    let mut finale_tracks = BTreeMap::new();
    finale_tracks.insert(
        String::from("en-US"),
        make_track(
            "en-US",
            3600,
            "sub.finale.a",
            I18nSubtitleLipSyncViseme::MBP,
        ),
    );
    finale_tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", 3600, "sub.finale.a", I18nSubtitleLipSyncViseme::KG),
    );
    lines.insert(
        String::from("dlg.finale.01"),
        I18nSubtitleTimingLineSpec {
            line_key: String::from("dlg.finale.01"),
            scene_id: String::from("scene_finale"),
            speaker_id: Some(String::from("boss_archon")),
            tracks: finale_tracks,
        },
    );

    let mut protected_scene_ids = BTreeSet::new();
    protected_scene_ids.insert(String::from("scene_finale"));
    let mut locked_locales = BTreeSet::new();
    locked_locales.insert(String::from("en-US"));

    I18nSubtitleTimingBaselineSnapshot {
        workspace_id: String::from("ws_story_act1"),
        default_locale: String::from("en-US"),
        revision: 1,
        protected_scene_ids,
        locked_locales,
        lines,
    }
}

fn build_from_pair(
    patch_id: &str,
    sequence: u64,
    prev_audit_hash: Option<String>,
    base: &I18nSubtitleTimingBaselineSnapshot,
    target: &I18nSubtitleTimingBaselineSnapshot,
) -> I18nSubtitleTimingDeltaPatchSnapshot {
    let Ok(snap) = I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
        patch_id,
        sequence,
        "loc-pipeline",
        format!("apply {patch_id}"),
        prev_audit_hash,
        base,
        target,
        BTreeMap::new(),
    ) else {
        panic!("build_from_pair({patch_id}) must succeed");
    };
    snap
}

#[test]
fn end_to_end_lifecycle_diff_rollback_replay_and_audit_chain() {
    let Ok(tmp) = TempDir::new() else {
        panic!("TempDir::new failed");
    };
    let Ok(store) = I18nSubtitleTimingDeltaPatchStore::open(tmp.path()) else {
        panic!("open store failed");
    };

    let base_v1 = sample_baseline();

    // v1 -> v2: add ja-JP track on unprotected scene_intro
    let mut base_v2 = base_v1.clone();
    base_v2.revision = 2;
    if let Some(intro) = base_v2.lines.get_mut("dlg.intro.01") {
        intro.tracks.insert(
            String::from("ja-JP"),
            make_track("ja-JP", 3200, "sub.intro.ja", I18nSubtitleLipSyncViseme::IH),
        );
    }
    let patch_1 = build_from_pair("patch-sub-001", 1, None, &base_v1, &base_v2);
    assert_eq!(
        patch_1.schema_version,
        I18N_SUBTITLE_TIMING_DELTA_PATCH_SCHEMA_VERSION
    );
    assert_eq!(
        patch_1.preflight_audit.verdict,
        I18nSubtitleTimingDeltaPreflightVerdict::Approved
    );
    let Ok(rep_1) = store.save_snapshot(&patch_1) else {
        panic!("save patch_1 failed");
    };
    assert_eq!(rep_1.saved_sequence, 1);
    assert_eq!(rep_1.previous_sequence, None);
    assert!(!rep_1.archived_previous);

    // v2 -> v3: add new line in unprotected scene_camp
    let mut base_v3 = base_v2.clone();
    base_v3.revision = 3;
    let mut camp_tracks = BTreeMap::new();
    camp_tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", 3000, "sub.camp.01", I18nSubtitleLipSyncViseme::FV),
    );
    base_v3.lines.insert(
        String::from("dlg.camp.01"),
        I18nSubtitleTimingLineSpec {
            line_key: String::from("dlg.camp.01"),
            scene_id: String::from("scene_camp"),
            speaker_id: None,
            tracks: camp_tracks,
        },
    );
    let patch_2 = build_from_pair(
        "patch-sub-002",
        2,
        Some(patch_1.audit_hash.clone()),
        &base_v2,
        &base_v3,
    );
    let Ok(rep_2) = store.save_snapshot(&patch_2) else {
        panic!("save patch_2 failed");
    };
    assert_eq!(rep_2.saved_sequence, 2);
    assert_eq!(rep_2.previous_sequence, Some(1));
    assert!(rep_2.archived_previous);

    // v3 -> v4: adjust zh-CN timing on dlg.intro.01
    let mut base_v4 = base_v3.clone();
    base_v4.revision = 4;
    if let Some(intro) = base_v4.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.track_duration_ms = 3500;
        zh.subtitle_cues[1].end_ms = 3100;
    }
    let patch_3 = build_from_pair(
        "patch-sub-003",
        3,
        Some(patch_2.audit_hash.clone()),
        &base_v3,
        &base_v4,
    );
    let Ok(rep_3) = store.save_snapshot(&patch_3) else {
        panic!("save patch_3 failed");
    };
    assert_eq!(rep_3.saved_sequence, 3);

    // Query active, history, and by patch_id
    let Ok(Some(active)) = store.load_active() else {
        panic!("load_active failed");
    };
    assert_eq!(active, patch_3);
    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].sequence, 1);
    assert_eq!(history[1].sequence, 2);
    let Ok(Some(found_by_id)) = store.load_by_patch_id("patch-sub-002") else {
        panic!("load_by_patch_id failed");
    };
    assert_eq!(found_by_id, patch_2);

    // Structured diff between sequence 1 and 3
    let Ok(diff_1_3) = store.diff_sequences(1, 3) else {
        panic!("diff_sequences(1, 3) failed");
    };
    let Ok(diff_direct) = diff_i18n_subtitle_timing_delta_patch_snapshots(&patch_1, &patch_3)
    else {
        panic!("direct diff failed");
    };
    assert_eq!(diff_1_3, diff_direct);
    assert!(!diff_1_3.entries.is_empty());

    // Audit chain verification
    let Ok(chain) = store.verify_audit_chain() else {
        panic!("verify_audit_chain failed");
    };
    assert_eq!(chain.verified_sequences, vec![1, 2, 3]);
    assert_eq!(
        chain.head_audit_hash.as_deref(),
        Some(patch_3.audit_hash.as_str())
    );

    // Replay full history onto v1 baseline -> must match v4
    let Ok(replay) = store.replay_history_onto_baseline(
        &base_v1,
        None,
        &I18nSubtitleTimingDeltaApprovalOptions::default(),
    ) else {
        panic!("replay_history_onto_baseline failed");
    };
    assert_eq!(replay.initial_revision, 1);
    assert_eq!(replay.final_revision, 4);
    assert_eq!(replay.applied_sequences, vec![1, 2, 3]);
    assert_eq!(replay.resulting_snapshot, base_v4);
    let Ok(expected_v4_digest) = base_v4.compute_digest_hex() else {
        panic!("v4 digest failed");
    };
    assert_eq!(replay.resulting_digest_hex, expected_v4_digest);

    // Apply active directly to v3 -> v4
    let Ok(applied_v4) = store.apply_active_to_baseline(&base_v3) else {
        panic!("apply_active_to_baseline failed");
    };
    assert_eq!(applied_v4, base_v4);
    let Ok(applied_free) = apply_i18n_subtitle_timing_delta_patch_to_baseline(&base_v3, &patch_3)
    else {
        panic!("apply free fn failed");
    };
    assert_eq!(applied_free, base_v4);

    // Rollback by sequence (to seq 1) -> creates seq 4 linked to seq 3
    let Ok(rb_seq) =
        store.rollback_to_sequence(1, "patch-rb-seq1", "release-ops", "rollback to seq 1")
    else {
        panic!("rollback_to_sequence failed");
    };
    assert_eq!(rb_seq.previous_sequence, 3);
    assert_eq!(rb_seq.restored_from_sequence, 1);
    assert_eq!(rb_seq.restored_from_patch_id, "patch-sub-001");
    assert_eq!(rb_seq.new_sequence, 4);
    assert_eq!(
        rb_seq.snapshot.prev_audit_hash,
        Some(patch_3.audit_hash.clone())
    );

    // Rollback by patch_id (to patch-sub-002) -> creates seq 5 linked to seq 4
    let Ok(rb_id) = store.rollback_to_patch_id(
        "patch-sub-002",
        "patch-rb-p2",
        "release-ops",
        "rollback to patch 2",
    ) else {
        panic!("rollback_to_patch_id failed");
    };
    assert_eq!(rb_id.new_sequence, 5);
    assert_eq!(rb_id.restored_from_sequence, 2);

    // Full audit chain remains valid across all 5 sequences
    let Ok(chain_after_rb) = store.verify_audit_chain() else {
        panic!("verify_audit_chain after rollback failed");
    };
    assert_eq!(chain_after_rb.verified_sequences, vec![1, 2, 3, 4, 5]);
}

#[test]
fn protected_scene_and_locked_locale_gate_zero_side_effects_and_approved_path() {
    let Ok(tmp) = TempDir::new() else {
        panic!("TempDir::new failed");
    };
    let Ok(store) = I18nSubtitleTimingDeltaPatchStore::open(tmp.path()) else {
        panic!("open store failed");
    };

    let base_v1 = sample_baseline();
    // Seed seq 1 with a normal unprotected change
    let mut base_v2 = base_v1.clone();
    base_v2.revision = 2;
    if let Some(intro) = base_v2.lines.get_mut("dlg.intro.01") {
        intro.tracks.insert(
            String::from("ko-KR"),
            make_track(
                "ko-KR",
                3200,
                "sub.intro.ko",
                I18nSubtitleLipSyncViseme::LNTD,
            ),
        );
    }
    let p1 = build_from_pair("patch-seed-001", 1, None, &base_v1, &base_v2);
    assert!(store.save_snapshot(&p1).is_ok());

    // Attempt 1: mutate protected scene_finale without approval -> blocked, zero side effects
    let mut target_protected_scene = base_v2.clone();
    target_protected_scene.revision = 3;
    if let Some(finale) = target_protected_scene.lines.get_mut("dlg.finale.01")
        && let Some(zh) = finale.tracks.get_mut("zh-CN")
    {
        zh.min_gap_ms = 80;
    }
    let p2_scene = build_from_pair(
        "patch-prot-scene",
        2,
        Some(p1.audit_hash.clone()),
        &base_v2,
        &target_protected_scene,
    );
    assert_eq!(
        p2_scene.preflight_audit.verdict,
        I18nSubtitleTimingDeltaPreflightVerdict::Blocked
    );
    assert!(matches!(
        store.save_snapshot(&p2_scene),
        Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
            code: "PROTECTED_SCENE_MUTATION_BLOCKED",
            ..
        })
    ));

    // Attempt 2: mutate locked locale en-US on unprotected scene_intro -> blocked
    let mut target_locked_locale = base_v2.clone();
    target_locked_locale.revision = 3;
    if let Some(intro) = target_locked_locale.lines.get_mut("dlg.intro.01")
        && let Some(en) = intro.tracks.get_mut("en-US")
    {
        en.max_cps_bps = 2200;
    }
    let p2_locale = build_from_pair(
        "patch-lock-locale",
        2,
        Some(p1.audit_hash.clone()),
        &base_v2,
        &target_locked_locale,
    );
    assert!(matches!(
        store.save_snapshot(&p2_locale),
        Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
            code: "LOCKED_LOCALE_MUTATION_BLOCKED",
            ..
        })
    ));

    // Attempt 3: invalid short approval token -> rejected
    let bad_token_opts =
        I18nSubtitleTimingDeltaApprovalOptions::default().with_protected_scene_approval("short");
    assert!(matches!(
        store.save_snapshot_with_options(&p2_scene, &bad_token_opts),
        Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
            code: "INVALID_APPROVAL_TOKEN",
            ..
        })
    ));

    // Attempt 4: mismatched required_approval_token -> rejected
    let mut mismatch_opts = I18nSubtitleTimingDeltaApprovalOptions::default()
        .with_protected_scene_approval("token-actual-12345");
    mismatch_opts.required_approval_token = Some(String::from("token-expected-99999"));
    assert!(matches!(
        store.save_snapshot_with_options(&p2_scene, &mismatch_opts),
        Err(I18nSubtitleTimingDeltaPatchStoreError::ApprovalRejected {
            code: "APPROVAL_TOKEN_MISMATCH",
            ..
        })
    ));

    // Zero side effects verification: active is still seq 1, history is empty, chain has only [1]
    let Ok(Some(still_active)) = store.load_active() else {
        panic!("load_active failed");
    };
    assert_eq!(still_active.sequence, 1);
    assert_eq!(still_active.patch_id, "patch-seed-001");
    let Ok(hist) = store.list_history() else {
        panic!("list_history failed");
    };
    assert!(hist.is_empty());
    let Ok(chain) = store.verify_audit_chain() else {
        panic!("verify_audit_chain failed");
    };
    assert_eq!(chain.verified_sequences, vec![1]);

    // Approved protected scene mutation succeeds and applies cleanly
    let mut approved_scene_opts = I18nSubtitleTimingDeltaApprovalOptions::default()
        .with_protected_scene_approval("approval-scene-finale-2026");
    approved_scene_opts.required_approval_token = Some(String::from("approval-scene-finale-2026"));
    assert!(
        store
            .save_snapshot_with_options(&p2_scene, &approved_scene_opts)
            .is_ok()
    );
    let Ok(applied_scene) = apply_i18n_subtitle_timing_delta_patch_to_baseline_with_options(
        &base_v2,
        &p2_scene,
        &approved_scene_opts,
    ) else {
        panic!("approved apply must succeed");
    };
    assert_eq!(applied_scene, target_protected_scene);

    // Approved locked locale mutation succeeds on seq 3
    let mut target_locked_v4 = target_protected_scene.clone();
    target_locked_v4.revision = 4;
    if let Some(intro) = target_locked_v4.lines.get_mut("dlg.intro.01")
        && let Some(en) = intro.tracks.get_mut("en-US")
    {
        en.max_cps_bps = 2400;
    }
    let p3_locale = build_from_pair(
        "patch-lock-en-ok",
        3,
        Some(p2_scene.audit_hash.clone()),
        &target_protected_scene,
        &target_locked_v4,
    );
    let approved_locale_opts = I18nSubtitleTimingDeltaApprovalOptions::default()
        .with_locked_locale_approval("approval-locale-en-2026");
    assert!(
        store
            .save_snapshot_with_options(&p3_locale, &approved_locale_opts)
            .is_ok()
    );
}

#[test]
fn timing_cps_and_lip_sync_violations_are_blocked() {
    let base = sample_baseline();

    // 1. Inverted subtitle cue range (start_ms >= end_ms)
    let mut inv = base.clone();
    inv.revision = 2;
    if let Some(intro) = inv.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.subtitle_cues[0].start_ms = 1500;
        zh.subtitle_cues[0].end_ms = 1200;
    }
    assert!(matches!(
        I18nSubtitleTimingDeltaPatchSnapshot::from_baselines(
            "patch-bad-inv",
            1,
            "qa",
            "bad inv",
            None,
            &base,
            &inv,
            BTreeMap::new(),
        ),
        Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
    ));

    // 2. Overlapping subtitle cues
    let mut overlap = base.clone();
    overlap.revision = 2;
    if let Some(intro) = overlap.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.subtitle_cues[1].start_ms = 1350;
    }
    assert!(matches!(
        overlap.validate(),
        Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
    ));

    // 3. Subtitle cue exceeds track_duration_ms
    let mut oob = base.clone();
    oob.revision = 2;
    if let Some(intro) = oob.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.subtitle_cues[1].end_ms = zh.track_duration_ms + 100;
    }
    assert!(matches!(
        oob.validate(),
        Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
    ));

    // 4. Reading speed (max_cps_bps) exceeded
    let mut fast_cps = base.clone();
    fast_cps.revision = 2;
    if let Some(intro) = fast_cps.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.max_cps_bps = 1000; // 10.00 chars/sec
        zh.subtitle_cues[0].char_count = 40; // 40 chars in 1.3s > 10 cps
    }
    assert!(matches!(
        fast_cps.validate(),
        Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
    ));

    // 5. Lip-sync weight_permille > 1000
    let mut bad_weight = base.clone();
    bad_weight.revision = 2;
    if let Some(intro) = bad_weight.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.lip_sync_cues[0].weight_permille = 1001;
    }
    assert!(matches!(
        bad_weight.validate(),
        Err(I18nSubtitleTimingDeltaPatchStoreError::InvalidTrackTiming { .. })
    ));
}

#[test]
fn monotonic_sequence_duplicate_patch_id_and_bounded_history_pruning() {
    let Ok(tmp) = TempDir::new() else {
        panic!("TempDir::new failed");
    };
    let config = I18nSubtitleTimingDeltaPatchStoreConfig {
        max_history: 2,
        max_quarantine: 4,
        ..I18nSubtitleTimingDeltaPatchStoreConfig::default()
    };
    let Ok(store) = I18nSubtitleTimingDeltaPatchStore::open_with_config(tmp.path(), config) else {
        panic!("open_with_config failed");
    };

    let mut cur = sample_baseline();
    let mut prev_audit: Option<String> = None;

    for seq in 1..=5_u64 {
        let mut next = cur.clone();
        next.revision = cur.revision + 1;
        if let Some(intro) = next.lines.get_mut("dlg.intro.01")
            && let Some(zh) = intro.tracks.get_mut("zh-CN")
        {
            zh.min_gap_ms = 40 + (seq as u32) * 5;
        }
        let patch = build_from_pair(
            &format!("patch-ring-{seq:03}"),
            seq,
            prev_audit.clone(),
            &cur,
            &next,
        );
        let Ok(report) = store.save_snapshot(&patch) else {
            panic!("save seq {seq} failed");
        };
        if seq >= 4 {
            assert_eq!(report.pruned_sequences, vec![seq - 3]);
        }
        prev_audit = Some(patch.audit_hash);
        cur = next;
    }

    // History ring capped at 2 (sequences 3 and 4; active is 5)
    let Ok(history) = store.list_history() else {
        panic!("list_history failed");
    };
    let hist_seqs: Vec<u64> = history.iter().map(|h| h.sequence).collect();
    assert_eq!(hist_seqs, vec![3, 4]);

    // Non-monotonic sequence rejected
    let mut next_bad_seq = cur.clone();
    next_bad_seq.revision = cur.revision + 1;
    if let Some(intro) = next_bad_seq.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.min_gap_ms = 99;
    }
    let bad_seq_patch =
        build_from_pair("patch-non-mono", 5, prev_audit.clone(), &cur, &next_bad_seq);
    assert!(matches!(
        store.save_snapshot(&bad_seq_patch),
        Err(
            I18nSubtitleTimingDeltaPatchStoreError::NonMonotonicSequence {
                current: 5,
                proposed: 5
            }
        )
    ));

    // Duplicate patch_id (matching history seq 4) rejected
    let dup_patch = build_from_pair("patch-ring-004", 6, prev_audit.clone(), &cur, &next_bad_seq);
    assert!(matches!(
        store.save_snapshot(&dup_patch),
        Err(I18nSubtitleTimingDeltaPatchStoreError::DuplicatePatchId { .. })
    ));

    // Broken prev_audit_hash rejected
    let broken_chain_patch = build_from_pair(
        "patch-broken-chain",
        6,
        Some("f".repeat(64)),
        &cur,
        &next_bad_seq,
    );
    assert!(matches!(
        store.save_snapshot(&broken_chain_patch),
        Err(I18nSubtitleTimingDeltaPatchStoreError::AuditChainBroken { sequence: 6, .. })
    ));
}

#[test]
fn fault_injection_multi_level_recovery_and_bounded_quarantine() {
    let Ok(tmp) = TempDir::new() else {
        panic!("TempDir::new failed");
    };
    let config = I18nSubtitleTimingDeltaPatchStoreConfig {
        max_history: 4,
        max_quarantine: 2,
        ..I18nSubtitleTimingDeltaPatchStoreConfig::default()
    };
    let Ok(store) = I18nSubtitleTimingDeltaPatchStore::open_with_config(tmp.path(), config) else {
        panic!("open_with_config failed");
    };

    let base_v1 = sample_baseline();
    let mut base_v2 = base_v1.clone();
    base_v2.revision = 2;
    if let Some(intro) = base_v2.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.min_gap_ms = 50;
    }
    let p1 = build_from_pair("patch-fi-001", 1, None, &base_v1, &base_v2);
    assert!(store.save_snapshot(&p1).is_ok());

    let mut base_v3 = base_v2.clone();
    base_v3.revision = 3;
    if let Some(intro) = base_v3.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.min_gap_ms = 60;
    }
    let p2 = build_from_pair(
        "patch-fi-002",
        2,
        Some(p1.audit_hash.clone()),
        &base_v2,
        &base_v3,
    );

    // 4 rollback fault hooks must keep active intact at p1
    for fault in [
        I18nSubtitleTimingDeltaPatchFaultInjection::FailBeforeWrite,
        I18nSubtitleTimingDeltaPatchFaultInjection::FailAfterTempSync,
        I18nSubtitleTimingDeltaPatchFaultInjection::FailDuringBackupSwap,
        I18nSubtitleTimingDeltaPatchFaultInjection::FailReadbackVerify,
    ] {
        assert!(matches!(
            store.save_snapshot_with_fault(&p2, fault),
            Err(I18nSubtitleTimingDeltaPatchStoreError::RolledBack { .. })
        ));
        let Ok(Some(active)) = store.load_active() else {
            panic!("active must stay intact after {fault:?}");
        };
        assert_eq!(active, p1);
    }

    // 5th fault hook: SimulateHalfWriteCrash leaves corrupt active + valid .bak + stale .tmp
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            I18nSubtitleTimingDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(I18nSubtitleTimingDeltaPatchStoreError::CrashSimulated { .. })
    ));
    assert!(store.load_active().is_err());

    // Strict backup recovery restores p1 and removes .bak
    let Ok(strict_restored) = store.recover_from_backup_strict() else {
        panic!("recover_from_backup_strict failed");
    };
    assert_eq!(strict_restored, p1);
    assert!(!store.active_backup_path().exists());

    // Now save p2 cleanly so p1 is archived in history/
    assert!(store.save_snapshot(&p2).is_ok());

    // Simulate half-write crash for p3, then recover via load_active_safe() -> restores p2 from .bak
    let mut base_v4 = base_v3.clone();
    base_v4.revision = 4;
    if let Some(intro) = base_v4.lines.get_mut("dlg.intro.01")
        && let Some(zh) = intro.tracks.get_mut("zh-CN")
    {
        zh.min_gap_ms = 70;
    }
    let p3 = build_from_pair(
        "patch-fi-003",
        3,
        Some(p2.audit_hash.clone()),
        &base_v3,
        &base_v4,
    );
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p3,
            I18nSubtitleTimingDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(I18nSubtitleTimingDeltaPatchStoreError::CrashSimulated { .. })
    ));
    let Ok(safe_outcome) = store.load_active_safe() else {
        panic!("load_active_safe failed");
    };
    assert_eq!(
        safe_outcome.source,
        Some(I18nSubtitleTimingDeltaPatchRecoverySource::Backup)
    );
    assert_eq!(safe_outcome.snapshot, Some(p2.clone()));
    assert!(safe_outcome.recovery.had_recovery_actions());
    assert!(!safe_outcome.recovery.removed_temp_files.is_empty());
    assert_eq!(safe_outcome.recovery.quarantined_files.len(), 1);

    // Corrupt both active and backup -> recover falls back to history (p1) & bounds quarantine to 2
    assert!(fs::write(store.active_path(), b"corrupt active #2").is_ok());
    assert!(fs::write(store.active_backup_path(), b"corrupt backup #3").is_ok());
    let Ok(hist_rec) = store.recover() else {
        panic!("recover fallback to history failed");
    };
    assert_eq!(
        hist_rec.restored_from,
        Some(I18nSubtitleTimingDeltaPatchRecoverySource::History)
    );
    assert_eq!(hist_rec.active_sequence, Some(1));
    assert_eq!(hist_rec.quarantined_files.len(), 2);
    assert_eq!(hist_rec.pruned_quarantine_files.len(), 1);
    let Ok(q_list) = store.list_quarantine() else {
        panic!("list_quarantine failed");
    };
    assert_eq!(q_list.len(), 2);
}

#[test]
fn canonical_ron_json_roundtrip_and_audit_chain_tamper_detection() {
    let Ok(tmp) = TempDir::new() else {
        panic!("TempDir::new failed");
    };
    let Ok(store) = I18nSubtitleTimingDeltaPatchStore::open(tmp.path()) else {
        panic!("open store failed");
    };

    let base_v1 = sample_baseline();
    let mut base_v2 = base_v1.clone();
    base_v2.revision = 2;
    if let Some(intro) = base_v2.lines.get_mut("dlg.intro.01") {
        intro.tracks.insert(
            String::from("de-DE"),
            make_track("de-DE", 3200, "sub.intro.de", I18nSubtitleLipSyncViseme::TH),
        );
    }
    let p1 = build_from_pair("patch-codec-001", 1, None, &base_v1, &base_v2);

    // Canonical RON + buffer reuse
    let Ok(ron_a) = to_canonical_i18n_subtitle_timing_delta_patch_ron(&p1) else {
        panic!("to_canonical_ron failed");
    };
    let mut ron_buf = String::from("dirty");
    assert!(to_canonical_i18n_subtitle_timing_delta_patch_ron_into(&p1, &mut ron_buf).is_ok());
    assert_eq!(ron_a, ron_buf);
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));
    let Ok(ron_rt) = parse_i18n_subtitle_timing_delta_patch_ron_bytes(ron_a.as_bytes(), "p1.ron")
    else {
        panic!("ron_bytes roundtrip failed");
    };
    assert_eq!(ron_rt, p1);
    let Ok(ron_rt_str) = parse_i18n_subtitle_timing_delta_patch_ron_str(&ron_a, "p1.ron") else {
        panic!("ron_str roundtrip failed");
    };
    assert_eq!(ron_rt_str, p1);

    // Canonical JSON + buffer reuse
    let Ok(json_a) = to_canonical_i18n_subtitle_timing_delta_patch_json(&p1) else {
        panic!("to_canonical_json failed");
    };
    let mut json_buf = String::from("dirty");
    assert!(to_canonical_i18n_subtitle_timing_delta_patch_json_into(&p1, &mut json_buf).is_ok());
    assert_eq!(json_a, json_buf);
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));
    let Ok(json_rt) =
        parse_i18n_subtitle_timing_delta_patch_json_bytes(json_a.as_bytes(), "p1.json")
    else {
        panic!("json_bytes roundtrip failed");
    };
    assert_eq!(json_rt, p1);

    // Reject unknown field, duplicate key, float, negative number, and tampered hash in JSON
    let unknown_json = json_a.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue_field\":42",
        1,
    );
    assert!(matches!(
        parse_i18n_subtitle_timing_delta_patch_json_str(&unknown_json, "unknown.json"),
        Err(I18nSubtitleTimingDeltaPatchStoreError::JsonCodec { .. })
    ));

    let dup_json = json_a.replacen("\"sequence\":1", "\"sequence\":1,\"sequence\":1", 1);
    assert!(matches!(
        parse_i18n_subtitle_timing_delta_patch_json_str(&dup_json, "dup.json"),
        Err(I18nSubtitleTimingDeltaPatchStoreError::JsonCodec { .. })
    ));

    let float_json = json_a.replacen("\"base_revision\":1", "\"base_revision\":1.0", 1);
    assert!(matches!(
        parse_i18n_subtitle_timing_delta_patch_json_str(&float_json, "float.json"),
        Err(I18nSubtitleTimingDeltaPatchStoreError::JsonCodec { .. })
    ));

    let neg_json = json_a.replacen("\"base_revision\":1", "\"base_revision\":-1", 1);
    assert!(matches!(
        parse_i18n_subtitle_timing_delta_patch_json_str(&neg_json, "neg.json"),
        Err(I18nSubtitleTimingDeltaPatchStoreError::JsonCodec { .. })
    ));

    let tampered_json = json_a.replacen(&p1.audit_hash, &"a".repeat(64), 1);
    assert!(matches!(
        parse_i18n_subtitle_timing_delta_patch_json_str(&tampered_json, "tampered.json"),
        Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    // Tamper on-disk history file -> verify_audit_chain detects IntegrityMismatch
    assert!(store.save_snapshot(&p1).is_ok());
    let mut base_v3 = base_v2.clone();
    base_v3.revision = 3;
    if let Some(intro) = base_v3.lines.get_mut("dlg.intro.01")
        && let Some(de) = intro.tracks.get_mut("de-DE")
    {
        de.min_gap_ms = 65;
    }
    let p2 = build_from_pair(
        "patch-codec-002",
        2,
        Some(p1.audit_hash.clone()),
        &base_v2,
        &base_v3,
    );
    assert!(store.save_snapshot(&p2).is_ok());

    let Ok(hist1_path) = store.history_path(1) else {
        panic!("history_path(1) failed");
    };
    let Ok(hist1_text) = fs::read_to_string(&hist1_path) else {
        panic!("read hist1 failed");
    };
    let tampered_hist1 = hist1_text.replacen("apply patch-codec-001", "tampered reason", 1);
    assert!(fs::write(&hist1_path, tampered_hist1).is_ok());
    assert!(matches!(
        store.verify_audit_chain(),
        Err(I18nSubtitleTimingDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}
