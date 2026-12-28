use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use tempfile::TempDir;
use unbound_engine_persist::{
    I18N_VOICEOVER_DUBBING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX, I18nVoiceoverBudgetPolicy,
    I18nVoiceoverDubbingBaselineSnapshot, I18nVoiceoverDubbingCueSpec,
    I18nVoiceoverDubbingDeltaApprovalOptions, I18nVoiceoverDubbingDeltaPatchFaultInjection,
    I18nVoiceoverDubbingDeltaPatchRecoverySource, I18nVoiceoverDubbingDeltaPatchSnapshot,
    I18nVoiceoverDubbingDeltaPatchStore, I18nVoiceoverDubbingDeltaPatchStoreConfig,
    I18nVoiceoverDubbingDeltaPatchStoreError, I18nVoiceoverDubbingDeltaPreflightVerdict,
    I18nVoiceoverLipSyncCueSpec, I18nVoiceoverLipSyncViseme, I18nVoiceoverTrackBindingSpec,
    apply_i18n_voiceover_dubbing_delta_patch_to_baseline,
    apply_i18n_voiceover_dubbing_delta_patch_to_baseline_with_options,
    diff_i18n_voiceover_dubbing_delta_patch_snapshots,
    parse_i18n_voiceover_dubbing_delta_patch_json_bytes,
    parse_i18n_voiceover_dubbing_delta_patch_json_str,
    parse_i18n_voiceover_dubbing_delta_patch_ron_bytes,
    parse_i18n_voiceover_dubbing_delta_patch_ron_str,
    to_canonical_i18n_voiceover_dubbing_delta_patch_json,
    to_canonical_i18n_voiceover_dubbing_delta_patch_json_into,
    to_canonical_i18n_voiceover_dubbing_delta_patch_ron,
    to_canonical_i18n_voiceover_dubbing_delta_patch_ron_into,
};

fn digest_hex(byte: u8) -> String {
    let mut s = String::with_capacity(64);
    for _ in 0..32 {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{byte:02x}");
    }
    s
}

fn make_track(
    locale: &str,
    actor: &str,
    duration_ms: u32,
    offset_ms: u32,
    ratio_bps: u32,
    hash_seed: u8,
) -> I18nVoiceoverTrackBindingSpec {
    I18nVoiceoverTrackBindingSpec {
        locale_tag: locale.to_owned(),
        audio_asset_path: format!("audio/voiceover/{locale}/{actor}.ogg"),
        audio_content_blake3_hex: digest_hex(hash_seed),
        voice_actor_id: actor.to_owned(),
        start_ms: 0,
        end_ms: duration_ms,
        duration_ms,
        lip_sync_offset_ms: offset_ms,
        lip_sync_tolerance_override_ms: None,
        duration_margin_bps_override: None,
        compression_ratio_bps: ratio_bps,
        lip_sync_cues: vec![
            I18nVoiceoverLipSyncCueSpec::new(0, 140, I18nVoiceoverLipSyncViseme::AA, 750),
            I18nVoiceoverLipSyncCueSpec::new(140, 220, I18nVoiceoverLipSyncViseme::MBP, 900),
            I18nVoiceoverLipSyncCueSpec::new(360, 180, I18nVoiceoverLipSyncViseme::OH, 600),
        ],
    }
}

fn sample_baseline() -> I18nVoiceoverDubbingBaselineSnapshot {
    let mut intro_tracks = BTreeMap::new();
    intro_tracks.insert(
        String::from("en-US"),
        make_track("en-US", "va_hero_en", 2000, 15, 10_000, 0x11),
    );
    intro_tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", "va_hero_zh", 2100, 35, 10_500, 0x22),
    );

    let mut camp_tracks = BTreeMap::new();
    camp_tracks.insert(
        String::from("en-US"),
        make_track("en-US", "va_guide_en", 3000, 10, 10_000, 0x33),
    );
    camp_tracks.insert(
        String::from("zh-CN"),
        make_track("zh-CN", "va_guide_zh", 2900, 25, 9_667, 0x44),
    );

    let mut cues = BTreeMap::new();
    cues.insert(
        String::from("vo.intro.01"),
        I18nVoiceoverDubbingCueSpec {
            cue_id: String::from("vo.intro.01"),
            scene_id: String::from("scene_intro"),
            speaker_id: String::from("speaker_hero"),
            master_duration_ms: 2000,
            tracks: intro_tracks,
        },
    );
    cues.insert(
        String::from("vo.camp.01"),
        I18nVoiceoverDubbingCueSpec {
            cue_id: String::from("vo.camp.01"),
            scene_id: String::from("scene_camp"),
            speaker_id: String::from("speaker_guide"),
            master_duration_ms: 3000,
            tracks: camp_tracks,
        },
    );

    let mut locked_master_locales = BTreeSet::new();
    locked_master_locales.insert(String::from("en-US"));

    let mut protected_speaker_voices = BTreeMap::new();
    let mut hero_voices = BTreeSet::new();
    hero_voices.insert(String::from("va_hero_en"));
    protected_speaker_voices.insert(String::from("speaker_hero"), hero_voices);

    I18nVoiceoverDubbingBaselineSnapshot {
        workspace_id: String::from("ws_vo_dubbing"),
        revision: 1,
        master_locale: String::from("en-US"),
        budget_policy: I18nVoiceoverBudgetPolicy::default(),
        locked_master_locales,
        protected_speaker_voices,
        cues,
    }
}

fn build_from_pair(
    patch_id: &str,
    sequence: u64,
    prev_audit_hash: Option<String>,
    base: &I18nVoiceoverDubbingBaselineSnapshot,
    target: &I18nVoiceoverDubbingBaselineSnapshot,
) -> I18nVoiceoverDubbingDeltaPatchSnapshot {
    let Ok(snap) = I18nVoiceoverDubbingDeltaPatchSnapshot::from_baselines(
        patch_id,
        sequence,
        "loc_audio_lead",
        "integration test delta",
        prev_audit_hash,
        base,
        target,
        BTreeMap::new(),
    ) else {
        panic!("expected valid voiceover delta patch snapshot");
    };
    snap
}

#[test]
fn end_to_end_lifecycle_diff_rollback_replay_and_audit_chain() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let Ok(store) = I18nVoiceoverDubbingDeltaPatchStore::open(tmp.path()) else {
        panic!("open store failed");
    };

    let b1 = sample_baseline();
    let mut b2 = b1.clone();
    b2.revision = 2;
    if let Some(cue) = b2.cues.get_mut("vo.intro.01") {
        cue.tracks.insert(
            String::from("ja-JP"),
            make_track("ja-JP", "va_hero_ja", 2080, 40, 10_400, 0x55),
        );
    }

    let mut b3 = b2.clone();
    b3.revision = 3;
    if let Some(cue) = b3.cues.get_mut("vo.camp.01") {
        cue.tracks.insert(
            String::from("ko-KR"),
            make_track("ko-KR", "va_guide_ko", 3120, 50, 10_400, 0x66),
        );
    }

    let p1 = build_from_pair("vo_p001", 1, None, &b1, &b2);
    assert_eq!(
        p1.preflight_audit.verdict,
        I18nVoiceoverDubbingDeltaPreflightVerdict::Approved
    );
    let Ok(r1) = store.save_snapshot(&p1) else {
        panic!("save p1 failed");
    };
    assert_eq!(r1.saved_sequence, 1);
    assert!(!r1.archived_previous);

    let p2 = build_from_pair("vo_p002", 2, Some(p1.audit_hash.clone()), &b2, &b3);
    let Ok(r2) = store.save_snapshot(&p2) else {
        panic!("save p2 failed");
    };
    assert_eq!(r2.saved_sequence, 2);
    assert_eq!(r2.previous_sequence, Some(1));
    assert!(r2.archived_previous);

    let Ok(chain) = store.verify_audit_chain() else {
        panic!("verify_audit_chain failed");
    };
    assert_eq!(chain.verified_sequences, vec![1, 2]);
    assert_eq!(chain.verified_patch_ids, vec!["vo_p001", "vo_p002"]);
    assert_eq!(
        chain.head_audit_hash.as_deref(),
        Some(p2.audit_hash.as_str())
    );

    let Ok(replay) = store.replay_history_onto_baseline(
        &b1,
        None,
        &I18nVoiceoverDubbingDeltaApprovalOptions::default(),
    ) else {
        panic!("replay failed");
    };
    assert_eq!(replay.initial_revision, 1);
    assert_eq!(replay.final_revision, 3);
    assert_eq!(replay.applied_sequences, vec![1, 2]);
    assert_eq!(replay.resulting_snapshot, b3);

    let Ok(diff) = store.diff_sequences(1, 2) else {
        panic!("diff_sequences failed");
    };
    assert!(!diff.entries.is_empty());
    let Ok(direct_diff) = diff_i18n_voiceover_dubbing_delta_patch_snapshots(&p1, &p2) else {
        panic!("direct diff failed");
    };
    assert_eq!(diff, direct_diff);

    // Rollback by sequence
    let Ok(rb_seq) = store.rollback_to_sequence(1, "vo_rb_seq", "qa_ops", "revert to seq 1") else {
        panic!("rollback_to_sequence failed");
    };
    assert_eq!(rb_seq.previous_sequence, 2);
    assert_eq!(rb_seq.restored_from_sequence, 1);
    assert_eq!(rb_seq.restored_from_patch_id, "vo_p001");
    assert_eq!(rb_seq.new_sequence, 3);

    // Verify rolled-back active patch applies cleanly to b1 -> b2
    let Ok(applied_b2) = store.apply_active_to_baseline(&b1) else {
        panic!("apply_active_to_baseline after rollback failed");
    };
    assert_eq!(applied_b2, b2);

    // Rollback by patch_id
    let Ok(rb_id) = store.rollback_to_patch_id("vo_p002", "vo_rb_id", "qa_ops", "restore vo_p002")
    else {
        panic!("rollback_to_patch_id failed");
    };
    assert_eq!(rb_id.new_sequence, 4);
    assert_eq!(rb_id.restored_from_patch_id, "vo_p002");

    let Ok(chain_after) = store.verify_audit_chain() else {
        panic!("verify_audit_chain after rollbacks failed");
    };
    assert_eq!(chain_after.verified_sequences, vec![1, 2, 3, 4]);

    let Ok(found_by_id) = store.load_by_patch_id("vo_rb_seq") else {
        panic!("load_by_patch_id failed");
    };
    assert_eq!(found_by_id.map(|s| s.sequence), Some(3));
}

#[test]
fn locked_master_locale_and_protected_speaker_voice_gate_zero_side_effects() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let Ok(store) = I18nVoiceoverDubbingDeltaPatchStore::open(tmp.path()) else {
        panic!("open store failed");
    };

    let base = sample_baseline();
    // Mutate locked master locale en-US AND protected speaker voice speaker_hero:va_hero_en
    let mut target = base.clone();
    target.revision = 2;
    if let Some(cue) = target.cues.get_mut("vo.intro.01") {
        cue.tracks.insert(
            String::from("en-US"),
            make_track("en-US", "va_hero_en", 2040, 20, 10_200, 0x99),
        );
    }

    let patch = build_from_pair("vo_protected_001", 1, None, &base, &target);
    assert_eq!(
        patch.preflight_audit.verdict,
        I18nVoiceoverDubbingDeltaPreflightVerdict::RequiresApproval
    );
    assert_eq!(patch.preflight_audit.findings.len(), 2);

    // 1) Default strict options -> rejected with ZERO side effects
    let denied = store.save_snapshot(&patch);
    assert!(matches!(
        denied,
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::LockedMasterLocaleMutationDenied { .. })
    ));
    assert!(!store.active_path().exists());
    assert!(store.list_history().map(|h| h.is_empty()).unwrap_or(false));

    // 2) Only locked master locale allowed -> blocked by protected speaker voice
    let partial_opts = I18nVoiceoverDubbingDeltaApprovalOptions::default()
        .with_locked_master_locale_approval("token-master-ok");
    assert!(matches!(
        store.save_snapshot_with_options(&patch, &partial_opts),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::ProtectedSpeakerVoiceMutationDenied { .. })
    ));
    assert!(!store.active_path().exists());

    // 3) Both flags enabled but wrong required token -> blocked with zero side effects
    let wrong_token_opts = I18nVoiceoverDubbingDeltaApprovalOptions {
        allow_locked_master_locale_mutation: true,
        allow_protected_speaker_voice_mutation: true,
        approval_token: Some(String::from("wrong-token-1234")),
        required_approval_token: Some(String::from("expected-token-9999")),
    };
    assert!(matches!(
        store.save_snapshot_with_options(&patch, &wrong_token_opts),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::LockedMasterLocaleMutationDenied { .. })
    ));
    assert!(!store.active_path().exists());

    // 4) Valid explicit approval succeeds on save and apply
    let approved_opts = I18nVoiceoverDubbingDeltaApprovalOptions {
        allow_locked_master_locale_mutation: true,
        allow_protected_speaker_voice_mutation: true,
        approval_token: Some(String::from("expected-token-9999")),
        required_approval_token: Some(String::from("expected-token-9999")),
    };
    assert!(
        store
            .save_snapshot_with_options(&patch, &approved_opts)
            .is_ok()
    );

    assert!(matches!(
        apply_i18n_voiceover_dubbing_delta_patch_to_baseline(&base, &patch),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::LockedMasterLocaleMutationDenied { .. })
    ));
    let Ok(applied) = apply_i18n_voiceover_dubbing_delta_patch_to_baseline_with_options(
        &base,
        &patch,
        &approved_opts,
    ) else {
        panic!("approved apply must succeed");
    };
    assert_eq!(applied, target);
}

#[test]
fn lip_sync_duration_budget_and_compression_ratio_violations_are_blocked() {
    let base = sample_baseline();

    // 1) Lip-sync tolerance exceeded (default 120ms, set 250ms)
    let mut bad_lipsync = base.clone();
    bad_lipsync.revision = 2;
    if let Some(cue) = bad_lipsync.cues.get_mut("vo.intro.01") {
        cue.tracks.insert(
            String::from("de-DE"),
            make_track("de-DE", "va_hero_de", 2000, 250, 10_000, 0x71),
        );
    }
    assert!(matches!(
        bad_lipsync.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::LipSyncToleranceExceeded { .. })
    ));

    // 2) Duration budget exceeded (master 2000ms, default +-15% => [1700, 2300], set 2600ms)
    let mut bad_duration = base.clone();
    bad_duration.revision = 2;
    if let Some(cue) = bad_duration.cues.get_mut("vo.intro.01") {
        cue.tracks.insert(
            String::from("fr-FR"),
            make_track("fr-FR", "va_hero_fr", 2600, 20, 10_000, 0x72),
        );
    }
    assert!(matches!(
        bad_duration.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::DurationBudgetExceeded { .. })
    ));

    // 3) Compression ratio out of range ([8500, 11500], set 12500)
    let mut bad_ratio = base.clone();
    bad_ratio.revision = 2;
    if let Some(cue) = bad_ratio.cues.get_mut("vo.intro.01") {
        cue.tracks.insert(
            String::from("es-ES"),
            make_track("es-ES", "va_hero_es", 2000, 20, 12_500, 0x73),
        );
    }
    assert!(matches!(
        bad_ratio.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::CompressionRatioOutOfRange { .. })
    ));

    // 4) Non-monotonic lip-sync cue timestamps
    let mut bad_cues = base.clone();
    if let Some(cue) = bad_cues.cues.get_mut("vo.intro.01") {
        let mut tr = make_track("pt-BR", "va_hero_pt", 2000, 20, 10_000, 0x74);
        tr.lip_sync_cues = vec![
            I18nVoiceoverLipSyncCueSpec::new(200, 100, I18nVoiceoverLipSyncViseme::AA, 500),
            I18nVoiceoverLipSyncCueSpec::new(100, 100, I18nVoiceoverLipSyncViseme::EE, 500),
        ];
        cue.tracks.insert(String::from("pt-BR"), tr);
    }
    assert!(matches!(
        bad_cues.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::InvalidTrackBinding { .. })
    ));
}

#[test]
fn monotonic_sequence_duplicate_patch_id_and_bounded_history_pruning() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let config = I18nVoiceoverDubbingDeltaPatchStoreConfig {
        max_history: 2,
        max_quarantine: 2,
        ..I18nVoiceoverDubbingDeltaPatchStoreConfig::default()
    };
    let Ok(store) = I18nVoiceoverDubbingDeltaPatchStore::open_with_config(tmp.path(), config)
    else {
        panic!("open store failed");
    };

    let mut cur_base = sample_baseline();
    let mut prev_hash: Option<String> = None;

    for seq in 1_u64..=4 {
        let mut next = cur_base.clone();
        next.revision = seq + 1;
        if let Some(cue) = next.cues.get_mut("vo.camp.01") {
            let loc = String::from("fr-CA");
            cue.tracks.insert(
                loc.clone(),
                make_track(
                    &loc,
                    "va_guide_fr",
                    2950 + (seq as u32) * 10,
                    15,
                    10_000,
                    seq as u8,
                ),
            );
        }
        let patch = build_from_pair(
            &format!("vo_ring_{seq:03}"),
            seq,
            prev_hash.clone(),
            &cur_base,
            &next,
        );
        let Ok(rep) = store.save_snapshot(&patch) else {
            panic!("save seq {seq} failed");
        };
        if seq == 4 {
            assert_eq!(rep.pruned_sequences, vec![1]);
        }
        prev_hash = Some(patch.audit_hash);
        cur_base = next;
    }

    let Ok(hist) = store.list_history() else {
        panic!("list_history failed");
    };
    let hist_seqs: Vec<u64> = hist.iter().map(|s| s.sequence).collect();
    assert_eq!(hist_seqs, vec![2, 3]);

    // Non-monotonic sequence rejected
    let mut next_bad = cur_base.clone();
    next_bad.revision = 10;
    let bad_seq = build_from_pair("vo_non_mono", 4, prev_hash.clone(), &cur_base, &next_bad);
    assert!(matches!(
        store.save_snapshot(&bad_seq),
        Err(
            I18nVoiceoverDubbingDeltaPatchStoreError::NonMonotonicSequence {
                current: 4,
                proposed: 4
            }
        )
    ));

    // Duplicate patch_id rejected (from history)
    let dup_patch = build_from_pair("vo_ring_002", 5, prev_hash.clone(), &cur_base, &next_bad);
    assert!(matches!(
        store.save_snapshot(&dup_patch),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::DuplicatePatchId { .. })
    ));

    // Broken prev_audit_hash rejected
    let broken_chain = build_from_pair(
        "vo_broken_chain",
        5,
        Some(String::from(
            I18N_VOICEOVER_DUBBING_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
        )),
        &cur_base,
        &next_bad,
    );
    assert!(matches!(
        store.save_snapshot(&broken_chain),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::AuditChainBroken { sequence: 5, .. })
    ));
}

#[test]
fn four_stage_fault_injection_multi_level_recovery_and_bounded_quarantine() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let config = I18nVoiceoverDubbingDeltaPatchStoreConfig {
        max_history: 4,
        max_quarantine: 2,
        ..I18nVoiceoverDubbingDeltaPatchStoreConfig::default()
    };
    let Ok(store) = I18nVoiceoverDubbingDeltaPatchStore::open_with_config(tmp.path(), config)
    else {
        panic!("open store failed");
    };

    let b1 = sample_baseline();
    let mut b2 = b1.clone();
    b2.revision = 2;
    if let Some(cue) = b2.cues.get_mut("vo.intro.01") {
        cue.tracks.insert(
            String::from("ja-JP"),
            make_track("ja-JP", "va_hero_ja", 2050, 20, 10_250, 0x51),
        );
    }
    let p1 = build_from_pair("vo_fault_001", 1, None, &b1, &b2);
    assert!(store.save_snapshot(&p1).is_ok());

    let mut b3 = b2.clone();
    b3.revision = 3;
    if let Some(cue) = b3.cues.get_mut("vo.camp.01") {
        cue.tracks.insert(
            String::from("ko-KR"),
            make_track("ko-KR", "va_guide_ko", 3050, 25, 10_167, 0x52),
        );
    }
    let p2 = build_from_pair("vo_fault_002", 2, Some(p1.audit_hash.clone()), &b2, &b3);

    // Stage 1: FailBeforeWrite
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            I18nVoiceoverDubbingDeltaPatchFaultInjection::FailBeforeWrite
        ),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "before_write",
            ..
        })
    ));
    assert_eq!(
        store.load_active().ok().flatten().map(|s| s.sequence),
        Some(1)
    );

    // Stage 2: FailAfterTempSync (leaves .tmp file for recover() cleanup)
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            I18nVoiceoverDubbingDeltaPatchFaultInjection::FailAfterTempSync
        ),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "after_temp_sync",
            ..
        })
    ));
    let Ok(rec_tmp) = store.recover() else {
        panic!("recover after temp sync failed");
    };
    assert!(!rec_tmp.removed_temp_files.is_empty());
    assert_eq!(rec_tmp.active_sequence, Some(1));

    // Stage 3: FailDuringBackupSwap
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            I18nVoiceoverDubbingDeltaPatchFaultInjection::FailDuringBackupSwap
        ),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "during_backup_swap",
            ..
        })
    ));
    assert_eq!(
        store.load_active().ok().flatten().map(|s| s.sequence),
        Some(1)
    );

    // Stage 4: FailReadbackVerify (restores backup automatically)
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            I18nVoiceoverDubbingDeltaPatchFaultInjection::FailReadbackVerify
        ),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "readback_verify",
            ..
        })
    ));
    assert_eq!(
        store.load_active().ok().flatten().map(|s| s.sequence),
        Some(1)
    );

    // Half-write crash -> recover from .bak
    assert!(matches!(
        store.save_snapshot_with_fault(
            &p2,
            I18nVoiceoverDubbingDeltaPatchFaultInjection::SimulateHalfWriteCrash
        ),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::FaultInjected {
            stage: "simulate_half_write_crash",
            ..
        })
    ));
    let Ok(safe_bak) = store.load_active_safe() else {
        panic!("load_active_safe backup fallback failed");
    };
    assert_eq!(
        safe_bak.source,
        Some(I18nVoiceoverDubbingDeltaPatchRecoverySource::Backup)
    );
    assert!(safe_bak.recovery.had_recovery_actions());
    assert_eq!(safe_bak.snapshot.map(|s| s.sequence), Some(1));

    // Now save p2 cleanly so seq 1 is in history/, then corrupt active AND .bak -> recover from history/
    assert!(store.save_snapshot(&p2).is_ok());
    assert!(fs::write(store.active_path(), b"corrupt active ron").is_ok());
    assert!(fs::write(store.active_backup_path(), b"corrupt backup ron").is_ok());

    let Ok(safe_hist) = store.load_active_safe() else {
        panic!("load_active_safe history fallback failed");
    };
    assert_eq!(
        safe_hist.source,
        Some(I18nVoiceoverDubbingDeltaPatchRecoverySource::History)
    );
    assert_eq!(safe_hist.snapshot.map(|s| s.sequence), Some(1));

    // Bounded quarantine limit (max_quarantine = 2)
    let Ok(quarantined) = store.list_quarantine() else {
        panic!("list_quarantine failed");
    };
    assert!(quarantined.len() <= 2);
}

#[test]
fn canonical_ron_json_roundtrip_and_audit_chain_tamper_detection() {
    let Ok(tmp) = TempDir::new() else {
        panic!("tempdir failed");
    };
    let Ok(store) = I18nVoiceoverDubbingDeltaPatchStore::open(tmp.path()) else {
        panic!("open store failed");
    };

    let b1 = sample_baseline();
    let mut b2 = b1.clone();
    b2.revision = 2;
    if let Some(cue) = b2.cues.get_mut("vo.intro.01") {
        cue.tracks.insert(
            String::from("ja-JP"),
            make_track("ja-JP", "va_hero_ja", 2020, 15, 10_100, 0x81),
        );
    }
    let p1 = build_from_pair("vo_codec_001", 1, None, &b1, &b2);

    // Deterministic RON & JSON roundtrip + _into buffer reuse
    let Ok(ron1) = to_canonical_i18n_voiceover_dubbing_delta_patch_ron(&p1) else {
        panic!("ron encode failed");
    };
    let mut ron_buf = String::from("garbage");
    assert!(to_canonical_i18n_voiceover_dubbing_delta_patch_ron_into(&p1, &mut ron_buf).is_ok());
    assert_eq!(ron1, ron_buf);
    let Ok(dec_ron_str) = parse_i18n_voiceover_dubbing_delta_patch_ron_str(&ron1, "ron_str") else {
        panic!("ron str decode failed");
    };
    let Ok(dec_ron_bytes) =
        parse_i18n_voiceover_dubbing_delta_patch_ron_bytes(ron1.as_bytes(), "ron_bytes")
    else {
        panic!("ron bytes decode failed");
    };
    assert_eq!(dec_ron_str, p1);
    assert_eq!(dec_ron_bytes, p1);

    let Ok(json1) = to_canonical_i18n_voiceover_dubbing_delta_patch_json(&p1) else {
        panic!("json encode failed");
    };
    let mut json_buf = String::from("garbage");
    assert!(to_canonical_i18n_voiceover_dubbing_delta_patch_json_into(&p1, &mut json_buf).is_ok());
    assert_eq!(json1, json_buf);
    let Ok(dec_json_str) = parse_i18n_voiceover_dubbing_delta_patch_json_str(&json1, "json_str")
    else {
        panic!("json str decode failed");
    };
    let Ok(dec_json_bytes) =
        parse_i18n_voiceover_dubbing_delta_patch_json_bytes(json1.as_bytes(), "json_bytes")
    else {
        panic!("json bytes decode failed");
    };
    assert_eq!(dec_json_str, p1);
    assert_eq!(dec_json_bytes, p1);

    // Tampered JSON digest rejected
    let tampered_json = json1.replacen("loc_audio_lead", "evil_actor_xxx", 1);
    assert!(matches!(
        parse_i18n_voiceover_dubbing_delta_patch_json_str(&tampered_json, "tampered"),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::IntegrityMismatch { .. })
    ));

    // Unknown field in JSON rejected
    let unknown_field_json = json1.replacen(
        "{\"schema_version\":",
        "{\"extra\":1,\"schema_version\":",
        1,
    );
    assert!(matches!(
        parse_i18n_voiceover_dubbing_delta_patch_json_str(&unknown_field_json, "unknown"),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::Deserialize { .. })
    ));

    // On-disk tamper detection via verify_audit_chain
    assert!(store.save_snapshot(&p1).is_ok());
    let Ok(raw_active) = fs::read_to_string(store.active_path()) else {
        panic!("read active failed");
    };
    let tampered_ron = raw_active.replacen("integration test delta", "tampered reason text!!", 1);
    assert!(fs::write(store.active_path(), tampered_ron).is_ok());
    assert!(matches!(
        store.verify_audit_chain(),
        Err(I18nVoiceoverDubbingDeltaPatchStoreError::IntegrityMismatch { .. })
    ));
}
