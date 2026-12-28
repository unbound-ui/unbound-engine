use std::collections::BTreeMap;

use unbound_engine_assets::{
    I18nVoiceoverDubbingApplyOptions, I18nVoiceoverDubbingApplyStatus,
    I18nVoiceoverDubbingConflictKind, I18nVoiceoverDubbingDeltaPatch,
    I18nVoiceoverDubbingDeltaPatchError, I18nVoiceoverDubbingIssueCode,
    I18nVoiceoverDubbingPreflightStatus, I18nVoiceoverDubbingRollbackPlan,
    I18nVoiceoverDubbingSnapshot, I18nVoiceoverDubbingSnapshotBuilder, LipSyncCue, LipSyncViseme,
    VOICEOVER_BPS_DENOMINATOR, VoiceoverDubbingBudgetPolicy, VoiceoverDubbingCueEntry,
    VoiceoverTrackBinding, apply_i18n_voiceover_dubbing_delta,
    apply_i18n_voiceover_dubbing_delta_cloned_with_options,
    apply_i18n_voiceover_dubbing_delta_rollback,
    apply_i18n_voiceover_dubbing_delta_rollback_with_options,
    apply_i18n_voiceover_dubbing_delta_with_options, detect_i18n_voiceover_dubbing_patch_conflicts,
    diagnose_i18n_voiceover_dubbing_delta, plan_i18n_voiceover_dubbing_delta,
    plan_i18n_voiceover_dubbing_delta_with_rollback, preflight_i18n_voiceover_dubbing_delta,
    preflight_i18n_voiceover_dubbing_delta_with_options, verify_i18n_voiceover_dubbing_delta,
    verify_i18n_voiceover_dubbing_delta_with_options,
};

fn make_track(
    path: &str,
    actor: &str,
    start_ms: u32,
    duration_ms: u32,
    lip_sync_offset_ms: u32,
    compression_ratio_bps: u32,
) -> VoiceoverTrackBinding {
    VoiceoverTrackBinding {
        audio_asset_path: String::from(path),
        audio_content_blake3: *blake3::hash(path.as_bytes()).as_bytes(),
        voice_actor_id: String::from(actor),
        start_ms,
        end_ms: start_ms + duration_ms,
        duration_ms,
        lip_sync_offset_ms,
        lip_sync_tolerance_override_ms: None,
        duration_margin_bps_override: None,
        compression_ratio_bps,
        lip_sync_cues: vec![
            LipSyncCue {
                at_ms: 40,
                duration_ms: 120,
                viseme: LipSyncViseme::AA,
                weight_permille: 850,
            },
            LipSyncCue {
                at_ms: 200,
                duration_ms: 180,
                viseme: LipSyncViseme::OH,
                weight_permille: 600,
            },
        ],
    }
}

fn build_baseline_snapshot() -> I18nVoiceoverDubbingSnapshot {
    let mut cue1_tracks = BTreeMap::new();
    cue1_tracks.insert(
        String::from("en-US"),
        make_track(
            "audio/vo/en_us/ch1_intro_01.ogg",
            "va_en_hero_lead",
            0,
            2_000,
            15,
            VOICEOVER_BPS_DENOMINATOR,
        ),
    );
    cue1_tracks.insert(
        String::from("zh-CN"),
        make_track(
            "audio/vo/zh_cn/ch1_intro_01.ogg",
            "va_zh_hero_lead",
            0,
            2_100,
            45,
            10_500,
        ),
    );

    let mut cue2_tracks = BTreeMap::new();
    cue2_tracks.insert(
        String::from("en-US"),
        make_track(
            "audio/vo/en_us/ch1_npc_01.ogg",
            "va_en_merchant",
            100,
            1_600,
            20,
            VOICEOVER_BPS_DENOMINATOR,
        ),
    );
    cue2_tracks.insert(
        String::from("zh-CN"),
        make_track(
            "audio/vo/zh_cn/ch1_npc_01.ogg",
            "va_zh_merchant",
            100,
            1_680,
            50,
            10_500,
        ),
    );

    I18nVoiceoverDubbingSnapshotBuilder::new("ws.rpg.dubbing")
        .master_locale("en-US")
        .budget_policy(VoiceoverDubbingBudgetPolicy {
            lip_sync_tolerance_ms: 100,
            max_duration_expansion_bps: 1_500,
            max_duration_compression_bps: 1_500,
            max_track_duration_ms: 120_000,
        })
        .lock_master_locale("en-US")
        .protect_speaker_voice("spk_hero", "va_en_hero_lead")
        .protect_speaker_all_voices("spk_narrator")
        .add_cue(VoiceoverDubbingCueEntry {
            cue_id: String::from("dlg.ch1.intro_01"),
            scene_id: String::from("scene.ch1.plaza"),
            speaker_id: String::from("spk_hero"),
            master_duration_ms: 2_000,
            tracks: cue1_tracks,
        })
        .expect("add cue1")
        .add_cue(VoiceoverDubbingCueEntry {
            cue_id: String::from("dlg.ch1.npc_01"),
            scene_id: String::from("scene.ch1.plaza"),
            speaker_id: String::from("spk_merchant"),
            master_duration_ms: 1_600,
            tracks: cue2_tracks,
        })
        .expect("add cue2")
        .build()
        .expect("build baseline")
}

#[test]
fn end_to_end_plan_preflight_apply_idempotent_verify_and_rollback() {
    let base = build_baseline_snapshot();
    let mut target = base.clone();

    target
        .cues
        .get_mut("dlg.ch1.npc_01")
        .expect("cue2")
        .tracks
        .insert(
            String::from("ja-JP"),
            make_track(
                "audio/vo/ja_jp/ch1_npc_01.ogg",
                "va_ja_merchant",
                100,
                1_760,
                60,
                11_000,
            ),
        );
    target.recompute_digest();

    let (patch, rollback_plan) = plan_i18n_voiceover_dubbing_delta_with_rollback(
        "patch.dub.add_ja_npc",
        "patch.dub.add_ja_npc.rollback",
        &base,
        &target,
    )
    .expect("plan forward & rollback");

    let preflight = preflight_i18n_voiceover_dubbing_delta(&base, &patch);
    assert_eq!(preflight.status, I18nVoiceoverDubbingPreflightStatus::Ready);
    assert!(preflight.issues.is_empty());
    assert!(preflight.touched_locked_master_locales.is_empty());
    assert!(preflight.touched_protected_speaker_voices.is_empty());

    let diag = diagnose_i18n_voiceover_dubbing_delta(&base, &patch);
    assert!(diag.is_applicable);
    assert!(!diag.already_applied);

    let mut working = base.clone();
    let outcome = apply_i18n_voiceover_dubbing_delta(&mut working, &patch).expect("apply");
    assert_eq!(outcome.status, I18nVoiceoverDubbingApplyStatus::Applied);
    assert_eq!(working, target);

    let replay_preflight = preflight_i18n_voiceover_dubbing_delta(&working, &patch);
    assert_eq!(
        replay_preflight.status,
        I18nVoiceoverDubbingPreflightStatus::AlreadyApplied
    );
    let replay = apply_i18n_voiceover_dubbing_delta(&mut working, &patch).expect("idempotent");
    assert_eq!(
        replay.status,
        I18nVoiceoverDubbingApplyStatus::AlreadyApplied
    );

    let verify = verify_i18n_voiceover_dubbing_delta(&base, &working, &patch);
    assert!(verify.verified);
    assert!(verify.issues.is_empty());

    let rb_outcome =
        apply_i18n_voiceover_dubbing_delta_rollback(&mut working, &rollback_plan).expect("rb");
    assert_eq!(rb_outcome.status, I18nVoiceoverDubbingApplyStatus::Applied);
    assert_eq!(working, base);
}

#[test]
fn locked_master_locale_and_protected_speaker_voice_require_approval_token() {
    let base = build_baseline_snapshot();
    let mut target = base.clone();
    let hero_en = target
        .cues
        .get_mut("dlg.ch1.intro_01")
        .expect("cue1")
        .tracks
        .get_mut("en-US")
        .expect("en-US track");
    hero_en.audio_asset_path = String::from("audio/vo/en_us/ch1_intro_01_v2.ogg");
    hero_en.audio_content_blake3 = *blake3::hash(hero_en.audio_asset_path.as_bytes()).as_bytes();
    target.recompute_digest();

    let (patch, rollback_plan) = plan_i18n_voiceover_dubbing_delta_with_rollback(
        "patch.hero_master_retake",
        "patch.hero_master_retake.rb",
        &base,
        &target,
    )
    .expect("plan");

    let blocked = preflight_i18n_voiceover_dubbing_delta(&base, &patch);
    assert_eq!(blocked.status, I18nVoiceoverDubbingPreflightStatus::Blocked);
    assert_eq!(blocked.touched_locked_master_locales, vec!["en-US"]);
    assert_eq!(
        blocked.touched_protected_speaker_voices,
        vec!["spk_hero:va_en_hero_lead"]
    );
    assert!(
        blocked
            .issues
            .iter()
            .any(|i| { i.code == I18nVoiceoverDubbingIssueCode::LockedMasterLocaleMutationDenied })
    );
    assert!(
        blocked.issues.iter().any(|i| {
            i.code == I18nVoiceoverDubbingIssueCode::ProtectedSpeakerVoiceMutationDenied
        })
    );

    let mut untouched = base.clone();
    let strict_err = apply_i18n_voiceover_dubbing_delta(&mut untouched, &patch)
        .expect_err("strict apply must fail");
    assert!(matches!(
        strict_err,
        I18nVoiceoverDubbingDeltaPatchError::LockedMasterLocaleMutationDenied { .. }
    ));
    assert_eq!(untouched, base);

    let flags_only = I18nVoiceoverDubbingApplyOptions {
        allow_locked_master_locale_mutation: true,
        allow_protected_speaker_voice_mutation: true,
        approval_token: None,
        required_approval_token: None,
    };
    let no_token_err =
        apply_i18n_voiceover_dubbing_delta_with_options(&mut untouched, &patch, &flags_only)
            .expect_err("missing token must fail");
    assert!(matches!(
        no_token_err,
        I18nVoiceoverDubbingDeltaPatchError::LockedMasterLocaleMutationDenied { .. }
    ));

    let wrong_token = I18nVoiceoverDubbingApplyOptions::strict()
        .with_approval(true, true, "APPR-2026-WRONG")
        .require_token("APPR-2026-DUB-001");
    let wrong_preflight =
        preflight_i18n_voiceover_dubbing_delta_with_options(&base, &patch, &wrong_token);
    assert_eq!(
        wrong_preflight.status,
        I18nVoiceoverDubbingPreflightStatus::Blocked
    );

    let approved = I18nVoiceoverDubbingApplyOptions::strict()
        .with_approval(true, true, "APPR-2026-DUB-001")
        .require_token("APPR-2026-DUB-001");
    let ok_preflight =
        preflight_i18n_voiceover_dubbing_delta_with_options(&base, &patch, &approved);
    assert_eq!(
        ok_preflight.status,
        I18nVoiceoverDubbingPreflightStatus::Ready
    );

    let (applied, outcome) =
        apply_i18n_voiceover_dubbing_delta_cloned_with_options(&base, &patch, &approved)
            .expect("approved apply");
    assert_eq!(outcome.status, I18nVoiceoverDubbingApplyStatus::Applied);
    assert_eq!(applied, target);

    let verify =
        verify_i18n_voiceover_dubbing_delta_with_options(&base, &applied, &patch, &approved);
    assert!(verify.verified);

    let mut rollback_working = applied;
    apply_i18n_voiceover_dubbing_delta_rollback_with_options(
        &mut rollback_working,
        &rollback_plan,
        &approved,
    )
    .expect("approved rollback");
    assert_eq!(rollback_working, base);
}

#[test]
fn detect_concurrent_patch_conflicts_and_disjoint_clean_merge() {
    let base = build_baseline_snapshot();

    let mut target_a = base.clone();
    target_a
        .cues
        .get_mut("dlg.ch1.npc_01")
        .expect("cue2")
        .tracks
        .insert(
            String::from("ja-JP"),
            make_track(
                "audio/vo/ja_jp/ch1_npc_01_a.ogg",
                "va_ja_merchant_a",
                100,
                1_650,
                30,
                10_300,
            ),
        );
    target_a.recompute_digest();

    let mut target_b = base.clone();
    target_b
        .cues
        .get_mut("dlg.ch1.npc_01")
        .expect("cue2")
        .tracks
        .insert(
            String::from("ja-JP"),
            make_track(
                "audio/vo/ja_jp/ch1_npc_01_b.ogg",
                "va_ja_merchant_b",
                100,
                1_700,
                40,
                10_600,
            ),
        );
    target_b.budget_policy.lip_sync_tolerance_ms = 140;
    target_b.recompute_digest();

    let mut target_c = base.clone();
    target_c
        .cues
        .get_mut("dlg.ch1.intro_01")
        .expect("cue1")
        .tracks
        .insert(
            String::from("ko-KR"),
            make_track(
                "audio/vo/ko_kr/ch1_intro_01.ogg",
                "va_ko_hero",
                0,
                2_050,
                30,
                10_250,
            ),
        );
    target_c.recompute_digest();

    let patch_a = plan_i18n_voiceover_dubbing_delta("patch.a", &base, &target_a).expect("a");
    let patch_b = plan_i18n_voiceover_dubbing_delta("patch.b", &base, &target_b).expect("b");
    let patch_c = plan_i18n_voiceover_dubbing_delta("patch.c", &base, &target_c).expect("c");

    let disjoint_report =
        detect_i18n_voiceover_dubbing_patch_conflicts(&[patch_a.clone(), patch_c])
            .expect("disjoint");
    assert!(!disjoint_report.has_conflicts);
    assert!(disjoint_report.conflicts.is_empty());

    let conflict_report =
        detect_i18n_voiceover_dubbing_patch_conflicts(&[patch_a, patch_b]).expect("conflict");
    assert!(conflict_report.has_conflicts);
    assert!(conflict_report.conflicts.iter().any(|c| {
        c.kind == I18nVoiceoverDubbingConflictKind::TrackLocaleConflict
            && c.cue_id.as_deref() == Some("dlg.ch1.npc_01")
            && c.locale.as_deref() == Some("ja-JP")
    }));
}

#[test]
fn rejects_bps_budget_lip_sync_overflow_tampered_digests_and_unknown_fields() {
    let base = build_baseline_snapshot();

    let mut bad_lip_sync = base.clone();
    bad_lip_sync
        .cues
        .get_mut("dlg.ch1.npc_01")
        .expect("cue2")
        .tracks
        .get_mut("zh-CN")
        .expect("zh")
        .lip_sync_offset_ms = 101;
    bad_lip_sync.recompute_digest();
    assert!(matches!(
        bad_lip_sync.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchError::LipSyncToleranceExceeded { .. })
    ));

    let mut bad_ratio = base.clone();
    bad_ratio
        .cues
        .get_mut("dlg.ch1.npc_01")
        .expect("cue2")
        .tracks
        .get_mut("zh-CN")
        .expect("zh")
        .compression_ratio_bps = 12_500;
    bad_ratio.recompute_digest();
    assert!(matches!(
        bad_ratio.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchError::CompressionRatioOutOfRange { .. })
    ));

    let mut target = base.clone();
    target
        .cues
        .get_mut("dlg.ch1.npc_01")
        .expect("cue2")
        .tracks
        .insert(
            String::from("de-DE"),
            make_track(
                "audio/vo/de_de/ch1_npc_01.ogg",
                "va_de_merchant",
                100,
                1_750,
                55,
                10_900,
            ),
        );
    target.recompute_digest();
    let (patch, rollback) =
        plan_i18n_voiceover_dubbing_delta_with_rollback("patch.de", "patch.de.rb", &base, &target)
            .expect("plan");

    let mut tampered_payload = patch.clone();
    tampered_payload
        .payload
        .added_locked_master_locales
        .insert(String::from("fr-FR"));
    assert!(matches!(
        tampered_payload.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchError::PayloadDigestMismatch { .. })
    ));

    let mut tampered_envelope = patch.clone();
    tampered_envelope.patch_id = String::from("patch.de.forged");
    assert!(matches!(
        tampered_envelope.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchError::PatchDigestMismatch { .. })
    ));

    let mut tampered_rb = rollback.clone();
    tampered_rb.forward_patch_id = String::from("patch.forged");
    assert!(matches!(
        tampered_rb.validate(),
        Err(I18nVoiceoverDubbingDeltaPatchError::RollbackPlanDigestMismatch { .. })
    ));

    let snap_ron = base.to_ron_canonical().expect("snap ron");
    let snap_json = base.to_json_canonical().expect("snap json");
    assert!(!snap_ron.contains('\r'));
    assert!(snap_ron.ends_with('\n'));
    assert!(!snap_json.contains('\r'));
    assert!(snap_json.ends_with('\n'));
    assert_eq!(
        I18nVoiceoverDubbingSnapshot::from_ron_str(&snap_ron).expect("snap from ron"),
        base
    );
    assert_eq!(
        I18nVoiceoverDubbingSnapshot::from_json_str(&snap_json).expect("snap from json"),
        base
    );

    let mut patch_ron_buf = String::new();
    patch
        .to_ron_canonical_into(&mut patch_ron_buf)
        .expect("patch ron into");
    let mut patch_json_buf = String::new();
    patch
        .to_json_canonical_into(&mut patch_json_buf)
        .expect("patch json into");
    assert_eq!(
        I18nVoiceoverDubbingDeltaPatch::from_ron_str(&patch_ron_buf).expect("patch from ron"),
        patch
    );
    assert_eq!(
        I18nVoiceoverDubbingDeltaPatch::from_json_str(&patch_json_buf).expect("patch from json"),
        patch
    );

    let rb_ron = rollback.to_ron_canonical().expect("rb ron");
    let rb_json = rollback.to_json_canonical().expect("rb json");
    assert_eq!(
        I18nVoiceoverDubbingRollbackPlan::from_ron_str(&rb_ron).expect("rb from ron"),
        rollback
    );
    assert_eq!(
        I18nVoiceoverDubbingRollbackPlan::from_json_str(&rb_json).expect("rb from json"),
        rollback
    );

    let ron_unknown = snap_ron.replacen("schema_version: 1,", "schema_version: 1, rogue: 99,", 1);
    assert!(matches!(
        I18nVoiceoverDubbingSnapshot::from_ron_str(&ron_unknown),
        Err(I18nVoiceoverDubbingDeltaPatchError::Deserialize { format: "RON", .. })
    ));

    let json_unknown = snap_json.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue\":99",
        1,
    );
    assert!(matches!(
        I18nVoiceoverDubbingSnapshot::from_json_str(&json_unknown),
        Err(I18nVoiceoverDubbingDeltaPatchError::Deserialize { format: "JSON", .. })
    ));

    let json_float = snap_json.replacen("\"schema_version\":1", "\"schema_version\":1.0", 1);
    assert!(matches!(
        I18nVoiceoverDubbingSnapshot::from_json_str(&json_float),
        Err(I18nVoiceoverDubbingDeltaPatchError::Deserialize { format: "JSON", .. })
    ));

    let json_dup = snap_json.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        I18nVoiceoverDubbingSnapshot::from_json_str(&json_dup),
        Err(I18nVoiceoverDubbingDeltaPatchError::Deserialize { format: "JSON", .. })
    ));
}
