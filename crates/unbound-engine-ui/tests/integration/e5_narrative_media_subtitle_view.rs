use unbound_engine_ui::{
    DEFAULT_SYNC_DRIFT_WARN_THRESHOLD_MS, MAX_SYNC_OFFSET_ABS_MS, MediaSubtitleAlertKind,
    MediaSubtitleAlertSeverity, NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION,
    NarrativeMediaSubtitleAction, NarrativeMediaSubtitleCodecError, NarrativeMediaSubtitleCueInput,
    NarrativeMediaSubtitleError, NarrativeMediaSubtitleFilter, NarrativeMediaSubtitleIntent,
    NarrativeMediaSubtitleViewModel, NarrativePlaybackLineInput, NarrativeTrackBindingInput,
    PlaybackTransportState, ResolvedTextDirection, SubtitleAccessibilityPrefs, SubtitleFontScale,
    SubtitlePosition, TextDirection, TrackMatchStatus, format_narrative_media_subtitle_view_json,
    format_narrative_media_subtitle_view_json_into, format_narrative_media_subtitle_view_ron,
    format_narrative_media_subtitle_view_ron_into, parse_narrative_media_subtitle_view_json_strict,
    parse_narrative_media_subtitle_view_ron_strict,
};

fn build_fixture_lines() -> Vec<NarrativePlaybackLineInput> {
    vec![
        NarrativePlaybackLineInput::new("ch1.intro.001", "scene.ch1_intro", 1)
            .with_speaker("elder", "Elder")
            .with_binding(
                NarrativeTrackBindingInput::new("en-US", "base")
                    .with_voiceover("audio/vo/en-US/ch1_intro_001.ogg", 3_000)
                    .with_subtitle_cues(vec![
                        NarrativeMediaSubtitleCueInput::new(
                            0,
                            1_200,
                            "narrative.ch1.intro.001.p1",
                            "The northern spire awakens.",
                        ),
                        NarrativeMediaSubtitleCueInput::new(
                            1_500,
                            2_800,
                            "narrative.ch1.intro.001.p2",
                            "Hold fast to the lantern.",
                        ),
                    ]),
            )
            .with_binding(
                NarrativeTrackBindingInput::new("zh-Hant", "base")
                    .with_voiceover("audio/vo/zh-Hant/ch1_intro_001.ogg", 2_600)
                    .with_subtitle_cues(vec![
                        NarrativeMediaSubtitleCueInput::new(
                            0,
                            1_200,
                            "narrative.ch1.intro.001.zh.p1",
                            "北方尖塔正在甦醒。",
                        ),
                        NarrativeMediaSubtitleCueInput::new(
                            1_500,
                            2_600,
                            "narrative.ch1.intro.001.zh.p2",
                            "握緊你的提燈。",
                        ),
                    ]),
            )
            .with_binding(
                NarrativeTrackBindingInput::new("ar-SA", "mod.ar_pack")
                    .with_voiceover("audio/vo/ar-SA/ch1_intro_001.ogg", 2_900)
                    .with_subtitle_cues(vec![NarrativeMediaSubtitleCueInput::new(
                        0,
                        2_900,
                        "narrative.ch1.intro.001.ar.p1",
                        "البرج الشمالي يستيقظ.",
                    )]),
            ),
        // Fallback-chain + sync-drift line: only `zh` (parent) voiceover with +260ms offset,
        // and overlapping subtitle cues to trigger timeline conflict.
        NarrativePlaybackLineInput::new("ch1.intro.002", "scene.ch1_intro", 2)
            .with_speaker("hero", "Hero")
            .with_binding(
                NarrativeTrackBindingInput::new("en-US", "base")
                    .with_voiceover("audio/vo/en-US/ch1_intro_002.ogg", 2_000)
                    .with_subtitle_key("narrative.ch1.intro.002.en", "What was that rumble?"),
            )
            .with_binding(
                NarrativeTrackBindingInput::new("zh", "mod.zh_base")
                    .with_voiceover("audio/vo/zh/ch1_intro_002.ogg", 2_200)
                    .with_audio_sync_offset_ms(260)
                    .with_subtitle_cues(vec![
                        NarrativeMediaSubtitleCueInput::new(
                            0,
                            1_400,
                            "narrative.ch1.intro.002.zh.c1",
                            "剛才那是什麼震動？",
                        ),
                        NarrativeMediaSubtitleCueInput::new(
                            1_000,
                            2_200,
                            "narrative.ch1.intro.002.zh.c2",
                            "小心腳下的石階！",
                        ),
                    ]),
            ),
        // Missing voiceover + missing subtitle for zh-Hant-TW (only ja-JP exists, no en-US fallback).
        NarrativePlaybackLineInput::new("ch1.intro.003", "scene.ch1_intro", 3)
            .with_speaker("scout", "Scout")
            .with_binding(
                NarrativeTrackBindingInput::new("ja-JP", "mod.ja_only")
                    .with_subtitle_key("narrative.ch1.intro.003.ja", "気をつけて！"),
            ),
    ]
}

#[test]
fn timeline_cue_window_switching_seek_pause_resume_and_skip() {
    let mut vm =
        NarrativeMediaSubtitleViewModel::from_lines("en-US", "en-US", &build_fixture_lines())
            .expect("build view model");
    assert_eq!(vm.transport_state(), PlaybackTransportState::Stopped);
    assert_eq!(vm.playhead_ms(), 0);
    assert_eq!(vm.active_line_key(), Some("ch1.intro.001"));

    // Resume playback -> cue 0 active at playhead 0ms.
    let resumed = vm
        .dispatch(NarrativeMediaSubtitleAction::ResumePlayback)
        .expect("resume");
    assert_eq!(
        resumed.view.transport_state,
        PlaybackTransportState::Playing
    );
    let active0 = resumed
        .view
        .active_playback
        .as_ref()
        .expect("active playback");
    assert_eq!(
        active0
            .primary_subtitle
            .active_cue
            .as_ref()
            .expect("cue 0")
            .subtitle_key,
        "narrative.ch1.intro.001.p1"
    );

    // Advance into inter-cue gap (1_300ms): no active cue, still playing.
    let gap = vm
        .dispatch(NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms: 1_300 })
        .expect("advance to gap");
    assert_eq!(gap.view.playhead_ms, 1_300);
    assert!(
        gap.view
            .active_playback
            .as_ref()
            .expect("active")
            .primary_subtitle
            .active_cue
            .is_none()
    );

    // Advance into cue 1 (1_300 + 300 = 1_600ms).
    let cue1 = vm
        .dispatch(NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms: 300 })
        .expect("advance to cue 1");
    assert_eq!(cue1.view.playhead_ms, 1_600);
    assert_eq!(
        cue1.view
            .active_playback
            .as_ref()
            .expect("active")
            .primary_subtitle
            .active_cue
            .as_ref()
            .expect("cue 1")
            .subtitle_key,
        "narrative.ch1.intro.001.p2"
    );

    // Seek backward to 200ms restores cue 0 cleanly.
    let sought = vm
        .dispatch(NarrativeMediaSubtitleAction::SeekTimeline { position_ms: 200 })
        .expect("seek");
    assert_eq!(sought.view.playhead_ms, 200);
    assert_eq!(
        sought
            .view
            .active_playback
            .as_ref()
            .expect("active")
            .primary_subtitle
            .active_cue
            .as_ref()
            .expect("cue 0 after seek")
            .subtitle_key,
        "narrative.ch1.intro.001.p1"
    );

    // Pause blocks AdvanceTimeline until resumed.
    let paused = vm
        .dispatch(NarrativeMediaSubtitleAction::PausePlayback)
        .expect("pause");
    assert_eq!(paused.view.transport_state, PlaybackTransportState::Paused);
    let err = vm
        .dispatch(NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms: 100 })
        .expect_err("advance while paused must fail");
    assert_eq!(err.code(), "NMS_PLAYBACK_NOT_PLAYING");

    // Resume and advance past end of line (3_000ms) -> Completed.
    vm.dispatch(NarrativeMediaSubtitleAction::ResumePlayback)
        .expect("resume again");
    let finished = vm
        .dispatch(NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms: 5_000 })
        .expect("advance to end");
    assert_eq!(
        finished.view.transport_state,
        PlaybackTransportState::Completed
    );
    assert_eq!(finished.view.playhead_ms, 3_000);

    // Skip current dialogue moves to ch1.intro.002 and resets playhead to 0.
    let skipped = vm
        .dispatch(NarrativeMediaSubtitleAction::SkipCurrentDialogue)
        .expect("skip to line 2");
    assert_eq!(
        skipped.view.active_line_key.as_deref(),
        Some("ch1.intro.002")
    );
    assert_eq!(skipped.view.playhead_ms, 0);
    assert!(matches!(
        skipped.emitted_intents.as_slice(),
        [NarrativeMediaSubtitleIntent::SkipDialogue {
            from_line_key,
            to_line_key,
        }] if from_line_key == "ch1.intro.001" && to_line_key.as_deref() == Some("ch1.intro.002")
    ));

    // Skip to ch1.intro.003, then skip past last line -> Completed with to_line_key = None.
    vm.dispatch(NarrativeMediaSubtitleAction::SkipCurrentDialogue)
        .expect("skip to line 3");
    let end_skip = vm
        .dispatch(NarrativeMediaSubtitleAction::SkipCurrentDialogue)
        .expect("skip past last line");
    assert_eq!(
        end_skip.view.transport_state,
        PlaybackTransportState::Completed
    );
    assert!(matches!(
        end_skip.emitted_intents.as_slice(),
        [NarrativeMediaSubtitleIntent::SkipDialogue {
            from_line_key,
            to_line_key: None,
        }] if from_line_key == "ch1.intro.003"
    ));
}

#[test]
fn bilingual_fallback_badges_rtl_bidi_and_alert_filters() {
    let mut vm =
        NarrativeMediaSubtitleViewModel::from_lines("zh-Hant-TW", "en-US", &build_fixture_lines())
            .expect("build model");

    // Enable bilingual subtitles with secondary = ar-SA.
    vm.dispatch(NarrativeMediaSubtitleAction::SetSecondarySubtitleLocale {
        locale_tag: Some("ar-SA".to_string()),
    })
    .expect("set secondary ar-SA");
    let bilingual = vm
        .dispatch(NarrativeMediaSubtitleAction::SetBilingualSubtitlesEnabled { enabled: true })
        .expect("enable bilingual");

    let active1 = bilingual
        .view
        .active_playback
        .as_ref()
        .expect("active line 1");
    // zh-Hant-TW falls back to zh-Hant via BCP-47 parent chain.
    assert_eq!(
        active1.primary_voiceover.match_status,
        TrackMatchStatus::FallbackChain
    );
    assert_eq!(
        active1.primary_voiceover.resolved_locale_tag.as_deref(),
        Some("zh-Hant")
    );
    assert_eq!(active1.primary_voiceover.fallback_depth, 1);
    assert_eq!(
        active1.primary_subtitle.match_status,
        TrackMatchStatus::FallbackChain
    );
    assert_eq!(
        active1.primary_subtitle.resolved_direction,
        ResolvedTextDirection::Ltr
    );
    // Secondary ar-SA exact match with RTL resolved direction.
    let secondary = active1
        .secondary_subtitle
        .as_ref()
        .expect("secondary subtitle");
    assert_eq!(secondary.match_status, TrackMatchStatus::Exact);
    assert_eq!(secondary.resolved_direction, ResolvedTextDirection::Rtl);
    assert_eq!(
        secondary.active_cue.as_ref().expect("ar cue").subtitle_key,
        "narrative.ch1.intro.001.ar.p1"
    );

    // Select ch1.intro.002: fallback to `zh`, sync drift (+260ms > 150ms), and overlapping cues.
    let line2 = vm
        .dispatch(NarrativeMediaSubtitleAction::SelectLine {
            line_key: "ch1.intro.002".to_string(),
        })
        .expect("select line 2");
    let active2 = line2.view.active_playback.as_ref().expect("active line 2");
    assert_eq!(
        active2.primary_voiceover.match_status,
        TrackMatchStatus::FallbackChain
    );
    assert_eq!(
        active2.primary_voiceover.resolved_locale_tag.as_deref(),
        Some("zh")
    );
    assert!(active2.sync_drift_warning);
    assert_eq!(active2.effective_sync_offset_ms, 260);
    assert!(active2.has_timeline_conflict);

    // Select ch1.intro.003: missing voiceover and missing subtitle (muted badge).
    let line3 = vm
        .dispatch(NarrativeMediaSubtitleAction::SelectLine {
            line_key: "ch1.intro.003".to_string(),
        })
        .expect("select line 3");
    let active3 = line3.view.active_playback.as_ref().expect("active line 3");
    assert_eq!(
        active3.primary_voiceover.match_status,
        TrackMatchStatus::MissingMuted
    );
    assert!(active3.primary_voiceover.muted_badge);
    assert_eq!(
        active3.primary_subtitle.match_status,
        TrackMatchStatus::MissingMuted
    );

    // Filter by timeline_conflict_only -> only ch1.intro.002.
    let conflict_filtered = vm
        .dispatch(NarrativeMediaSubtitleAction::SetFilter {
            filter: NarrativeMediaSubtitleFilter::new().with_timeline_conflict_only(true),
        })
        .expect("filter timeline conflict");
    assert_eq!(conflict_filtered.view.visible_lines.len(), 1);
    assert_eq!(
        conflict_filtered.view.visible_lines[0].line_key,
        "ch1.intro.002"
    );
    assert!(conflict_filtered.view.visible_alerts.iter().any(|a| a.kind
        == MediaSubtitleAlertKind::SubtitleTimelineConflict
        && a.severity == MediaSubtitleAlertSeverity::Error));

    // Filter by sync_drift_only -> only ch1.intro.002.
    let drift_filtered = vm
        .dispatch(NarrativeMediaSubtitleAction::SetFilter {
            filter: NarrativeMediaSubtitleFilter::new().with_sync_drift_only(true),
        })
        .expect("filter sync drift");
    assert_eq!(drift_filtered.view.visible_lines.len(), 1);
    assert_eq!(
        drift_filtered.view.visible_lines[0].line_key,
        "ch1.intro.002"
    );

    // Filter by missing_only -> ch1.intro.003 (and ch1.intro.002 secondary ar-SA missing).
    let missing_filtered = vm
        .dispatch(NarrativeMediaSubtitleAction::SetFilter {
            filter: NarrativeMediaSubtitleFilter::new().with_missing_only(true),
        })
        .expect("filter missing");
    assert!(
        missing_filtered
            .view
            .visible_lines
            .iter()
            .any(|l| l.line_key == "ch1.intro.003")
    );
}

#[test]
fn accessibility_prefs_pure_value_with_action_and_boundary_guardrails() {
    let base_vm =
        NarrativeMediaSubtitleViewModel::from_lines("en-US", "en-US", &build_fixture_lines())
            .expect("build model");
    let original_digest = base_vm.state_digest_blake3();

    // Pure-value transition via `with_action` does not mutate `base_vm`.
    let custom_prefs = SubtitleAccessibilityPrefs::new()
        .with_font_scale(SubtitleFontScale::ExtraLarge)
        .with_high_contrast_background(true)
        .with_position(SubtitlePosition::Top)
        .with_direction_hint(TextDirection::ForceRtl)
        .with_sync_drift_warn_threshold_ms(100)
        .with_manual_sync_offset_ms(-120);

    let (next_vm, outcome) = base_vm
        .with_action(NarrativeMediaSubtitleAction::UpdateAccessibility {
            prefs: custom_prefs.clone(),
        })
        .expect("pure-value accessibility update");

    assert_eq!(base_vm.state_digest_blake3(), original_digest);
    assert_eq!(
        base_vm.accessibility().sync_drift_warn_threshold_ms,
        DEFAULT_SYNC_DRIFT_WARN_THRESHOLD_MS
    );
    assert_eq!(next_vm.accessibility(), &custom_prefs);
    assert_eq!(
        outcome.view.accessibility.font_scale.scale_permille(),
        1_500
    );
    assert!(outcome.view.accessibility.high_contrast_background);
    assert_eq!(outcome.view.accessibility.position, SubtitlePosition::Top);
    // ForceRtl overrides LTR en-US subtitle direction.
    assert_eq!(
        outcome
            .view
            .active_playback
            .as_ref()
            .expect("active")
            .primary_subtitle
            .resolved_direction,
        ResolvedTextDirection::Rtl
    );
    // Effective offset -120ms exceeds threshold 100ms -> sync drift warning active.
    assert!(
        outcome
            .view
            .active_playback
            .as_ref()
            .expect("active")
            .sync_drift_warning
    );

    // Boundary guardrails:
    let mut vm = next_vm;

    // 1. Out-of-range manual sync offset.
    let bad_offset = vm
        .dispatch(NarrativeMediaSubtitleAction::UpdateAccessibility {
            prefs: SubtitleAccessibilityPrefs::new()
                .with_manual_sync_offset_ms(MAX_SYNC_OFFSET_ABS_MS + 1),
        })
        .expect_err("offset out of range");
    assert!(matches!(
        bad_offset,
        NarrativeMediaSubtitleError::SyncOffsetOutOfRange { .. }
    ));

    // 2. Zero sync drift warn threshold.
    let bad_threshold = vm
        .dispatch(NarrativeMediaSubtitleAction::UpdateAccessibility {
            prefs: SubtitleAccessibilityPrefs::new().with_sync_drift_warn_threshold_ms(0),
        })
        .expect_err("zero threshold");
    assert!(matches!(
        bad_threshold,
        NarrativeMediaSubtitleError::InvalidSyncDriftThreshold { threshold_ms: 0 }
    ));

    // 3. Invalid locale tag.
    let bad_locale = vm
        .dispatch(NarrativeMediaSubtitleAction::SetVoiceoverLocale {
            locale_tag: "not valid!".to_string(),
        })
        .expect_err("invalid locale");
    assert!(matches!(
        bad_locale,
        NarrativeMediaSubtitleError::InvalidLocaleTag { .. }
    ));

    // 4. Unknown line key.
    let unknown_line = vm
        .dispatch(NarrativeMediaSubtitleAction::SelectLine {
            line_key: "nonexistent.line".to_string(),
        })
        .expect_err("unknown line");
    assert!(matches!(
        unknown_line,
        NarrativeMediaSubtitleError::LineNotFound { .. }
    ));

    // 5. Zero delta_ms advance.
    vm.dispatch(NarrativeMediaSubtitleAction::ResumePlayback)
        .expect("resume");
    let zero_delta = vm
        .dispatch(NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms: 0 })
        .expect_err("zero advance delta");
    assert!(matches!(
        zero_delta,
        NarrativeMediaSubtitleError::InvalidAdvanceDelta { delta_ms: 0 }
    ));
}

#[test]
fn cross_input_order_determinism_is_byte_identical() {
    let forward = build_fixture_lines();
    let mut reversed = forward.clone();
    reversed.reverse();
    for line in &mut reversed {
        line.bindings.reverse();
        for binding in &mut line.bindings {
            binding.subtitle_cues.reverse();
        }
    }

    let vm_a =
        NarrativeMediaSubtitleViewModel::from_lines("zh_hant_tw", "en_us", &forward).expect("vm_a");
    let vm_b = NarrativeMediaSubtitleViewModel::from_lines("zh-Hant-TW", "en-US", &reversed)
        .expect("vm_b");

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    assert_eq!(vm_a.state_digest_hex(), vm_b.state_digest_hex());

    let view_a = vm_a.project_view();
    let view_b = vm_b.project_view();
    assert_eq!(view_a, view_b);
    assert_eq!(view_a.view_digest_blake3, view_b.view_digest_blake3);
    assert_eq!(view_a.to_json(), view_b.to_json());
    assert_eq!(view_a.to_ron(), view_b.to_ron());
}

#[test]
fn ron_and_json_roundtrip_tamper_detection_and_into_buffer_reuse() {
    let mut vm =
        NarrativeMediaSubtitleViewModel::from_lines("zh-Hant-TW", "en-US", &build_fixture_lines())
            .expect("build model");
    vm.dispatch(NarrativeMediaSubtitleAction::SetSecondarySubtitleLocale {
        locale_tag: Some("ar-SA".to_string()),
    })
    .expect("secondary locale");
    vm.dispatch(NarrativeMediaSubtitleAction::SetBilingualSubtitlesEnabled { enabled: true })
        .expect("bilingual");
    vm.dispatch(NarrativeMediaSubtitleAction::ResumePlayback)
        .expect("resume");
    let outcome = vm
        .dispatch(NarrativeMediaSubtitleAction::AdvanceTimeline { delta_ms: 1_600 })
        .expect("advance");
    let view = outcome.view;
    assert_eq!(
        view.schema_version,
        NARRATIVE_MEDIA_SUBTITLE_VIEW_SCHEMA_VERSION
    );
    assert!(view.verify_digest());

    // Canonical LF-only endings, no CR.
    let json = format_narrative_media_subtitle_view_json(&view);
    let ron = format_narrative_media_subtitle_view_ron(&view);
    assert!(json.ends_with('\n') && !json.contains('\r'));
    assert!(ron.ends_with('\n') && !ron.contains('\r'));

    // `*_into(&mut String)` byte-for-byte identity even with pre-populated dirty buffers.
    let mut json_buf = String::from("dirty-prefix-that-must-be-cleared");
    format_narrative_media_subtitle_view_json_into(&view, &mut json_buf);
    assert_eq!(json_buf, json);
    let mut json_buf_method = String::from("dirty-method");
    view.to_json_into(&mut json_buf_method);
    assert_eq!(json_buf_method, json);

    let mut ron_buf = String::from("dirty-ron-prefix");
    format_narrative_media_subtitle_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron_buf, ron);
    let mut ron_buf_method = String::from("dirty-ron-method");
    view.to_ron_into(&mut ron_buf_method);
    assert_eq!(ron_buf_method, ron);

    let mut digest_buf = String::from("dirty-digest");
    view.digest_hex_into(&mut digest_buf);
    assert_eq!(digest_buf, view.digest_hex());
    let mut state_digest_buf = String::from("dirty-state-digest");
    vm.state_digest_hex_into(&mut state_digest_buf);
    assert_eq!(state_digest_buf, vm.state_digest_hex());

    // Strict round-trip decode.
    let parsed_json = parse_narrative_media_subtitle_view_json_strict(&json).expect("parse json");
    let parsed_ron = parse_narrative_media_subtitle_view_ron_strict(&ron).expect("parse ron");
    assert_eq!(parsed_json, view);
    assert_eq!(parsed_ron, view);

    // Tamper detection: schema version mismatch.
    let bad_schema_json = json.replacen("\"schema_version\": 1,", "\"schema_version\": 99,", 1);
    assert!(matches!(
        parse_narrative_media_subtitle_view_json_strict(&bad_schema_json),
        Err(NarrativeMediaSubtitleCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
        })
    ));
    let bad_schema_ron = ron.replacen("schema_version: 1,", "schema_version: 99,", 1);
    assert!(matches!(
        parse_narrative_media_subtitle_view_ron_strict(&bad_schema_ron),
        Err(NarrativeMediaSubtitleCodecError::UnsupportedSchemaVersion {
            expected: 1,
            actual: 99,
        })
    ));

    // Tamper detection: payload modified without updating digest.
    let tampered_json = json.replacen("\"playhead_ms\": 1600,", "\"playhead_ms\": 1601,", 1);
    assert!(matches!(
        parse_narrative_media_subtitle_view_json_strict(&tampered_json),
        Err(NarrativeMediaSubtitleCodecError::DigestMismatch { .. })
    ));
    let tampered_ron = ron.replacen("playhead_ms: 1600,", "playhead_ms: 1601,", 1);
    assert!(matches!(
        parse_narrative_media_subtitle_view_ron_strict(&tampered_ron),
        Err(NarrativeMediaSubtitleCodecError::DigestMismatch { .. })
    ));

    // Unknown field rejected.
    let unknown_field_json = json.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"rogue\": true,",
        1,
    );
    assert!(matches!(
        parse_narrative_media_subtitle_view_json_strict(&unknown_field_json),
        Err(NarrativeMediaSubtitleCodecError::UnknownField { .. })
    ));
    let unknown_field_ron = ron.replacen(
        "schema_version: 1,",
        "schema_version: 1,\n    rogue: true,",
        1,
    );
    assert!(matches!(
        parse_narrative_media_subtitle_view_ron_strict(&unknown_field_ron),
        Err(NarrativeMediaSubtitleCodecError::UnknownField { .. })
    ));
}
