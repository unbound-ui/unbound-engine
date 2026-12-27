use unbound_engine_assets::{
    LipSyncCue, LipSyncViseme, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MountLayerOrigin, MountLayerTier, NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION,
    NarrativeLineSpec, NarrativeMediaAudioAssetDelta, NarrativeMediaBindingDelta,
    NarrativeMediaBindingEntry, NarrativeMediaBindingKey, NarrativeMediaBundleManifest,
    NarrativeMediaDeltaDiagnosticCode, NarrativeMediaDeltaDiagnosticSeverity,
    NarrativeMediaDeltaError, NarrativeMediaDeltaOpKind, NarrativeMediaDeltaPatch,
    NarrativeMediaDeltaRollbackPlan, SubtitleCue, apply_narrative_media_delta,
    apply_narrative_media_delta_cloned, blake3_hex, diagnose_narrative_media_delta,
    plan_narrative_media_delta, verify_narrative_media_delta,
};

fn base_layer() -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from("base"),
        tier: MountLayerTier::Base,
        priority: MOUNT_PRIORITY_BASE,
    }
}

fn dlc_layer(id: &str, sub: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from(id),
        tier: MountLayerTier::Dlc(sub),
        priority: MOUNT_PRIORITY_DLC + sub,
    }
}

fn mod_layer(id: &str, sub: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from(id),
        tier: MountLayerTier::Mod(sub),
        priority: MOUNT_PRIORITY_MOD + sub,
    }
}

fn patch_layer(id: &str, sub: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from(id),
        tier: MountLayerTier::Patch(sub),
        priority: MOUNT_PRIORITY_PATCH + sub,
    }
}

fn build_base_manifest(reverse_order: bool) -> NarrativeMediaBundleManifest {
    let mut known_audio = vec![
        "audio/vo/en-US/ch1_intro_001.ogg",
        "audio/vo/zh-Hant/ch1_intro_001.ogg",
        "audio/vo/en-US/ch1_intro_002.ogg",
        "audio/vo/ja-JP/ch1_intro_002.ogg",
    ];
    let mut lines = vec![
        NarrativeLineSpec::new(
            "ch1.intro.001",
            "scene.ch1_intro",
            "narrative.ch1.intro.001",
        )
        .expect("line 1")
        .with_speaker_id("narrator"),
        NarrativeLineSpec::new(
            "ch1.intro.002",
            "scene.ch1_intro",
            "narrative.ch1.intro.002",
        )
        .expect("line 2")
        .with_speaker_id("hero"),
    ];
    let mut bindings = vec![
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_intro_001.ogg")),
            Some(blake3_hex(b"vo-en-001-v1")),
            12_000,
            2_500,
            Some(String::from("narrative.ch1.intro.001.en")),
            vec![
                SubtitleCue {
                    start_ms: 0,
                    end_ms: 1_200,
                    subtitle_key: String::from("narrative.ch1.intro.001.c1"),
                },
                SubtitleCue {
                    start_ms: 1_200,
                    end_ms: 2_500,
                    subtitle_key: String::from("narrative.ch1.intro.001.c2"),
                },
            ],
            vec![
                LipSyncCue {
                    at_ms: 0,
                    duration_ms: 400,
                    viseme: LipSyncViseme::AA,
                    weight_permille: 850,
                },
                LipSyncCue {
                    at_ms: 450,
                    duration_ms: 600,
                    viseme: LipSyncViseme::OH,
                    weight_permille: 700,
                },
            ],
        )
        .expect("en 001"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "zh-Hant",
            dlc_layer("dlc.zh_pack", 10),
            Some(String::from("audio/vo/zh-Hant/ch1_intro_001.ogg")),
            Some(blake3_hex(b"vo-zh-001-v1")),
            13_500,
            2_600,
            Some(String::from("narrative.ch1.intro.001.zh")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2_600,
                subtitle_key: String::from("narrative.ch1.intro.001.zh.c1"),
            }],
            vec![LipSyncCue {
                at_ms: 100,
                duration_ms: 500,
                viseme: LipSyncViseme::EE,
                weight_permille: 900,
            }],
        )
        .expect("zh 001"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.002",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_intro_002.ogg")),
            Some(blake3_hex(b"vo-en-002-v1")),
            9_000,
            1_800,
            Some(String::from("narrative.ch1.intro.002.en")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_800,
                subtitle_key: String::from("narrative.ch1.intro.002.en.c1"),
            }],
            vec![],
        )
        .expect("en 002"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.002",
            "ja-JP",
            mod_layer("mod.ja_fan", 5),
            Some(String::from("audio/vo/ja-JP/ch1_intro_002.ogg")),
            Some(blake3_hex(b"vo-ja-002-v1")),
            10_200,
            1_950,
            Some(String::from("narrative.ch1.intro.002.ja")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_950,
                subtitle_key: String::from("narrative.ch1.intro.002.ja.c1"),
            }],
            vec![],
        )
        .expect("ja 002"),
    ];

    if reverse_order {
        known_audio.reverse();
        lines.reverse();
        bindings.reverse();
    }

    NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets(known_audio)
        .register_lines(lines)
        .add_bindings(bindings)
        .build()
        .expect("build base manifest")
}

fn build_target_manifest(reverse_order: bool) -> NarrativeMediaBundleManifest {
    let mut known_audio = vec![
        "audio/vo/en-US/ch1_intro_001.ogg",
        "audio/vo/zh-Hant/ch1_intro_001_v2.ogg",
        "audio/vo/en-US/ch1_intro_002.ogg",
        "audio/vo/ko-KR/ch1_intro_001.ogg",
        "audio/vo/en-US/ch1_outro_001.ogg",
    ];
    let mut lines = vec![
        NarrativeLineSpec::new(
            "ch1.intro.001",
            "scene.ch1_intro",
            "narrative.ch1.intro.001",
        )
        .expect("line 1")
        .with_speaker_id("elder_narrator"),
        NarrativeLineSpec::new(
            "ch1.outro.001",
            "scene.ch1_outro",
            "narrative.ch1.outro.001",
        )
        .expect("line 3")
        .with_speaker_id("mentor")
        .with_requirements(true, true),
    ];
    let mut bindings = vec![
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_intro_001.ogg")),
            Some(blake3_hex(b"vo-en-001-v1")),
            12_000,
            2_500,
            Some(String::from("narrative.ch1.intro.001.en")),
            vec![
                SubtitleCue {
                    start_ms: 0,
                    end_ms: 1_200,
                    subtitle_key: String::from("narrative.ch1.intro.001.c1"),
                },
                SubtitleCue {
                    start_ms: 1_200,
                    end_ms: 2_500,
                    subtitle_key: String::from("narrative.ch1.intro.001.c2"),
                },
            ],
            vec![
                LipSyncCue {
                    at_ms: 0,
                    duration_ms: 400,
                    viseme: LipSyncViseme::AA,
                    weight_permille: 850,
                },
                LipSyncCue {
                    at_ms: 450,
                    duration_ms: 600,
                    viseme: LipSyncViseme::OH,
                    weight_permille: 700,
                },
            ],
        )
        .expect("en 001 unchanged"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "zh-Hant",
            dlc_layer("dlc.zh_pack", 10),
            Some(String::from("audio/vo/zh-Hant/ch1_intro_001_v2.ogg")),
            Some(blake3_hex(b"vo-zh-001-v2-remaster")),
            15_200,
            2_900,
            Some(String::from("narrative.ch1.intro.001.zh.v2")),
            vec![
                SubtitleCue {
                    start_ms: 0,
                    end_ms: 1_400,
                    subtitle_key: String::from("narrative.ch1.intro.001.zh.v2.c1"),
                },
                SubtitleCue {
                    start_ms: 1_400,
                    end_ms: 2_900,
                    subtitle_key: String::from("narrative.ch1.intro.001.zh.v2.c2"),
                },
            ],
            vec![
                LipSyncCue {
                    at_ms: 50,
                    duration_ms: 500,
                    viseme: LipSyncViseme::EE,
                    weight_permille: 920,
                },
                LipSyncCue {
                    at_ms: 600,
                    duration_ms: 700,
                    viseme: LipSyncViseme::OU,
                    weight_permille: 780,
                },
            ],
        )
        .expect("zh 001 modified"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "ko-KR",
            patch_layer("patch.ko_vo", 20),
            Some(String::from("audio/vo/ko-KR/ch1_intro_001.ogg")),
            Some(blake3_hex(b"vo-ko-001-v1")),
            11_800,
            2_400,
            Some(String::from("narrative.ch1.intro.001.ko")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2_400,
                subtitle_key: String::from("narrative.ch1.intro.001.ko.c1"),
            }],
            vec![LipSyncCue {
                at_ms: 0,
                duration_ms: 450,
                viseme: LipSyncViseme::MBP,
                weight_permille: 800,
            }],
        )
        .expect("ko 001 added"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.002",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_intro_002.ogg")),
            Some(blake3_hex(b"vo-en-002-v1")),
            9_000,
            1_800,
            Some(String::from("narrative.ch1.intro.002.en")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_800,
                subtitle_key: String::from("narrative.ch1.intro.002.en.c1"),
            }],
            vec![],
        )
        .expect("en 002 unchanged"),
        NarrativeMediaBindingEntry::new(
            "ch1.outro.001",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_outro_001.ogg")),
            Some(blake3_hex(b"vo-en-outro-v1")),
            8_400,
            1_650,
            Some(String::from("narrative.ch1.outro.001.en")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_650,
                subtitle_key: String::from("narrative.ch1.outro.001.en.c1"),
            }],
            vec![],
        )
        .expect("en outro added"),
    ];

    if reverse_order {
        known_audio.reverse();
        lines.reverse();
        bindings.reverse();
    }

    NarrativeMediaBundleManifest::builder()
        .with_default_locale("zh-Hant")
        .register_known_audio_assets(known_audio)
        .register_lines(lines)
        .add_bindings(bindings)
        .build()
        .expect("build target manifest")
}

#[test]
fn plan_verify_apply_and_rollback_match_full_build_byte_for_byte() {
    let base = build_base_manifest(false);
    let target = build_target_manifest(false);

    let patch = plan_narrative_media_delta(&base, &target).expect("plan delta");
    assert_eq!(patch.schema_version, NARRATIVE_MEDIA_DELTA_SCHEMA_VERSION);
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.base_default_locale, "en-US");
    assert_eq!(patch.target_default_locale, "zh-Hant");
    assert_eq!(patch.stats.audio_assets_added, 3);
    assert_eq!(patch.stats.audio_assets_removed, 2);
    assert_eq!(patch.stats.lines_added, 1);
    assert_eq!(patch.stats.lines_modified, 1);
    assert_eq!(patch.stats.lines_removed, 1);
    assert_eq!(patch.stats.lines_unchanged, 0);
    assert_eq!(patch.stats.bindings_added, 2);
    assert_eq!(patch.stats.bindings_modified, 1);
    assert_eq!(patch.stats.bindings_removed, 1);
    assert_eq!(patch.stats.bindings_unchanged, 2);
    assert_eq!(
        patch.stats.patch_voiceover_payload_bytes,
        15_200 + 11_800 + 8_400
    );

    let diag = diagnose_narrative_media_delta(&base, &patch);
    assert!(!diag.has_errors(), "unexpected diagnostics: {diag:?}");
    assert!(diag.verify_self_digest());

    let dry_run = verify_narrative_media_delta(&base, &patch).expect("verify dry run");
    assert!(dry_run.verify_self_digest());
    assert_eq!(
        dry_run.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    let (cloned_next, cloned_outcome) =
        apply_narrative_media_delta_cloned(&base, &patch).expect("apply cloned");
    assert_eq!(cloned_next, target);
    assert_eq!(cloned_outcome.verification, dry_run);
    assert!(cloned_outcome.rollback.verify_self_digest());

    let mut actual = base.clone();
    let applied = apply_narrative_media_delta(&mut actual, &patch).expect("apply in place");
    assert_eq!(applied, cloned_outcome);
    assert_eq!(actual, target);
    assert_eq!(
        actual.to_canonical_ron().expect("actual ron"),
        target.to_canonical_ron().expect("target ron")
    );
    assert_eq!(
        actual.to_deterministic_json(true),
        target.to_deterministic_json(true)
    );
    assert_eq!(
        actual.to_deterministic_json(false),
        target.to_deterministic_json(false)
    );

    let rollback_outcome =
        apply_narrative_media_delta(&mut actual, &applied.rollback.inverse_patch)
            .expect("apply inverse rollback patch");
    assert!(rollback_outcome.verification.verify_self_digest());
    assert_eq!(actual, base);
    assert_eq!(
        actual.to_canonical_ron().expect("rolled back ron"),
        base.to_canonical_ron().expect("base ron")
    );
}

#[test]
fn rejects_drift_tamper_traversal_reserved_path_bad_locale_bad_timecodes_and_stays_atomic() {
    let base = build_base_manifest(false);
    let target = build_target_manifest(false);
    let valid_patch = plan_narrative_media_delta(&base, &target).expect("plan valid");

    let mut drifted_base = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets([
            "audio/vo/en-US/ch1_intro_001.ogg",
            "audio/vo/zh-Hant/ch1_intro_001.ogg",
            "audio/vo/en-US/ch1_intro_002.ogg",
            "audio/vo/ja-JP/ch1_intro_002.ogg",
            "audio/vo/en-US/unexpected_extra.ogg",
        ])
        .register_lines(base.lines.values().cloned())
        .add_bindings(
            base.bindings
                .values()
                .flat_map(|locales| locales.values())
                .flat_map(|slot| {
                    std::iter::once(slot.active.clone()).chain(slot.override_chain.iter().cloned())
                }),
        )
        .build()
        .expect("drifted base");
    let drifted_snapshot = drifted_base.clone();
    assert!(matches!(
        apply_narrative_media_delta(&mut drifted_base, &valid_patch),
        Err(NarrativeMediaDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(drifted_base, drifted_snapshot);

    let drift_diag = diagnose_narrative_media_delta(&drifted_base, &valid_patch);
    assert!(drift_diag.has_errors());
    assert!(drift_diag.diagnostics.iter().any(|d| d.code
        == NarrativeMediaDeltaDiagnosticCode::BaseDigestMismatch
        && d.severity == NarrativeMediaDeltaDiagnosticSeverity::Error));

    let mut tampered_digest = valid_patch.clone();
    tampered_digest.patch_digest_blake3[0] ^= 0xff;
    let mut clean_target = base.clone();
    assert!(matches!(
        apply_narrative_media_delta(&mut clean_target, &tampered_digest),
        Err(NarrativeMediaDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(clean_target, base);

    let mut traversal_patch = valid_patch.clone();
    traversal_patch
        .audio_asset_deltas
        .push(NarrativeMediaAudioAssetDelta {
            audio_path: String::from("../escape/secret.ogg"),
            op: NarrativeMediaDeltaOpKind::Add,
        });
    let traversal_diag = diagnose_narrative_media_delta(&base, &traversal_patch);
    assert!(traversal_diag.has_errors());
    assert!(
        traversal_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeMediaDeltaDiagnosticCode::InvalidVirtualPath)
    );
    assert!(matches!(
        apply_narrative_media_delta(&mut clean_target, &traversal_patch),
        Err(NarrativeMediaDeltaError::InvalidVirtualPath { .. })
    ));
    assert_eq!(clean_target, base);

    let mut reserved_patch = valid_patch.clone();
    reserved_patch.audio_asset_deltas[0].audio_path = String::from("engine/internal/secret.ogg");
    let reserved_diag = diagnose_narrative_media_delta(&base, &reserved_patch);
    assert!(
        reserved_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeMediaDeltaDiagnosticCode::ReservedPath)
    );
    assert!(matches!(
        apply_narrative_media_delta(&mut clean_target, &reserved_patch),
        Err(NarrativeMediaDeltaError::ReservedPath { .. })
    ));
    assert_eq!(clean_target, base);

    let mut bad_locale_patch = valid_patch.clone();
    bad_locale_patch.target_default_locale = String::from("not a valid locale!!!");
    assert!(matches!(
        apply_narrative_media_delta(&mut clean_target, &bad_locale_patch),
        Err(NarrativeMediaDeltaError::InvalidLocale { .. })
    ));
    assert_eq!(clean_target, base);

    let mut bad_timecode_patch = valid_patch.clone();
    let modified_binding = bad_timecode_patch
        .binding_deltas
        .iter_mut()
        .find(|d| d.op == NarrativeMediaDeltaOpKind::Modify)
        .expect("modify binding");
    modified_binding
        .target_entry
        .as_mut()
        .expect("target entry")
        .subtitle_cues = vec![
        SubtitleCue {
            start_ms: 0,
            end_ms: 1_500,
            subtitle_key: String::from("narrative.ch1.intro.001.zh.v2.c1"),
        },
        SubtitleCue {
            start_ms: 1_200,
            end_ms: 3_500,
            subtitle_key: String::from("narrative.ch1.intro.001.zh.v2.c2"),
        },
    ];
    let tc_diag = diagnose_narrative_media_delta(&base, &bad_timecode_patch);
    assert!(
        tc_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeMediaDeltaDiagnosticCode::InvalidTimecode)
    );
    assert!(matches!(
        apply_narrative_media_delta(&mut clean_target, &bad_timecode_patch),
        Err(NarrativeMediaDeltaError::InvalidTimecode { .. })
    ));
    assert_eq!(clean_target, base);

    let mut remove_missing_patch = valid_patch.clone();
    remove_missing_patch
        .binding_deltas
        .push(NarrativeMediaBindingDelta {
            key: NarrativeMediaBindingKey::new("zzz.missing.999", "fr-FR", "base"),
            op: NarrativeMediaDeltaOpKind::Remove,
            base_entry: Some(
                NarrativeMediaBindingEntry::new(
                    "zzz.missing.999",
                    "fr-FR",
                    base_layer(),
                    None,
                    None,
                    0,
                    0,
                    Some(String::from("narrative.missing.999")),
                    vec![],
                    vec![],
                )
                .expect("missing entry"),
            ),
            target_entry: None,
        });
    let remove_diag = diagnose_narrative_media_delta(&base, &remove_missing_patch);
    assert!(
        remove_diag
            .diagnostics
            .iter()
            .any(|d| d.code == NarrativeMediaDeltaDiagnosticCode::PreconditionDrift)
    );
    assert_eq!(clean_target, base);
}

#[test]
fn cross_order_crlf_lf_ron_json_and_into_buffer_reuse_are_byte_identical() {
    let base_fwd = build_base_manifest(false);
    let base_rev = build_base_manifest(true);
    let target_fwd = build_target_manifest(false);
    let target_rev = build_target_manifest(true);
    assert_eq!(base_fwd, base_rev);
    assert_eq!(target_fwd, target_rev);

    let patch_a = plan_narrative_media_delta(&base_fwd, &target_fwd).expect("patch a");
    let patch_b = plan_narrative_media_delta(&base_rev, &target_rev).expect("patch b");
    assert_eq!(patch_a, patch_b);

    let ron_a = patch_a.to_canonical_ron().expect("ron a");
    let mut ron_buf = String::from("dirty-stale-ron-buffer-content");
    patch_b
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_a, ron_buf);
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));

    let ron_crlf = ron_a.replace('\n', "\r\n");
    let parsed_from_lf = NarrativeMediaDeltaPatch::from_ron_str(&ron_a).expect("parse lf ron");
    let parsed_from_crlf =
        NarrativeMediaDeltaPatch::from_ron_str(&ron_crlf).expect("parse crlf ron");
    assert_eq!(parsed_from_lf, patch_a);
    assert_eq!(parsed_from_crlf, patch_a);
    assert_eq!(parsed_from_crlf.to_canonical_ron().expect("re-ron"), ron_a);

    let json_pretty_a = patch_a.to_deterministic_json(true);
    let mut json_buf = String::from("dirty-stale-json-buffer-content");
    patch_b.to_deterministic_json_into(&mut json_buf, true);
    assert_eq!(json_pretty_a, json_buf);
    assert!(!json_pretty_a.contains('\r'));
    assert!(json_pretty_a.ends_with('\n'));

    let json_pretty_crlf = json_pretty_a.replace('\n', "\r\n");
    assert_eq!(
        NarrativeMediaDeltaPatch::from_json_str(&json_pretty_a).expect("parse pretty json"),
        patch_a
    );
    assert_eq!(
        NarrativeMediaDeltaPatch::from_json_str(&json_pretty_crlf).expect("parse crlf pretty json"),
        patch_a
    );

    let json_compact_a = patch_a.to_deterministic_json(false);
    patch_b.to_deterministic_json_into(&mut json_buf, false);
    assert_eq!(json_compact_a, json_buf);
    assert_eq!(
        NarrativeMediaDeltaPatch::from_json_str(&json_compact_a).expect("parse compact json"),
        patch_a
    );

    let (_, outcome) = apply_narrative_media_delta_cloned(&base_fwd, &patch_a).expect("apply");
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    let mut rb_buf = String::from("dirty-rb-buffer");
    outcome
        .rollback
        .to_canonical_ron_into(&mut rb_buf)
        .expect("rb ron into");
    assert_eq!(rb_ron, rb_buf);
    assert_eq!(
        NarrativeMediaDeltaRollbackPlan::from_ron_str(&rb_ron).expect("rb ron roundtrip"),
        outcome.rollback
    );

    let rb_json = outcome.rollback.to_deterministic_json(true);
    outcome
        .rollback
        .to_deterministic_json_into(&mut rb_buf, true);
    assert_eq!(rb_json, rb_buf);
    assert_eq!(
        NarrativeMediaDeltaRollbackPlan::from_json_str(&rb_json).expect("rb json roundtrip"),
        outcome.rollback
    );
}
