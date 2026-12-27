use unbound_engine_assets::{
    LipSyncCue, LipSyncViseme, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MountLayerOrigin, MountLayerTier, NARRATIVE_MEDIA_AUDIT_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION, NARRATIVE_MEDIA_MANIFEST_DIGEST_DOMAIN,
    NARRATIVE_MEDIA_RESOLUTION_DIGEST_DOMAIN, NarrativeAuditFindingKind, NarrativeAuditOptions,
    NarrativeAuditSeverity, NarrativeFallbackPolicy, NarrativeLineSpec, NarrativeMediaAuditReport,
    NarrativeMediaBindingEntry, NarrativeMediaBundleManifest, NarrativeMediaError,
    NarrativeMediaResolver, SubtitleCue, blake3_hex, validate_narrative_line_key,
    validate_narrative_scene_id, validate_narrative_virtual_path,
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

fn build_sample_manifest(reverse_order: bool) -> NarrativeMediaBundleManifest {
    let mut known_audio = vec![
        "audio/vo/en-US/ch1_intro_001.ogg",
        "audio/vo/zh-Hant/ch1_intro_001.ogg",
        "audio/vo/mod_tw/ch1_intro_001.ogg",
        "audio/vo/patch_tw/ch1_intro_001.ogg",
        "audio/vo/en-US/ch1_intro_002.ogg",
        "audio/vo/ja-JP/ch1_intro_002.ogg",
        "audio/vo/en-US/ch1_outro_001.ogg",
        "audio/vo/orphan/unused_clip.ogg",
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
        NarrativeLineSpec::new(
            "ch1.outro.001",
            "scene.ch1_outro",
            "narrative.ch1.outro.001",
        )
        .expect("line 3"),
    ];

    let mut bindings = vec![
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_intro_001.ogg")),
            Some(blake3_hex(b"vo-en-001")),
            128_000,
            2_500,
            Some(String::from("narrative.ch1.intro.001")),
            vec![
                SubtitleCue {
                    start_ms: 0,
                    end_ms: 1_200,
                    subtitle_key: String::from("narrative.ch1.intro.001.part1"),
                },
                SubtitleCue {
                    start_ms: 1_200,
                    end_ms: 2_500,
                    subtitle_key: String::from("narrative.ch1.intro.001.part2"),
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
                    at_ms: 400,
                    duration_ms: 600,
                    viseme: LipSyncViseme::OH,
                    weight_permille: 700,
                },
            ],
        )
        .expect("binding en 001"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "zh-Hant",
            base_layer(),
            Some(String::from("audio/vo/zh-Hant/ch1_intro_001.ogg")),
            Some(blake3_hex(b"vo-zh-hant-001")),
            132_000,
            2_600,
            Some(String::from("narrative.ch1.intro.001.zh_hant")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2_600,
                subtitle_key: String::from("narrative.ch1.intro.001.zh_hant"),
            }],
            vec![LipSyncCue {
                at_ms: 100,
                duration_ms: 500,
                viseme: LipSyncViseme::EE,
                weight_permille: 900,
            }],
        )
        .expect("binding zh-Hant 001"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "zh-Hant-TW",
            mod_layer("mod.tw_voice", 10),
            Some(String::from("audio/vo/mod_tw/ch1_intro_001.ogg")),
            Some(blake3_hex(b"vo-mod-tw-001")),
            140_000,
            2_700,
            Some(String::from("narrative.ch1.intro.001.mod_tw")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2_700,
                subtitle_key: String::from("narrative.ch1.intro.001.mod_tw"),
            }],
            vec![LipSyncCue {
                at_ms: 0,
                duration_ms: 350,
                viseme: LipSyncViseme::MBP,
                weight_permille: 1_000,
            }],
        )
        .expect("binding mod tw 001"),
        // Patch overrides ONLY subtitle_key for zh-Hant-TW, inheriting voiceover from mod.tw_voice!
        NarrativeMediaBindingEntry::new(
            "ch1.intro.001",
            "zh-Hant-TW",
            patch_layer("patch.tw_sub_fix", 1),
            None,
            None,
            0,
            0,
            Some(String::from("narrative.ch1.intro.001.patch_tw")),
            vec![],
            vec![],
        )
        .expect("binding patch tw 001"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.002",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_intro_002.ogg")),
            Some(blake3_hex(b"vo-en-002")),
            96_000,
            1_800,
            Some(String::from("narrative.ch1.intro.002")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_800,
                subtitle_key: String::from("narrative.ch1.intro.002"),
            }],
            vec![],
        )
        .expect("binding en 002"),
        NarrativeMediaBindingEntry::new(
            "ch1.intro.002",
            "ja-JP",
            dlc_layer("dlc.jp_voice", 5),
            Some(String::from("audio/vo/ja-JP/ch1_intro_002.ogg")),
            Some(blake3_hex(b"vo-jp-002")),
            102_000,
            1_900,
            Some(String::from("narrative.ch1.intro.002.jp")),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_900,
                subtitle_key: String::from("narrative.ch1.intro.002.jp"),
            }],
            vec![],
        )
        .expect("binding jp 002"),
        NarrativeMediaBindingEntry::new(
            "ch1.outro.001",
            "en-US",
            base_layer(),
            Some(String::from("audio/vo/en-US/ch1_outro_001.ogg")),
            Some(blake3_hex(b"vo-en-outro")),
            84_000,
            1_500,
            Some(String::from("narrative.ch1.outro.001")),
            vec![],
            vec![],
        )
        .expect("binding en outro"),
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
        .expect("build sample manifest")
}

#[test]
fn locale_fallback_chain_and_mod_priority_partial_override() {
    let manifest = build_sample_manifest(false);
    assert_eq!(
        manifest.schema_version,
        NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION
    );
    assert!(manifest.verify_self_digest());
    assert!(!NARRATIVE_MEDIA_MANIFEST_DIGEST_DOMAIN.is_empty());
    assert!(!NARRATIVE_MEDIA_AUDIT_DIGEST_DOMAIN.is_empty());
    assert!(!NARRATIVE_MEDIA_RESOLUTION_DIGEST_DOMAIN.is_empty());

    let resolver = NarrativeMediaResolver::new(&manifest);

    // Exact locale zh-Hant-TW: Patch wins for subtitle_key while voiceover falls through to mod.tw_voice.
    let tw = resolver
        .resolve_line_for_locale(
            "ch1.intro.001",
            "zh-Hant-TW",
            NarrativeFallbackPolicy::AllowFallback,
        )
        .expect("tw resolve");
    assert_eq!(tw.scene_id.as_deref(), Some("scene.ch1_intro"));
    assert_eq!(tw.speaker_id.as_deref(), Some("narrator"));
    assert_eq!(
        tw.voiceover_audio_path.as_deref(),
        Some("audio/vo/mod_tw/ch1_intro_001.ogg")
    );
    assert_eq!(tw.voiceover_matched_locale.as_deref(), Some("zh-Hant-TW"));
    assert_eq!(
        tw.voiceover_origin.as_ref().map(|o| o.mount_id.as_str()),
        Some("mod.tw_voice")
    );
    assert_eq!(tw.voiceover_fallback_depth, Some(0));
    assert!(!tw.voiceover_hit_default_locale);
    assert_eq!(
        tw.subtitle_key.as_deref(),
        Some("narrative.ch1.intro.001.patch_tw")
    );
    assert_eq!(
        tw.subtitle_origin.as_ref().map(|o| o.mount_id.as_str()),
        Some("patch.tw_sub_fix")
    );
    assert_eq!(tw.override_count, 1);
    assert!(tw.verify_self_digest());

    // Parent language fallback: zh-Hant-HK -> zh-Hant under RequireLanguageMatch.
    let hk = resolver
        .resolve_line_for_locale(
            "ch1.intro.001",
            "zh-Hant-HK",
            NarrativeFallbackPolicy::RequireLanguageMatch,
        )
        .expect("hk resolve");
    assert_eq!(hk.voiceover_matched_locale.as_deref(), Some("zh-Hant"));
    assert_eq!(hk.voiceover_fallback_depth, Some(1));
    assert!(!hk.voiceover_hit_default_locale);

    // Default baseline fallback: fr-FR -> en-US under AllowFallback, rejected under RequireLanguageMatch.
    let fr_allow = resolver
        .resolve_line_for_locale(
            "ch1.intro.001",
            "fr-FR",
            NarrativeFallbackPolicy::AllowFallback,
        )
        .expect("fr fallback");
    assert_eq!(fr_allow.voiceover_matched_locale.as_deref(), Some("en-US"));
    assert!(fr_allow.voiceover_hit_default_locale);

    let fr_strict = resolver.resolve_line_for_locale(
        "ch1.intro.001",
        "fr-FR",
        NarrativeFallbackPolicy::RequireLanguageMatch,
    );
    assert!(matches!(
        fr_strict,
        Err(NarrativeMediaError::BindingNotFound { .. })
    ));

    // Scene batch resolution resolves all lines in scene.ch1_intro deterministically.
    let scene_map = resolver
        .resolve_scene_for_locale(
            "scene.ch1_intro",
            "ja-JP",
            NarrativeFallbackPolicy::AllowFallback,
        )
        .expect("scene resolve");
    assert_eq!(scene_map.len(), 2);
    assert_eq!(
        scene_map["ch1.intro.002"]
            .as_ref()
            .expect("line 2")
            .voiceover_matched_locale
            .as_deref(),
        Some("ja-JP")
    );
    assert_eq!(
        scene_map["ch1.intro.001"]
            .as_ref()
            .expect("line 1")
            .voiceover_matched_locale
            .as_deref(),
        Some("en-US")
    );
}

#[test]
fn audit_detects_missing_orphan_timecode_and_same_priority_mod_conflicts() {
    let manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets([
            "audio/vo/en-US/line_a.ogg",
            "audio/vo/orphan/never_used.ogg",
        ])
        .register_line(
            NarrativeLineSpec::new("line.a", "scene.test", "sub.line.a").expect("line a"),
        )
        .register_line(
            NarrativeLineSpec::new("line.missing", "scene.test", "sub.line.missing")
                .expect("line missing"),
        )
        // Two mods at the exact same priority for (line.a, en-US) -> SamePriorityModConflict warning.
        .add_binding(
            NarrativeMediaBindingEntry::new(
                "line.a",
                "en-US",
                mod_layer("mod.alpha", 20),
                Some(String::from("audio/vo/en-US/line_a.ogg")),
                Some(blake3_hex(b"alpha")),
                4_096,
                1_000,
                Some(String::from("sub.line.a.alpha")),
                vec![
                    SubtitleCue {
                        start_ms: 0,
                        end_ms: 700,
                        subtitle_key: String::from("sub.line.a.p1"),
                    },
                    // Overlapping / non-monotonic AND exceeds 1000ms duration!
                    SubtitleCue {
                        start_ms: 600,
                        end_ms: 1_200,
                        subtitle_key: String::from("sub.line.a.p2"),
                    },
                ],
                vec![
                    LipSyncCue {
                        at_ms: 500,
                        duration_ms: 0,
                        viseme: LipSyncViseme::AA,
                        weight_permille: 1_200,
                    },
                    LipSyncCue {
                        at_ms: 200,
                        duration_ms: 900,
                        viseme: LipSyncViseme::OH,
                        weight_permille: 500,
                    },
                ],
            )
            .expect("alpha"),
        )
        .add_binding(
            NarrativeMediaBindingEntry::new(
                "line.a",
                "en-US",
                mod_layer("mod.beta", 20),
                Some(String::from("audio/vo/missing/not_in_inventory.ogg")),
                Some(blake3_hex(b"beta")),
                4_096,
                1_000,
                Some(String::from("sub.line.a.beta")),
                vec![],
                vec![],
            )
            .expect("beta"),
        )
        // Binding for an unregistered line key -> UnregisteredLineBinding warning.
        .add_binding(
            NarrativeMediaBindingEntry::new(
                "line.unregistered",
                "en-US",
                base_layer(),
                Some(String::from("audio/vo/en-US/line_a.ogg")),
                Some(blake3_hex(b"unreg")),
                4_096,
                1_000,
                Some(String::from("sub.unregistered")),
                vec![],
                vec![],
            )
            .expect("unreg"),
        )
        .build()
        .expect("build audit manifest");

    let slot = manifest
        .slot("line.a", "en-US")
        .expect("slot lookup")
        .expect("slot exists");
    assert!(slot.has_same_priority_conflict());
    assert_eq!(slot.active.origin.mount_id, "mod.alpha");

    let resolver = NarrativeMediaResolver::new(&manifest);
    let report = resolver
        .audit(&NarrativeAuditOptions {
            target_locales: vec![String::from("en-US")],
            policy: NarrativeFallbackPolicy::RequireExactLocale,
            treat_default_fallback_as_error: false,
            treat_same_priority_conflict_as_error: false,
        })
        .expect("audit report");

    assert!(report.verify_self_digest());
    assert!(report.has_errors());
    assert_eq!(report.unregistered_line_binding_count, 1);
    assert_eq!(report.orphan_audio_asset_count, 1);
    assert_eq!(report.same_priority_conflict_count, 1);
    assert!(report.timecode_error_count >= 5);

    let has_kind = |kind: NarrativeAuditFindingKind| report.findings.iter().any(|f| f.kind == kind);
    assert!(has_kind(NarrativeAuditFindingKind::MissingVoiceoverBinding));
    assert!(has_kind(NarrativeAuditFindingKind::MissingSubtitleBinding));
    assert!(has_kind(NarrativeAuditFindingKind::MissingAudioAsset));
    assert!(has_kind(NarrativeAuditFindingKind::OrphanAudioAsset));
    assert!(has_kind(NarrativeAuditFindingKind::UnregisteredLineBinding));
    assert!(has_kind(NarrativeAuditFindingKind::TimecodeNonMonotonic));
    assert!(has_kind(NarrativeAuditFindingKind::TimecodeOutOfBounds));
    assert!(has_kind(NarrativeAuditFindingKind::InvalidCueRange));

    let conflict_finding = report
        .findings
        .iter()
        .find(|f| f.kind == NarrativeAuditFindingKind::SamePriorityModConflict)
        .expect("conflict finding");
    assert_eq!(conflict_finding.severity, NarrativeAuditSeverity::Warning);
}

#[test]
fn rejects_reserved_paths_invalid_keys_and_invalid_digests() {
    for bad in [
        "../escape/vo.ogg",
        "audio/../../secret.ogg",
        "/abs/path/vo.ogg",
        "C:\\windows\\vo.ogg",
        "",
        "   ",
        "engine/internal/vo.ogg",
        "crash-bundle/vo.ogg",
        "meta/package-manifest.json",
    ] {
        assert!(
            validate_narrative_virtual_path(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }

    assert!(validate_narrative_line_key("").is_err());
    assert!(validate_narrative_line_key("bad key with space").is_err());
    assert!(validate_narrative_scene_id("").is_err());
    assert!(validate_narrative_scene_id("scene?invalid").is_err());

    let bad_digest = NarrativeMediaBindingEntry::new(
        "ch1.line1",
        "en-US",
        base_layer(),
        Some(String::from("audio/vo/en-US/line1.ogg")),
        Some(String::from("NOT_A_VALID_HEX_DIGEST")),
        1024,
        500,
        None,
        vec![],
        vec![],
    );
    assert!(matches!(
        bad_digest,
        Err(NarrativeMediaError::InvalidDigestHex { .. })
    ));

    let missing_digest = NarrativeMediaBindingEntry::new(
        "ch1.line1",
        "en-US",
        base_layer(),
        Some(String::from("audio/vo/en-US/line1.ogg")),
        None,
        1024,
        500,
        None,
        vec![],
        vec![],
    );
    assert!(matches!(
        missing_digest,
        Err(NarrativeMediaError::InvalidAudioBinding { .. })
    ));
}

#[test]
fn deterministic_across_input_order_and_ron_json_roundtrip_into() {
    let m1 = build_sample_manifest(false);
    let m2 = build_sample_manifest(true);

    assert_eq!(m1, m2);
    assert_eq!(m1.manifest_digest_blake3, m2.manifest_digest_blake3);
    assert_eq!(m1.manifest_digest_hex(), m2.manifest_digest_hex());

    // RON round-trip & *_into byte-for-byte identity.
    let ron1 = m1.to_canonical_ron().expect("ron 1");
    let mut ron2 = String::from("stale buffer contents");
    m2.to_canonical_ron_into(&mut ron2).expect("ron 2 into");
    assert_eq!(ron1, ron2);
    let m_from_ron = NarrativeMediaBundleManifest::from_ron_str(&ron1).expect("parse ron");
    assert_eq!(m_from_ron, m1);

    // JSON round-trip (pretty & compact) & *_into byte-for-byte identity.
    let json_pretty_1 = m1.to_deterministic_json(true);
    let mut json_pretty_2 = String::from("stale");
    m2.to_deterministic_json_into(&mut json_pretty_2, true);
    assert_eq!(json_pretty_1, json_pretty_2);
    let m_from_json_pretty =
        NarrativeMediaBundleManifest::from_json_str(&json_pretty_1).expect("parse pretty json");
    assert_eq!(m_from_json_pretty, m1);

    let json_compact_1 = m1.to_deterministic_json(false);
    let mut json_compact_2 = String::new();
    m2.to_deterministic_json_into(&mut json_compact_2, false);
    assert_eq!(json_compact_1, json_compact_2);
    let m_from_json_compact =
        NarrativeMediaBundleManifest::from_json_str(&json_compact_1).expect("parse compact json");
    assert_eq!(m_from_json_compact, m1);

    // Audit report determinism & RON/JSON round-trip.
    let r1 = NarrativeMediaResolver::new(&m1)
        .audit(&NarrativeAuditOptions::default())
        .expect("audit 1");
    let r2 = NarrativeMediaResolver::new(&m2)
        .audit(&NarrativeAuditOptions::default())
        .expect("audit 2");
    assert_eq!(r1, r2);
    assert_eq!(r1.report_digest_blake3, r2.report_digest_blake3);

    let r_ron = r1.to_canonical_ron().expect("report ron");
    let mut r_ron_into = String::from("dirty");
    r2.to_canonical_ron_into(&mut r_ron_into)
        .expect("report ron into");
    assert_eq!(r_ron, r_ron_into);
    assert_eq!(
        NarrativeMediaAuditReport::from_ron_str(&r_ron).expect("parse report ron"),
        r1
    );

    let r_json = r1.to_deterministic_json(true);
    let mut r_json_into = String::from("dirty");
    r2.to_deterministic_json_into(&mut r_json_into, true);
    assert_eq!(r_json, r_json_into);
    assert_eq!(
        NarrativeMediaAuditReport::from_json_str(&r_json).expect("parse report json"),
        r1
    );

    // Tampering with serialized digest is rejected.
    let tampered = r_json.replace(&r1.report_digest_hex(), &"0".repeat(64));
    assert!(matches!(
        NarrativeMediaAuditReport::from_json_str(&tampered),
        Err(NarrativeMediaError::SelfDigestMismatch { .. })
    ));
}
