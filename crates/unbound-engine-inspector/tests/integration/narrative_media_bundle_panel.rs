use unbound_engine_assets::{
    LipSyncCue, LipSyncViseme, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH,
    MountLayerOrigin, MountLayerTier, NarrativeAuditFindingKind, NarrativeAuditOptions,
    NarrativeFallbackPolicy, NarrativeLineSpec, NarrativeMediaBindingEntry,
    NarrativeMediaBundleManifest, NarrativeMediaResolver, SubtitleCue,
};
use unbound_engine_inspector::{
    NARRATIVE_MEDIA_BUNDLE_PANEL_DIGEST_DOMAIN, NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION,
    NarrativeMediaAlertKind, NarrativeMediaBundleFilter, NarrativeMediaBundlePanel,
    NarrativeMediaBundlePanelInput, NarrativeMediaBundlePanelSnapshot, NarrativeMediaHealthStatus,
    NarrativeMediaPanelSeverity, NarrativeMediaSortOrder, NarrativeMediaTrackResolutionStatus,
    classify_narrative_alert_severity, classify_narrative_audit_finding_severity,
};

fn digest_hex(seed: &str) -> String {
    blake3::hash(seed.as_bytes()).to_hex().to_string()
}

fn origin_base(id: &str) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: id.to_owned(),
        tier: MountLayerTier::Base,
        priority: MOUNT_PRIORITY_BASE,
    }
}

fn origin_mod(id: &str, mod_order: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: id.to_owned(),
        tier: MountLayerTier::Mod(mod_order),
        priority: MOUNT_PRIORITY_MOD,
    }
}

fn origin_patch(id: &str, patch_order: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: id.to_owned(),
        tier: MountLayerTier::Patch(patch_order),
        priority: MOUNT_PRIORITY_PATCH,
    }
}

fn line_spec(
    line_key: &str,
    scene_id: &str,
    speaker: &str,
    sub_key: &str,
    req_vo: bool,
    req_sub: bool,
) -> NarrativeLineSpec {
    NarrativeLineSpec::new(line_key, scene_id, sub_key)
        .expect("valid line spec")
        .with_speaker_id(speaker)
        .with_requirements(req_vo, req_sub)
}

#[allow(clippy::too_many_arguments)]
fn binding_entry(
    line_key: &str,
    locale: &str,
    origin: MountLayerOrigin,
    audio_path: Option<&str>,
    byte_size: u64,
    duration_ms: u32,
    subtitle_key: Option<&str>,
    subtitle_cues: Vec<SubtitleCue>,
    lip_sync_cues: Vec<LipSyncCue>,
) -> NarrativeMediaBindingEntry {
    let audio = audio_path.map(ToOwned::to_owned);
    let digest = audio_path.map(digest_hex);
    NarrativeMediaBindingEntry::new(
        line_key,
        locale,
        origin,
        audio,
        digest,
        byte_size,
        duration_ms,
        subtitle_key.map(ToOwned::to_owned),
        subtitle_cues,
        lip_sync_cues,
    )
    .expect("valid binding entry")
}

#[test]
fn healthy_exact_hit_manifest_projects_full_locale_and_scene_coverage() {
    let manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets([
            "audio/vo/en-US/intro_01.ogg",
            "audio/vo/zh-CN/intro_01.ogg",
            "audio/vo/en-US/camp_01.ogg",
            "audio/vo/zh-CN/camp_01.ogg",
        ])
        .register_line(line_spec(
            "dlg.intro.01",
            "scene.intro",
            "narrator",
            "sub.intro.01",
            true,
            true,
        ))
        .register_line(line_spec(
            "dlg.camp.01",
            "scene.camp",
            "aria",
            "sub.camp.01",
            true,
            true,
        ))
        .add_binding(binding_entry(
            "dlg.intro.01",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/intro_01.ogg"),
            40_960,
            2_500,
            Some("sub.intro.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2_400,
                subtitle_key: String::from("sub.intro.01.c0"),
            }],
            vec![LipSyncCue {
                at_ms: 100,
                duration_ms: 300,
                viseme: LipSyncViseme::AA,
                weight_permille: 850,
            }],
        ))
        .add_binding(binding_entry(
            "dlg.intro.01",
            "zh-CN",
            origin_base("base"),
            Some("audio/vo/zh-CN/intro_01.ogg"),
            42_000,
            2_600,
            Some("sub.intro.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2_500,
                subtitle_key: String::from("sub.intro.01.c0"),
            }],
            vec![LipSyncCue {
                at_ms: 120,
                duration_ms: 350,
                viseme: LipSyncViseme::OH,
                weight_permille: 900,
            }],
        ))
        .add_binding(binding_entry(
            "dlg.camp.01",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/camp_01.ogg"),
            32_768,
            1_800,
            Some("sub.camp.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_700,
                subtitle_key: String::from("sub.camp.01.c0"),
            }],
            Vec::new(),
        ))
        .add_binding(binding_entry(
            "dlg.camp.01",
            "zh-CN",
            origin_base("base"),
            Some("audio/vo/zh-CN/camp_01.ogg"),
            33_000,
            1_900,
            Some("sub.camp.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_800,
                subtitle_key: String::from("sub.camp.01.c0"),
            }],
            Vec::new(),
        ))
        .build()
        .expect("build healthy manifest");

    let input = NarrativeMediaBundlePanelInput::new(&manifest)
        .with_bundle_label("chapter1-vo")
        .with_target_locales(["en-US", "zh-CN"]);
    let panel = NarrativeMediaBundlePanel::from_input(&input).expect("project healthy panel");
    let snap = panel.snapshot();

    assert_eq!(
        snap.schema_version,
        NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        NARRATIVE_MEDIA_BUNDLE_PANEL_DIGEST_DOMAIN,
        b"unbound-engine-inspector:narrative-media-bundle-panel:v1\0"
    );
    assert_eq!(snap.bundle_label.as_deref(), Some("chapter1-vo"));
    assert_eq!(snap.manifest_digest_blake3, manifest.manifest_digest_hex());
    assert!(snap.manifest_self_digest_valid);
    assert_eq!(snap.audit_report_self_digest_valid, Some(true));
    assert_eq!(snap.audited_locales, vec!["en-US", "zh-CN"]);
    assert_eq!(snap.rows.len(), 4);
    assert_eq!(snap.locale_summaries.len(), 2);
    assert_eq!(snap.scene_summaries.len(), 2);
    assert!(snap.alerts.is_empty());
    assert_eq!(panel.health_status(), NarrativeMediaHealthStatus::Healthy);
    assert!(snap.summary.health_status.is_healthy());
    assert_eq!(snap.summary.voiceover_exact_coverage_permille, 1000);
    assert_eq!(snap.summary.voiceover_resolved_coverage_permille, 1000);
    assert_eq!(snap.summary.subtitle_exact_coverage_permille, 1000);
    assert_eq!(snap.summary.subtitle_resolved_coverage_permille, 1000);
    assert_eq!(snap.summary.health_score_permille, 1000);
    assert_eq!(snap.summary.total_subtitle_cues, 4);
    assert_eq!(snap.summary.total_lip_sync_cues, 2);
    assert_eq!(snap.summary.blocking_alert_count, 0);
    assert!(snap.verify_self_digest());

    let summary_text = snap.one_click_diagnostic_summary();
    assert!(summary_text.contains("healthy"));
    assert!(summary_text.contains(&snap.state_hash_blake3));
    assert!(!summary_text.contains('\r'));
}

#[test]
fn projects_missing_timecode_fallback_conflict_orphan_unregistered_and_tamper_alerts() {
    let mut manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets([
            "audio/vo/en-US/scene1_01.ogg",
            "audio/vo/fr/scene1_01.ogg",
            "audio/vo/en-US/scene2_01.ogg",
            "audio/vo/orphan_unused.ogg",
        ])
        .register_line(line_spec(
            "dlg.s1.01",
            "scene.one",
            "hero",
            "sub.s1.01",
            true,
            true,
        ))
        .register_line(line_spec(
            "dlg.s2.01",
            "scene.two",
            "mentor",
            "sub.s2.01",
            true,
            true,
        ))
        .register_line(line_spec(
            "dlg.s2.missing",
            "scene.two",
            "boss",
            "sub.s2.missing",
            true,
            true,
        ))
        // dlg.s1.01: en-US has Patch overriding Base + clean cues; fr has exact hit for fr-CA fallback
        .add_binding(binding_entry(
            "dlg.s1.01",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/scene1_01.ogg"),
            10_000,
            2_000,
            Some("sub.s1.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_900,
                subtitle_key: String::from("sub.s1.01.c0"),
            }],
            Vec::new(),
        ))
        .add_binding(binding_entry(
            "dlg.s1.01",
            "en-US",
            origin_patch("patch.vo_fix", 1),
            Some("audio/vo/en-US/scene1_01.ogg"),
            11_000,
            2_000,
            Some("sub.s1.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_900,
                subtitle_key: String::from("sub.s1.01.c0"),
            }],
            Vec::new(),
        ))
        .add_binding(binding_entry(
            "dlg.s1.01",
            "fr",
            origin_base("base"),
            Some("audio/vo/fr/scene1_01.ogg"),
            10_500,
            2_100,
            Some("sub.s1.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 2_000,
                subtitle_key: String::from("sub.s1.01.c0"),
            }],
            Vec::new(),
        ))
        // dlg.s2.01: en-US has timecode overlap + out-of-bounds + invalid lip-sync range + same-priority Mod conflict
        .add_binding(binding_entry(
            "dlg.s2.01",
            "en-US",
            origin_mod("mod.voice_alpha", 10),
            Some("audio/vo/en-US/scene2_01.ogg"),
            12_000,
            1_000,
            Some("sub.s2.01"),
            vec![
                SubtitleCue {
                    start_ms: 0,
                    end_ms: 600,
                    subtitle_key: String::from("sub.s2.01.c0"),
                },
                SubtitleCue {
                    start_ms: 500,
                    end_ms: 1_200,
                    subtitle_key: String::from("sub.s2.01.c1"),
                },
            ],
            vec![LipSyncCue {
                at_ms: 200,
                duration_ms: 0,
                viseme: LipSyncViseme::EE,
                weight_permille: 1_200,
            }],
        ))
        .add_binding(binding_entry(
            "dlg.s2.01",
            "en-US",
            origin_mod("mod.voice_beta", 10),
            Some("audio/vo/en-US/missing_on_disk.ogg"),
            12_100,
            1_000,
            Some("sub.s2.01"),
            Vec::new(),
            Vec::new(),
        ))
        // Unregistered line binding
        .add_binding(binding_entry(
            "dlg.orphan.line",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/scene1_01.ogg"),
            10_000,
            2_000,
            Some("sub.orphan.line"),
            Vec::new(),
            Vec::new(),
        ))
        .build()
        .expect("build mixed manifest");

    let input = NarrativeMediaBundlePanelInput::new(&manifest)
        .with_target_locales(["en-US", "fr-CA", "ja-JP"])
        .with_policy(NarrativeFallbackPolicy::AllowFallback);
    let snap = NarrativeMediaBundlePanel::project(&input).expect("project mixed snapshot");

    assert_eq!(
        snap.summary.health_status,
        NarrativeMediaHealthStatus::Unhealthy
    );
    assert!(snap.summary.blocking_alert_count > 0);
    assert!(snap.summary.timecode_error_count >= 3);
    assert_eq!(snap.summary.manifest_orphan_audio_asset_count, 1);
    assert_eq!(snap.summary.manifest_unregistered_line_count, 1);
    assert_eq!(snap.summary.manifest_same_priority_conflict_count, 1);

    let find_row = |line: &str, locale: &str| {
        snap.rows
            .iter()
            .find(|r| r.line_key == line && r.requested_locale == locale)
            .expect("expected row")
    };

    // fr-CA degrades to fr (FallbackChainDegraded)
    let s1_fr_ca = find_row("dlg.s1.01", "fr-CA");
    assert_eq!(
        s1_fr_ca.voiceover_status,
        NarrativeMediaTrackResolutionStatus::FallbackChainDegraded
    );
    assert_eq!(s1_fr_ca.voiceover_matched_locale.as_deref(), Some("fr"));
    assert!(s1_fr_ca.used_any_fallback);

    // ja-JP falls back to en-US (DefaultBaselineFallback)
    let s1_ja = find_row("dlg.s1.01", "ja-JP");
    assert_eq!(
        s1_ja.voiceover_status,
        NarrativeMediaTrackResolutionStatus::DefaultBaselineFallback
    );
    assert!(s1_ja.voiceover_hit_default_locale);

    // Missing line
    let missing_en = find_row("dlg.s2.missing", "en-US");
    assert_eq!(
        missing_en.voiceover_status,
        NarrativeMediaTrackResolutionStatus::Missing
    );
    assert_eq!(
        missing_en.subtitle_status,
        NarrativeMediaTrackResolutionStatus::Missing
    );
    assert!(missing_en.is_blocking);

    // Check alert classifications
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::MissingVoiceoverBinding && a.is_blocking)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::MissingSubtitleBinding && a.is_blocking)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::MissingAudioAsset && a.is_blocking)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::TimecodeOutOfBounds && a.is_blocking)
    );
    assert!(snap.alerts.iter().any(|a| a.kind
        == NarrativeMediaAlertKind::TimecodeOverlapOrNonMonotonic
        && a.is_blocking));
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::InvalidCueRange && a.is_blocking)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::DefaultLocaleFallback
                && a.severity == NarrativeMediaPanelSeverity::Warning)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::SamePriorityLayerConflict)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::UnregisteredLineTrack)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::OrphanAudioAsset)
    );
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::ModLayerOverride
                && a.severity == NarrativeMediaPanelSeverity::Info)
    );

    assert_eq!(
        classify_narrative_alert_severity(NarrativeMediaAlertKind::ManifestDigestTampered),
        NarrativeMediaPanelSeverity::Critical
    );
    assert_eq!(
        classify_narrative_audit_finding_severity(NarrativeAuditFindingKind::TimecodeOutOfBounds),
        NarrativeMediaPanelSeverity::Error
    );

    // Tamper manifest digest + inject escaping path -> Critical alerts
    manifest.manifest_digest_blake3[0] ^= 0xff;
    manifest
        .known_audio_assets
        .insert(String::from("../escape/secret.ogg"));
    let tampered_snap = NarrativeMediaBundlePanel::project(
        &NarrativeMediaBundlePanelInput::new(&manifest).with_target_locales(["en-US"]),
    )
    .expect("project tampered snapshot");
    assert!(!tampered_snap.manifest_self_digest_valid);
    assert!(tampered_snap.alerts.iter().any(|a| a.kind
        == NarrativeMediaAlertKind::ManifestDigestTampered
        && a.severity == NarrativeMediaPanelSeverity::Critical));
    assert!(
        tampered_snap
            .alerts
            .iter()
            .any(|a| a.kind == NarrativeMediaAlertKind::InvalidPathOrDigest
                && a.severity == NarrativeMediaPanelSeverity::Critical)
    );
}

#[test]
fn deterministic_filtering_and_sorting_across_dimensions() {
    let manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets([
            "audio/vo/en-US/a.ogg",
            "audio/vo/en-US/b.ogg",
            "audio/vo/zh/a.ogg",
        ])
        .register_line(line_spec(
            "dlg.alpha.01",
            "scene.alpha",
            "captain",
            "sub.alpha.01",
            true,
            true,
        ))
        .register_line(line_spec(
            "dlg.beta.01",
            "scene.beta",
            "scout",
            "sub.beta.01",
            true,
            true,
        ))
        .register_line(line_spec(
            "dlg.gamma.missing",
            "scene.gamma",
            "guard",
            "sub.gamma.missing",
            true,
            true,
        ))
        .add_binding(binding_entry(
            "dlg.alpha.01",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/a.ogg"),
            8_000,
            1_200,
            Some("sub.alpha.01"),
            Vec::new(),
            Vec::new(),
        ))
        .add_binding(binding_entry(
            "dlg.alpha.01",
            "zh",
            origin_base("base"),
            Some("audio/vo/zh/a.ogg"),
            8_200,
            1_400,
            Some("sub.alpha.01"),
            Vec::new(),
            Vec::new(),
        ))
        .add_binding(binding_entry(
            "dlg.beta.01",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/b.ogg"),
            20_000,
            4_500,
            Some("sub.beta.01"),
            Vec::new(),
            Vec::new(),
        ))
        .build()
        .expect("build manifest");

    let input = NarrativeMediaBundlePanelInput::new(&manifest)
        .with_target_locales(["en-US", "zh-CN", "ja-JP"]);
    let mut panel = NarrativeMediaBundlePanel::from_input(&input).expect("panel");

    // 1. Filter by locale (non-canonical zh_cn) + scene keyword
    let zh_alpha = panel.filtered_snapshot(
        &NarrativeMediaBundleFilter::new()
            .with_locale("zh_cn")
            .with_scene_keyword("ALPHA"),
    );
    assert_eq!(zh_alpha.rows.len(), 1);
    assert_eq!(zh_alpha.rows[0].requested_locale, "zh-CN");
    assert_eq!(zh_alpha.rows[0].scene_id, "scene.alpha");

    // 2. Filter only_blocking
    let blocking_only =
        panel.filtered_snapshot(&NarrativeMediaBundleFilter::new().with_only_blocking(true));
    assert_eq!(blocking_only.rows.len(), 3);
    assert!(blocking_only.rows.iter().all(|r| r.is_blocking));
    assert!(blocking_only.alerts.iter().all(|a| a.is_blocking));

    // 3. Filter only_fallback
    let fallback_only =
        panel.filtered_snapshot(&NarrativeMediaBundleFilter::new().with_only_fallback(true));
    assert!(!fallback_only.rows.is_empty());
    assert!(fallback_only.rows.iter().all(|r| r.used_any_fallback));

    // 4. Filter by track keyword matching speaker_id
    let scout_rows =
        panel.filtered_snapshot(&NarrativeMediaBundleFilter::new().with_track_keyword("SCOUT"));
    assert_eq!(scout_rows.rows.len(), 3);
    assert!(scout_rows.rows.iter().all(|r| r.line_key == "dlg.beta.01"));

    // 5. Sort by DurationDescending
    let by_duration = panel.set_filter(
        NarrativeMediaBundleFilter::new()
            .with_sort_order(NarrativeMediaSortOrder::DurationDescending),
    );
    assert_eq!(by_duration.rows[0].voiceover_duration_ms, 4_500);

    // 6. Sort by SeverityDescending puts blocking rows first
    let by_severity = panel.set_filter(
        NarrativeMediaBundleFilter::new()
            .with_sort_order(NarrativeMediaSortOrder::SeverityDescending),
    );
    assert!(by_severity.rows[0].is_blocking);

    // 7. Sort by LocaleAscending
    let by_locale = panel.set_filter(
        NarrativeMediaBundleFilter::new().with_sort_order(NarrativeMediaSortOrder::LocaleAscending),
    );
    assert_eq!(by_locale.rows[0].requested_locale, "en-US");
    assert_eq!(
        by_locale.rows.last().expect("last").requested_locale,
        "zh-CN"
    );

    // 8. Clear filter + switch policy to RequireExactLocale
    let cleared = panel.clear_filter();
    assert_eq!(cleared.rows.len(), 9);
    let exact_snap = panel
        .set_policy(NarrativeFallbackPolicy::RequireExactLocale)
        .expect("set policy");
    assert!(exact_snap.summary.voiceover_missing_count > 3);
}

#[test]
fn cross_input_order_produces_byte_identical_snapshots_and_exports() {
    let specs = vec![
        line_spec("dlg.a.01", "scene.a", "hero", "sub.a.01", true, true),
        line_spec("dlg.b.01", "scene.b", "npc", "sub.b.01", true, true),
    ];
    let entries = vec![
        binding_entry(
            "dlg.a.01",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/a.ogg"),
            4_096,
            1_000,
            Some("sub.a.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 900,
                subtitle_key: String::from("sub.a.01.c0"),
            }],
            Vec::new(),
        ),
        binding_entry(
            "dlg.a.01",
            "en-US",
            origin_mod("mod.hd_vo", 5),
            Some("audio/vo/en-US/a_hd.ogg"),
            8_192,
            1_000,
            Some("sub.a.01"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 900,
                subtitle_key: String::from("sub.a.01.c0"),
            }],
            Vec::new(),
        ),
        binding_entry(
            "dlg.b.01",
            "zh-CN",
            origin_mod("mod.zh_a", 3),
            Some("audio/vo/zh-CN/b.ogg"),
            5_000,
            1_500,
            Some("sub.b.01"),
            Vec::new(),
            Vec::new(),
        ),
        binding_entry(
            "dlg.b.01",
            "zh-CN",
            origin_mod("mod.zh_b", 3),
            Some("audio/vo/zh-CN/b.ogg"),
            5_100,
            1_500,
            Some("sub.b.01"),
            Vec::new(),
            Vec::new(),
        ),
    ];

    let manifest_a = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_assets([
            "audio/vo/en-US/a.ogg",
            "audio/vo/en-US/a_hd.ogg",
            "audio/vo/zh-CN/b.ogg",
        ])
        .register_lines(specs.clone())
        .add_bindings(entries.clone())
        .build()
        .expect("manifest a");

    let mut rev_specs = specs;
    rev_specs.reverse();
    let mut rev_entries = entries;
    rev_entries.reverse();
    let manifest_b = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en_us")
        .register_known_audio_assets([
            "audio/vo/zh-CN/b.ogg",
            "audio/vo/en-US/a_hd.ogg",
            "audio/vo/en-US/a.ogg",
        ])
        .register_lines(rev_specs)
        .add_bindings(rev_entries)
        .build()
        .expect("manifest b");

    let snap_a = NarrativeMediaBundlePanel::project(
        &NarrativeMediaBundlePanelInput::new(&manifest_a)
            .with_target_locales(["en-US", "zh-CN", "ja-JP"]),
    )
    .expect("snap a");
    let snap_b = NarrativeMediaBundlePanel::project(
        &NarrativeMediaBundlePanelInput::new(&manifest_b)
            .with_target_locales(["ja_jp", "zh_CN", "en_us", "zh-CN"]),
    )
    .expect("snap b");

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
fn ron_and_json_roundtrip_into_buffer_reuse_and_tamper_rejection() {
    let manifest = NarrativeMediaBundleManifest::builder()
        .with_default_locale("en-US")
        .register_known_audio_asset("audio/vo/en-US/line1.ogg")
        .register_line(line_spec(
            "dlg.intro.line1",
            "scene.intro",
            "narrator",
            "sub.intro.line1",
            true,
            true,
        ))
        .add_binding(binding_entry(
            "dlg.intro.line1",
            "en-US",
            origin_base("base"),
            Some("audio/vo/en-US/line1.ogg"),
            4_096,
            1_200,
            Some("sub.intro.line1"),
            vec![SubtitleCue {
                start_ms: 0,
                end_ms: 1_100,
                subtitle_key: String::from("sub.intro.line1.c0"),
            }],
            Vec::new(),
        ))
        .build()
        .expect("manifest");

    let resolver = NarrativeMediaResolver::new(&manifest);
    let audit_opts = NarrativeAuditOptions {
        target_locales: vec![String::from("zh-CN"), String::from("en-US")],
        policy: NarrativeFallbackPolicy::AllowFallback,
        ..NarrativeAuditOptions::default()
    };
    let precomputed = resolver.audit(&audit_opts).expect("audit");

    let input = NarrativeMediaBundlePanelInput::new(&manifest)
        .with_audit_options(audit_opts)
        .with_precomputed_audit(&precomputed);
    let panel = NarrativeMediaBundlePanel::from_input(&input).expect("panel");
    let snap = panel.snapshot();

    assert_eq!(
        snap.audit_report_digest_blake3.as_deref(),
        Some(precomputed.report_digest_hex().as_str())
    );

    // RON round-trip and *_into reuse
    let ron_fresh = panel.to_canonical_ron().expect("ron");
    let mut ron_buf = String::from("dirty-ron-prefix-must-be-cleared");
    panel.to_canonical_ron_into(&mut ron_buf).expect("ron_into");
    assert_eq!(ron_fresh, ron_buf);
    assert!(ron_fresh.ends_with('\n'));
    assert!(!ron_fresh.contains('\r'));
    assert_eq!(
        NarrativeMediaBundlePanelSnapshot::from_ron_str(&ron_fresh).expect("from_ron"),
        *snap
    );

    // JSON pretty + compact round-trip and *_into reuse
    let json_pretty = panel.to_canonical_json().expect("json");
    let mut json_buf = String::from("dirty-json-prefix");
    panel
        .to_canonical_json_into(&mut json_buf)
        .expect("json_into");
    assert_eq!(json_pretty, json_buf);
    assert!(json_pretty.ends_with('\n'));
    assert!(!json_pretty.contains('\r'));
    assert_eq!(
        NarrativeMediaBundlePanelSnapshot::from_json_str(&json_pretty).expect("from_json"),
        *snap
    );

    let json_compact = panel.to_deterministic_json(false).expect("compact json");
    let mut compact_buf = String::from("dirty-compact");
    panel
        .to_deterministic_json_into(&mut compact_buf, false)
        .expect("compact_into");
    assert_eq!(json_compact, compact_buf);

    // Tampered state_hash_blake3 must be rejected on both RON and JSON
    let tampered_json = json_pretty.replace(&snap.state_hash_blake3, &"0".repeat(64));
    assert!(NarrativeMediaBundlePanelSnapshot::from_json_str(&tampered_json).is_err());

    let tampered_ron = ron_fresh.replace(&snap.state_hash_blake3, &"f".repeat(64));
    assert!(NarrativeMediaBundlePanelSnapshot::from_ron_str(&tampered_ron).is_err());

    // Unsupported schema_version must be rejected
    let bad_schema = json_pretty.replace("\"schema_version\": 1", "\"schema_version\": 99");
    assert!(NarrativeMediaBundlePanelSnapshot::from_json_str(&bad_schema).is_err());
}
