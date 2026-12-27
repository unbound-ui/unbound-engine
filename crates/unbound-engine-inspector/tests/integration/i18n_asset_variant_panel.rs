use unbound_engine_assets::{
    AssetVariantAuditFindingKind, AssetVariantAuditOptions, AssetVariantEntry, AssetVariantKind,
    AssetVariantPolicy, I18nAssetVariantCatalog, I18nAssetVariantResolver, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MountLayerOrigin, MountLayerTier,
};
use unbound_engine_inspector::{
    I18N_ASSET_VARIANT_PANEL_DIGEST_DOMAIN, I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION,
    I18nAssetVariantAlertKind, I18nAssetVariantFilter, I18nAssetVariantHealthStatus,
    I18nAssetVariantPanel, I18nAssetVariantPanelInput, I18nAssetVariantPanelSnapshot,
    I18nAssetVariantResolutionStatus, I18nAssetVariantSeverity, I18nAssetVariantSortOrder,
    classify_audit_finding_severity, classify_variant_alert_severity,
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

fn variant_entry(
    logical_path: &str,
    kind: AssetVariantKind,
    locale: &str,
    variant_path: &str,
    origin: MountLayerOrigin,
    byte_size: u64,
) -> AssetVariantEntry {
    AssetVariantEntry::new(
        logical_path,
        kind,
        locale,
        variant_path,
        origin,
        digest_hex(variant_path),
        byte_size,
    )
    .expect("valid variant entry")
}

#[test]
fn healthy_exact_hit_catalog_projects_full_coverage_and_valid_digest() {
    let catalog = I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .register_logical_asset("ui/title_logo.png", AssetVariantKind::Texture)
        .register_logical_asset("audio/intro.ogg", AssetVariantKind::Audio)
        .add_variant(variant_entry(
            "ui/title_logo.png",
            AssetVariantKind::Texture,
            "en-US",
            "l10n/en-US/ui/title_logo.png",
            origin_base("base_pack"),
            4096,
        ))
        .add_variant(variant_entry(
            "ui/title_logo.png",
            AssetVariantKind::Texture,
            "zh-CN",
            "l10n/zh-CN/ui/title_logo.png",
            origin_base("base_pack"),
            4200,
        ))
        .add_variant(variant_entry(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "l10n/en-US/audio/intro.ogg",
            origin_base("base_pack"),
            65536,
        ))
        .add_variant(variant_entry(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "zh-CN",
            "l10n/zh-CN/audio/intro.ogg",
            origin_base("base_pack"),
            66000,
        ))
        .build()
        .expect("build healthy catalog");

    let input = I18nAssetVariantPanelInput::new(&catalog).with_target_locales(["en-US", "zh-CN"]);
    let panel = I18nAssetVariantPanel::from_input(&input).expect("project healthy panel");
    let snap = panel.snapshot();

    assert_eq!(snap.schema_version, I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION);
    assert_eq!(
        I18N_ASSET_VARIANT_PANEL_DIGEST_DOMAIN,
        b"unbound-engine-inspector:i18n-asset-variant-panel:v1\0"
    );
    assert_eq!(snap.catalog_digest_blake3, catalog.catalog_digest_hex());
    assert!(snap.catalog_self_digest_valid);
    assert_eq!(snap.default_locale, "en-US");
    assert_eq!(snap.audited_locales, vec!["en-US", "zh-CN"]);
    assert_eq!(snap.rows.len(), 4);
    assert!(snap.alerts.is_empty());
    assert_eq!(panel.health_status(), I18nAssetVariantHealthStatus::Healthy);
    assert!(snap.summary.health_status.is_healthy());
    assert_eq!(snap.summary.exact_hit_count, 4);
    assert_eq!(snap.summary.fallback_degraded_count, 0);
    assert_eq!(snap.summary.default_baseline_fallback_count, 0);
    assert_eq!(snap.summary.missing_variant_count, 0);
    assert_eq!(snap.summary.exact_coverage_permille, 1000);
    assert_eq!(snap.summary.resolved_coverage_permille, 1000);
    assert_eq!(snap.summary.health_score_permille, 1000);
    assert!(snap.verify_self_digest());

    let summary_text = snap.one_click_diagnostic_summary();
    assert!(summary_text.contains("healthy"));
    assert!(summary_text.contains(&snap.state_hash_blake3));
    assert!(!summary_text.contains('\r'));
}

#[test]
fn projects_exact_fallback_default_mod_override_conflict_orphan_and_missing() {
    let catalog = I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .register_logical_asset("ui/banner.png", AssetVariantKind::Texture)
        .register_logical_asset("audio/voice_hero.ogg", AssetVariantKind::Audio)
        .register_logical_asset("narrative/chapter1.ron", AssetVariantKind::Narrative)
        .register_logical_asset("subtitles/epilogue.srt", AssetVariantKind::Subtitle)
        // ui/banner.png: exact hit on en-US & fr; fr-CA degrades to fr; ja-JP falls back to en-US
        // Also Mod overrides Base on en-US, and Patch overrides Mod on en-US
        .add_variant(variant_entry(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "en-US",
            "base/en-US/ui/banner.png",
            origin_base("base"),
            1000,
        ))
        .add_variant(variant_entry(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "en-US",
            "mods/hd_ui/en-US/ui/banner.png",
            origin_mod("mod.hd_ui", 10),
            2000,
        ))
        .add_variant(variant_entry(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "en-US",
            "patch/hotfix/en-US/ui/banner.png",
            origin_patch("patch.hotfix", 1),
            2048,
        ))
        .add_variant(variant_entry(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "fr",
            "base/fr/ui/banner.png",
            origin_base("base"),
            1024,
        ))
        // audio/voice_hero.ogg: same-priority Mod conflict on fr-CA!
        .add_variant(variant_entry(
            "audio/voice_hero.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "base/en-US/audio/voice_hero.ogg",
            origin_base("base"),
            8000,
        ))
        .add_variant(variant_entry(
            "audio/voice_hero.ogg",
            AssetVariantKind::Audio,
            "fr-CA",
            "mods/voice_a/fr-CA/audio/voice_hero.ogg",
            origin_mod("mod.voice_alpha", 20),
            8100,
        ))
        .add_variant(variant_entry(
            "audio/voice_hero.ogg",
            AssetVariantKind::Audio,
            "fr-CA",
            "mods/voice_b/fr-CA/audio/voice_hero.ogg",
            origin_mod("mod.voice_beta", 20),
            8200,
        ))
        // narrative/chapter1.ron: only en-US exists -> ja-JP & fr-CA fall back to en-US
        .add_variant(variant_entry(
            "narrative/chapter1.ron",
            AssetVariantKind::Narrative,
            "en-US",
            "base/en-US/narrative/chapter1.ron",
            origin_base("base"),
            512,
        ))
        // subtitles/epilogue.srt: registered but has ZERO variants -> missing everywhere
        // Orphan unregistered asset
        .add_variant(variant_entry(
            "layout/debug_panel.ron",
            AssetVariantKind::Layout,
            "en-US",
            "mods/dev/en-US/layout/debug_panel.ron",
            origin_mod("mod.dev_tools", 5),
            256,
        ))
        .build()
        .expect("build mixed catalog");

    let input = I18nAssetVariantPanelInput::new(&catalog)
        .with_target_locales(["en-US", "fr-CA", "ja-JP"])
        .with_policy(AssetVariantPolicy::AllowFallback);
    let snap = I18nAssetVariantPanel::project(&input).expect("project mixed snapshot");

    assert_eq!(
        snap.summary.health_status,
        I18nAssetVariantHealthStatus::Unhealthy
    );
    assert_eq!(snap.summary.catalog_registered_asset_count, 4);
    assert_eq!(snap.summary.catalog_orphan_asset_count, 1);
    assert_eq!(snap.summary.catalog_conflict_count, 1);
    // 5 assets (4 registered + 1 orphan) * 3 locales = 15 rows
    assert_eq!(snap.rows.len(), 15);

    let find_row = |path: &str, locale: &str| {
        snap.rows
            .iter()
            .find(|r| r.logical_path == path && r.requested_locale == locale)
            .expect("expected row")
    };

    // 1. Exact hit + Patch/Mod override chain
    let banner_en = find_row("ui/banner.png", "en-US");
    assert_eq!(banner_en.status, I18nAssetVariantResolutionStatus::ExactHit);
    assert_eq!(banner_en.domain, "ui");
    assert!(banner_en.is_mod_overridden);
    assert_eq!(banner_en.override_count, 2);
    assert_eq!(banner_en.override_chain.len(), 2);
    assert_eq!(banner_en.override_chain[0].mount_id, "mod.hd_ui");
    assert_eq!(banner_en.override_chain[1].mount_id, "base");
    assert_eq!(
        banner_en
            .active_origin
            .as_ref()
            .map(|o| o.mount_id.as_str()),
        Some("patch.hotfix")
    );

    // 2. Fallback chain degraded (fr-CA -> fr)
    let banner_fr_ca = find_row("ui/banner.png", "fr-CA");
    assert_eq!(
        banner_fr_ca.status,
        I18nAssetVariantResolutionStatus::FallbackChainDegraded
    );
    assert_eq!(banner_fr_ca.matched_locale.as_deref(), Some("fr"));
    assert_eq!(banner_fr_ca.fallback_depth, Some(1));
    assert!(banner_fr_ca.used_fallback);
    assert!(!banner_fr_ca.hit_default_locale);

    // 3. Default baseline fallback (ja-JP -> en-US)
    let banner_ja = find_row("ui/banner.png", "ja-JP");
    assert_eq!(
        banner_ja.status,
        I18nAssetVariantResolutionStatus::DefaultBaselineFallback
    );
    assert_eq!(banner_ja.matched_locale.as_deref(), Some("en-US"));
    assert!(banner_ja.hit_default_locale);

    // 4. Same-priority Mod conflict on audio/voice_hero.ogg [fr-CA]
    let voice_fr_ca = find_row("audio/voice_hero.ogg", "fr-CA");
    assert_eq!(
        voice_fr_ca.status,
        I18nAssetVariantResolutionStatus::ExactHit
    );
    assert!(voice_fr_ca.has_same_priority_conflict);
    assert_eq!(
        voice_fr_ca.conflict_contenders,
        vec!["mod.voice_alpha", "mod.voice_beta"]
    );

    // 5. Missing variant across all locales
    let epilogue_en = find_row("subtitles/epilogue.srt", "en-US");
    assert_eq!(
        epilogue_en.status,
        I18nAssetVariantResolutionStatus::MissingVariant
    );
    assert!(epilogue_en.matched_locale.is_none());
    assert!(epilogue_en.fallback_depth.is_none());
    assert!(!epilogue_en.requested_chain.is_empty());

    // 6. Orphan asset flagged
    let orphan_en = find_row("layout/debug_panel.ron", "en-US");
    assert!(orphan_en.is_orphan_asset);

    // Verify alerts cover all 5 alert kinds
    assert!(snap.alerts.iter().any(|a| a.kind
        == I18nAssetVariantAlertKind::SamePriorityLayerConflict
        && a.severity == I18nAssetVariantSeverity::Critical));
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == I18nAssetVariantAlertKind::MissingVariant
                && a.severity == I18nAssetVariantSeverity::Error)
    );
    assert!(snap.alerts.iter().any(|a| a.kind
        == I18nAssetVariantAlertKind::DefaultBaselineFallback
        && a.severity == I18nAssetVariantSeverity::Warning));
    assert!(snap.alerts.iter().any(|a| a.kind
        == I18nAssetVariantAlertKind::UnregisteredOrphanVariant
        && a.severity == I18nAssetVariantSeverity::Warning));
    assert!(
        snap.alerts
            .iter()
            .any(|a| a.kind == I18nAssetVariantAlertKind::ModLayerOverride
                && a.severity == I18nAssetVariantSeverity::Info)
    );

    assert_eq!(
        classify_variant_alert_severity(I18nAssetVariantAlertKind::SamePriorityLayerConflict),
        I18nAssetVariantSeverity::Critical
    );
    assert_eq!(
        classify_audit_finding_severity(AssetVariantAuditFindingKind::MissingVariant),
        I18nAssetVariantSeverity::Error
    );

    // Verify treat_default_fallback_as_error escalates DefaultBaselineFallback to Error
    let strict_input = I18nAssetVariantPanelInput::new(&catalog)
        .with_target_locales(["en-US", "fr-CA", "ja-JP"])
        .with_treat_default_fallback_as_error(true)
        .with_include_orphan_assets(false);
    let strict_snap = I18nAssetVariantPanel::project(&strict_input).expect("strict projection");
    assert_eq!(strict_snap.rows.len(), 12);
    assert!(
        strict_snap
            .alerts
            .iter()
            .filter(|a| a.kind == I18nAssetVariantAlertKind::DefaultBaselineFallback)
            .all(|a| a.severity == I18nAssetVariantSeverity::Error)
    );
}

#[test]
fn deterministic_filtering_and_sorting_by_status_locale_keyword_and_overrides() {
    let catalog = I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .register_logical_asset("ui/hud.png", AssetVariantKind::Texture)
        .register_logical_asset("audio/bgm.ogg", AssetVariantKind::Audio)
        .register_logical_asset("ui/missing_icon.png", AssetVariantKind::Texture)
        .add_variant(variant_entry(
            "ui/hud.png",
            AssetVariantKind::Texture,
            "en-US",
            "base/en-US/ui/hud.png",
            origin_base("base"),
            500,
        ))
        .add_variant(variant_entry(
            "ui/hud.png",
            AssetVariantKind::Texture,
            "en-US",
            "mod/en-US/ui/hud.png",
            origin_mod("mod.ui_skin", 1),
            600,
        ))
        .add_variant(variant_entry(
            "ui/hud.png",
            AssetVariantKind::Texture,
            "zh",
            "base/zh/ui/hud.png",
            origin_base("base"),
            510,
        ))
        .add_variant(variant_entry(
            "audio/bgm.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "base/en-US/audio/bgm.ogg",
            origin_base("base"),
            9000,
        ))
        .build()
        .expect("build catalog");

    let input =
        I18nAssetVariantPanelInput::new(&catalog).with_target_locales(["en-US", "zh-CN", "ja-JP"]);
    let mut panel = I18nAssetVariantPanel::from_input(&input).expect("panel");

    // 1. Filter by status (MissingVariant)
    let missing_only = panel.filtered_snapshot(
        &I18nAssetVariantFilter::new()
            .with_status(I18nAssetVariantResolutionStatus::MissingVariant),
    );
    assert_eq!(missing_only.rows.len(), 3);
    assert!(
        missing_only
            .rows
            .iter()
            .all(|r| r.status == I18nAssetVariantResolutionStatus::MissingVariant)
    );
    assert_eq!(missing_only.summary.resolved_coverage_permille, 0);

    // 2. Filter by locale (non-canonical input "zh_cn") + domain keyword "ui"
    let zh_ui = panel.filtered_snapshot(
        &I18nAssetVariantFilter::new()
            .with_locale("zh_cn")
            .with_domain_keyword("UI"),
    );
    assert_eq!(zh_ui.rows.len(), 2);
    assert!(zh_ui.rows.iter().all(|r| r.requested_locale == "zh-CN"));
    assert!(zh_ui.rows.iter().all(|r| r.domain == "ui"));

    // 3. Filter by asset keyword "bgm"
    let bgm = panel.filtered_snapshot(&I18nAssetVariantFilter::new().with_asset_keyword("BGM"));
    assert_eq!(bgm.rows.len(), 3);
    assert!(bgm.rows.iter().all(|r| r.logical_path == "audio/bgm.ogg"));

    // 4. Filter by only_mod_overridden + mount_id
    let mod_only = panel.filtered_snapshot(
        &I18nAssetVariantFilter::new()
            .with_only_mod_overridden(true)
            .with_mount_id("mod.ui_skin"),
    );
    assert!(!mod_only.rows.is_empty());
    assert!(mod_only.rows.iter().all(|r| r.logical_path == "ui/hud.png"));

    // 5. Sort orders
    let by_status = panel.set_filter(
        I18nAssetVariantFilter::new()
            .with_sort_order(I18nAssetVariantSortOrder::StatusSeverityDescending),
    );
    assert_eq!(
        by_status.rows[0].status,
        I18nAssetVariantResolutionStatus::MissingVariant
    );
    assert_eq!(
        by_status.rows.last().expect("last").status,
        I18nAssetVariantResolutionStatus::ExactHit
    );

    let by_overrides = panel.set_filter(
        I18nAssetVariantFilter::new()
            .with_sort_order(I18nAssetVariantSortOrder::OverrideCountDescending),
    );
    assert_eq!(by_overrides.rows[0].override_count, 1);

    let by_locale = panel.set_filter(
        I18nAssetVariantFilter::new().with_sort_order(I18nAssetVariantSortOrder::LocaleAscending),
    );
    assert_eq!(by_locale.rows[0].requested_locale, "en-US");
    assert_eq!(
        by_locale.rows.last().expect("last").requested_locale,
        "zh-CN"
    );

    let by_depth = panel.set_filter(
        I18nAssetVariantFilter::new()
            .with_sort_order(I18nAssetVariantSortOrder::FallbackDepthDescending),
    );
    assert_eq!(by_depth.rows[0].fallback_depth, None);

    // Clear filter restores default ordering
    let cleared = panel.clear_filter();
    assert_eq!(cleared.rows.len(), 9);
    assert_eq!(cleared.rows[0].logical_path, "audio/bgm.ogg");

    // Stateful policy switch to RequireExactLocale increases missing count
    let exact_policy_snap = panel
        .set_policy(AssetVariantPolicy::RequireExactLocale)
        .expect("set policy");
    assert!(exact_policy_snap.summary.missing_variant_count > 3);
}

#[test]
fn ron_and_json_roundtrip_and_into_buffers_are_byte_identical_and_tamper_checked() {
    let catalog = I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .register_logical_asset("ui/button.png", AssetVariantKind::Texture)
        .register_logical_asset("audio/click.ogg", AssetVariantKind::Audio)
        .add_variant(variant_entry(
            "ui/button.png",
            AssetVariantKind::Texture,
            "en-US",
            "base/en-US/ui/button.png",
            origin_base("base"),
            100,
        ))
        .add_variant(variant_entry(
            "ui/button.png",
            AssetVariantKind::Texture,
            "zh-CN",
            "mod/zh-CN/ui/button.png",
            origin_mod("mod.zh", 2),
            120,
        ))
        .add_variant(variant_entry(
            "audio/click.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "base/en-US/audio/click.ogg",
            origin_base("base"),
            200,
        ))
        .build()
        .expect("build catalog");

    let resolver = I18nAssetVariantResolver::new(&catalog);
    let audit_opts = AssetVariantAuditOptions {
        target_locales: vec!["zh-CN".to_owned(), "en-US".to_owned()],
        policy: AssetVariantPolicy::AllowFallback,
        ..AssetVariantAuditOptions::default()
    };
    let precomputed = resolver.audit(&audit_opts).expect("audit");

    let input = I18nAssetVariantPanelInput::new(&catalog)
        .with_audit_options(audit_opts)
        .with_precomputed_audit(&precomputed);
    let panel = I18nAssetVariantPanel::from_input(&input).expect("panel");
    let snap = panel.snapshot();

    assert_eq!(
        snap.audit_report_digest_blake3.as_deref(),
        Some(precomputed.report_digest_hex().as_str())
    );

    // RON round-trip and *_into reuse
    let ron_a = panel.to_canonical_ron().expect("to_canonical_ron");
    let mut ron_buf = String::from("dirty-prefix-that-must-be-cleared");
    panel
        .to_canonical_ron_into(&mut ron_buf)
        .expect("to_canonical_ron_into");
    assert_eq!(ron_a, ron_buf);
    assert!(ron_a.ends_with('\n'));
    assert!(!ron_a.contains('\r'));

    let ron_decoded = I18nAssetVariantPanelSnapshot::from_ron_str(&ron_a).expect("from_ron_str");
    assert_eq!(&ron_decoded, snap);

    // JSON pretty & compact round-trip and *_into reuse
    let json_pretty = panel.to_canonical_json().expect("to_canonical_json");
    let mut json_buf = String::from("dirty-json-buffer");
    panel
        .to_canonical_json_into(&mut json_buf)
        .expect("to_canonical_json_into");
    assert_eq!(json_pretty, json_buf);
    assert!(json_pretty.ends_with('\n'));
    assert!(!json_pretty.contains('\r'));

    let json_compact = panel.to_deterministic_json(false).expect("compact json");
    let mut compact_buf = String::from("dirty");
    panel
        .to_deterministic_json_into(&mut compact_buf, false)
        .expect("compact json into");
    assert_eq!(json_compact, compact_buf);

    let json_decoded =
        I18nAssetVariantPanelSnapshot::from_json_str(&json_pretty).expect("from_json_str");
    assert_eq!(&json_decoded, snap);

    // Tampered digest must be rejected on both RON and JSON
    let tampered_json = json_pretty.replace(&snap.state_hash_blake3, &"0".repeat(64));
    assert!(I18nAssetVariantPanelSnapshot::from_json_str(&tampered_json).is_err());

    let tampered_ron = ron_a.replace(&snap.state_hash_blake3, &"f".repeat(64));
    assert!(I18nAssetVariantPanelSnapshot::from_ron_str(&tampered_ron).is_err());

    // Unsupported schema version must be rejected
    let bad_schema_json = json_pretty.replace("\"schema_version\": 1", "\"schema_version\": 99");
    assert!(I18nAssetVariantPanelSnapshot::from_json_str(&bad_schema_json).is_err());
}

#[test]
fn cross_input_order_produces_byte_identical_snapshots_and_exports() {
    let entries = vec![
        variant_entry(
            "ui/logo.png",
            AssetVariantKind::Texture,
            "en-US",
            "base/en-US/ui/logo.png",
            origin_base("base"),
            1000,
        ),
        variant_entry(
            "ui/logo.png",
            AssetVariantKind::Texture,
            "en-US",
            "mod/en-US/ui/logo.png",
            origin_mod("mod.logo", 3),
            1200,
        ),
        variant_entry(
            "audio/theme.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "base/en-US/audio/theme.ogg",
            origin_base("base"),
            5000,
        ),
        variant_entry(
            "audio/theme.ogg",
            AssetVariantKind::Audio,
            "zh-CN",
            "mod_a/zh-CN/audio/theme.ogg",
            origin_mod("mod.audio_a", 7),
            5100,
        ),
        variant_entry(
            "audio/theme.ogg",
            AssetVariantKind::Audio,
            "zh-CN",
            "mod_b/zh-CN/audio/theme.ogg",
            origin_mod("mod.audio_b", 7),
            5200,
        ),
    ];

    let catalog_a = I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .register_logical_asset("ui/logo.png", AssetVariantKind::Texture)
        .register_logical_asset("audio/theme.ogg", AssetVariantKind::Audio)
        .register_logical_asset("narrative/empty.ron", AssetVariantKind::Narrative)
        .add_variants(entries.clone())
        .build()
        .expect("catalog a");

    let mut reversed_entries = entries;
    reversed_entries.reverse();
    let catalog_b = I18nAssetVariantCatalog::builder()
        .with_default_locale("en_us")
        .register_logical_asset("narrative/empty.ron", AssetVariantKind::Narrative)
        .register_logical_asset("audio/theme.ogg", AssetVariantKind::Audio)
        .register_logical_asset("ui/logo.png", AssetVariantKind::Texture)
        .add_variants(reversed_entries)
        .build()
        .expect("catalog b");

    let snap_a = I18nAssetVariantPanel::project(
        &I18nAssetVariantPanelInput::new(&catalog_a)
            .with_target_locales(["en-US", "zh-CN", "ja-JP"]),
    )
    .expect("snap a");

    let snap_b = I18nAssetVariantPanel::project(
        &I18nAssetVariantPanelInput::new(&catalog_b)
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
fn empty_catalog_and_invalid_locale_edge_cases() {
    let empty_catalog = I18nAssetVariantCatalog::builder()
        .with_default_locale("en-US")
        .build()
        .expect("empty catalog");

    let snap = I18nAssetVariantPanel::project(&I18nAssetVariantPanelInput::new(&empty_catalog))
        .expect("project empty");
    assert_eq!(snap.rows.len(), 0);
    assert_eq!(snap.alerts.len(), 0);
    assert_eq!(
        snap.summary.health_status,
        I18nAssetVariantHealthStatus::Healthy
    );
    assert_eq!(snap.summary.health_score_permille, 1000);
    assert!(snap.verify_self_digest());

    let bad_locale = I18nAssetVariantPanel::project(
        &I18nAssetVariantPanelInput::new(&empty_catalog).with_target_locales(["!!!invalid!!!"]),
    );
    assert!(bad_locale.is_err());
}
