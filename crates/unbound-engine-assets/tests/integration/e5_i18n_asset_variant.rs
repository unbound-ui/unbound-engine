use std::collections::BTreeSet;

use unbound_engine_assets::{
    AssetVariantAuditFindingKind, AssetVariantAuditOptions, AssetVariantAuditSeverity,
    AssetVariantEntry, AssetVariantKind, AssetVariantPolicy,
    I18N_ASSET_VARIANT_AUDIT_DIGEST_DOMAIN, I18N_ASSET_VARIANT_CATALOG_DIGEST_DOMAIN,
    I18N_ASSET_VARIANT_RESOLUTION_DIGEST_DOMAIN, I18N_ASSET_VARIANT_SCHEMA_VERSION,
    I18nAssetVariantAuditReport, I18nAssetVariantCatalog, I18nAssetVariantError,
    I18nAssetVariantResolver, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MountLayerOrigin, MountLayerTier, blake3_hex,
    validate_variant_virtual_path,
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

fn build_sample_catalog(reverse_order: bool) -> I18nAssetVariantCatalog {
    let mut registered = vec![
        ("ui/banner.png", AssetVariantKind::Texture),
        ("audio/narrator_intro.ogg", AssetVariantKind::Audio),
        ("ui/hud_layout.ron", AssetVariantKind::Layout),
        ("story/chapter1.ron", AssetVariantKind::Narrative),
        ("subs/chapter1.srt", AssetVariantKind::Subtitle),
    ];

    let mut entries = vec![
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "en-US",
            "ui/en-US/banner.png",
            base_layer(),
            blake3_hex(b"banner-en-base"),
            10_240,
        )
        .expect("banner en"),
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "zh-Hant",
            "ui/zh-Hant/banner.png",
            base_layer(),
            blake3_hex(b"banner-zh-hant-base"),
            11_264,
        )
        .expect("banner zh-hant"),
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "zh-Hant-TW",
            "ui/mod_tw/banner.png",
            mod_layer("mod.tw_art", 10),
            blake3_hex(b"banner-zh-tw-mod"),
            12_800,
        )
        .expect("banner zh-tw mod"),
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "zh-Hant-TW",
            "ui/patch_tw/banner.png",
            patch_layer("patch.2026_q4", 1),
            blake3_hex(b"banner-zh-tw-patch"),
            13_000,
        )
        .expect("banner zh-tw patch"),
        AssetVariantEntry::new(
            "audio/narrator_intro.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "audio/en-US/narrator_intro.ogg",
            base_layer(),
            blake3_hex(b"audio-en-base"),
            256_000,
        )
        .expect("audio en"),
        AssetVariantEntry::new(
            "audio/narrator_intro.ogg",
            AssetVariantKind::Audio,
            "ja-JP",
            "audio/dlc_jp/narrator_intro.ogg",
            dlc_layer("dlc.jp_voice", 5),
            blake3_hex(b"audio-jp-dlc"),
            262_144,
        )
        .expect("audio jp"),
        AssetVariantEntry::new(
            "ui/hud_layout.ron",
            AssetVariantKind::Layout,
            "en-US",
            "ui/en-US/hud_layout.ron",
            base_layer(),
            blake3_hex(b"layout-en"),
            4_096,
        )
        .expect("layout en"),
        AssetVariantEntry::new(
            "ui/hud_layout.ron",
            AssetVariantKind::Layout,
            "zh-Hant-TW",
            "ui/mod_alpha/hud_layout.ron",
            mod_layer("mod.alpha_ui", 20),
            blake3_hex(b"layout-tw-alpha"),
            4_200,
        )
        .expect("layout tw alpha"),
        AssetVariantEntry::new(
            "ui/hud_layout.ron",
            AssetVariantKind::Layout,
            "zh-Hant-TW",
            "ui/mod_beta/hud_layout.ron",
            mod_layer("mod.beta_ui", 20),
            blake3_hex(b"layout-tw-beta"),
            4_300,
        )
        .expect("layout tw beta"),
        AssetVariantEntry::new(
            "story/chapter1.ron",
            AssetVariantKind::Narrative,
            "en-US",
            "story/en-US/chapter1.ron",
            base_layer(),
            blake3_hex(b"story-en"),
            8_192,
        )
        .expect("story en"),
        AssetVariantEntry::new(
            "orphan/unlisted_logo.png",
            AssetVariantKind::Texture,
            "en-US",
            "orphan/en-US/unlisted_logo.png",
            mod_layer("mod.orphan", 1),
            blake3_hex(b"orphan-logo"),
            1_024,
        )
        .expect("orphan entry"),
    ];

    if reverse_order {
        registered.reverse();
        entries.reverse();
    }

    let mut builder = I18nAssetVariantCatalog::builder().with_default_locale("en-US");
    for (path, kind) in registered {
        builder = builder.register_logical_asset(path, kind);
    }
    builder
        .add_variants(entries)
        .build()
        .expect("sample catalog")
}

#[test]
fn multilevel_fallback_chain_and_policy_resolution() {
    let catalog = build_sample_catalog(false);
    assert_eq!(catalog.schema_version, I18N_ASSET_VARIANT_SCHEMA_VERSION);
    assert!(catalog.verify_self_digest());
    assert!(!I18N_ASSET_VARIANT_CATALOG_DIGEST_DOMAIN.is_empty());
    assert!(!I18N_ASSET_VARIANT_AUDIT_DIGEST_DOMAIN.is_empty());
    assert!(!I18N_ASSET_VARIANT_RESOLUTION_DIGEST_DOMAIN.is_empty());

    let resolver = I18nAssetVariantResolver::new(&catalog);

    // Exact hit on zh-Hant-TW with Patch winning over Mod.
    let tw_chain = ["zh-Hant-TW", "zh-Hant", "zh", "en-US"];
    let tw_banner = resolver
        .resolve(
            "ui/banner.png",
            &tw_chain,
            AssetVariantPolicy::AllowFallback,
        )
        .expect("tw banner");
    assert_eq!(tw_banner.matched_locale, "zh-Hant-TW");
    assert_eq!(tw_banner.variant_path, "ui/patch_tw/banner.png");
    assert!(!tw_banner.used_fallback);
    assert_eq!(tw_banner.fallback_depth, 0);
    assert!(!tw_banner.hit_default_locale);
    assert_eq!(tw_banner.origin.mount_id, "patch.2026_q4");
    assert_eq!(tw_banner.override_count, 1);
    assert!(tw_banner.verify_self_digest());

    // Regional fallback: zh-Hant-HK -> zh-Hant (same language, not default locale).
    let hk_chain = ["zh-Hant-HK", "zh-Hant", "zh", "en-US"];
    let hk_banner = resolver
        .resolve(
            "ui/banner.png",
            &hk_chain,
            AssetVariantPolicy::RequireLanguageMatch,
        )
        .expect("hk banner fallback");
    assert_eq!(hk_banner.matched_locale, "zh-Hant");
    assert!(hk_banner.used_fallback);
    assert_eq!(hk_banner.fallback_depth, 1);
    assert!(!hk_banner.hit_default_locale);
    assert_eq!(hk_banner.origin.mount_id, "base");

    // Fallback to default locale en-US for ja-JP on story/chapter1.ron.
    let jp_story = resolver
        .resolve_for_locale(
            "story/chapter1.ron",
            "ja-JP",
            AssetVariantPolicy::AllowFallback,
        )
        .expect("jp story default fallback");
    assert_eq!(jp_story.matched_locale, "en-US");
    assert!(jp_story.used_fallback);
    assert!(jp_story.hit_default_locale);

    // Batch resolution returns deterministic results for every requested asset.
    let batch = resolver
        .resolve_batch(
            &["ui/banner.png", "subs/chapter1.srt"],
            &tw_chain,
            AssetVariantPolicy::AllowFallback,
        )
        .expect("batch");
    assert!(batch["ui/banner.png"].is_ok());
    assert!(matches!(
        batch["subs/chapter1.srt"],
        Err(I18nAssetVariantError::VariantNotFound { .. })
    ));
}

#[test]
fn multi_mod_override_isolation_provenance_and_same_priority_conflict() {
    let catalog = build_sample_catalog(false);

    // Overriding zh-Hant-TW on ui/banner.png does not touch en-US or zh-Hant.
    let en_slot = catalog
        .slot("ui/banner.png", "en-US")
        .expect("lookup")
        .expect("en slot");
    assert_eq!(en_slot.active.origin.mount_id, "base");
    assert_eq!(en_slot.override_count(), 0);

    let tw_slot = catalog
        .slot("ui/banner.png", "zh-Hant-TW")
        .expect("lookup")
        .expect("tw slot");
    assert_eq!(tw_slot.active.origin.mount_id, "patch.2026_q4");
    assert_eq!(tw_slot.override_count(), 1);
    assert_eq!(tw_slot.override_chain[0].origin.mount_id, "mod.tw_art");
    assert!(!tw_slot.has_same_priority_conflict());

    // Same-priority conflict between mod.alpha_ui and mod.beta_ui on ui/hud_layout.ron.
    let hud_slot = catalog
        .slot("ui/hud_layout.ron", "zh-Hant-TW")
        .expect("lookup")
        .expect("hud slot");
    assert!(hud_slot.has_same_priority_conflict());
    assert_eq!(hud_slot.active.origin.mount_id, "mod.alpha_ui");
    let conflict = hud_slot
        .same_priority_conflict
        .as_ref()
        .expect("conflict record");
    assert_eq!(
        conflict.same_priority_contenders,
        vec![String::from("mod.alpha_ui"), String::from("mod.beta_ui")]
    );
}

#[test]
fn rejects_reserved_and_invalid_virtual_paths() {
    for bad in [
        "../escape/banner.png",
        "ui/../../secret.png",
        "/abs/path/banner.png",
        "C:\\windows\\banner.png",
        "",
        "   ",
    ] {
        assert!(
            matches!(
                validate_variant_virtual_path(bad),
                Err(I18nAssetVariantError::InvalidVirtualPath { .. })
            ),
            "expected InvalidVirtualPath for `{bad}`"
        );
    }

    for reserved in [
        "engine/internal/title.png",
        "crash-bundle/report.json",
        "meta/package-manifest.json",
    ] {
        assert!(
            matches!(
                validate_variant_virtual_path(reserved),
                Err(I18nAssetVariantError::ReservedPath { .. })
            ),
            "expected ReservedPath for `{reserved}`"
        );
    }
}

#[test]
fn audit_report_collects_missing_default_fallback_conflicts_and_orphans() {
    let catalog = build_sample_catalog(false);
    let resolver = I18nAssetVariantResolver::new(&catalog);
    let options = AssetVariantAuditOptions {
        target_locales: vec![
            String::from("zh-Hant-TW"),
            String::from("ja-JP"),
            String::from("en-US"),
        ],
        policy: AssetVariantPolicy::AllowFallback,
        required_kinds: BTreeSet::new(),
        treat_default_fallback_as_error: false,
    };

    let report = resolver.audit(&options).expect("audit report");
    assert_eq!(report.schema_version, I18N_ASSET_VARIANT_SCHEMA_VERSION);
    assert_eq!(report.catalog_digest_blake3, catalog.catalog_digest_blake3);
    assert!(report.verify_self_digest());
    assert!(report.has_errors());
    assert_eq!(report.registered_asset_count, 5);
    assert_eq!(report.orphan_asset_count, 1);
    assert_eq!(report.same_priority_conflict_count, 1);

    assert!(report.findings.iter().any(|f| {
        f.kind == AssetVariantAuditFindingKind::MissingVariant
            && f.logical_path == "subs/chapter1.srt"
            && f.severity == AssetVariantAuditSeverity::Error
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == AssetVariantAuditFindingKind::DefaultLocaleFallbackOnly
            && f.logical_path == "story/chapter1.ron"
            && f.locale_tag.as_deref() == Some("zh-Hant-TW")
            && f.severity == AssetVariantAuditSeverity::Warning
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == AssetVariantAuditFindingKind::SamePriorityLayerConflict
            && f.logical_path == "ui/hud_layout.ron"
            && f.severity == AssetVariantAuditSeverity::Error
    }));
    assert!(report.findings.iter().any(|f| {
        f.kind == AssetVariantAuditFindingKind::UnregisteredOrphanVariant
            && f.logical_path == "orphan/unlisted_logo.png"
            && f.severity == AssetVariantAuditSeverity::Warning
    }));

    let total_counted = report.severity_summary.info_count
        + report.severity_summary.warning_count
        + report.severity_summary.error_count;
    assert_eq!(total_counted, report.findings.len());
}

#[test]
fn cross_order_determinism_and_ron_json_roundtrip_with_into_buffers() {
    let catalog_fwd = build_sample_catalog(false);
    let catalog_rev = build_sample_catalog(true);

    assert_eq!(catalog_fwd, catalog_rev);
    assert_eq!(
        catalog_fwd.catalog_digest_hex(),
        catalog_rev.catalog_digest_hex()
    );

    let ron_fwd = catalog_fwd.to_canonical_ron().expect("ron fwd");
    let ron_rev = catalog_rev.to_canonical_ron().expect("ron rev");
    assert_eq!(ron_fwd, ron_rev);

    let mut ron_buf = String::from("previous-buffer-junk");
    catalog_fwd
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf, ron_fwd);
    assert_eq!(
        I18nAssetVariantCatalog::from_ron_str(&ron_buf).expect("catalog ron roundtrip"),
        catalog_fwd
    );

    let json_pretty_fwd = catalog_fwd.to_deterministic_json(true);
    let json_pretty_rev = catalog_rev.to_deterministic_json(true);
    assert_eq!(json_pretty_fwd, json_pretty_rev);

    let mut json_buf = String::from("previous-json-junk");
    catalog_fwd.to_deterministic_json_into(&mut json_buf, true);
    assert_eq!(json_buf, json_pretty_fwd);
    assert_eq!(
        I18nAssetVariantCatalog::from_json_str(&json_buf).expect("catalog json roundtrip"),
        catalog_fwd
    );

    let json_compact = catalog_fwd.to_deterministic_json(false);
    assert_eq!(
        I18nAssetVariantCatalog::from_json_str(&json_compact).expect("compact json roundtrip"),
        catalog_fwd
    );

    // Audit report RON/JSON roundtrip & cross-order determinism.
    let options = AssetVariantAuditOptions {
        target_locales: vec![String::from("zh-Hant-TW"), String::from("ja-JP")],
        policy: AssetVariantPolicy::AllowFallback,
        required_kinds: BTreeSet::new(),
        treat_default_fallback_as_error: false,
    };
    let report_fwd = I18nAssetVariantResolver::new(&catalog_fwd)
        .audit(&options)
        .expect("report fwd");
    let report_rev = I18nAssetVariantResolver::new(&catalog_rev)
        .audit(&options)
        .expect("report rev");
    assert_eq!(report_fwd, report_rev);
    assert_eq!(
        report_fwd.report_digest_hex(),
        report_rev.report_digest_hex()
    );

    let report_ron = report_fwd.to_canonical_ron().expect("report ron");
    let mut report_ron_buf = String::from("stale-report-ron");
    report_fwd
        .to_canonical_ron_into(&mut report_ron_buf)
        .expect("report ron into");
    assert_eq!(report_ron, report_ron_buf);
    assert_eq!(
        I18nAssetVariantAuditReport::from_ron_str(&report_ron).expect("report ron roundtrip"),
        report_fwd
    );

    let report_json = report_fwd.to_deterministic_json(true);
    let mut report_json_buf = String::from("stale-report-json");
    report_fwd.to_deterministic_json_into(&mut report_json_buf, true);
    assert_eq!(report_json, report_json_buf);
    assert_eq!(
        I18nAssetVariantAuditReport::from_json_str(&report_json).expect("report json roundtrip"),
        report_fwd
    );
}
