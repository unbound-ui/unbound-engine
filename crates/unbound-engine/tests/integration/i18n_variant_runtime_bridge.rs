use unbound_engine::assets::{
    AssetVariantEntry, AssetVariantKind, AssetVariantPolicy, I18nAssetVariantCatalog,
    MountLayerOrigin, MountLayerTier,
};
use unbound_engine::core::{Blake3Hasher, PieParticipant};
use unbound_engine::{
    I18N_VARIANT_BRIDGE_PARTICIPANT_NAME, I18nVariantAssetDiffStatus, I18nVariantCatalogPatch,
    I18nVariantChangeKind, I18nVariantChangeReport, I18nVariantDiagnosticKind,
    I18nVariantRuntimeBridge, I18nVariantRuntimeBridgeError, I18nVariantRuntimeOverride,
    I18nVariantRuntimePolicy, I18nVariantRuntimeSnapshot, VariantConstraintProfile,
    VariantConstraintRule, VariantPlatformProfile, VariantQualityTier,
};

fn digest_hex(payload: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(payload);
    hasher.finalize_hex()
}

fn base_origin() -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from("base"),
        tier: MountLayerTier::Base,
        priority: 0,
    }
}

fn mod_origin(id: &str, priority: i32) -> MountLayerOrigin {
    MountLayerOrigin {
        mount_id: String::from(id),
        tier: MountLayerTier::Mod(priority),
        priority: 100 + priority,
    }
}

fn build_demo_catalog(reverse_order: bool) -> I18nAssetVariantCatalog {
    let mut entries = vec![
        AssetVariantEntry::new(
            "ui/title_banner.png",
            AssetVariantKind::Texture,
            "en-US",
            "ui/l10n/en-US/title_banner.png",
            base_origin(),
            digest_hex(b"title-en"),
            4096,
        )
        .expect("en title"),
        AssetVariantEntry::new(
            "ui/title_banner.png",
            AssetVariantKind::Texture,
            "zh-Hant",
            "ui/l10n/zh-Hant/title_banner.png",
            base_origin(),
            digest_hex(b"title-zh-hant"),
            4200,
        )
        .expect("zh-hant title"),
        AssetVariantEntry::new(
            "ui/title_banner.png",
            AssetVariantKind::Texture,
            "ja-JP",
            "ui/l10n/ja-JP/title_banner.png",
            base_origin(),
            digest_hex(b"title-ja"),
            4300,
        )
        .expect("ja title"),
        AssetVariantEntry::new(
            "audio/intro_voice.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "audio/l10n/en-US/intro_voice.ogg",
            base_origin(),
            digest_hex(b"voice-en"),
            16384,
        )
        .expect("en voice"),
        AssetVariantEntry::new(
            "audio/intro_voice.ogg",
            AssetVariantKind::Audio,
            "zh-Hant-TW",
            "audio/l10n/zh-Hant-TW/intro_voice.ogg",
            base_origin(),
            digest_hex(b"voice-zh-tw"),
            18432,
        )
        .expect("zh-tw voice"),
        AssetVariantEntry::new(
            "subs/chapter1.srt",
            AssetVariantKind::Subtitle,
            "en-US",
            "subs/l10n/en-US/chapter1.srt",
            base_origin(),
            digest_hex(b"subs-en"),
            1024,
        )
        .expect("en subs"),
    ];
    if reverse_order {
        entries.reverse();
    }

    let mut builder = I18nAssetVariantCatalog::builder().with_default_locale("en-US");
    let mut assets = vec![
        ("ui/title_banner.png", AssetVariantKind::Texture),
        ("audio/intro_voice.ogg", AssetVariantKind::Audio),
        ("subs/chapter1.srt", AssetVariantKind::Subtitle),
        ("ui/untranslated_badge.png", AssetVariantKind::Texture),
    ];
    if reverse_order {
        assets.reverse();
    }
    for (path, kind) in assets {
        builder = builder.register_logical_asset(path, kind);
    }
    builder.add_variants(entries).build().expect("demo catalog")
}

fn build_demo_rules(reverse_order: bool) -> Vec<VariantConstraintRule> {
    let mut rules = vec![
        VariantConstraintRule::new(
            "rule.mobile.low.banner",
            "ui/title_banner.png",
            None,
            Some(VariantPlatformProfile::Mobile),
            Some(VariantQualityTier::Low),
            Some(VariantQualityTier::Medium),
            10,
            "ui/l10n/mobile_low/title_banner.png",
            digest_hex(b"title-mobile-low"),
            1024,
        )
        .expect("mobile low rule"),
        VariantConstraintRule::new(
            "rule.mobile.low.banner.zh_hant",
            "ui/title_banner.png",
            Some("zh-Hant"),
            Some(VariantPlatformProfile::Mobile),
            Some(VariantQualityTier::Low),
            Some(VariantQualityTier::Medium),
            10,
            "ui/l10n/mobile_low/zh-Hant/title_banner.png",
            digest_hex(b"title-mobile-low-zh-hant"),
            1100,
        )
        .expect("mobile low zh-hant rule"),
        VariantConstraintRule::new(
            "rule.console.ultra.voice",
            "audio/intro_voice.ogg",
            Some("zh-Hant-TW"),
            Some(VariantPlatformProfile::Console),
            Some(VariantQualityTier::Ultra),
            None,
            20,
            "audio/l10n/console_ultra/zh-Hant-TW/intro_voice.flac",
            digest_hex(b"voice-console-ultra-zh-tw"),
            65536,
        )
        .expect("console ultra voice rule"),
    ];
    if reverse_order {
        rules.reverse();
    }
    rules
}

#[test]
fn variant_resolution_fallback_chain_constraints_and_missing_diagnostics() {
    let catalog = build_demo_catalog(false);
    let mut bridge = I18nVariantRuntimeBridge::new(
        catalog,
        "zh-Hant-TW",
        VariantConstraintProfile::desktop_high(),
        I18nVariantRuntimePolicy::default(),
    )
    .expect("bridge init");

    let exact_voice = bridge
        .resolve_asset("audio/intro_voice.ogg")
        .expect("exact zh-Hant-TW voice");
    assert_eq!(exact_voice.matched_locale, "zh-Hant-TW");
    assert!(!exact_voice.used_fallback);
    assert_eq!(exact_voice.fallback_depth, 0);
    assert!(!exact_voice.hit_default_locale);
    assert!(exact_voice.verify_self_digest());

    let regional_title = bridge
        .resolve_asset("ui/title_banner.png")
        .expect("regional zh-Hant title");
    assert_eq!(regional_title.matched_locale, "zh-Hant");
    assert!(regional_title.used_fallback);
    assert_eq!(regional_title.fallback_depth, 1);
    assert!(!regional_title.hit_default_locale);

    let default_subs = bridge
        .resolve_asset("subs/chapter1.srt")
        .expect("default en-US subs");
    assert_eq!(default_subs.matched_locale, "en-US");
    assert!(default_subs.used_fallback);
    assert!(default_subs.hit_default_locale);

    let missing = bridge.resolve_asset("ui/untranslated_badge.png");
    assert!(missing.is_err());

    let stats = bridge.stats();
    assert_eq!(stats.total_resolutions, 4);
    assert_eq!(stats.exact_hits, 1);
    assert_eq!(stats.fallback_hits, 2);
    assert_eq!(stats.default_fallback_hits, 1);
    assert_eq!(stats.missing_hits, 1);
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.kind == I18nVariantDiagnosticKind::VariantFallbackHit)
    );
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.kind == I18nVariantDiagnosticKind::VariantDefaultFallbackHit)
    );
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.kind == I18nVariantDiagnosticKind::VariantMissing)
    );

    let rule_report = bridge
        .register_constraint_rules(build_demo_rules(false))
        .expect("register constraint rules");
    assert!(rule_report.verify_self_digest());

    let constraint_report = bridge.switch_constraints(VariantConstraintProfile::mobile_low());
    assert_eq!(
        constraint_report.change_kind,
        I18nVariantChangeKind::ConstraintsSwitched
    );
    assert!(constraint_report.verify_self_digest());

    let mobile_banner = bridge
        .resolve_asset("ui/title_banner.png")
        .expect("mobile constrained banner");
    assert_eq!(
        mobile_banner.matched_rule_id.as_deref(),
        Some("rule.mobile.low.banner.zh_hant")
    );
    assert_eq!(
        mobile_banner.variant_path,
        "ui/l10n/mobile_low/zh-Hant/title_banner.png"
    );
    assert_eq!(mobile_banner.platform, VariantPlatformProfile::Mobile);
    assert_eq!(mobile_banner.quality, VariantQualityTier::Low);

    let strict_bridge = I18nVariantRuntimeBridge::new(
        build_demo_catalog(false),
        "zh-Hant-TW",
        VariantConstraintProfile::desktop_high(),
        I18nVariantRuntimePolicy::default()
            .with_variant_policy(AssetVariantPolicy::RequireExactLocale),
    )
    .expect("strict bridge");
    assert!(
        strict_bridge
            .resolve_asset_readonly("ui/title_banner.png")
            .is_err()
    );
    assert!(
        strict_bridge
            .resolve_asset_readonly("audio/intro_voice.ogg")
            .is_ok()
    );
}

#[test]
fn hot_locale_switch_incremental_patch_and_runtime_override_diffs() {
    let mut bridge = I18nVariantRuntimeBridge::new(
        build_demo_catalog(false),
        "en-US",
        VariantConstraintProfile::desktop_high(),
        I18nVariantRuntimePolicy::default(),
    )
    .expect("bridge init");

    let switch_report = bridge
        .switch_locale("ja-JP", None)
        .expect("switch to ja-JP");
    assert_eq!(
        switch_report.change_kind,
        I18nVariantChangeKind::LocaleSwitched
    );
    assert_eq!(switch_report.active_locale, "ja-JP");
    assert_ne!(
        switch_report.before_state_digest_hex,
        switch_report.after_state_digest_hex
    );
    assert!(switch_report.verify_self_digest());
    assert!(switch_report.changed_assets.iter().any(|diff| {
        diff.logical_path == "ui/title_banner.png"
            && diff.status == I18nVariantAssetDiffStatus::Updated
            && diff.current_locale.as_deref() == Some("ja-JP")
    }));

    let patch = I18nVariantCatalogPatch::new()
        .upsert_variant(
            AssetVariantEntry::new(
                "ui/title_banner.png",
                AssetVariantKind::Texture,
                "ja-JP",
                "ui/mod_jp/ja-JP/title_banner_v2.png",
                mod_origin("mod.jp.hd", 5),
                digest_hex(b"title-ja-mod-v2"),
                8192,
            )
            .expect("ja mod title"),
        )
        .upsert_variant(
            AssetVariantEntry::new(
                "ui/untranslated_badge.png",
                AssetVariantKind::Texture,
                "ja-JP",
                "ui/l10n/ja-JP/badge.png",
                base_origin(),
                digest_hex(b"badge-ja"),
                512,
            )
            .expect("ja badge"),
        );

    let patch_report = bridge
        .apply_incremental_catalog_patch(patch)
        .expect("apply incremental patch");
    assert_eq!(
        patch_report.change_kind,
        I18nVariantChangeKind::CatalogIncrementalPatched
    );
    assert!(patch_report.verify_self_digest());
    assert!(patch_report.changed_assets.iter().any(|diff| {
        diff.logical_path == "ui/title_banner.png"
            && diff.status == I18nVariantAssetDiffStatus::Updated
            && diff.current_variant_path.as_deref() == Some("ui/mod_jp/ja-JP/title_banner_v2.png")
    }));
    assert!(patch_report.changed_assets.iter().any(|diff| {
        diff.logical_path == "ui/untranslated_badge.png"
            && diff.status == I18nVariantAssetDiffStatus::Added
    }));

    let override_entry = I18nVariantRuntimeOverride::new(
        "ui/title_banner.png",
        AssetVariantKind::Texture,
        "ja-JP",
        "ui/live_override/ja-JP/event_banner.png",
        digest_hex(b"event-banner-ja"),
        4096,
        "seasonal preview",
    )
    .expect("valid override");
    let ov_report = bridge
        .apply_runtime_override(override_entry)
        .expect("apply override");
    assert_eq!(
        ov_report.change_kind,
        I18nVariantChangeKind::RuntimeOverrideChanged
    );
    let resolved_ov = bridge
        .resolve_asset("ui/title_banner.png")
        .expect("resolved with override");
    assert!(resolved_ov.used_runtime_override);
    assert_eq!(
        resolved_ov.variant_path,
        "ui/live_override/ja-JP/event_banner.png"
    );

    let removed = bridge
        .remove_runtime_override("ui/title_banner.png", "ja-JP")
        .expect("remove override");
    assert!(removed.is_some());
    let after_remove = bridge
        .resolve_asset("ui/title_banner.png")
        .expect("resolved after override removal");
    assert!(!after_remove.used_runtime_override);
    assert_eq!(
        after_remove.variant_path,
        "ui/mod_jp/ja-JP/title_banner_v2.png"
    );
}

#[test]
fn pie_session_isolation_and_trait_full_byte_exact_rollback() {
    let mut bridge = I18nVariantRuntimeBridge::new(
        build_demo_catalog(false),
        "en-US",
        VariantConstraintProfile::desktop_high(),
        I18nVariantRuntimePolicy::default(),
    )
    .expect("bridge init");
    assert_eq!(
        bridge.participant_name(),
        I18N_VARIANT_BRIDGE_PARTICIPANT_NAME
    );

    let pre_digest = bridge.state_digest_blake3();
    let pre_snapshot = bridge.capture_snapshot();
    let pre_ron = pre_snapshot.to_canonical_ron().expect("pre ron");
    let pre_json = pre_snapshot.to_deterministic_json(true);

    assert!(matches!(
        bridge.exit_pie_session(),
        Err(I18nVariantRuntimeBridgeError::PieSessionNotActive)
    ));

    let entered_digest = bridge.enter_pie_session().expect("enter PIE");
    assert_eq!(entered_digest, pre_digest);
    assert!(bridge.is_pie_session_active());
    assert!(matches!(
        bridge.enter_pie_session(),
        Err(I18nVariantRuntimeBridgeError::PieSessionAlreadyActive)
    ));

    let _ = bridge
        .switch_locale("zh-Hant-TW", None)
        .expect("pie locale switch");
    let _ = bridge.switch_constraints(VariantConstraintProfile::console_ultra());
    let _ = bridge
        .register_constraint_rules(build_demo_rules(false))
        .expect("pie rules");
    let _ = bridge
        .apply_runtime_override(
            I18nVariantRuntimeOverride::new(
                "subs/chapter1.srt",
                AssetVariantKind::Subtitle,
                "zh-Hant-TW",
                "subs/pie_temp/chapter1.srt",
                digest_hex(b"pie-temp-subs"),
                256,
                "pie preview override",
            )
            .expect("pie override"),
        )
        .expect("apply pie override");
    let _ = bridge
        .apply_incremental_catalog_patch(
            I18nVariantCatalogPatch::new()
                .register_asset("ui/pie_only.png", AssetVariantKind::Texture),
        )
        .expect("pie patch");

    assert_ne!(bridge.state_digest_blake3(), pre_digest);

    let restored_digest = bridge.exit_pie_session().expect("exit PIE");
    assert!(!bridge.is_pie_session_active());
    assert_eq!(restored_digest, pre_digest);
    assert_eq!(bridge.state_hash(), pre_digest);

    let post_snapshot = bridge.capture_snapshot();
    assert_eq!(post_snapshot, pre_snapshot);
    assert_eq!(post_snapshot.to_canonical_ron().expect("post ron"), pre_ron);
    assert_eq!(post_snapshot.to_deterministic_json(true), pre_json);

    bridge.capture_pie_snapshot();
    let _ = bridge
        .switch_locale("ja-JP", None)
        .expect("trait pie switch");
    assert_ne!(bridge.state_hash(), pre_digest);
    bridge.reset_pie_state();
    assert_eq!(bridge.state_hash(), pre_digest);
    let _ = bridge
        .switch_locale("zh-Hant-TW", None)
        .expect("trait pie second switch");
    assert_ne!(bridge.state_hash(), pre_digest);
    bridge.restore_pie_snapshot();
    assert_eq!(bridge.state_hash(), pre_digest);
    assert!(!bridge.is_pie_session_active());
}

#[test]
fn rejects_tampered_or_invalid_manifests_without_mutating_active_state() {
    let mut bridge = I18nVariantRuntimeBridge::new(
        build_demo_catalog(false),
        "en-US",
        VariantConstraintProfile::desktop_high(),
        I18nVariantRuntimePolicy::default(),
    )
    .expect("bridge init");

    let catalog_before = bridge.catalog().clone();
    let mut tampered = build_demo_catalog(false);
    tampered.catalog_digest_blake3[0] ^= 0xff;
    let err = bridge.hot_replace_catalog(tampered);
    assert!(matches!(
        err,
        Err(I18nVariantRuntimeBridgeError::TamperedCatalogDigest { .. })
    ));
    assert_eq!(bridge.catalog(), &catalog_before);
    assert_eq!(bridge.stats().rejected_update_count, 1);

    let bad_ron_err = bridge.hot_replace_catalog_from_ron("I18nAssetVariantCatalog(broken");
    assert!(bad_ron_err.is_err());
    assert_eq!(bridge.catalog(), &catalog_before);
    assert_eq!(bridge.stats().rejected_update_count, 2);

    let bad_json_err = bridge.hot_replace_catalog_from_json("{\"unknown_field\": 1}");
    assert!(bad_json_err.is_err());
    assert_eq!(bridge.catalog(), &catalog_before);
    assert_eq!(bridge.stats().rejected_update_count, 3);

    let bad_patch = I18nVariantCatalogPatch::new()
        .register_asset("../escape/secret.png", AssetVariantKind::Texture);
    assert!(bridge.apply_incremental_catalog_patch(bad_patch).is_err());
    assert_eq!(bridge.catalog(), &catalog_before);
    assert_eq!(bridge.stats().rejected_update_count, 4);

    let strict_audit_policy =
        I18nVariantRuntimePolicy::default().with_reject_catalog_with_audit_errors(true);
    let audit_err = I18nVariantRuntimeBridge::new(
        build_demo_catalog(false),
        "en-US",
        VariantConstraintProfile::desktop_high(),
        strict_audit_policy,
    );
    assert!(matches!(
        audit_err,
        Err(I18nVariantRuntimeBridgeError::CatalogAuditRejected { .. })
    ));

    let snapshot = bridge.capture_snapshot();
    let mut tampered_json = snapshot.to_deterministic_json(false);
    tampered_json = tampered_json.replace("\"en-US\"", "\"fr-FR\"");
    assert!(matches!(
        I18nVariantRuntimeSnapshot::from_json_str(&tampered_json),
        Err(I18nVariantRuntimeBridgeError::SelfDigestMismatch { .. })
    ));
}

#[test]
fn cross_input_order_determinism_and_ron_json_into_roundtrip_byte_identical() {
    let mut bridge_a = I18nVariantRuntimeBridge::new(
        build_demo_catalog(false),
        "zh-Hant-TW",
        VariantConstraintProfile::mobile_low(),
        I18nVariantRuntimePolicy::default(),
    )
    .expect("bridge a");
    let mut bridge_b = I18nVariantRuntimeBridge::new(
        build_demo_catalog(true),
        "zh-Hant-TW",
        VariantConstraintProfile::mobile_low(),
        I18nVariantRuntimePolicy::default(),
    )
    .expect("bridge b");

    let report_a = bridge_a
        .register_constraint_rules(build_demo_rules(false))
        .expect("rules a");
    let report_b = bridge_b
        .register_constraint_rules(build_demo_rules(true))
        .expect("rules b");
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.report_digest_blake3, report_b.report_digest_blake3);
    assert_eq!(
        bridge_a.state_digest_blake3(),
        bridge_b.state_digest_blake3()
    );

    let _ = bridge_a
        .resolve_batch(&[
            "ui/title_banner.png",
            "audio/intro_voice.ogg",
            "subs/chapter1.srt",
        ])
        .expect("batch a");
    let _ = bridge_b
        .resolve_batch(&[
            "subs/chapter1.srt",
            "audio/intro_voice.ogg",
            "ui/title_banner.png",
        ])
        .expect("batch b");
    assert_eq!(
        bridge_a.state_digest_blake3(),
        bridge_b.state_digest_blake3()
    );

    let snap_a = bridge_a.capture_snapshot();
    let snap_b = bridge_b.capture_snapshot();
    assert_eq!(snap_a, snap_b);
    assert!(snap_a.verify_self_digest());

    let snap_ron = snap_a.to_canonical_ron().expect("snap ron");
    assert!(!snap_ron.contains('\r'));
    let mut ron_buf = String::with_capacity(snap_ron.len() * 2 + 256);
    let ron_cap_before = ron_buf.capacity();
    let ron_ptr_before = ron_buf.as_ptr();
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("snap ron into 1");
    assert_eq!(ron_buf, snap_ron);
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("snap ron into 2");
    assert_eq!(ron_buf, snap_ron);
    assert_eq!(ron_buf.capacity(), ron_cap_before);
    assert_eq!(ron_buf.as_ptr(), ron_ptr_before);
    let decoded_snap_ron =
        I18nVariantRuntimeSnapshot::from_ron_str(&ron_buf).expect("decode snap ron");
    assert_eq!(decoded_snap_ron, snap_a);

    for pretty in [false, true] {
        let snap_json = snap_a.to_deterministic_json(pretty);
        assert!(!snap_json.contains('\r'));
        let mut json_buf = String::with_capacity(snap_json.len() * 2 + 256);
        let json_cap_before = json_buf.capacity();
        let json_ptr_before = json_buf.as_ptr();
        snap_a.to_deterministic_json_into(&mut json_buf, pretty);
        assert_eq!(json_buf, snap_json);
        snap_a.to_deterministic_json_into(&mut json_buf, pretty);
        assert_eq!(json_buf, snap_json);
        assert_eq!(json_buf.capacity(), json_cap_before);
        assert_eq!(json_buf.as_ptr(), json_ptr_before);
        let decoded_snap_json =
            I18nVariantRuntimeSnapshot::from_json_str(&json_buf).expect("decode snap json");
        assert_eq!(decoded_snap_json, snap_a);
    }

    let rep_ron = report_a.to_canonical_ron().expect("report ron");
    let mut rep_ron_buf = String::with_capacity(rep_ron.len() * 2 + 128);
    let rep_cap_before = rep_ron_buf.capacity();
    let rep_ptr_before = rep_ron_buf.as_ptr();
    report_a
        .to_canonical_ron_into(&mut rep_ron_buf)
        .expect("report ron into");
    assert_eq!(rep_ron_buf, rep_ron);
    assert_eq!(rep_ron_buf.capacity(), rep_cap_before);
    assert_eq!(rep_ron_buf.as_ptr(), rep_ptr_before);
    assert_eq!(
        I18nVariantChangeReport::from_ron_str(&rep_ron_buf).expect("decode report ron"),
        report_a
    );

    let rep_json = report_a.to_deterministic_json(true);
    let mut rep_json_buf = String::with_capacity(rep_json.len() * 2 + 128);
    let rep_jcap_before = rep_json_buf.capacity();
    let rep_jptr_before = rep_json_buf.as_ptr();
    report_a.to_deterministic_json_into(&mut rep_json_buf, true);
    assert_eq!(rep_json_buf, rep_json);
    assert_eq!(rep_json_buf.capacity(), rep_jcap_before);
    assert_eq!(rep_json_buf.as_ptr(), rep_jptr_before);
    assert_eq!(
        I18nVariantChangeReport::from_json_str(&rep_json_buf).expect("decode report json"),
        report_a
    );
}
