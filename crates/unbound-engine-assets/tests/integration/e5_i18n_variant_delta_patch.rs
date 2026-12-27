use std::collections::BTreeSet;

use unbound_engine_assets::{
    AssetVariantEntry, AssetVariantKind, I18N_VARIANT_DELTA_SCHEMA_VERSION, I18nFallbackChainDelta,
    I18nVariantConstraint, I18nVariantConstraintDelta, I18nVariantDeltaDiagnosticCode,
    I18nVariantDeltaDiagnosticSeverity, I18nVariantDeltaError, I18nVariantDeltaOpKind,
    I18nVariantDeltaPatch, I18nVariantDeltaRollbackPlan, I18nVariantEntryDelta, I18nVariantKey,
    I18nVariantManifest, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MountLayerOrigin, MountLayerTier, VariantPlatformTarget,
    VariantQualityTier, apply_i18n_variant_delta, apply_i18n_variant_delta_cloned, blake3_hex,
    diagnose_i18n_variant_delta, plan_i18n_variant_delta, verify_i18n_variant_delta,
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

fn build_base_manifest(reverse_order: bool) -> I18nVariantManifest {
    let mut registered = vec![
        ("ui/banner.png", AssetVariantKind::Texture),
        ("audio/intro.ogg", AssetVariantKind::Audio),
        ("subs/ch1.srt", AssetVariantKind::Subtitle),
    ];
    let mut entries = vec![
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "en-US",
            "ui/en-US/banner.png",
            base_layer(),
            blake3_hex(b"banner-en-v1"),
            10_240,
        )
        .expect("banner en"),
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "zh-Hant",
            "ui/zh-Hant/banner.png",
            dlc_layer("dlc.zh_pack", 10),
            blake3_hex(b"banner-zh-hant-v1"),
            12_000,
        )
        .expect("banner zh-hant"),
        AssetVariantEntry::new(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "audio/en-US/intro.ogg",
            base_layer(),
            blake3_hex(b"audio-en-v1"),
            64_000,
        )
        .expect("audio en"),
        AssetVariantEntry::new(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "ja-JP",
            "audio/ja-JP/intro.ogg",
            mod_layer("mod.ja_voice", 5),
            blake3_hex(b"audio-ja-v1"),
            72_000,
        )
        .expect("audio ja"),
        AssetVariantEntry::new(
            "subs/ch1.srt",
            AssetVariantKind::Subtitle,
            "en-US",
            "subs/en-US/ch1.srt",
            base_layer(),
            blake3_hex(b"subs-en-v1"),
            2_048,
        )
        .expect("subs en"),
    ];
    let mut fallbacks = vec![
        (
            String::from("zh-Hant-HK"),
            vec![String::from("zh-Hant"), String::from("en-US")],
        ),
        (String::from("ja-JP"), vec![String::from("en-US")]),
    ];
    let mut constraints = vec![
        (
            I18nVariantKey::new("ui/banner.png", "en-US", "base"),
            I18nVariantConstraint::new(
                [VariantPlatformTarget::Windows, VariantPlatformTarget::Linux],
                VariantQualityTier::Low,
                VariantQualityTier::High,
                Some(32_768),
            )
            .expect("banner en constraint"),
        ),
        (
            I18nVariantKey::new("audio/intro.ogg", "ja-JP", "mod.ja_voice"),
            I18nVariantConstraint::new(
                [VariantPlatformTarget::Windows],
                VariantQualityTier::Medium,
                VariantQualityTier::Ultra,
                Some(128_000),
            )
            .expect("audio ja constraint"),
        ),
    ];

    if reverse_order {
        registered.reverse();
        entries.reverse();
        fallbacks.reverse();
        constraints.reverse();
    }

    let mut builder = I18nVariantManifest::builder().with_default_locale("en-US");
    for (path, kind) in registered {
        builder = builder.register_logical_asset(path, kind);
    }
    builder
        .add_variants(entries)
        .set_fallback_chains(fallbacks)
        .set_variant_constraints(constraints)
        .build()
        .expect("build base manifest")
}

fn build_target_manifest(reverse_order: bool) -> I18nVariantManifest {
    let mut registered = vec![
        ("ui/banner.png", AssetVariantKind::Texture),
        ("audio/intro.ogg", AssetVariantKind::Audio),
        ("ui/hud_layout.ron", AssetVariantKind::Layout),
    ];
    let mut entries = vec![
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "en-US",
            "ui/en-US/banner.png",
            base_layer(),
            blake3_hex(b"banner-en-v1"),
            10_240,
        )
        .expect("banner en unchanged"),
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "zh-Hant",
            "ui/zh-Hant/banner_v2.png",
            dlc_layer("dlc.zh_pack", 10),
            blake3_hex(b"banner-zh-hant-v2"),
            14_400,
        )
        .expect("banner zh-hant modified"),
        AssetVariantEntry::new(
            "ui/banner.png",
            AssetVariantKind::Texture,
            "ko-KR",
            "ui/ko-KR/banner.png",
            patch_layer("patch.ko_art", 20),
            blake3_hex(b"banner-ko-v1"),
            11_500,
        )
        .expect("banner ko added"),
        AssetVariantEntry::new(
            "audio/intro.ogg",
            AssetVariantKind::Audio,
            "en-US",
            "audio/en-US/intro.ogg",
            base_layer(),
            blake3_hex(b"audio-en-v1"),
            64_000,
        )
        .expect("audio en unchanged"),
        AssetVariantEntry::new(
            "ui/hud_layout.ron",
            AssetVariantKind::Layout,
            "zh-Hant",
            "ui/zh-Hant/hud_layout.ron",
            base_layer(),
            blake3_hex(b"hud-zh-hant-v1"),
            4_096,
        )
        .expect("hud layout added"),
    ];
    let mut fallbacks = vec![
        (String::from("zh-Hant-HK"), vec![String::from("zh-Hant")]),
        (
            String::from("ko-KR"),
            vec![String::from("zh-Hant"), String::from("en-US")],
        ),
    ];
    let mut constraints = vec![
        (
            I18nVariantKey::new("ui/banner.png", "en-US", "base"),
            I18nVariantConstraint::new(
                [
                    VariantPlatformTarget::Windows,
                    VariantPlatformTarget::Linux,
                    VariantPlatformTarget::SteamDeck,
                ],
                VariantQualityTier::Medium,
                VariantQualityTier::Ultra,
                Some(65_536),
            )
            .expect("banner en constraint updated"),
        ),
        (
            I18nVariantKey::new("ui/banner.png", "ko-KR", "patch.ko_art"),
            I18nVariantConstraint::new(
                [VariantPlatformTarget::Windows, VariantPlatformTarget::MacOs],
                VariantQualityTier::Low,
                VariantQualityTier::Ultra,
                Some(32_768),
            )
            .expect("banner ko constraint added"),
        ),
    ];

    if reverse_order {
        registered.reverse();
        entries.reverse();
        fallbacks.reverse();
        constraints.reverse();
    }

    let mut builder = I18nVariantManifest::builder().with_default_locale("zh-Hant");
    for (path, kind) in registered {
        builder = builder.register_logical_asset(path, kind);
    }
    builder
        .add_variants(entries)
        .set_fallback_chains(fallbacks)
        .set_variant_constraints(constraints)
        .build()
        .expect("build target manifest")
}

#[test]
fn plan_verify_apply_and_rollback_match_target_manifest_byte_for_byte() {
    let base = build_base_manifest(false);
    let target = build_target_manifest(false);

    let patch = plan_i18n_variant_delta(&base, &target, 7).expect("plan delta");
    assert_eq!(patch.schema_version, I18N_VARIANT_DELTA_SCHEMA_VERSION);
    assert_eq!(patch.logical_patch_version, 7);
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.base_default_locale, "en-US");
    assert_eq!(patch.target_default_locale, "zh-Hant");
    assert_eq!(patch.stats.registered_assets_added, 1);
    assert_eq!(patch.stats.registered_assets_removed, 1);
    assert_eq!(patch.stats.registered_assets_unchanged, 2);
    assert_eq!(patch.stats.variants_added, 2);
    assert_eq!(patch.stats.variants_modified, 1);
    assert_eq!(patch.stats.variants_removed, 2);
    assert_eq!(patch.stats.variants_unchanged, 2);
    assert_eq!(patch.stats.fallback_chains_added, 1);
    assert_eq!(patch.stats.fallback_chains_modified, 1);
    assert_eq!(patch.stats.fallback_chains_removed, 1);
    assert_eq!(patch.stats.constraints_added, 1);
    assert_eq!(patch.stats.constraints_modified, 1);
    assert_eq!(patch.stats.constraints_removed, 1);
    assert_eq!(
        patch.stats.patch_variant_payload_bytes,
        14_400 + 11_500 + 4_096
    );

    let diag = diagnose_i18n_variant_delta(&base, &patch);
    assert!(!diag.has_errors(), "unexpected diagnostics: {diag:?}");
    assert!(diag.verify_self_digest());

    let dry_run = verify_i18n_variant_delta(&base, &patch).expect("verify dry run");
    assert!(dry_run.verify_self_digest());
    assert_eq!(dry_run.logical_patch_version, 7);
    assert_eq!(
        dry_run.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    let (cloned_next, cloned_outcome) =
        apply_i18n_variant_delta_cloned(&base, &patch).expect("apply cloned");
    assert_eq!(cloned_next, target);
    assert_eq!(cloned_outcome.verification, dry_run);
    assert!(cloned_outcome.rollback.verify_self_digest());

    let mut actual = base.clone();
    let applied = apply_i18n_variant_delta(&mut actual, &patch).expect("apply in place");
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

    let rollback_outcome = apply_i18n_variant_delta(&mut actual, &applied.rollback.inverse_patch)
        .expect("apply inverse rollback patch");
    assert!(rollback_outcome.verification.verify_self_digest());
    assert_eq!(actual, base);
    assert_eq!(
        actual.to_canonical_ron().expect("rolled back ron"),
        base.to_canonical_ron().expect("base ron")
    );
}

#[test]
fn rejects_drift_tamper_duplicates_dangling_fallback_bad_constraints_and_preserves_atomicity() {
    let base = build_base_manifest(false);
    let target = build_target_manifest(false);
    let valid_patch = plan_i18n_variant_delta(&base, &target, 2).expect("plan valid");

    assert!(matches!(
        plan_i18n_variant_delta(&base, &target, 0),
        Err(I18nVariantDeltaError::InvalidPatchVersion { version: 0 })
    ));

    let mut drifted_base = I18nVariantManifest::builder()
        .with_default_locale("en-US")
        .register_logical_asset("ui/banner.png", AssetVariantKind::Texture)
        .add_variant(
            AssetVariantEntry::new(
                "ui/banner.png",
                AssetVariantKind::Texture,
                "en-US",
                "ui/en-US/banner_drifted.png",
                base_layer(),
                blake3_hex(b"drifted"),
                999,
            )
            .expect("drifted entry"),
        )
        .build()
        .expect("drifted manifest");
    let drifted_snapshot = drifted_base.clone();
    assert!(matches!(
        apply_i18n_variant_delta(&mut drifted_base, &valid_patch),
        Err(I18nVariantDeltaError::BaseDigestMismatch { .. })
    ));
    assert_eq!(drifted_base, drifted_snapshot);

    let drift_diag = diagnose_i18n_variant_delta(&drifted_base, &valid_patch);
    assert!(drift_diag.has_errors());
    assert!(drift_diag.diagnostics.iter().any(|d| {
        d.code == I18nVariantDeltaDiagnosticCode::BaseDigestMismatch
            && d.severity == I18nVariantDeltaDiagnosticSeverity::Error
    }));

    let mut tampered = valid_patch.clone();
    tampered.patch_digest_blake3[0] ^= 0xff;
    let mut untouched = base.clone();
    assert!(matches!(
        apply_i18n_variant_delta(&mut untouched, &tampered),
        Err(I18nVariantDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(untouched, base);

    let mut non_canonical_locale = valid_patch.clone();
    non_canonical_locale.target_default_locale = String::from("zh_hant");
    assert!(matches!(
        apply_i18n_variant_delta(&mut untouched, &non_canonical_locale),
        Err(I18nVariantDeltaError::InvalidLocale { .. })
    ));
    assert_eq!(untouched, base);

    let mut duplicate_variant = valid_patch.clone();
    let dup = duplicate_variant.variant_deltas[0].clone();
    duplicate_variant.variant_deltas.insert(1, dup);
    let dup_diag = diagnose_i18n_variant_delta(&base, &duplicate_variant);
    assert!(
        dup_diag
            .diagnostics
            .iter()
            .any(|d| { d.code == I18nVariantDeltaDiagnosticCode::DuplicateVariantKey })
    );
    assert!(matches!(
        apply_i18n_variant_delta(&mut untouched, &duplicate_variant),
        Err(I18nVariantDeltaError::DuplicateVariantKey { .. })
    ));
    assert_eq!(untouched, base);

    let dangling_manifest = I18nVariantManifest::builder()
        .with_default_locale("en-US")
        .set_fallback_chain("fr-CA", [String::from("fr-FR")])
        .build();
    assert!(matches!(
        dangling_manifest,
        Err(I18nVariantDeltaError::DanglingFallbackChain { .. })
    ));

    let cyclic_manifest = I18nVariantManifest::builder()
        .with_default_locale("en-US")
        .set_fallback_chain("fr-CA", [String::from("fr-FR")])
        .set_fallback_chain("fr-FR", [String::from("fr-CA")])
        .build();
    assert!(matches!(
        cyclic_manifest,
        Err(I18nVariantDeltaError::DanglingFallbackChain { .. })
    ));

    let mut bad_fb_patch = valid_patch.clone();
    bad_fb_patch
        .fallback_chain_deltas
        .push(I18nFallbackChainDelta {
            locale_tag: String::from("zz-ZZ"),
            op: I18nVariantDeltaOpKind::Add,
            base_chain: None,
            target_chain: Some(vec![String::from("zz-ZZ")]),
        });
    assert!(matches!(
        apply_i18n_variant_delta(&mut untouched, &bad_fb_patch),
        Err(I18nVariantDeltaError::DanglingFallbackChain { .. })
    ));
    assert_eq!(untouched, base);

    assert!(matches!(
        I18nVariantConstraint::new(
            BTreeSet::new(),
            VariantQualityTier::Low,
            VariantQualityTier::High,
            None,
        ),
        Err(I18nVariantDeltaError::InvalidConstraint { .. })
    ));
    assert!(matches!(
        I18nVariantConstraint::new(
            [VariantPlatformTarget::Windows],
            VariantQualityTier::Ultra,
            VariantQualityTier::Low,
            None,
        ),
        Err(I18nVariantDeltaError::InvalidConstraint { .. })
    ));
    assert!(matches!(
        I18nVariantConstraint::new(
            [VariantPlatformTarget::Windows],
            VariantQualityTier::Low,
            VariantQualityTier::High,
            Some(0),
        ),
        Err(I18nVariantDeltaError::InvalidConstraint { .. })
    ));

    let mut bad_constraint_patch = valid_patch.clone();
    bad_constraint_patch
        .constraint_deltas
        .push(I18nVariantConstraintDelta {
            key: I18nVariantKey::new("zzz/missing.png", "en-US", "base"),
            op: I18nVariantDeltaOpKind::Add,
            base_constraint: None,
            target_constraint: Some(I18nVariantConstraint {
                platforms: BTreeSet::new(),
                min_quality: VariantQualityTier::High,
                max_quality: VariantQualityTier::Low,
                max_byte_size: Some(0),
            }),
        });
    assert!(matches!(
        apply_i18n_variant_delta(&mut untouched, &bad_constraint_patch),
        Err(I18nVariantDeltaError::InvalidConstraint { .. })
    ));
    assert_eq!(untouched, base);

    let mut conflict_entry_patch = valid_patch;
    conflict_entry_patch
        .variant_deltas
        .push(I18nVariantEntryDelta {
            key: I18nVariantKey::new("zzz/conflict.png", "en-US", "base"),
            op: I18nVariantDeltaOpKind::Remove,
            base_entry: Some(
                AssetVariantEntry::new(
                    "zzz/conflict.png",
                    AssetVariantKind::Texture,
                    "en-US",
                    "zzz/en-US/conflict.png",
                    base_layer(),
                    blake3_hex(b"missing"),
                    128,
                )
                .expect("entry"),
            ),
            target_entry: None,
        });
    let conflict_diag = diagnose_i18n_variant_delta(&base, &conflict_entry_patch);
    assert!(
        conflict_diag
            .diagnostics
            .iter()
            .any(|d| { d.code == I18nVariantDeltaDiagnosticCode::PreconditionDrift })
    );
    assert_eq!(untouched, base);
}

#[test]
fn cross_order_crlf_lf_ron_json_and_into_buffer_reuse_are_byte_identical() {
    let base_fwd = build_base_manifest(false);
    let base_rev = build_base_manifest(true);
    let target_fwd = build_target_manifest(false);
    let target_rev = build_target_manifest(true);
    assert_eq!(base_fwd, base_rev);
    assert_eq!(target_fwd, target_rev);

    let patch_a = plan_i18n_variant_delta(&base_fwd, &target_fwd, 42).expect("patch a");
    let patch_b = plan_i18n_variant_delta(&base_rev, &target_rev, 42).expect("patch b");
    assert_eq!(patch_a, patch_b);

    let ron_a = patch_a.to_canonical_ron().expect("ron a");
    let mut ron_buf = String::from("dirty-stale-ron-buffer");
    patch_b
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_a, ron_buf);
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));

    let ron_crlf = ron_a.replace('\n', "\r\n");
    let parsed_lf = I18nVariantDeltaPatch::from_ron_str(&ron_a).expect("parse lf ron");
    let parsed_crlf = I18nVariantDeltaPatch::from_ron_str(&ron_crlf).expect("parse crlf ron");
    assert_eq!(parsed_lf, patch_a);
    assert_eq!(parsed_crlf, patch_a);
    assert_eq!(parsed_crlf.to_canonical_ron().expect("re-ron"), ron_a);

    let json_pretty_a = patch_a.to_deterministic_json(true);
    let mut json_buf = String::from("dirty-stale-json-buffer");
    patch_b.to_deterministic_json_into(&mut json_buf, true);
    assert_eq!(json_pretty_a, json_buf);
    assert!(!json_pretty_a.contains('\r'));
    assert!(json_pretty_a.ends_with('\n'));

    let json_pretty_crlf = json_pretty_a.replace('\n', "\r\n");
    assert_eq!(
        I18nVariantDeltaPatch::from_json_str(&json_pretty_a).expect("parse pretty json"),
        patch_a
    );
    assert_eq!(
        I18nVariantDeltaPatch::from_json_str(&json_pretty_crlf).expect("parse crlf pretty json"),
        patch_a
    );

    let json_compact_a = patch_a.to_deterministic_json(false);
    patch_b.to_deterministic_json_into(&mut json_buf, false);
    assert_eq!(json_compact_a, json_buf);
    assert_eq!(
        I18nVariantDeltaPatch::from_json_str(&json_compact_a).expect("parse compact json"),
        patch_a
    );

    let manifest_ron = base_fwd.to_canonical_ron().expect("manifest ron");
    let mut manifest_buf = String::from("dirty-manifest-ron");
    base_rev
        .to_canonical_ron_into(&mut manifest_buf)
        .expect("manifest ron into");
    assert_eq!(manifest_ron, manifest_buf);
    assert_eq!(
        I18nVariantManifest::from_ron_str(&manifest_ron.replace('\n', "\r\n"))
            .expect("manifest crlf ron"),
        base_fwd
    );

    let manifest_json = base_fwd.to_deterministic_json(true);
    base_rev.to_deterministic_json_into(&mut manifest_buf, true);
    assert_eq!(manifest_json, manifest_buf);
    assert_eq!(
        I18nVariantManifest::from_json_str(&manifest_json.replace('\n', "\r\n"))
            .expect("manifest crlf json"),
        base_fwd
    );

    let (_, outcome) = apply_i18n_variant_delta_cloned(&base_fwd, &patch_a).expect("apply");
    let rb_ron = outcome.rollback.to_canonical_ron().expect("rb ron");
    let mut rb_buf = String::from("dirty-rb-buffer");
    outcome
        .rollback
        .to_canonical_ron_into(&mut rb_buf)
        .expect("rb ron into");
    assert_eq!(rb_ron, rb_buf);
    assert_eq!(
        I18nVariantDeltaRollbackPlan::from_ron_str(&rb_ron).expect("rb ron roundtrip"),
        outcome.rollback
    );

    let rb_json = outcome.rollback.to_deterministic_json(true);
    outcome
        .rollback
        .to_deterministic_json_into(&mut rb_buf, true);
    assert_eq!(rb_json, rb_buf);
    assert_eq!(
        I18nVariantDeltaRollbackPlan::from_json_str(&rb_json).expect("rb json roundtrip"),
        outcome.rollback
    );

    let unknown_field_json = json_compact_a.replacen('{', "{\"rogue_field\":1,", 1);
    assert!(matches!(
        I18nVariantDeltaPatch::from_json_str(&unknown_field_json),
        Err(I18nVariantDeltaError::Deserialize { format: "JSON", .. })
    ));
    let unknown_field_ron = ron_a.replacen('(', "(rogue_field: 1, ", 1);
    assert!(matches!(
        I18nVariantDeltaPatch::from_ron_str(&unknown_field_ron),
        Err(I18nVariantDeltaError::Deserialize { format: "RON", .. })
    ));
}
