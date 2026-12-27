use unbound_engine_assets::{
    CodepointRange, FontAssetDescriptor, FontEntryPolicyConstraint,
    FontFallbackDeltaDiagnosticCode, FontFallbackDeltaError, FontFallbackDeltaPatch,
    FontFallbackDeltaPreflightOptions, FontFallbackDeltaRollbackPlan, FontFallbackPolicyManifest,
    FontPlatformConstraint, FontPlatformTarget, FontRole, FontScript, FontScriptCoveragePolicy,
    UnicodeRangeSet, apply_i18n_font_fallback_delta, apply_i18n_font_fallback_delta_cloned,
    apply_i18n_font_fallback_delta_rollback, apply_i18n_font_fallback_delta_rollback_cloned,
    diagnose_i18n_font_fallback_delta, plan_i18n_font_fallback_delta,
    verify_i18n_font_fallback_delta,
};

fn font_desc(
    id: &str,
    path: &str,
    role: FontRole,
    scripts: &[FontScript],
    locales: &[&str],
    ranges: &[(u32, u32)],
) -> FontAssetDescriptor {
    let coverage = UnicodeRangeSet::from_ranges(
        ranges
            .iter()
            .map(|&(start, end)| CodepointRange::new(start, end).expect("valid range")),
    )
    .expect("valid range set");
    FontAssetDescriptor::new(id, path, id, role, coverage)
        .expect("valid font descriptor")
        .with_scripts(scripts.iter().copied())
        .with_locales(locales.iter().copied())
        .expect("valid locales")
}

fn range_set(ranges: &[(u32, u32)]) -> UnicodeRangeSet {
    UnicodeRangeSet::from_ranges(
        ranges
            .iter()
            .map(|&(start, end)| CodepointRange::new(start, end).expect("valid range")),
    )
    .expect("valid range set")
}

fn build_base_manifest() -> FontFallbackPolicyManifest {
    let latin_ui = font_desc(
        "ui-latin",
        "fonts/ui_latin.ttf",
        FontRole::Primary,
        &[FontScript::Latin],
        &["en-US", "en"],
        &[(0x0020, 0x007E), (0x00A0, 0x00FF)],
    );
    let cjk_sc = font_desc(
        "cjk-sc",
        "fonts/noto_cjk_sc.otf",
        FontRole::ScriptFallback,
        &[FontScript::HanSimplified],
        &["zh-Hans", "zh-CN"],
        &[(0x4E00, 0x5200), (0x3000, 0x303F)],
    );
    let jp_kana = font_desc(
        "jp-kana",
        "fonts/noto_jp.otf",
        FontRole::ScriptFallback,
        &[FontScript::Japanese],
        &["ja-JP"],
        &[(0x3040, 0x309F), (0x30A0, 0x30FF)],
    );
    let fallback_uni = font_desc(
        "fallback-uni",
        "fonts/unifont_min.ttf",
        FontRole::LastResort,
        &[
            FontScript::Latin,
            FontScript::HanSimplified,
            FontScript::Common,
        ],
        &[],
        &[(0x0020, 0x007E), (0x2000, 0x206F)],
    );

    let latin_constraint = FontEntryPolicyConstraint::new(
        10,
        300,
        700,
        range_set(&[(0x0020, 0x007E)]),
        [FontPlatformTarget::Windows, FontPlatformTarget::Linux],
    )
    .expect("latin constraint");
    let cjk_constraint = FontEntryPolicyConstraint::new(
        20,
        400,
        600,
        range_set(&[(0x4E00, 0x5000)]),
        [FontPlatformTarget::Windows, FontPlatformTarget::Linux],
    )
    .expect("cjk constraint");

    let win_platform =
        FontPlatformConstraint::new(["fallback-uni"], std::iter::empty::<&str>(), 6, Some(16))
            .expect("win platform");

    let han_policy = FontScriptCoveragePolicy::new(range_set(&[(0x4E00, 0x50FF)]), 9_000, true)
        .expect("han policy");
    let latin_policy = FontScriptCoveragePolicy::new(range_set(&[(0x0020, 0x007E)]), 10_000, true)
        .expect("latin policy");

    FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .with_default_fallback_font("fallback-uni")
        .add_fonts([latin_ui, cjk_sc, jp_kana, fallback_uni])
        .add_locale_rule("en-US", ["ui-latin"])
        .add_locale_rule("zh-CN", ["cjk-sc", "ui-latin"])
        .add_locale_rule("ja-JP", ["jp-kana", "cjk-sc"])
        .add_script_fallback(FontScript::Latin, ["ui-latin"])
        .add_script_fallback(FontScript::HanSimplified, ["cjk-sc"])
        .add_script_fallback(FontScript::Japanese, ["jp-kana"])
        .set_global_fallbacks(["fallback-uni"])
        .set_locale_fallback_chain("zh-CN", ["zh-Hans", "en-US"])
        .set_locale_fallback_chain("ja-JP", ["en-US"])
        .set_font_entry_constraint("ui-latin", latin_constraint)
        .set_font_entry_constraint("cjk-sc", cjk_constraint)
        .set_platform_constraint(FontPlatformTarget::Windows, win_platform)
        .set_script_coverage_policy(FontScript::HanSimplified, han_policy)
        .set_script_coverage_policy(FontScript::Latin, latin_policy)
        .build()
        .expect("build base manifest")
}

fn build_target_manifest() -> FontFallbackPolicyManifest {
    let latin_ui = font_desc(
        "ui-latin",
        "fonts/ui_latin_v2.ttf",
        FontRole::Primary,
        &[FontScript::Latin],
        &["en-US", "en-GB", "en"],
        &[(0x0020, 0x007E), (0x00A0, 0x017F)],
    );
    let cjk_sc = font_desc(
        "cjk-sc",
        "fonts/noto_cjk_sc_v2.otf",
        FontRole::ScriptFallback,
        &[FontScript::HanSimplified],
        &["zh-Hans", "zh-CN"],
        &[(0x4E00, 0x5500), (0x3000, 0x303F)],
    );
    let cjk_tc = font_desc(
        "cjk-tc",
        "fonts/noto_cjk_tc.otf",
        FontRole::ScriptFallback,
        &[FontScript::HanSimplified],
        &["zh-Hant", "zh-TW"],
        &[(0x4E00, 0x5600), (0x3000, 0x303F)],
    );
    let fallback_uni = font_desc(
        "fallback-uni",
        "fonts/unifont_min.ttf",
        FontRole::LastResort,
        &[
            FontScript::Latin,
            FontScript::HanSimplified,
            FontScript::Common,
        ],
        &[],
        &[(0x0020, 0x007E), (0x2000, 0x206F)],
    );

    let latin_constraint = FontEntryPolicyConstraint::new(
        5,
        200,
        800,
        range_set(&[(0x0020, 0x007E)]),
        [
            FontPlatformTarget::Windows,
            FontPlatformTarget::Linux,
            FontPlatformTarget::SteamDeck,
        ],
    )
    .expect("latin constraint v2");
    let cjk_tc_constraint = FontEntryPolicyConstraint::new(
        15,
        400,
        700,
        range_set(&[(0x4E00, 0x5100)]),
        [FontPlatformTarget::Windows, FontPlatformTarget::SteamDeck],
    )
    .expect("cjk tc constraint");

    let win_platform =
        FontPlatformConstraint::new(["fallback-uni"], std::iter::empty::<&str>(), 8, Some(24))
            .expect("win platform v2");
    let deck_platform = FontPlatformConstraint::new(
        ["ui-latin", "fallback-uni"],
        std::iter::empty::<&str>(),
        6,
        Some(12),
    )
    .expect("deck platform");

    let han_policy = FontScriptCoveragePolicy::new(range_set(&[(0x4E00, 0x50FF)]), 9_500, true)
        .expect("han policy v2");
    let latin_policy = FontScriptCoveragePolicy::new(range_set(&[(0x0020, 0x007E)]), 10_000, true)
        .expect("latin policy");

    FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .with_default_fallback_font("fallback-uni")
        .add_fonts([latin_ui, cjk_sc, cjk_tc, fallback_uni])
        .add_locale_rule("en-US", ["ui-latin"])
        .add_locale_rule("zh-CN", ["cjk-sc", "ui-latin"])
        .add_locale_rule("zh-TW", ["cjk-tc", "cjk-sc", "ui-latin"])
        .add_script_fallback(FontScript::Latin, ["ui-latin"])
        .add_script_fallback(FontScript::HanSimplified, ["cjk-sc", "cjk-tc"])
        .set_global_fallbacks(["ui-latin", "fallback-uni"])
        .set_locale_fallback_chain("zh-CN", ["zh-Hans", "en-US"])
        .set_locale_fallback_chain("zh-TW", ["zh-Hant", "zh-CN", "en-US"])
        .set_font_entry_constraint("ui-latin", latin_constraint)
        .set_font_entry_constraint("cjk-tc", cjk_tc_constraint)
        .set_platform_constraint(FontPlatformTarget::Windows, win_platform)
        .set_platform_constraint(FontPlatformTarget::SteamDeck, deck_platform)
        .set_script_coverage_policy(FontScript::HanSimplified, han_policy)
        .set_script_coverage_policy(FontScript::Latin, latin_policy)
        .build()
        .expect("build target manifest")
}

#[test]
fn e5_end_to_end_plan_preflight_apply_and_rollback_lifecycle() {
    let base = build_base_manifest();
    let target = build_target_manifest();

    let patch = plan_i18n_font_fallback_delta(&base, &target, 7).expect("plan delta");
    assert_eq!(patch.logical_patch_version, 7);
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.stats.fonts_added, 1);
    assert_eq!(patch.stats.fonts_modified, 2);
    assert_eq!(patch.stats.fonts_removed, 1);
    assert_eq!(patch.stats.fonts_unchanged, 1);
    assert!(patch.stats.global_fallbacks_changed);
    assert!(patch.stats.net_covered_codepoint_delta > 0);

    let diag = diagnose_i18n_font_fallback_delta(&base, &patch);
    assert!(!diag.has_errors(), "unexpected diagnostics: {diag:?}");
    assert!(diag.verify_self_digest());

    let verified = verify_i18n_font_fallback_delta(&base, &patch).expect("preflight verify");
    assert!(verified.verify_self_digest());
    assert_eq!(
        verified.simulated_target_digest_blake3,
        target.manifest_digest_blake3
    );

    let (cloned_applied, cloned_outcome) =
        apply_i18n_font_fallback_delta_cloned(&base, &patch).expect("apply cloned");
    assert_eq!(cloned_applied, target);
    assert_eq!(cloned_outcome.verification, verified);
    assert!(cloned_outcome.rollback.verify_self_digest());
    cloned_outcome
        .rollback
        .validate_integrity()
        .expect("rollback integrity");

    let mut working = base.clone();
    let outcome = apply_i18n_font_fallback_delta(&mut working, &patch).expect("apply in-place");
    assert_eq!(working, target);
    assert_eq!(outcome, cloned_outcome);

    // Rollback cloned and in-place must both restore base manifest identically.
    let (rolled_back_cloned, rb_report_cloned) =
        apply_i18n_font_fallback_delta_rollback_cloned(&working, &outcome.rollback)
            .expect("rollback cloned");
    assert_eq!(rolled_back_cloned, base);
    assert!(rb_report_cloned.verify_self_digest());

    let rb_report = apply_i18n_font_fallback_delta_rollback(&mut working, &outcome.rollback)
        .expect("rollback in-place");
    assert_eq!(working, base);
    assert_eq!(rb_report, rb_report_cloned);
}

#[test]
fn e5_cross_input_order_determinism_is_byte_identical() {
    let base_a = build_base_manifest();
    let target_a = build_target_manifest();

    // Build equivalent base & target with reversed insertion orders for all collections.
    let base_b = FontFallbackPolicyManifest::builder()
        .with_default_locale("en_us")
        .with_default_fallback_font("fallback-uni")
        .add_fonts([
            font_desc(
                "fallback-uni",
                "fonts/unifont_min.ttf",
                FontRole::LastResort,
                &[
                    FontScript::Common,
                    FontScript::HanSimplified,
                    FontScript::Latin,
                ],
                &[],
                &[(0x2000, 0x206F), (0x0020, 0x007E)],
            ),
            font_desc(
                "jp-kana",
                "fonts/noto_jp.otf",
                FontRole::ScriptFallback,
                &[FontScript::Japanese],
                &["ja_jp"],
                &[(0x30A0, 0x30FF), (0x3040, 0x309F)],
            ),
            font_desc(
                "cjk-sc",
                "fonts/noto_cjk_sc.otf",
                FontRole::ScriptFallback,
                &[FontScript::HanSimplified],
                &["zh_cn", "zh_hans"],
                &[(0x3000, 0x303F), (0x4E00, 0x5200)],
            ),
            font_desc(
                "ui-latin",
                "fonts/ui_latin.ttf",
                FontRole::Primary,
                &[FontScript::Latin],
                &["en", "en_us"],
                &[(0x00A0, 0x00FF), (0x0020, 0x007E)],
            ),
        ])
        .add_locale_rule("ja_jp", ["jp-kana", "cjk-sc"])
        .add_locale_rule("zh_cn", ["cjk-sc", "ui-latin"])
        .add_locale_rule("en_us", ["ui-latin"])
        .add_script_fallback(FontScript::Japanese, ["jp-kana"])
        .add_script_fallback(FontScript::HanSimplified, ["cjk-sc"])
        .add_script_fallback(FontScript::Latin, ["ui-latin"])
        .set_global_fallbacks(["fallback-uni"])
        .set_locale_fallback_chain("ja_jp", ["en_us"])
        .set_locale_fallback_chain("zh_cn", ["zh_hans", "en_us"])
        .set_font_entry_constraint(
            "cjk-sc",
            FontEntryPolicyConstraint::new(
                20,
                400,
                600,
                range_set(&[(0x4E00, 0x5000)]),
                [FontPlatformTarget::Linux, FontPlatformTarget::Windows],
            )
            .expect("cjk"),
        )
        .set_font_entry_constraint(
            "ui-latin",
            FontEntryPolicyConstraint::new(
                10,
                300,
                700,
                range_set(&[(0x0020, 0x007E)]),
                [FontPlatformTarget::Linux, FontPlatformTarget::Windows],
            )
            .expect("latin"),
        )
        .set_platform_constraint(
            FontPlatformTarget::Windows,
            FontPlatformConstraint::new(["fallback-uni"], std::iter::empty::<&str>(), 6, Some(16))
                .expect("win"),
        )
        .set_script_coverage_policy(
            FontScript::Latin,
            FontScriptCoveragePolicy::new(range_set(&[(0x0020, 0x007E)]), 10_000, true)
                .expect("latin policy"),
        )
        .set_script_coverage_policy(
            FontScript::HanSimplified,
            FontScriptCoveragePolicy::new(range_set(&[(0x4E00, 0x50FF)]), 9_000, true)
                .expect("han policy"),
        )
        .build()
        .expect("build base_b");

    assert_eq!(base_a.manifest_digest_blake3, base_b.manifest_digest_blake3);
    assert_eq!(
        base_a.to_canonical_ron().expect("ron a"),
        base_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        base_a.to_deterministic_json(true),
        base_b.to_deterministic_json(true)
    );

    let patch_a = plan_i18n_font_fallback_delta(&base_a, &target_a, 3).expect("patch a");
    let patch_b = plan_i18n_font_fallback_delta(&base_b, &target_a, 3).expect("patch b");
    assert_eq!(patch_a.patch_digest_blake3, patch_b.patch_digest_blake3);
    assert_eq!(
        patch_a.to_canonical_ron().expect("patch ron a"),
        patch_b.to_canonical_ron().expect("patch ron b")
    );
    assert_eq!(
        patch_a.to_deterministic_json(false),
        patch_b.to_deterministic_json(false)
    );
}

#[test]
fn e5_strict_lf_ron_json_roundtrip_crlf_and_buffer_reuse() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let patch = plan_i18n_font_fallback_delta(&base, &target, 4).expect("plan");
    let (_, outcome) = apply_i18n_font_fallback_delta_cloned(&base, &patch).expect("apply");

    // Buffer reuse via *_into(&mut String) with pre-existing junk content.
    let mut buf = String::from("PREEXISTING_GARBAGE_DATA");
    base.to_canonical_ron_into(&mut buf).expect("manifest ron");
    assert!(buf.ends_with('\n'));
    assert!(!buf.contains("\r\n"));
    let crlf_manifest_ron = buf.replace('\n', "\r\n");
    let parsed_manifest_ron =
        FontFallbackPolicyManifest::from_ron_str(&crlf_manifest_ron).expect("parse manifest ron");
    assert_eq!(parsed_manifest_ron, base);

    buf.push_str("DIRTY_TAIL");
    base.to_deterministic_json_into(&mut buf, true);
    assert!(buf.ends_with('\n'));
    assert!(!buf.contains("\r\n"));
    let crlf_manifest_json = buf.replace('\n', "\r\n");
    let parsed_manifest_json = FontFallbackPolicyManifest::from_json_str(&crlf_manifest_json)
        .expect("parse manifest json");
    assert_eq!(parsed_manifest_json, base);

    // Patch RON & JSON round-trip with buffer reuse.
    buf.push_str("DIRTY_TAIL");
    patch.to_canonical_ron_into(&mut buf).expect("patch ron");
    assert!(buf.ends_with('\n'));
    assert!(!buf.contains("\r\n"));
    let parsed_patch_ron =
        FontFallbackDeltaPatch::from_ron_str(&buf.replace('\n', "\r\n")).expect("parse patch ron");
    assert_eq!(parsed_patch_ron, patch);

    buf.push_str("DIRTY_TAIL");
    patch.to_deterministic_json_into(&mut buf, false);
    assert!(buf.ends_with('\n'));
    assert!(!buf.contains("\r\n"));
    let parsed_patch_json = FontFallbackDeltaPatch::from_json_str(&buf.replace('\n', "\r\n"))
        .expect("parse patch json");
    assert_eq!(parsed_patch_json, patch);

    // Rollback plan RON & JSON round-trip.
    buf.push_str("DIRTY_TAIL");
    outcome
        .rollback
        .to_canonical_ron_into(&mut buf)
        .expect("rollback ron");
    assert!(buf.ends_with('\n'));
    assert!(!buf.contains("\r\n"));
    let parsed_rb_ron =
        FontFallbackDeltaRollbackPlan::from_ron_str(&buf).expect("parse rollback ron");
    assert_eq!(parsed_rb_ron, outcome.rollback);

    buf.push_str("DIRTY_TAIL");
    outcome.rollback.to_deterministic_json_into(&mut buf, true);
    assert!(buf.ends_with('\n'));
    assert!(!buf.contains("\r\n"));
    let parsed_rb_json =
        FontFallbackDeltaRollbackPlan::from_json_str(&buf).expect("parse rollback json");
    assert_eq!(parsed_rb_json, outcome.rollback);

    // Unknown fields must be rejected in both RON and JSON.
    let bad_json =
        patch
            .to_deterministic_json(false)
            .replacen('{', "{\"unexpected_extra_field\":true,", 1);
    assert!(matches!(
        FontFallbackDeltaPatch::from_json_str(&bad_json),
        Err(FontFallbackDeltaError::Deserialize { format: "JSON", .. })
    ));

    let bad_ron =
        patch
            .to_canonical_ron()
            .expect("ron")
            .replacen('(', "(unexpected_extra_field: true, ", 1);
    assert!(matches!(
        FontFallbackDeltaPatch::from_ron_str(&bad_ron),
        Err(FontFallbackDeltaError::Deserialize { format: "RON", .. })
    ));
}

#[test]
fn e5_fault_injection_rejects_with_zero_side_effects() {
    let base = build_base_manifest();
    let target = build_target_manifest();
    let valid_patch = plan_i18n_font_fallback_delta(&base, &target, 1).expect("plan");

    // 1. logical_patch_version == 0
    assert!(matches!(
        plan_i18n_font_fallback_delta(&base, &target, 0),
        Err(FontFallbackDeltaError::InvalidPatchVersion { version: 0 })
    ));

    // 2. Self-digest tamper
    let mut tampered = valid_patch.clone();
    tampered.patch_digest_blake3[0] ^= 0xFF;
    let mut working = base.clone();
    assert!(matches!(
        apply_i18n_font_fallback_delta(&mut working, &tampered),
        Err(FontFallbackDeltaError::SelfDigestMismatch { .. })
    ));
    assert_eq!(working, base, "zero side effects on self-digest tamper");
    let diag = diagnose_i18n_font_fallback_delta(&base, &tampered);
    assert!(
        diag.diagnostics
            .iter()
            .any(|d| d.code == FontFallbackDeltaDiagnosticCode::SelfDigestMismatch)
    );

    // 3. Base drift
    let mut drifted_base = target.clone();
    let drifted_before = drifted_base.clone();
    assert!(matches!(
        apply_i18n_font_fallback_delta(&mut drifted_base, &valid_patch),
        Err(FontFallbackDeltaError::BaseDigestMismatch { .. }
            | FontFallbackDeltaError::PreconditionDrift { .. })
    ));
    assert_eq!(
        drifted_base, drifted_before,
        "zero side effects on base drift"
    );
    let diag = diagnose_i18n_font_fallback_delta(&drifted_base, &valid_patch);
    assert!(
        diag.diagnostics
            .iter()
            .any(|d| d.code == FontFallbackDeltaDiagnosticCode::BaseDigestMismatch)
    );

    // 4. Non-canonical BCP-47 locale tag in patch
    let mut bad_locale_patch = valid_patch.clone();
    bad_locale_patch.target_default_locale = "en_us".to_owned();
    let mut scratch = Vec::new();
    bad_locale_patch.patch_digest_blake3 =
        bad_locale_patch.compute_digest_blake3_into(&mut scratch);
    let mut working = base.clone();
    assert!(matches!(
        apply_i18n_font_fallback_delta(&mut working, &bad_locale_patch),
        Err(FontFallbackDeltaError::InvalidLocale { .. })
    ));
    assert_eq!(working, base);

    // 5. Dangling font reference in manifest builder
    let dangling = FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .add_font(font_desc(
            "ui-latin",
            "fonts/ui_latin.ttf",
            FontRole::Primary,
            &[FontScript::Latin],
            &["en-US"],
            &[(0x0020, 0x007E)],
        ))
        .with_default_fallback_font("missing-font")
        .build();
    assert!(matches!(
        dangling,
        Err(FontFallbackDeltaError::DanglingFontReference { .. })
    ));

    // 6. Cyclic locale fallback chain
    let cyclic = FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .add_font(font_desc(
            "ui-latin",
            "fonts/ui_latin.ttf",
            FontRole::Primary,
            &[FontScript::Latin],
            &["en-US"],
            &[(0x0020, 0x007E)],
        ))
        .set_locale_fallback_chain("zh-TW", ["zh-HK"])
        .set_locale_fallback_chain("zh-HK", ["zh-TW"])
        .build();
    assert!(matches!(
        cyclic,
        Err(FontFallbackDeltaError::CyclicFallbackChain { .. })
    ));

    // 7. Duplicate chain entry
    let dup_chain = FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .add_font(font_desc(
            "ui-latin",
            "fonts/ui_latin.ttf",
            FontRole::Primary,
            &[FontScript::Latin],
            &["en-US"],
            &[(0x0020, 0x007E)],
        ))
        .add_locale_rule("en-US", ["ui-latin", "ui-latin"])
        .build();
    assert!(matches!(
        dup_chain,
        Err(FontFallbackDeltaError::DuplicateChainEntry { .. })
    ));

    // 8. Critical script glyph coverage regression blocked on forward apply
    let regressed_target = FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .with_default_fallback_font("fallback-uni")
        .add_fonts([
            font_desc(
                "ui-latin",
                "fonts/ui_latin.ttf",
                FontRole::Primary,
                &[FontScript::Latin],
                &["en-US", "en"],
                &[(0x0020, 0x007E), (0x00A0, 0x00FF)],
            ),
            // Shrink Han coverage below base (10000 bps -> ~9596 bps) while staying above 9000 bps floor
            font_desc(
                "cjk-sc",
                "fonts/noto_cjk_sc_lite.otf",
                FontRole::ScriptFallback,
                &[FontScript::HanSimplified],
                &["zh-Hans", "zh-CN"],
                &[(0x4E00, 0x50E0)],
            ),
            font_desc(
                "jp-kana",
                "fonts/noto_jp.otf",
                FontRole::ScriptFallback,
                &[FontScript::Japanese],
                &["ja-JP"],
                &[(0x3040, 0x309F), (0x30A0, 0x30FF)],
            ),
            font_desc(
                "fallback-uni",
                "fonts/unifont_min.ttf",
                FontRole::LastResort,
                &[
                    FontScript::Latin,
                    FontScript::HanSimplified,
                    FontScript::Common,
                ],
                &[],
                &[(0x0020, 0x007E), (0x2000, 0x206F)],
            ),
        ])
        .add_locale_rule("en-US", ["ui-latin"])
        .add_locale_rule("zh-CN", ["cjk-sc", "ui-latin"])
        .add_locale_rule("ja-JP", ["jp-kana", "cjk-sc"])
        .add_script_fallback(FontScript::Latin, ["ui-latin"])
        .add_script_fallback(FontScript::HanSimplified, ["cjk-sc"])
        .add_script_fallback(FontScript::Japanese, ["jp-kana"])
        .set_global_fallbacks(["fallback-uni"])
        .set_locale_fallback_chain("zh-CN", ["zh-Hans", "en-US"])
        .set_locale_fallback_chain("ja-JP", ["en-US"])
        .set_font_entry_constraint(
            "ui-latin",
            FontEntryPolicyConstraint::new(
                10,
                300,
                700,
                range_set(&[(0x0020, 0x007E)]),
                [FontPlatformTarget::Windows, FontPlatformTarget::Linux],
            )
            .expect("latin constraint"),
        )
        .set_platform_constraint(
            FontPlatformTarget::Windows,
            FontPlatformConstraint::new(["fallback-uni"], std::iter::empty::<&str>(), 6, Some(16))
                .expect("win platform"),
        )
        .set_script_coverage_policy(
            FontScript::HanSimplified,
            FontScriptCoveragePolicy::new(range_set(&[(0x4E00, 0x50FF)]), 9_000, true)
                .expect("han policy"),
        )
        .set_script_coverage_policy(
            FontScript::Latin,
            FontScriptCoveragePolicy::new(range_set(&[(0x0020, 0x007E)]), 10_000, true)
                .expect("latin policy"),
        )
        .build()
        .expect("build regressed target");

    let regress_patch =
        plan_i18n_font_fallback_delta(&base, &regressed_target, 9).expect("plan regression");
    let mut working = base.clone();
    assert!(matches!(
        apply_i18n_font_fallback_delta(&mut working, &regress_patch),
        Err(FontFallbackDeltaError::CriticalScriptCoverageRegression {
            script: FontScript::HanSimplified,
            ..
        })
    ));
    assert_eq!(
        working, base,
        "zero side effects on critical script coverage regression"
    );
    let diag = diagnose_i18n_font_fallback_delta(&base, &regress_patch);
    assert!(diag.has_errors());
    assert!(
        diag.diagnostics
            .iter()
            .any(|d| d.code == FontFallbackDeltaDiagnosticCode::CriticalScriptCoverageRegression)
    );
    assert!(
        !FontFallbackDeltaPreflightOptions::for_rollback()
            .forbid_critical_script_coverage_regression
    );
}
