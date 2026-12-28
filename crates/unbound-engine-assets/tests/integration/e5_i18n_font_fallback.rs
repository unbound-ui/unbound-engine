use unbound_engine_assets::{
    BaseI18nCatalog, CodepointRange, FontAssetDescriptor, FontAuditOptions,
    FontCoverageAuditReport, FontFallbackError, FontFallbackRegistry, FontMatchSource, FontRole,
    FontScript, I18N_FONT_AUDIT_REPORT_DIGEST_DOMAIN, I18N_FONT_FALLBACK_CONFIG_DIGEST_DOMAIN,
    I18N_FONT_FALLBACK_SCHEMA_VERSION, I18nMergeOptions, ModI18nOverlay, ModId, TofuSeverity,
    UnicodeRangeSet, merge_mod_i18n_overlays,
};

fn build_multilingual_registry(reverse_insertion: bool) -> FontFallbackRegistry {
    let latin = FontAssetDescriptor::new(
        "font.latin.primary",
        "fonts/inter-regular.ttf",
        "Inter",
        FontRole::Primary,
        UnicodeRangeSet::latin_extended(),
    )
    .expect("latin font")
    .with_script(FontScript::Latin)
    .with_locale("en")
    .expect("en locale")
    .with_content_blake3(*blake3::hash(b"inter-regular-ttf-v1").as_bytes());

    let cjk_hans = FontAssetDescriptor::new(
        "font.cjk.hans",
        "fonts/noto-sans-sc.otf",
        "Noto Sans SC",
        FontRole::Primary,
        UnicodeRangeSet::cjk_unified(),
    )
    .expect("cjk hans font")
    .with_script(FontScript::HanSimplified)
    .with_locale("zh-Hans")
    .expect("zh-Hans locale")
    .with_content_blake3(*blake3::hash(b"noto-sans-sc-v1").as_bytes());

    let cjk_hant = FontAssetDescriptor::new(
        "font.cjk.hant",
        "fonts/noto-sans-tc.otf",
        "Noto Sans TC",
        FontRole::Primary,
        UnicodeRangeSet::cjk_unified(),
    )
    .expect("cjk hant font")
    .with_script(FontScript::HanTraditional)
    .with_locale("zh-Hant")
    .expect("zh-Hant locale");

    let japanese_kana = FontAssetDescriptor::new(
        "font.jp.kana",
        "fonts/noto-sans-jp.otf",
        "Noto Sans JP",
        FontRole::ScriptFallback,
        UnicodeRangeSet::japanese_kana(),
    )
    .expect("jp kana font")
    .with_script(FontScript::Japanese);

    let arabic = FontAssetDescriptor::new(
        "font.arabic.rtl",
        "fonts/noto-naskh-arabic.ttf",
        "Noto Naskh Arabic",
        FontRole::Primary,
        UnicodeRangeSet::arabic_rtl(),
    )
    .expect("arabic font")
    .with_script(FontScript::Arabic)
    .with_locale("ar")
    .expect("ar locale");

    let symbols = FontAssetDescriptor::new(
        "font.symbols.ui",
        "fonts/noto-symbols.ttf",
        "Noto Symbols",
        FontRole::SymbolFallback,
        UnicodeRangeSet::common_symbols(),
    )
    .expect("symbols font")
    .with_script(FontScript::Symbols);

    let mut fonts = vec![latin, cjk_hans, cjk_hant, japanese_kana, arabic, symbols];
    let mut locale_rules = vec![
        ("en", vec!["font.latin.primary"]),
        ("zh-Hans", vec!["font.cjk.hans", "font.latin.primary"]),
        ("zh-Hant", vec!["font.cjk.hant", "font.latin.primary"]),
        ("ar", vec!["font.arabic.rtl", "font.latin.primary"]),
    ];
    let mut script_fallbacks = vec![
        (FontScript::HanSimplified, vec!["font.cjk.hans"]),
        (FontScript::HanTraditional, vec!["font.cjk.hant"]),
        (FontScript::Japanese, vec!["font.jp.kana", "font.cjk.hans"]),
        (FontScript::Arabic, vec!["font.arabic.rtl"]),
    ];

    if reverse_insertion {
        fonts.reverse();
        locale_rules.reverse();
        script_fallbacks.reverse();
    }

    let mut builder = FontFallbackRegistry::builder()
        .with_default_locale("en")
        .add_fonts(fonts)
        .set_global_fallbacks(["font.symbols.ui"]);

    for (locale, ids) in locale_rules {
        builder = builder.add_locale_rule(locale, ids);
    }
    for (script, ids) in script_fallbacks {
        builder = builder.add_script_fallback(script, ids);
    }

    builder.build().expect("multilingual registry")
}

#[test]
fn multilingual_chain_resolution_covers_cjk_latin_rtl_and_symbols() {
    let registry = build_multilingual_registry(false);
    assert_eq!(registry.schema_version, I18N_FONT_FALLBACK_SCHEMA_VERSION);
    assert!(registry.verify_self_digest());
    assert!(!I18N_FONT_FALLBACK_CONFIG_DIGEST_DOMAIN.is_empty());
    assert!(!I18N_FONT_AUDIT_REPORT_DIGEST_DOMAIN.is_empty());

    // zh-Hans-CN falls back to zh-Hans rule, then default en, then global symbols.
    let zh_chain = registry.resolve_chain("zh_hans_cn").expect("zh-Hans-CN");
    assert_eq!(zh_chain.normalized_locale, "zh-Hans-CN");
    assert_eq!(zh_chain.inferred_script, FontScript::HanSimplified);
    assert!(!zh_chain.is_rtl);
    assert_eq!(
        zh_chain.font_ids(),
        vec!["font.cjk.hans", "font.latin.primary", "font.symbols.ui"]
    );
    assert_eq!(
        zh_chain.entries[0].source,
        FontMatchSource::LocaleFallback {
            locale: String::from("zh-Hans")
        }
    );
    assert_eq!(zh_chain.entries[2].source, FontMatchSource::GlobalFallback);

    // ja-JP picks default en locale fallback + Japanese script fallback + global symbols.
    let ja_chain = registry.resolve_chain("ja-JP").expect("ja-JP");
    assert_eq!(ja_chain.inferred_script, FontScript::Japanese);
    assert_eq!(
        ja_chain.font_ids(),
        vec![
            "font.latin.primary",
            "font.jp.kana",
            "font.cjk.hans",
            "font.symbols.ui"
        ]
    );

    // ar-SA marks RTL and places Arabic primary first.
    let ar_chain = registry.resolve_chain("ar-SA").expect("ar-SA");
    assert_eq!(ar_chain.inferred_script, FontScript::Arabic);
    assert!(ar_chain.is_rtl);
    assert_eq!(
        ar_chain.font_ids(),
        vec!["font.arabic.rtl", "font.latin.primary", "font.symbols.ui"]
    );
}

#[test]
fn coverage_audit_detects_tofu_missing_glyphs_and_severity_tiers() {
    let registry = build_multilingual_registry(false);

    // 1. Fully covered by primary + fallback => Info (no Tofu).
    let clean_report = registry
        .audit_entries(
            "zh-Hans-CN",
            [
                ("menu.start", "开始游戏 → Start"),
                ("menu.quit", "退出 Exit"),
            ],
            &FontAuditOptions::default(),
        )
        .expect("clean audit");
    assert!(clean_report.is_clean());
    assert!(!clean_report.has_tofu_risk());
    assert_eq!(clean_report.severity, TofuSeverity::Info);
    assert_eq!(clean_report.coverage_bps, 10_000);
    assert!(clean_report.fallback_glyph_occurrences > 0);
    assert!(clean_report.missing_glyphs.is_empty());

    // 2. Minor missing glyph in non-critical key below threshold => Warning.
    let warn_options = FontAuditOptions {
        critical_missing_ratio_bps: 2000, // 20%
        ..Default::default()
    };
    let warn_report = registry
        .audit_entries(
            "en-US",
            [("lore.note", "Ancient rune text with one missing glyph Ω")],
            &warn_options,
        )
        .expect("warn audit");
    assert!(warn_report.has_tofu_risk());
    assert_eq!(warn_report.severity, TofuSeverity::Warning);
    assert_eq!(warn_report.unique_missing_codepoints, 1);
    assert_eq!(warn_report.missing_glyphs[0].codepoint, 'Ω' as u32);
    assert_eq!(warn_report.missing_glyphs[0].codepoint_hex, "U+03A9");
    assert_eq!(warn_report.missing_glyphs[0].script, FontScript::Greek);
    assert_eq!(warn_report.affected_keys.len(), 1);
    assert_eq!(warn_report.affected_keys[0].severity, TofuSeverity::Warning);

    // 3. Same missing glyph in critical HUD prefix => Critical.
    let mut critical_options = warn_options.clone();
    critical_options
        .critical_key_prefixes
        .insert(String::from("ui.hud."));
    let critical_report = registry
        .audit_entries(
            "en-US",
            [
                ("lore.note", "All basic ASCII glyphs are present here."),
                ("ui.hud.hp", "HP 100/100 Ω"),
            ],
            &critical_options,
        )
        .expect("critical audit");
    assert_eq!(critical_report.severity, TofuSeverity::Critical);
    assert_eq!(critical_report.affected_key_count, 1);
    assert_eq!(critical_report.affected_keys[0].key, "ui.hud.hp");
    assert_eq!(
        critical_report.affected_keys[0].severity,
        TofuSeverity::Critical
    );

    // 4. RTL Arabic corpus with Bidi formatting marks ignored when enabled.
    let rtl_report = registry
        .audit_text(
            "ar-SA",
            "ui.rtl.greeting",
            "\u{200F}مرحبا بالعالم ← 2026",
            &FontAuditOptions::default(),
        )
        .expect("rtl audit");
    assert!(rtl_report.is_clean());
    assert!(rtl_report.resolved_chain.is_rtl);
    assert_eq!(rtl_report.coverage_bps, 10_000);
}

#[test]
fn order_invariance_and_buffer_reuse_byte_for_byte_identity() {
    let reg_a = build_multilingual_registry(false);
    let reg_b = build_multilingual_registry(true);

    assert_eq!(reg_a.config_digest_blake3, reg_b.config_digest_blake3);
    assert_eq!(
        reg_a.to_canonical_ron().expect("ron a"),
        reg_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        reg_a.to_deterministic_json(true),
        reg_b.to_deterministic_json(true)
    );
    assert_eq!(
        reg_a.to_deterministic_json(false),
        reg_b.to_deterministic_json(false)
    );

    let entries_a = vec![
        ("ui.title", "冒险日志 ★ Adventure"),
        ("ui.missing", "神秘字符 𠀀 Ω"),
        ("ui.footer", "Press A → Continue"),
    ];
    let entries_b = vec![
        ("ui.footer", "Press A → Continue"),
        ("ui.title", "冒险日志 ★ Adventure"),
        ("ui.missing", "神秘字符 𠀀 Ω"),
    ];

    let options = FontAuditOptions::default();
    let report_a = reg_a
        .audit_entries("zh-Hans-CN", entries_a, &options)
        .expect("report a");
    let report_b = reg_b
        .audit_entries("zh-Hans-CN", entries_b, &options)
        .expect("report b");

    assert_eq!(report_a, report_b);
    assert_eq!(report_a.report_digest_blake3, report_b.report_digest_blake3);

    // Reusable buffer exports must clear stale garbage and match fresh exports byte-for-byte.
    let mut ron_buf = String::from("STALE_GARBAGE_PREFIX\r\n");
    reg_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("reg ron into");
    assert_eq!(ron_buf, reg_b.to_canonical_ron().expect("reg ron fresh"));
    assert!(!ron_buf.contains('\r'));
    assert!(ron_buf.ends_with('\n'));
    let parsed_reg = FontFallbackRegistry::from_ron_str(&ron_buf).expect("roundtrip registry");
    assert_eq!(parsed_reg, reg_a);

    let mut report_ron_buf = String::from("STALE_REPORT_DATA");
    report_a
        .to_canonical_ron_into(&mut report_ron_buf)
        .expect("report ron into");
    assert_eq!(
        report_ron_buf,
        report_b.to_canonical_ron().expect("report ron fresh")
    );
    let parsed_report =
        FontCoverageAuditReport::from_ron_str(&report_ron_buf).expect("roundtrip report");
    assert_eq!(parsed_report, report_a);

    let mut json_buf = String::from("DIRTY_JSON_BUFFER");
    report_a.to_deterministic_json_into(&mut json_buf, true);
    assert_eq!(json_buf, report_b.to_deterministic_json(true));
    report_a.to_deterministic_json_into(&mut json_buf, false);
    assert_eq!(json_buf, report_b.to_deterministic_json(false));
}

#[test]
fn integration_with_mod_i18n_overlay_snapshot_and_placeholder_stripping() {
    let registry = build_multilingual_registry(false);

    let mut base = BaseI18nCatalog::new("en");
    base.insert_entry("en", "hud.welcome", "Welcome {player_name}!");
    base.insert_entry("zh-Hans", "hud.welcome", "欢迎 {player_name} ★");

    let mut overlay = ModI18nOverlay::new(ModId::parse("mod.lore.pack").expect("mod id"), 10);
    overlay.insert_entry("zh-Hans", "hud.quest", "任务进度：{done}/{total} Ω");

    let snapshot = merge_mod_i18n_overlays(&base, &[overlay], &I18nMergeOptions::default())
        .expect("merge i18n snapshot");

    let options = FontAuditOptions {
        strip_named_placeholders: true,
        ..Default::default()
    };
    let report = registry
        .audit_overlay_snapshot("zh-Hans-CN", &snapshot, &options)
        .expect("audit overlay snapshot");

    assert_eq!(report.total_keys_audited, 2);
    assert_eq!(report.affected_key_count, 1);
    assert_eq!(report.missing_glyphs.len(), 1);
    assert_eq!(report.missing_glyphs[0].codepoint, 'Ω' as u32);
    assert_eq!(report.affected_keys[0].key, "hud.quest");
}

#[test]
fn tamper_detection_and_invalid_inputs_are_rejected() {
    let registry = build_multilingual_registry(false);
    let ron_text = registry.to_canonical_ron().expect("serialize");
    let tampered = ron_text.replace("Inter", "TamperedFont");
    let err = FontFallbackRegistry::from_ron_str(&tampered).expect_err("tamper rejected");
    assert!(matches!(err, FontFallbackError::SelfDigestMismatch { .. }));

    let unknown_ref = FontFallbackRegistry::builder()
        .add_locale_rule("en", ["font.does.not.exist"])
        .build()
        .expect_err("unknown font reference rejected");
    assert!(matches!(
        unknown_ref,
        FontFallbackError::UnknownFontReference { .. }
    ));

    let bad_range = CodepointRange::new(0x0080, 0x0040).expect_err("inverted range rejected");
    assert!(matches!(
        bad_range,
        FontFallbackError::InvalidCodepointRange { .. }
    ));
}
