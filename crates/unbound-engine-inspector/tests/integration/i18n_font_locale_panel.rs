use unbound_engine_assets::{
    FontAssetDescriptor, FontAuditOptions, FontFallbackRegistry, FontRole, FontScript,
    UnicodeRangeSet,
};
use unbound_engine_inspector::{
    DEFAULT_TEXT_EXPANSION_BUDGET_PERMILLE, I18N_FONT_LOCALE_PANEL_DIGEST_DOMAIN,
    I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION, I18nFontLocaleAction, I18nFontLocaleAlertSeverity,
    I18nFontLocaleFilter, I18nFontLocalePanel, I18nFontLocaleSnapshot, I18nFontLocaleSortOrder,
    I18nMissingGlyphReason, I18nScriptGroup, LocaleCandidateStatus, LocalePackCatalogInput,
    LocaleTextDirection, MAX_PSEUDO_EXPANSION_PERMILLE, PseudoPreviewConfig, PseudoPreviewMode,
};

fn build_multilingual_registry(reverse_order: bool) -> FontFallbackRegistry {
    let latin = FontAssetDescriptor::new(
        "noto-sans-latin",
        "fonts/noto_sans_latin.ttf",
        "Noto Sans",
        FontRole::Primary,
        UnicodeRangeSet::basic_latin(),
    )
    .expect("latin descriptor")
    .with_script(FontScript::Latin)
    .with_locale("en-US")
    .expect("en-US");

    let cjk = FontAssetDescriptor::new(
        "noto-sans-sc",
        "fonts/noto_sans_sc.otf",
        "Noto Sans CJK SC",
        FontRole::Primary,
        UnicodeRangeSet::cjk_unified(),
    )
    .expect("cjk descriptor")
    .with_script(FontScript::HanSimplified)
    .with_locale("zh-Hans")
    .expect("zh-Hans");

    let arabic = FontAssetDescriptor::new(
        "noto-sans-arabic",
        "fonts/noto_sans_arabic.ttf",
        "Noto Sans Arabic",
        FontRole::Primary,
        UnicodeRangeSet::arabic_rtl(),
    )
    .expect("arabic descriptor")
    .with_script(FontScript::Arabic)
    .with_locale("ar-SA")
    .expect("ar-SA");

    let symbols = FontAssetDescriptor::new(
        "noto-symbols",
        "fonts/noto_symbols.ttf",
        "Noto Sans Symbols",
        FontRole::SymbolFallback,
        UnicodeRangeSet::common_symbols(),
    )
    .expect("symbols descriptor")
    .with_script(FontScript::Symbols);

    let mut fonts = vec![latin, cjk, arabic, symbols];
    if reverse_order {
        fonts.reverse();
    }

    FontFallbackRegistry::builder()
        .with_default_locale("en-US")
        .add_fonts(fonts)
        .add_locale_rule("zh-Hans", ["noto-sans-sc", "noto-sans-latin"])
        .add_locale_rule("en-US", ["noto-sans-latin"])
        .add_locale_rule("ar-SA", ["noto-sans-arabic", "noto-sans-latin"])
        .add_script_fallback(FontScript::Symbols, ["noto-symbols"])
        .set_global_fallbacks(["noto-symbols"])
        .build()
        .expect("build registry")
}

#[test]
fn multilingual_fallback_chain_and_cross_script_missing_glyph_projection() {
    let registry = build_multilingual_registry(false);

    // zh-Hans-CN is requested, but only zh-Hans and en-US packs exist -> triggers locale fallback.
    // The zh-Hans pack contains CJK (primary), Latin (fallback), Symbols (fallback),
    // Japanese Kana + Hebrew RTL (uncovered -> tofu alerts across CJK & RTL script groups),
    // plus a string exceeding its UI character budget.
    let zh_pack = LocalePackCatalogInput::from_entries(
        "zh-Hans",
        [
            ("hud.title", "冒险Start★"),
            ("hud.kana_missing", "あいう"),
            ("hud.hebrew_missing", "שלום"),
            ("hud.confirm", "立即开始新的冒险旅程"),
        ],
    )
    .with_total_expected_keys(5)
    .with_key_char_budgets([("hud.confirm", 6)]);

    let en_pack = LocalePackCatalogInput::from_entries("en-US", [("hud.title", "Start")]);

    let panel =
        I18nFontLocalePanel::new(registry, "zh-Hans-CN", [zh_pack, en_pack]).expect("panel init");
    let snap = panel.snapshot();

    assert_eq!(snap.schema_version, I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION);
    assert_eq!(snap.requested_locale, "zh-Hans-CN");
    assert_eq!(snap.active_locale, "zh-Hans-CN");
    assert_eq!(snap.effective_locale.as_deref(), Some("zh-Hans"));
    assert!(snap.summary.used_locale_fallback);
    assert_eq!(snap.inferred_script, FontScript::HanSimplified);
    assert_eq!(snap.base_direction, LocaleTextDirection::Ltr);
    assert_eq!(snap.effective_direction, LocaleTextDirection::Ltr);
    assert!(!snap.bidi_mirrored);
    assert!(snap.verify_self_digest());
    assert_eq!(snap.state_hash_hex().len(), 64);
    assert_eq!(DEFAULT_TEXT_EXPANSION_BUDGET_PERMILLE, 1350);
    assert_eq!(MAX_PSEUDO_EXPANSION_PERMILLE, 4000);
    assert!(!I18N_FONT_LOCALE_PANEL_DIGEST_DOMAIN.is_empty());

    // Candidate chain should show zh-Hans-CN skipped, zh-Hans resolved active, en-US fallback candidate.
    assert_eq!(snap.locale_candidates[0].locale, "zh-Hans-CN");
    assert_eq!(
        snap.locale_candidates[0].status,
        LocaleCandidateStatus::SkippedMissingPack
    );
    let zh_cand = snap
        .locale_candidates
        .iter()
        .find(|c| c.locale == "zh-Hans")
        .expect("zh-Hans candidate");
    assert_eq!(zh_cand.status, LocaleCandidateStatus::ResolvedActive);
    assert_eq!(zh_cand.coverage_permille, 800);

    // Font fallback hits should include primary CJK, fallback Latin, and fallback Symbols.
    let cjk_hit = snap
        .font_fallback_hits
        .iter()
        .find(|h| h.font_id == "noto-sans-sc")
        .expect("cjk hit");
    assert!(!cjk_hit.is_fallback);
    assert!(cjk_hit.hit_occurrences > 0);

    let sym_hit = snap
        .font_fallback_hits
        .iter()
        .find(|h| h.font_id == "noto-symbols")
        .expect("symbols hit");
    assert!(sym_hit.is_fallback);
    assert!(sym_hit.hit_occurrences > 0);
    assert_eq!(sym_hit.family_name, "Noto Sans Symbols");

    // Cross-script missing glyph alerts: CJK (Kana) and RTL (Hebrew).
    assert!(snap.alerts.iter().any(|a| {
        a.reason == I18nMissingGlyphReason::NoCoveringFont && a.script_group == I18nScriptGroup::Cjk
    }));
    assert!(snap.alerts.iter().any(|a| {
        a.reason == I18nMissingGlyphReason::NoCoveringFont && a.script_group == I18nScriptGroup::Rtl
    }));
    assert_eq!(snap.expansion_warnings.len(), 1);
    assert_eq!(snap.summary.expansion_overflow_count, 1);
    assert_eq!(
        snap.summary.highest_severity,
        Some(I18nFontLocaleAlertSeverity::Critical)
    );
    assert_eq!(snap.summary.health_status, "critical");

    let one_click = snap.one_click_diagnostic_summary();
    assert!(one_click.contains("active_locale: zh-Hans-CN"));
    assert!(one_click.contains("state_hash_blake3:"));
    assert!(!one_click.contains('\r'));
}

#[test]
fn deterministic_filtering_and_sorting_by_script_severity_font_family_and_reason() {
    let registry = build_multilingual_registry(false);
    let zh_pack = LocalePackCatalogInput::from_entries(
        "zh-Hans",
        [
            ("hud.title", "冒险Start★"),
            ("hud.kana", "あいう"),
            ("hud.hebrew", "שלום"),
            ("hud.long", "超长按钮文案测试"),
        ],
    )
    .with_key_char_budgets([("hud.long", 4)]);
    let en_pack = LocalePackCatalogInput::from_entries("en-US", [("hud.title", "Start")]);

    let panel = I18nFontLocalePanel::new(registry, "zh-Hans", [zh_pack, en_pack]).expect("panel");

    // Filter by RTL script group & tofu only.
    let rtl_tofu = panel.filtered_snapshot(
        &I18nFontLocaleFilter::new()
            .with_script_group(I18nScriptGroup::Rtl)
            .with_only_tofu_alerts(true),
    );
    assert!(rtl_tofu.verify_self_digest());
    assert!(!rtl_tofu.alerts.is_empty());
    assert!(rtl_tofu.alerts.iter().all(|a| {
        a.script_group == I18nScriptGroup::Rtl && a.reason == I18nMissingGlyphReason::NoCoveringFont
    }));
    assert!(
        rtl_tofu
            .missing_glyphs
            .iter()
            .all(|m| { I18nScriptGroup::from_font_script(m.script) == I18nScriptGroup::Rtl })
    );

    // Filter by font family + fallback hits only.
    let symbols_only = panel.filtered_snapshot(
        &I18nFontLocaleFilter::new()
            .with_font_family("Noto Sans Symbols")
            .with_only_fallback_hits(true),
    );
    assert_eq!(symbols_only.font_fallback_hits.len(), 1);
    assert_eq!(symbols_only.font_fallback_hits[0].font_id, "noto-symbols");
    assert_eq!(symbols_only.alerts.len(), 1);
    assert_eq!(
        symbols_only.alerts[0].reason,
        I18nMissingGlyphReason::FallbackFontUsed
    );

    // Filter by expansion overflow reason + min severity Warning.
    let overflow_only = panel.filtered_snapshot(
        &I18nFontLocaleFilter::new()
            .with_reason(I18nMissingGlyphReason::TextExpansionOverflow)
            .with_min_severity(I18nFontLocaleAlertSeverity::Warning),
    );
    assert_eq!(overflow_only.alerts.len(), 1);
    assert_eq!(overflow_only.expansion_warnings.len(), 1);

    // Verify sort orders are deterministic and obey ordering invariants.
    let by_occ = panel.filtered_snapshot(
        &I18nFontLocaleFilter::new()
            .with_sort_order(I18nFontLocaleSortOrder::OccurrencesDescending),
    );
    for pair in by_occ.alerts.windows(2) {
        assert!(pair[0].occurrence_count >= pair[1].occurrence_count);
    }

    let by_script = panel.filtered_snapshot(
        &I18nFontLocaleFilter::new().with_sort_order(I18nFontLocaleSortOrder::ScriptGroupAscending),
    );
    for pair in by_script.alerts.windows(2) {
        assert!(pair[0].script_group <= pair[1].script_group);
    }

    let by_family = panel.filtered_snapshot(
        &I18nFontLocaleFilter::new().with_sort_order(I18nFontLocaleSortOrder::FontFamilyAscending),
    );
    for pair in by_family.alerts.windows(2) {
        assert!(
            pair[0].font_family.as_deref().unwrap_or("")
                <= pair[1].font_family.as_deref().unwrap_or("")
        );
    }
}

#[test]
fn pseudo_localization_toggle_bidi_mirror_preview_switch_and_refresh_actions() {
    let registry = build_multilingual_registry(false);
    let en_pack = LocalePackCatalogInput::from_entries("en-US", [("btn.play", "Play Game")])
        .with_key_char_budgets([("btn.play", 10)]);
    let ar_pack = LocalePackCatalogInput::from_entries("ar-SA", [("btn.play", "ابدأ")]);

    let mut panel = I18nFontLocalePanel::new(registry, "en-US", [en_pack, ar_pack]).expect("panel");
    assert_eq!(panel.revision(), 1);
    assert_eq!(panel.snapshot().base_direction, LocaleTextDirection::Ltr);
    assert_eq!(
        panel.snapshot().effective_direction,
        LocaleTextDirection::Ltr
    );
    assert!(panel.snapshot().expansion_warnings.is_empty());

    // Enable BidiMirror pseudo-localization -> direction flips to RTL and "Play Game" (9 chars) expands past budget 10.
    let bidi_snap = panel
        .set_pseudo_preview(PseudoPreviewConfig::bidi_mirror())
        .expect("set bidi mirror")
        .clone();
    assert_eq!(panel.revision(), 2);
    assert!(bidi_snap.bidi_mirrored);
    assert_eq!(bidi_snap.base_direction, LocaleTextDirection::Ltr);
    assert_eq!(bidi_snap.effective_direction, LocaleTextDirection::Rtl);
    assert_eq!(bidi_snap.expansion_warnings.len(), 1);
    assert_eq!(
        bidi_snap.locale_candidates[0].status,
        LocaleCandidateStatus::PseudoOverlay
    );

    // Switch preview locale to ar-SA (natural RTL); with bidi mirror still enabled, effective direction flips to LTR.
    let ar_mirrored = panel
        .apply_action(I18nFontLocaleAction::SwitchPreviewLocale {
            locale: String::from("ar-SA"),
        })
        .expect("switch to ar-SA")
        .clone();
    assert_eq!(panel.revision(), 3);
    assert_eq!(ar_mirrored.active_locale, "ar-SA");
    assert_eq!(ar_mirrored.base_direction, LocaleTextDirection::Rtl);
    assert_eq!(ar_mirrored.effective_direction, LocaleTextDirection::Ltr);

    // Disable pseudo-localization -> ar-SA returns to natural RTL.
    let ar_clean = panel
        .toggle_pseudo_preview(false)
        .expect("disable pseudo")
        .clone();
    assert_eq!(panel.revision(), 4);
    assert_eq!(ar_clean.pseudo_preview.mode, PseudoPreviewMode::Disabled);
    assert!(!ar_clean.bidi_mirrored);
    assert_eq!(ar_clean.effective_direction, LocaleTextDirection::Rtl);

    // Upsert updated pack and refresh deterministically.
    panel
        .upsert_locale_pack(LocalePackCatalogInput::from_entries(
            "ar-SA",
            [("btn.play", "ابدأ★")],
        ))
        .expect("upsert ar-SA");
    let refreshed = panel.refresh_audit_snapshot().expect("refresh").clone();
    assert_eq!(panel.revision(), 5);
    assert_ne!(refreshed.state_hash_blake3, ar_clean.state_hash_blake3);
    assert!(refreshed.verify_self_digest());
}

#[test]
fn ron_and_json_roundtrip_reused_buffer_byte_identity_and_tamper_rejection() {
    let registry = build_multilingual_registry(false);
    let zh_pack = LocalePackCatalogInput::from_entries(
        "zh-Hans",
        [("ui.ok", "确认★"), ("ui.missing", "שלום")],
    )
    .with_key_char_budgets([("ui.ok", 2)]);

    let panel = I18nFontLocalePanel::with_options(
        registry,
        "zh-Hans",
        [zh_pack],
        FontAuditOptions::default(),
        vec![String::from("en-US")],
        PseudoPreviewConfig::expanded(),
    )
    .expect("panel");
    let snap = panel.snapshot();

    // RON roundtrip & dirty reused buffer check.
    let ron_fresh = snap.to_canonical_ron().expect("ron fresh");
    assert!(!ron_fresh.contains('\r'));
    assert!(ron_fresh.ends_with('\n'));
    let mut ron_buf = String::from("garbage-previous-content\r\n12345");
    snap.to_canonical_ron_into(&mut ron_buf)
        .expect("ron reused");
    assert_eq!(ron_fresh, ron_buf);
    let roundtrip_ron = I18nFontLocaleSnapshot::from_ron_str(&ron_fresh).expect("ron roundtrip");
    assert_eq!(&roundtrip_ron, snap);

    // JSON (pretty & compact) roundtrip & dirty reused buffer check.
    let json_pretty = snap.to_canonical_json().expect("json pretty");
    assert!(!json_pretty.contains('\r'));
    assert!(json_pretty.ends_with('\n'));
    let mut json_buf = String::from("{\"stale\": true}\r\n");
    snap.to_canonical_json_into(&mut json_buf)
        .expect("json reused");
    assert_eq!(json_pretty, json_buf);
    let roundtrip_json =
        I18nFontLocaleSnapshot::from_json_str(&json_pretty).expect("json roundtrip");
    assert_eq!(&roundtrip_json, snap);

    let json_compact = snap.to_deterministic_json(false).expect("json compact");
    let mut compact_buf = String::from("dirty");
    snap.to_deterministic_json_into(&mut compact_buf, false)
        .expect("compact reused");
    assert_eq!(json_compact, compact_buf);
    assert_eq!(
        I18nFontLocaleSnapshot::from_json_str(&json_compact).expect("compact roundtrip"),
        *snap
    );

    // Tampered digest must be rejected by both RON and JSON parsers.
    let tampered_json = json_pretty.replace(&snap.state_hash_blake3, &"0".repeat(64));
    assert!(I18nFontLocaleSnapshot::from_json_str(&tampered_json).is_err());

    let tampered_ron = ron_fresh.replace(&snap.state_hash_blake3, &"f".repeat(64));
    assert!(I18nFontLocaleSnapshot::from_ron_str(&tampered_ron).is_err());

    // Unknown field must be rejected (`#[serde(deny_unknown_fields)]`).
    let unknown_field_json = json_pretty.replacen('{', "{\"unexpected_extra_field\": 1,", 1);
    assert!(I18nFontLocaleSnapshot::from_json_str(&unknown_field_json).is_err());
}

#[test]
fn cross_input_order_produces_byte_identical_snapshots_hashes_and_exports() {
    let reg_a = build_multilingual_registry(false);
    let reg_b = build_multilingual_registry(true);

    let packs_a = vec![
        LocalePackCatalogInput::from_entries(
            "zh-Hans",
            [("k.z", "终点★"), ("k.a", "起点"), ("k.m", "שלום")],
        )
        .with_key_char_budgets([("k.z", 2), ("k.a", 1)]),
        LocalePackCatalogInput::from_entries("en-US", [("k.a", "Start"), ("k.z", "End")]),
    ];

    let packs_b = vec![
        LocalePackCatalogInput::from_entries("en-US", [("k.z", "End"), ("k.a", "Start")]),
        LocalePackCatalogInput::from_entries(
            "zh-Hans",
            [("k.m", "שלום"), ("k.a", "起点"), ("k.z", "终点★")],
        )
        .with_key_char_budgets([("k.a", 1), ("k.z", 2)]),
    ];

    let snap_a = I18nFontLocalePanel::new(reg_a, "zh-Hans", packs_a)
        .expect("panel a")
        .snapshot()
        .clone();
    let snap_b = I18nFontLocalePanel::new(reg_b, "zh-Hans", packs_b)
        .expect("panel b")
        .snapshot()
        .clone();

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
fn fallback_exhausted_when_no_locale_packs_registered_reports_critical_alert() {
    let registry = build_multilingual_registry(false);
    let panel = I18nFontLocalePanel::new(registry, "fr-FR", []).expect("panel with no packs");
    let snap = panel.snapshot();

    assert!(snap.effective_locale.is_none());
    assert_eq!(
        snap.locale_candidates.last().map(|c| c.status),
        Some(LocaleCandidateStatus::FallbackExhausted)
    );
    assert!(snap.alerts.iter().any(|a| {
        a.reason == I18nMissingGlyphReason::MissingLocalePack
            && a.severity == I18nFontLocaleAlertSeverity::Critical
    }));
    assert_eq!(snap.summary.health_status, "critical");
    assert!(snap.verify_self_digest());
}
