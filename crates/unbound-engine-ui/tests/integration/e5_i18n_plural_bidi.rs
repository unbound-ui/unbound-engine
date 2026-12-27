use unbound_engine_ui::{
    BIDI_FSI, BIDI_LRI, BIDI_PDI, BIDI_RLI, BidiIsolateMode, HorizontalSpan,
    I18N_PLURAL_BIDI_DIGEST_DOMAIN, I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION, PluralBidiAuditEntry,
    PluralCategory, PluralFallbackReason, PluralForms, PluralMessageSet, PluralRuleFamily,
    ResolvedTextDirection, TextDirection, audit_plural_bidi, classify_cldr_plural_int,
    detect_first_strong_direction, export_plural_bidi_audit_json,
    export_plural_bidi_audit_json_into, format_plural_bidi_audit_json,
    format_plural_bidi_audit_json_into, is_rtl_locale_tag, isolate_bidi_segment,
    isolate_bidi_segment_into, mirror_span_horizontal, mirror_span_horizontal_f32,
    normalize_language_subtag, plural_rule_family_for_tag, render_template_with_bidi_isolates,
    render_template_with_bidi_isolates_into, required_plural_categories, resolve_text_direction,
};

#[test]
fn cldr_plural_boundaries_cover_all_target_language_families() {
    let boundaries = [0_i64, 1, 2, 3, 4, 5, 11, 21, 100, 102];

    // East Asian invariant languages: zh / ja / ko -> always Other
    for tag in ["zh-CN", "zh_TW", "ja-JP", "ko-KR"] {
        assert_eq!(plural_rule_family_for_tag(tag), PluralRuleFamily::Invariant);
        assert_eq!(required_plural_categories(tag), &[PluralCategory::Other]);
        for count in boundaries {
            assert_eq!(
                classify_cldr_plural_int(tag, count),
                PluralCategory::Other,
                "expected Other for {tag} count={count}"
            );
        }
    }

    // Western European: en / de / es / it -> 1 is One, all other boundaries are Other
    let expected_germanic = [
        PluralCategory::Other, // 0
        PluralCategory::One,   // 1
        PluralCategory::Other, // 2
        PluralCategory::Other, // 3
        PluralCategory::Other, // 4
        PluralCategory::Other, // 5
        PluralCategory::Other, // 11
        PluralCategory::Other, // 21
        PluralCategory::Other, // 100
        PluralCategory::Other, // 102
    ];
    for tag in ["en-US", "de-DE", "es-ES", "it-IT"] {
        assert_eq!(plural_rule_family_for_tag(tag), PluralRuleFamily::Germanic);
        let actual: Vec<PluralCategory> = boundaries
            .iter()
            .map(|&n| classify_cldr_plural_int(tag, n))
            .collect();
        assert_eq!(actual, expected_germanic, "mismatch for {tag}");
    }

    // French: 0 and 1 are One, 2+ are Other
    let expected_french = [
        PluralCategory::One,   // 0
        PluralCategory::One,   // 1
        PluralCategory::Other, // 2
        PluralCategory::Other, // 3
        PluralCategory::Other, // 4
        PluralCategory::Other, // 5
        PluralCategory::Other, // 11
        PluralCategory::Other, // 21
        PluralCategory::Other, // 100
        PluralCategory::Other, // 102
    ];
    assert_eq!(plural_rule_family_for_tag("fr-FR"), PluralRuleFamily::French);
    let actual_fr: Vec<PluralCategory> = boundaries
        .iter()
        .map(|&n| classify_cldr_plural_int("fr-FR", n))
        .collect();
    assert_eq!(actual_fr, expected_french);

    // East Slavic: ru / uk
    let expected_east_slavic = [
        PluralCategory::Many, // 0
        PluralCategory::One,  // 1
        PluralCategory::Few,  // 2
        PluralCategory::Few,  // 3
        PluralCategory::Few,  // 4
        PluralCategory::Many, // 5
        PluralCategory::Many, // 11
        PluralCategory::One,  // 21
        PluralCategory::Many, // 100
        PluralCategory::Few,  // 102
    ];
    for tag in ["ru-RU", "uk-UA"] {
        assert_eq!(
            plural_rule_family_for_tag(tag),
            PluralRuleFamily::EastSlavic
        );
        let actual: Vec<PluralCategory> = boundaries
            .iter()
            .map(|&n| classify_cldr_plural_int(tag, n))
            .collect();
        assert_eq!(actual, expected_east_slavic, "mismatch for {tag}");
    }

    // Polish: pl
    let expected_polish = [
        PluralCategory::Many, // 0
        PluralCategory::One,  // 1
        PluralCategory::Few,  // 2
        PluralCategory::Few,  // 3
        PluralCategory::Few,  // 4
        PluralCategory::Many, // 5
        PluralCategory::Many, // 11
        PluralCategory::Many, // 21
        PluralCategory::Many, // 100
        PluralCategory::Few,  // 102
    ];
    assert_eq!(plural_rule_family_for_tag("pl-PL"), PluralRuleFamily::Polish);
    let actual_pl: Vec<PluralCategory> = boundaries
        .iter()
        .map(|&n| classify_cldr_plural_int("pl-PL", n))
        .collect();
    assert_eq!(actual_pl, expected_polish);

    // Arabic: ar
    let expected_arabic = [
        PluralCategory::Zero,  // 0
        PluralCategory::One,   // 1
        PluralCategory::Two,   // 2
        PluralCategory::Few,   // 3
        PluralCategory::Few,   // 4
        PluralCategory::Few,   // 5
        PluralCategory::Many,  // 11
        PluralCategory::Many,  // 21
        PluralCategory::Other, // 100
        PluralCategory::Other, // 102
    ];
    assert_eq!(plural_rule_family_for_tag("ar-EG"), PluralRuleFamily::Arabic);
    assert_eq!(required_plural_categories("ar-EG"), &PluralCategory::ALL);
    let actual_ar: Vec<PluralCategory> = boundaries
        .iter()
        .map(|&n| classify_cldr_plural_int("ar-EG", n))
        .collect();
    assert_eq!(actual_ar, expected_arabic);

    assert_eq!(normalize_language_subtag("  AR_sa "), "ar");
}

#[test]
fn plural_message_set_renders_and_emits_structured_fallback_diagnostics() {
    let legacy = PluralForms::with_zero("No arrows", "{count} arrow", "{count:int} arrows");
    let messages = PluralMessageSet::from_plural_forms(&legacy);

    let one = messages.render("en-US", "hud.arrows", 1);
    assert_eq!(one.text, "1 arrow");
    assert_eq!(one.requested_category, PluralCategory::One);
    assert_eq!(one.resolved_category, Some(PluralCategory::One));
    assert!(!one.used_fallback);
    assert!(one.diagnostic.is_none());

    // Arabic count=2 requests Two, which is missing -> safely falls back to Other with diagnostic.
    let ar_two = messages.render("ar-SA", "hud.arrows", 2);
    assert_eq!(ar_two.text, "2 arrows");
    assert_eq!(ar_two.requested_category, PluralCategory::Two);
    assert_eq!(ar_two.resolved_category, Some(PluralCategory::Other));
    assert!(ar_two.used_fallback);
    let diag = ar_two.diagnostic.expect("fallback diagnostic expected");
    assert_eq!(diag.locale_tag, "ar-SA");
    assert_eq!(diag.key, "hud.arrows");
    assert_eq!(diag.count, 2);
    assert_eq!(diag.reason, PluralFallbackReason::MissingRequestedCategory);
    assert_eq!(diag.code(), "W_I18N_PLURAL_FALLBACK_OTHER");

    // Buffer reuse via render_into and render_with_bidi_into stays byte-identical.
    let mut reuse = String::with_capacity(64);
    reuse.push_str("stale-bytes-should-be-cleared");
    let cap_before = reuse.capacity();
    let ptr_before = reuse.as_ptr();
    let diag_into = messages.render_into("ar-SA", "hud.arrows", 2, &mut reuse);
    assert_eq!(reuse, "2 arrows");
    assert_eq!(diag_into.expect("diag"), diag);
    assert_eq!(reuse.capacity(), cap_before);
    assert_eq!(reuse.as_ptr(), ptr_before);

    let mut bidi_out = String::new();
    let _ = messages.render_with_bidi_into(
        "ar-SA",
        "hud.arrows",
        25,
        BidiIsolateMode::LeftToRight,
        &mut bidi_out,
    );
    assert_eq!(bidi_out, format!("{BIDI_LRI}25{BIDI_PDI} arrows"));

    // Missing Other template returns structured error diagnostic without panicking.
    let incomplete = PluralMessageSet::new().with_category(PluralCategory::One, "{count} key");
    let missing_other = incomplete.render("ru-RU", "hud.keys", 5);
    assert_eq!(missing_other.text, "");
    assert_eq!(missing_other.resolved_category, None);
    assert!(missing_other.used_fallback);
    assert_eq!(
        missing_other
            .diagnostic
            .expect("missing other diagnostic")
            .reason,
        PluralFallbackReason::MissingOtherTemplate
    );
}

#[test]
fn rtl_mixed_direction_isolation_and_horizontal_mirroring_preserve_order() {
    assert!(is_rtl_locale_tag("ar-SA"));
    assert!(is_rtl_locale_tag("he-IL"));
    assert!(is_rtl_locale_tag("ur-PK"));
    assert!(is_rtl_locale_tag("az-Arab"));
    assert!(!is_rtl_locale_tag("en-US"));
    assert!(!is_rtl_locale_tag("fr-FR"));

    assert_eq!(
        detect_first_strong_direction("... 2026 שלום"),
        Some(ResolvedTextDirection::Rtl)
    );
    assert_eq!(
        detect_first_strong_direction("... 2026 Unbound"),
        Some(ResolvedTextDirection::Ltr)
    );
    assert_eq!(detect_first_strong_direction("0123456789 +-*/"), None);

    // Locale tag takes precedence in Auto mode for RTL locales even if text starts with ASCII.
    assert_eq!(
        resolve_text_direction("he-IL", "Hero_42: 900", TextDirection::Auto),
        ResolvedTextDirection::Rtl
    );
    assert_eq!(
        resolve_text_direction("en-US", "مرحبا", TextDirection::Auto),
        ResolvedTextDirection::Rtl
    );
    assert_eq!(
        resolve_text_direction("ar-SA", "مرحبا", TextDirection::Ltr),
        ResolvedTextDirection::Ltr
    );
    assert_eq!(
        resolve_text_direction("en-US", "Hello", TextDirection::Rtl),
        ResolvedTextDirection::Rtl
    );

    // Mixed Arabic + Latin player name + numeric score isolation.
    let template = "اللاعب {player} حصل على {score:int} نقطة ({{rank}})";
    let rendered_auto = render_template_with_bidi_isolates(
        template,
        &[("player", "Nova_7"), ("score", "4200")],
        ResolvedTextDirection::Rtl,
        BidiIsolateMode::Auto,
    );
    assert_eq!(
        rendered_auto,
        format!(
            "اللاعب {BIDI_LRI}Nova_7{BIDI_PDI} حصل على {BIDI_LRI}4200{BIDI_PDI} نقطة ({{rank}})"
        )
    );

    let mut scratch = String::from("garbage");
    render_template_with_bidi_isolates_into(
        "שלום {player} ({score})",
        &[("player", "Player1"), ("score", "99")],
        ResolvedTextDirection::Rtl,
        BidiIsolateMode::FirstStrong,
        &mut scratch,
    );
    assert_eq!(
        scratch,
        format!("שלום {BIDI_FSI}Player1{BIDI_PDI} ({BIDI_FSI}99{BIDI_PDI})")
    );

    // Explicit LRI / RLI / FSI segment isolation + buffer reuse.
    assert_eq!(
        isolate_bidi_segment("1234", BidiIsolateMode::LeftToRight),
        format!("{BIDI_LRI}1234{BIDI_PDI}")
    );
    assert_eq!(
        isolate_bidi_segment("سلام", BidiIsolateMode::RightToLeft),
        format!("{BIDI_RLI}سلام{BIDI_PDI}")
    );
    let mut seg_buf = String::from("old");
    isolate_bidi_segment_into("Alex", BidiIsolateMode::FirstStrong, &mut seg_buf);
    assert_eq!(seg_buf, format!("{BIDI_FSI}Alex{BIDI_PDI}"));

    // Horizontal span mirroring: exact involution in RTL and identity in LTR.
    let container_w = 1920;
    let spans = [
        HorizontalSpan::new(0, 320),
        HorizontalSpan::new(48, 400),
        HorizontalSpan::new(640, 640),
        HorizontalSpan::new(1600, 320),
    ];
    for span in spans {
        assert_eq!(
            mirror_span_horizontal(container_w, span, ResolvedTextDirection::Ltr),
            span
        );
        let mirrored = mirror_span_horizontal(container_w, span, ResolvedTextDirection::Rtl);
        assert_eq!(mirrored.x, container_w - span.end());
        assert_eq!(mirrored.width, span.width);
        let roundtrip = mirror_span_horizontal(container_w, mirrored, ResolvedTextDirection::Rtl);
        assert_eq!(roundtrip, span);
    }

    // f32 mirror sanitizes NaN / negative zero deterministically.
    let (fx, fw) = mirror_span_horizontal_f32(800.0, 200.0, 150.0, ResolvedTextDirection::Rtl);
    assert_eq!((fx, fw), (450.0, 150.0));
    let (nan_x, nan_w) =
        mirror_span_horizontal_f32(f32::NAN, 10.0, -5.0, ResolvedTextDirection::Rtl);
    assert_eq!((nan_x, nan_w), (-10.0, 0.0));
}

#[test]
fn canonical_audit_and_json_export_are_bit_identical_across_input_orders_and_buffer_reuse() {
    assert_eq!(
        I18N_PLURAL_BIDI_DIGEST_DOMAIN,
        "unbound-engine-ui.i18n-plural-bidi.v1"
    );

    let entry_ar = PluralBidiAuditEntry::new(
        "ar_sa",
        "quest.targets",
        PluralMessageSet::with_other("{count} هدف")
            .with_category(PluralCategory::Zero, "لا أهداف")
            .with_category(PluralCategory::One, "هدف واحد"),
        [102, 0, 11, 2, 1, 3, 100],
        TextDirection::Auto,
    );
    let entry_ru = PluralBidiAuditEntry::new(
        "ru-RU",
        "quest.targets",
        PluralMessageSet::with_other("{count} целей")
            .with_category(PluralCategory::One, "{count} цель")
            .with_category(PluralCategory::Few, "{count} цели"),
        [21, 5, 11, 2, 1, 0, 102],
        TextDirection::Auto,
    );
    let entry_fr = PluralBidiAuditEntry::new(
        "fr-FR",
        "quest.targets",
        PluralMessageSet::with_other("{count} cibles")
            .with_category(PluralCategory::One, "{count} cible"),
        [0, 1, 2, 5],
        TextDirection::Auto,
    );
    let entry_zh = PluralBidiAuditEntry::new(
        "zh-CN",
        "quest.targets",
        PluralMessageSet::with_other("{count} 个目标"),
        [0, 1, 2, 100],
        TextDirection::Auto,
    );

    let order_a = [
        entry_ar.clone(),
        entry_ru.clone(),
        entry_fr.clone(),
        entry_zh.clone(),
    ];
    let order_b = [entry_zh, entry_fr, entry_ar, entry_ru];

    let report_a = audit_plural_bidi(&order_a);
    let report_b = audit_plural_bidi(&order_b);

    assert_eq!(
        report_a.schema_version,
        I18N_PLURAL_BIDI_REPORT_SCHEMA_VERSION
    );
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.digest_blake3, report_b.digest_blake3);
    assert_eq!(report_a.digest_hex(), report_b.digest_hex());
    assert_eq!(report_a.digest_hex().len(), 64);
    assert_eq!(report_a.rtl_locale_count, 1);
    assert_eq!(
        report_a.direction_by_locale.get("ar-SA"),
        Some(&ResolvedTextDirection::Rtl)
    );
    assert_eq!(
        report_a.direction_by_locale.get("zh-CN"),
        Some(&ResolvedTextDirection::Ltr)
    );
    assert!(!report_a.is_clean());
    assert_eq!(report_a.fallback_count, report_a.diagnostics.len());

    let json_a = export_plural_bidi_audit_json(&order_a);
    let json_from_report = format_plural_bidi_audit_json(&report_b);
    assert_eq!(json_a, json_from_report);
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));
    assert!(json_a.contains("\"schema_version\": 1"));
    assert!(json_a.contains(&report_a.digest_hex()));

    let mut reusable = String::with_capacity(4096);
    reusable.push_str("dirty-initial-payload");
    export_plural_bidi_audit_json_into(&order_b, &mut reusable);
    assert_eq!(reusable, json_a);

    let mut reusable_fmt = String::from("another-stale-payload");
    format_plural_bidi_audit_json_into(&report_a, &mut reusable_fmt);
    assert_eq!(reusable_fmt, json_a);
}
