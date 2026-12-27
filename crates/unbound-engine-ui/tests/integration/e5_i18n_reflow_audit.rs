use unbound_engine_ui::{
    BIDI_FSI, BIDI_LRI, BIDI_PDI, BidiIsolateMode, DEFAULT_NARROW_CHAR_UNITS,
    DEFAULT_PSEUDO_LOCALE_TAG, DEFAULT_REFLOW_CONTAINER_WIDTH,
    DEFAULT_REFLOW_WARN_UTILIZATION_PERMILLE, DEFAULT_RTL_CHAR_UNITS, DEFAULT_WIDE_CHAR_UNITS,
    FloatingPlacement, HorizontalSpan, I18N_REFLOW_AUDIT_DIGEST_DOMAIN,
    I18N_REFLOW_AUDIT_SCHEMA_VERSION, PseudoLocaleConfig, ReflowAuditConfig, ReflowAuditIssueKind,
    ReflowAuditSeverity, ReflowAuditTextEntry, ResolvedTextDirection, RtlAnchorObservation,
    TextDirection, UiSlotKind, UiTextSlotBudget, audit_ui_i18n_reflow, export_reflow_audit_json,
    export_reflow_audit_json_into, format_reflow_audit_json, format_reflow_audit_json_into,
    isolate_bidi_segment, measure_text_reflow, mirror_floating_placement, mirror_span_horizontal,
    pseudolocalize_text,
};

#[test]
fn clean_multilingual_slots_and_mirrored_rtl_anchors_yield_zero_issues() {
    let container_w = DEFAULT_REFLOW_CONTAINER_WIDTH;
    assert_eq!(DEFAULT_NARROW_CHAR_UNITS, 100);
    assert_eq!(DEFAULT_WIDE_CHAR_UNITS, 200);
    assert_eq!(DEFAULT_RTL_CHAR_UNITS, 110);
    assert_eq!(DEFAULT_REFLOW_WARN_UTILIZATION_PERMILLE, 900);
    assert_eq!(DEFAULT_PSEUDO_LOCALE_TAG, "en-XA");

    let hud_ltr = HorizontalSpan::new(48, 280);
    let dialogue_ltr = HorizontalSpan::new(360, 1200);
    let quest_ltr = HorizontalSpan::new(1520, 340);
    let tooltip_ltr = HorizontalSpan::new(600, 320);

    let slots = [
        UiTextSlotBudget::new("hud.ammo.label", UiSlotKind::Hud, "hud.ammo", 1400, 1)
            .with_ltr_span(hud_ltr)
            .with_vertical_span(24, 48)
            .with_preferred_placement(FloatingPlacement::Right),
        UiTextSlotBudget::new(
            "dialogue.subtitle",
            UiSlotKind::Dialogue,
            "dialogue.welcome",
            2800,
            2,
        )
        .with_ltr_span(dialogue_ltr)
        .with_vertical_span(840, 140)
        .with_preferred_placement(FloatingPlacement::Top),
        UiTextSlotBudget::new(
            "quest.tracker.title",
            UiSlotKind::Quest,
            "quest.title",
            1800,
            1,
        )
        .with_ltr_span(quest_ltr)
        .with_vertical_span(120, 48)
        .with_preferred_placement(FloatingPlacement::Left),
        UiTextSlotBudget::new(
            "tooltip.item.hint",
            UiSlotKind::Tooltip,
            "tooltip.inspect",
            1600,
            2,
        )
        .with_ltr_span(tooltip_ltr)
        .with_vertical_span(420, 80)
        .with_preferred_placement(FloatingPlacement::Bottom),
    ];

    let isolated_count = isolate_bidi_segment("24", BidiIsolateMode::LeftToRight);
    let isolated_code = isolate_bidi_segment("A-7", BidiIsolateMode::FirstStrong);

    let entries = [
        ReflowAuditTextEntry::new("en-US", "hud.ammo", "Ammo 24"),
        ReflowAuditTextEntry::new("en-US", "dialogue.welcome", "Welcome back, pilot."),
        ReflowAuditTextEntry::new("en-US", "quest.title", "Reach Sector A-7"),
        ReflowAuditTextEntry::new("en-US", "tooltip.inspect", "Press E to inspect."),
        ReflowAuditTextEntry::new("zh-CN", "hud.ammo", "弹药 24"),
        ReflowAuditTextEntry::new("zh-CN", "dialogue.welcome", "欢迎回来，飞行员。"),
        ReflowAuditTextEntry::new("zh-CN", "quest.title", "前往扇区 A-7"),
        ReflowAuditTextEntry::new("zh-CN", "tooltip.inspect", "按 E 检视。"),
        ReflowAuditTextEntry::new("ar-SA", "hud.ammo", format!("الذخيرة {isolated_count}")),
        ReflowAuditTextEntry::new("ar-SA", "dialogue.welcome", "مرحبا بعودتك يا طيار"),
        ReflowAuditTextEntry::new("ar-SA", "quest.title", format!("القطاع {isolated_code}")),
        ReflowAuditTextEntry::new("ar-SA", "tooltip.inspect", "اضغط للفحص"),
    ];

    let rtl_observations = [
        RtlAnchorObservation::new(
            "ar-SA",
            "hud.ammo.label",
            mirror_span_horizontal(container_w, hud_ltr, ResolvedTextDirection::Rtl),
        )
        .with_observed_placement(mirror_floating_placement(
            FloatingPlacement::Right,
            ResolvedTextDirection::Rtl,
        )),
        RtlAnchorObservation::new(
            "ar-SA",
            "dialogue.subtitle",
            mirror_span_horizontal(container_w, dialogue_ltr, ResolvedTextDirection::Rtl),
        )
        .with_observed_placement(mirror_floating_placement(
            FloatingPlacement::Top,
            ResolvedTextDirection::Rtl,
        )),
        RtlAnchorObservation::new(
            "ar-SA",
            "quest.tracker.title",
            mirror_span_horizontal(container_w, quest_ltr, ResolvedTextDirection::Rtl),
        )
        .with_observed_placement(mirror_floating_placement(
            FloatingPlacement::Left,
            ResolvedTextDirection::Rtl,
        )),
        RtlAnchorObservation::new(
            "ar-SA",
            "tooltip.item.hint",
            mirror_span_horizontal(container_w, tooltip_ltr, ResolvedTextDirection::Rtl),
        )
        .with_observed_placement(mirror_floating_placement(
            FloatingPlacement::Bottom,
            ResolvedTextDirection::Rtl,
        )),
    ];

    let cfg = ReflowAuditConfig::default().with_container_width(container_w);
    let report = audit_ui_i18n_reflow(&slots, &entries, &rtl_observations, &cfg);

    assert_eq!(report.schema_version, I18N_REFLOW_AUDIT_SCHEMA_VERSION);
    assert!(!I18N_REFLOW_AUDIT_DIGEST_DOMAIN.is_empty());
    assert!(
        report.is_clean(),
        "expected clean report: {:?}",
        report.issues
    );
    assert!(!report.has_errors());
    assert_eq!(report.error_count(), 0);
    assert_eq!(report.warning_count(), 0);
    assert_eq!(report.audited_slot_count, 4);
    assert_eq!(report.audited_evaluation_count, 12);
    assert_eq!(report.rtl_locale_count, 1);
    assert_eq!(report.max_overflow_permille, 0);
    assert_eq!(
        report.direction_by_locale.get("ar-SA"),
        Some(&ResolvedTextDirection::Rtl)
    );
    assert_eq!(
        report.direction_by_locale.get("en-US"),
        Some(&ResolvedTextDirection::Ltr)
    );
    assert_eq!(report.digest_hex().len(), 64);
}

#[test]
fn pseudo_loc_and_long_translations_are_intercepted_with_overflow_ratios() {
    let slots = [
        UiTextSlotBudget::new("hud.confirm", UiSlotKind::Button, "ui.confirm", 900, 1)
            .with_single_line(true),
        UiTextSlotBudget::new("quest.desc", UiSlotKind::Quest, "quest.desc", 1200, 2)
            .with_single_line(false),
    ];

    let pseudo_cfg = PseudoLocaleConfig::default().with_expansion_percent(45);
    let explicit_pseudo = pseudolocalize_text("Confirm", &pseudo_cfg);
    let default_cfg = ReflowAuditConfig::default();
    let metrics_pseudo = measure_text_reflow(&explicit_pseudo, 900, 1, true, &default_cfg);
    assert!(metrics_pseudo.overflow_permille > 0);

    let entries = [
        ReflowAuditTextEntry::new("en-US", "ui.confirm", "Confirm"),
        ReflowAuditTextEntry::new("en-XA", "ui.confirm", explicit_pseudo).with_pseudo_locale(true),
        ReflowAuditTextEntry::new("de-DE", "ui.confirm", "Bestätigungsaktion"),
        ReflowAuditTextEntry::new(
            "fr-FR",
            "quest.desc",
            "Explorez les ruines anciennes et retrouvez tous les fragments perdus du noyau.",
        ),
        ReflowAuditTextEntry::new(
            "en-US",
            "quest.desc",
            "Explore the ancient ruins carefully.",
        ),
    ];

    let cfg = ReflowAuditConfig::default()
        .with_auto_pseudo_loc(true)
        .with_base_locale_tag("en-US")
        .with_pseudo_locale_config(pseudo_cfg);

    let report = audit_ui_i18n_reflow(&slots, &entries, &[], &cfg);
    assert!(report.has_errors());
    assert!(report.max_overflow_permille >= 200);

    let width_issues = report.issues_for_kind(ReflowAuditIssueKind::TextWidthOverflow);
    assert_eq!(width_issues.len(), 1);
    assert_eq!(width_issues[0].code(), "E_UI_REFLOW_WIDTH_OVERFLOW");
    assert_eq!(width_issues[0].severity, ReflowAuditSeverity::Error);
    assert_eq!(width_issues[0].locale_tag, "de-DE");
    assert!(width_issues[0].overflow_permille > 0);

    let line_issues = report.issues_for_kind(ReflowAuditIssueKind::TextLineOverflow);
    assert_eq!(line_issues.len(), 1);
    assert_eq!(line_issues[0].code(), "E_UI_REFLOW_LINE_OVERFLOW");
    assert_eq!(line_issues[0].locale_tag, "fr-FR");
    assert!(line_issues[0].overflow_permille > 0);

    let pseudo_issues = report.issues_for_kind(ReflowAuditIssueKind::PseudoLocOverflow);
    assert!(pseudo_issues.len() >= 2);
    assert!(
        pseudo_issues
            .iter()
            .all(|issue| issue.code() == "E_UI_REFLOW_PSEUDO_LOC_OVERFLOW"
                && issue.overflow_permille > 0)
    );
}

#[test]
fn rtl_anchor_mirror_regressions_and_bidi_defects_are_detected() {
    let slots = [
        UiTextSlotBudget::new("hud.badge", UiSlotKind::Hud, "hud.badge", 1800, 1)
            .with_ltr_span(HorizontalSpan::new(60, 260))
            .with_vertical_span(20, 44)
            .with_preferred_placement(FloatingPlacement::Right),
        UiTextSlotBudget::new("hud.timer", UiSlotKind::Hud, "hud.timer", 1800, 1)
            .with_ltr_span(HorizontalSpan::new(360, 260))
            .with_vertical_span(20, 44)
            .with_preferred_placement(FloatingPlacement::Top),
        UiTextSlotBudget::new("toast.alert", UiSlotKind::Toast, "toast.alert", 2200, 1)
            .with_ltr_span(HorizontalSpan::new(80, 200))
            .with_vertical_span(200, 40)
            .with_preferred_placement(FloatingPlacement::Left),
    ];

    let entries = [
        // Missing BiDi isolate around mixed LTR/digits in RTL.
        ReflowAuditTextEntry::new("ar-SA", "hud.badge", "الرتبة Rank_7"),
        // Unbalanced BiDi isolate (missing PDI).
        ReflowAuditTextEntry::new("ar-SA", "hud.timer", format!("الوقت {BIDI_FSI}04:20")),
        // Properly isolated RTL text.
        ReflowAuditTextEntry::new(
            "ar-SA",
            "toast.alert",
            format!("تنبيه {BIDI_LRI}100{BIDI_PDI}"),
        )
        .with_direction_hint(TextDirection::Auto),
    ];

    let cfg = ReflowAuditConfig::default()
        .with_container_width(1200)
        .with_max_mirror_drift_px(2);

    // Expected mirrors in container_width = 1200:
    // - hud.badge (60, 260) -> (880, 260), placement Left
    // - hud.timer (360, 260) -> (580, 260), placement Top
    // - toast.alert (80, 200) -> (920, 200), placement Right
    let rtl_observations = [
        // Regressed: drifted x=980 (out of bounds: 980+260=1240 > 1200) & forgot to flip Right->Left
        RtlAnchorObservation::new("ar-SA", "hud.badge", HorizontalSpan::new(980, 260))
            .with_observed_placement(FloatingPlacement::Right),
        // Regressed: shifted into hud.badge's [980..1240] range -> overlap + asymmetry + unexpected Top->Bottom
        RtlAnchorObservation::new("ar-SA", "hud.timer", HorizontalSpan::new(860, 260))
            .with_observed_placement(FloatingPlacement::Bottom),
        // Within 2px tolerance (921 vs 920) and properly flipped Left->Right -> no mirror error
        RtlAnchorObservation::new("ar-SA", "toast.alert", HorizontalSpan::new(921, 200))
            .with_observed_placement(FloatingPlacement::Right),
    ];

    let report = audit_ui_i18n_reflow(&slots, &entries, &rtl_observations, &cfg);
    assert!(report.has_errors());
    assert_eq!(
        report
            .issues_for_kind(ReflowAuditIssueKind::MissingBidiIsolate)
            .len(),
        1
    );
    assert_eq!(
        report
            .issues_for_kind(ReflowAuditIssueKind::UnbalancedBidiIsolate)
            .len(),
        1
    );
    assert_eq!(
        report
            .issues_for_kind(ReflowAuditIssueKind::RtlMirrorAsymmetry)
            .len(),
        2
    );
    assert_eq!(
        report
            .issues_for_kind(ReflowAuditIssueKind::RtlPlacementFlipMismatch)
            .len(),
        2
    );
    assert_eq!(
        report
            .issues_for_kind(ReflowAuditIssueKind::RtlAnchorOutOfBounds)
            .len(),
        1
    );
    assert_eq!(
        report
            .issues_for_kind(ReflowAuditIssueKind::RtlAnchorOverlap)
            .len(),
        1
    );
}

#[test]
fn report_digest_and_json_are_input_order_independent_and_buffer_reusable() {
    let slot_a = UiTextSlotBudget::new("a.hud", UiSlotKind::Hud, "k.a", 1000, 1)
        .with_ltr_span(HorizontalSpan::new(40, 200))
        .with_vertical_span(10, 40)
        .with_preferred_placement(FloatingPlacement::Left);
    let slot_b = UiTextSlotBudget::new("b.tooltip", UiSlotKind::Tooltip, "k.b", 1200, 2)
        .with_ltr_span(HorizontalSpan::new(300, 240))
        .with_vertical_span(10, 40)
        .with_preferred_placement(FloatingPlacement::Right);

    let entries_a = [
        ReflowAuditTextEntry::new("en-US", "k.a", "Short"),
        ReflowAuditTextEntry::new("de-DE", "k.a", "UeberlangesWort"),
        ReflowAuditTextEntry::new("ar-SA", "k.b", "رسالة 42"),
    ];
    let entries_b = [
        ReflowAuditTextEntry::new("  AR_sa ", "k.b", "رسالة 42"),
        ReflowAuditTextEntry::new("de_de", "k.a", "UeberlangesWort"),
        ReflowAuditTextEntry::new("EN_us", "k.a", "Short"),
    ];

    let obs_a = [
        RtlAnchorObservation::new("ar-SA", "a.hud", HorizontalSpan::new(700, 200))
            .with_observed_placement(FloatingPlacement::Left),
        RtlAnchorObservation::new("ar-SA", "b.tooltip", HorizontalSpan::new(660, 240))
            .with_observed_placement(FloatingPlacement::Left),
    ];
    let obs_b = [
        RtlAnchorObservation::new("ar_sa", "b.tooltip", HorizontalSpan::new(660, 240))
            .with_observed_placement(FloatingPlacement::Left),
        RtlAnchorObservation::new("AR-SA", "a.hud", HorizontalSpan::new(700, 200))
            .with_observed_placement(FloatingPlacement::Left),
    ];

    let cfg = ReflowAuditConfig::default().with_container_width(1200);
    let slots_a = [slot_a.clone(), slot_b.clone()];
    let report_a = audit_ui_i18n_reflow(&slots_a, &entries_a, &obs_a, &cfg);
    let report_b = audit_ui_i18n_reflow(&[slot_b, slot_a], &entries_b, &obs_b, &cfg);

    assert_eq!(report_a, report_b);
    assert_eq!(report_a.digest_blake3, report_b.digest_blake3);
    assert_eq!(report_a.digest_hex(), report_b.digest_hex());

    let json_a = format_reflow_audit_json(&report_a);
    let json_b = export_reflow_audit_json(
        &[
            UiTextSlotBudget::new("b.tooltip", UiSlotKind::Tooltip, "k.b", 1200, 2)
                .with_ltr_span(HorizontalSpan::new(300, 240))
                .with_vertical_span(10, 40)
                .with_preferred_placement(FloatingPlacement::Right),
            UiTextSlotBudget::new("a.hud", UiSlotKind::Hud, "k.a", 1000, 1)
                .with_ltr_span(HorizontalSpan::new(40, 200))
                .with_vertical_span(10, 40)
                .with_preferred_placement(FloatingPlacement::Left),
        ],
        &entries_b,
        &obs_b,
        &cfg,
    );

    assert_eq!(json_a, json_b);
    assert_eq!(json_a, report_a.to_json());
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));
    assert!(json_a.contains(&report_a.digest_hex()));

    let mut reusable = String::with_capacity(json_a.len() + 256);
    reusable.push_str("stale-content-to-clear");
    let cap_before = reusable.capacity();
    let ptr_before = reusable.as_ptr();

    format_reflow_audit_json_into(&report_a, &mut reusable);
    assert_eq!(reusable, json_a);
    assert_eq!(reusable.capacity(), cap_before);
    assert_eq!(reusable.as_ptr(), ptr_before);

    reusable.push_str("more-stale-data");
    export_reflow_audit_json_into(
        &[
            UiTextSlotBudget::new("a.hud", UiSlotKind::Hud, "k.a", 1000, 1)
                .with_ltr_span(HorizontalSpan::new(40, 200))
                .with_vertical_span(10, 40)
                .with_preferred_placement(FloatingPlacement::Left),
            UiTextSlotBudget::new("b.tooltip", UiSlotKind::Tooltip, "k.b", 1200, 2)
                .with_ltr_span(HorizontalSpan::new(300, 240))
                .with_vertical_span(10, 40)
                .with_preferred_placement(FloatingPlacement::Right),
        ],
        &entries_a,
        &obs_a,
        &cfg,
        &mut reusable,
    );
    assert_eq!(reusable, json_a);
    assert_eq!(reusable.capacity(), cap_before);
    assert_eq!(reusable.as_ptr(), ptr_before);
}
