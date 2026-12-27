use unbound_engine_ui::{
    DEFAULT_MAX_EXPANSION_RATIO_PERMILLE, DEFAULT_PSEUDO_EXPANSION_PERCENT,
    I18N_QA_REPORT_SCHEMA_VERSION, I18nQaConfig, I18nQaIssueKind, I18nQaSeverity, LocArg, LocEntry,
    LocaleBundleDef, LocalizationStatus, LocalizationTable, PluralForms, PseudoLocaleConfig,
    audit_i18n_qa, audit_i18n_qa_with_config, build_pseudo_locale_bundle,
    build_pseudo_locale_bundle_from_def, export_i18n_qa_report_json,
    export_i18n_qa_report_json_into, export_i18n_qa_report_json_with_config,
    export_i18n_qa_report_json_with_config_into, format_i18n_qa_report_json,
    format_i18n_qa_report_json_into, parse_template_placeholders, pseudolocalize_text,
    pseudolocalize_text_into,
};
use unbound_i18n::Locale;

#[test]
fn pseudolocalize_preserves_placeholders_and_accent_mapping_deterministically() {
    let config = PseudoLocaleConfig::default();
    assert_eq!(config.expansion_percent, DEFAULT_PSEUDO_EXPANSION_PERCENT);

    let templates = [
        "Play Game",
        "Welcome, {player}! Level {level:int} unlocked.",
        "HP: {cur:int}/{max:int} ({{literal_braces}})",
        "Press {key_name} to interact with {target}",
        "{count:int}",
    ];

    for template in templates {
        let pseudo_a = pseudolocalize_text(template, &config);
        let pseudo_b = pseudolocalize_text(template, &config);
        assert_eq!(pseudo_a, pseudo_b);
        assert!(pseudo_a.starts_with('['));
        assert!(pseudo_a.ends_with(']'));
        assert_eq!(
            parse_template_placeholders(template),
            parse_template_placeholders(&pseudo_a),
            "placeholder signature must remain identical for template: {template}"
        );
    }

    let mut scratch = String::with_capacity(256);
    scratch.push_str("stale-buffer-content");
    let cap_before = scratch.capacity();
    let ptr_before = scratch.as_ptr();
    let sample = "Hero {name} gained {xp:int} XP";
    pseudolocalize_text_into(sample, &config, &mut scratch);
    assert_eq!(scratch, pseudolocalize_text(sample, &config));
    assert_eq!(scratch.capacity(), cap_before);
    assert_eq!(scratch.as_ptr(), ptr_before);
    assert!(scratch.contains("{name}"));
    assert!(scratch.contains("{xp:int}"));
    assert!(!scratch.contains("Hero"));
    assert!(!scratch.contains("gained"));
}

#[test]
fn pseudolocalize_handles_expansion_boundaries_and_custom_delimiters() {
    let zero_expand = PseudoLocaleConfig::default().with_expansion_percent(0);
    assert_eq!(pseudolocalize_text("ABC xyz", &zero_expand), "[ÅƁÇ ẍýž]");
    assert_eq!(pseudolocalize_text("", &zero_expand), "[]");

    let expand_30 = PseudoLocaleConfig::default()
        .with_expansion_percent(30)
        .with_delimiters("«", "»")
        .with_pad_pattern("·~");
    // "Inventory!" = 10 literal chars -> ceil(10 * 30 / 100) = 3 pad chars ("·~·")
    let out_30 = pseudolocalize_text("Inventory!", &expand_30);
    assert_eq!(out_30, "«Ïñṽéñţöŕý!·~·»");

    let expand_40 = PseudoLocaleConfig::default()
        .with_expansion_percent(40)
        .with_delimiters("[", "]")
        .with_pad_pattern("~");
    // "Inventory!" = 10 literal chars -> ceil(10 * 40 / 100) = 4 pad chars ("~~~~")
    let out_40 = pseudolocalize_text("Inventory!", &expand_40);
    assert_eq!(out_40, "[Ïñṽéñţöŕý!~~~~]");

    // Placeholders do not inflate literal padding count.
    let ph_only = pseudolocalize_text("{player}{score:int}", &expand_40);
    assert_eq!(ph_only, "[{player}{score:int}]");

    // Non-ASCII text passes through unchanged while still receiving expansion & delimiters.
    let cjk = pseudolocalize_text("开始游戏", &expand_40);
    // 4 chars -> ceil(4 * 40 / 100) = 2 '~' chars
    assert_eq!(cjk, "[开始游戏~~]");
}

#[test]
fn pseudo_locale_bundle_mounts_into_table_for_lossless_switching_and_passes_qa() {
    let mut table = LocalizationTable::with_locale_chain(Locale::EnUs, Locale::EnUs, Locale::EnUs);
    table.insert_batch(
        Locale::EnUs,
        [
            ("hud.title", "Unbound Quest"),
            ("hud.score", "Score: {points:int} ({player})"),
            ("hud.escaped", "{{Hint}} Press {key}"),
        ],
    );
    table.insert_plural(
        Locale::EnUs,
        "bag.potions",
        PluralForms::with_zero("No potions", "{count:int} potion", "{count:int} potions"),
    );

    let config = PseudoLocaleConfig::default();
    let mounted_locale = table
        .mount_pseudo_locale(Locale::EnUs, Locale::DeDe, &config)
        .expect("mounting pseudo locale should succeed");
    assert_eq!(mounted_locale, Locale::DeDe);

    let from_table = build_pseudo_locale_bundle(&table, Locale::EnUs, Locale::JaJp, &config);
    let source_def = LocaleBundleDef::new(
        Locale::EnUs.tag(),
        std::collections::BTreeMap::from([
            (
                "hud.title".to_owned(),
                LocEntry::Text("Unbound Quest".to_owned()),
            ),
            (
                "hud.score".to_owned(),
                LocEntry::Text("Score: {points:int} ({player})".to_owned()),
            ),
            (
                "hud.escaped".to_owned(),
                LocEntry::Text("{{Hint}} Press {key}".to_owned()),
            ),
            (
                "bag.potions".to_owned(),
                LocEntry::Plural(PluralForms::with_zero(
                    "No potions",
                    "{count:int} potion",
                    "{count:int} potions",
                )),
            ),
        ]),
    );
    let from_def = build_pseudo_locale_bundle_from_def(&source_def, Locale::JaJp, &config);
    assert_eq!(from_table, from_def);

    table.set_active_locale(Locale::DeDe);
    let pseudo_score = table.format_active_values(
        "hud.score",
        &[("points", LocArg::Int(420)), ("player", LocArg::Str("Kai"))],
    );
    assert_eq!(pseudo_score.status, LocalizationStatus::Exact);
    assert_eq!(pseudo_score.resolved_locale, Some(Locale::DeDe));
    assert!(pseudo_score.missing_placeholders.is_empty());
    assert!(pseudo_score.text.starts_with('['));
    assert!(pseudo_score.text.ends_with(']'));
    assert!(pseudo_score.text.contains("420"));
    assert!(pseudo_score.text.contains("Kai"));

    let pseudo_zero = table.format_plural_active("bag.potions", 0, &[]);
    assert_eq!(pseudo_zero.status, LocalizationStatus::Exact);
    assert!(pseudo_zero.missing_placeholders.is_empty());

    let pseudo_many = table.format_plural_active("bag.potions", 5, &[]);
    assert_eq!(pseudo_many.status, LocalizationStatus::Exact);
    assert!(pseudo_many.text.contains('5'));
    assert!(pseudo_many.missing_placeholders.is_empty());

    // Switching back to base locale is completely lossless.
    table.set_active_locale(Locale::EnUs);
    let base_score = table.format_active_values(
        "hud.score",
        &[("points", LocArg::Int(420)), ("player", LocArg::Str("Kai"))],
    );
    assert_eq!(base_score.text, "Score: 420 (Kai)");

    // Default 35% pseudo-localization stays well below the 2000 permille (2.0x) QA limit
    // and introduces zero QA issues.
    let qa_report = audit_i18n_qa(&table);
    assert!(
        qa_report.is_clean(),
        "unexpected QA issues: {:?}",
        qa_report.issues
    );
    assert_eq!(qa_report.error_count(), 0);
    assert_eq!(qa_report.warning_count(), 0);
}

#[test]
fn audit_i18n_qa_covers_all_diagnostic_classes_and_insertion_order_determinism() {
    fn build_table(reverse: bool) -> LocalizationTable {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);

        let en_texts = [
            ("hud.confirm", "Confirm"),
            ("hud.hp", "HP: {cur:int}/{max:int}"),
            ("hud.greeting", "Hello, {player}!"),
        ];
        if reverse {
            for &(k, v) in en_texts.iter().rev() {
                table.insert(Locale::EnUs, k, v);
            }
        } else {
            for &(k, v) in &en_texts {
                table.insert(Locale::EnUs, k, v);
            }
        }
        table.insert_plural(
            Locale::EnUs,
            "bag.items",
            PluralForms::with_zero("No items", "{count:int} item", "{count:int} items"),
        );
        table.insert_plural(
            Locale::EnUs,
            "bag.keys",
            PluralForms::new("{count:int} key", "{count:int} keys"),
        );

        let zh_texts = [
            (
                "hud.confirm",
                "这是一段故意写得特别特别长以超过两倍基准长度阈值的按钮确认文本",
            ),
            ("hud.hp", "生命值: {cur}/{max:int}"),
            ("hud.greeting", "你好, {player"),
            ("hud.leak", "ui.menu.settings_title"),
            ("bag.keys", "{count:int} 把钥匙"),
        ];
        if reverse {
            for &(k, v) in zh_texts.iter().rev() {
                table.insert(Locale::ZhCn, k, v);
            }
        } else {
            for &(k, v) in &zh_texts {
                table.insert(Locale::ZhCn, k, v);
            }
        }
        table.insert_plural(
            Locale::ZhCn,
            "bag.items",
            PluralForms::new("{count:int} 个物品", "   "),
        );

        table.insert(Locale::JaJp, "hud.unmatched", "閉じる } 括弧");
        table
    }

    let table_a = build_table(false);
    let table_b = build_table(true);

    let report_a = audit_i18n_qa(&table_a);
    let report_b = table_b.audit_i18n_qa();
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.schema_version, I18N_QA_REPORT_SCHEMA_VERSION);
    assert_eq!(
        report_a.max_expansion_ratio_permille,
        DEFAULT_MAX_EXPANSION_RATIO_PERMILLE
    );
    assert!(!report_a.is_clean());
    assert_eq!(
        report_a.locales,
        vec![Locale::EnUs, Locale::JaJp, Locale::ZhCn]
    );

    // 1. Raw key leak
    let leaks = report_a.issues_for_kind(I18nQaIssueKind::RawKeyLeak);
    assert_eq!(leaks.len(), 1);
    assert_eq!(leaks[0].locale, Locale::ZhCn);
    assert_eq!(leaks[0].key, "hud.leak");
    assert_eq!(leaks[0].severity, I18nQaSeverity::Error);

    // 2. Malformed / unclosed braces (both unclosed '{' in zh-CN and unmatched '}' in ja-JP)
    let malformed = report_a.issues_for_kind(I18nQaIssueKind::MalformedBraces);
    assert_eq!(malformed.len(), 2);
    assert!(
        malformed
            .iter()
            .any(|i| i.locale == Locale::JaJp && i.key == "hud.unmatched")
    );
    assert!(
        malformed
            .iter()
            .any(|i| i.locale == Locale::ZhCn && i.key == "hud.greeting")
    );

    // 3. Cross-locale placeholder mismatch
    let mismatches = report_a.issues_for_kind(I18nQaIssueKind::PlaceholderMismatch);
    assert_eq!(mismatches.len(), 1);
    assert_eq!(mismatches[0].locale, Locale::ZhCn);
    assert_eq!(mismatches[0].key, "hud.hp");

    // 4. Missing plural branches:
    //    - bag.items in zh-CN: missing 'zero' branch AND empty 'other' branch
    //    - bag.keys in zh-CN: base is Plural, target is plain Text
    let plural_issues = report_a.issues_for_kind(I18nQaIssueKind::MissingPluralBranch);
    assert_eq!(plural_issues.len(), 3);
    assert!(
        plural_issues
            .iter()
            .any(|i| i.key == "bag.items" && i.form == "zero")
    );
    assert!(
        plural_issues
            .iter()
            .any(|i| i.key == "bag.items" && i.form == "other")
    );
    assert!(
        plural_issues
            .iter()
            .any(|i| i.key == "bag.keys" && i.form == "plural")
    );

    // 5. Excessive expansion risk
    let expansions = report_a.issues_for_kind(I18nQaIssueKind::ExcessiveExpansion);
    assert_eq!(expansions.len(), 1);
    assert_eq!(expansions[0].locale, Locale::ZhCn);
    assert_eq!(expansions[0].key, "hud.confirm");
    assert_eq!(expansions[0].severity, I18nQaSeverity::Warning);

    // Verify deterministic sorting & byte-identical JSON across insertion order and buffer reuse.
    let json_a = export_i18n_qa_report_json(&table_a);
    let json_b = export_i18n_qa_report_json(&table_b);
    assert_eq!(json_a, json_b);
    assert_eq!(json_a, format_i18n_qa_report_json(&report_a));
    assert_eq!(json_a, report_a.to_json());
    assert_eq!(json_a, table_a.export_i18n_qa_report_json());
    assert!(!json_a.contains("\r\n"));
    assert!(json_a.starts_with("{\n  \"schema_version\": 1,\n"));
    assert!(json_a.ends_with("}\n"));
    assert!(json_a.contains(&report_a.digest_hex()));

    let mut reuse_buf = String::with_capacity(8192);
    reuse_buf.push_str("dirty-prefix");
    let cap_before = reuse_buf.capacity();
    let ptr_before = reuse_buf.as_ptr();

    export_i18n_qa_report_json_into(&table_a, &mut reuse_buf);
    assert_eq!(reuse_buf, json_a);
    assert_eq!(reuse_buf.capacity(), cap_before);
    assert_eq!(reuse_buf.as_ptr(), ptr_before);

    format_i18n_qa_report_json_into(&report_b, &mut reuse_buf);
    assert_eq!(reuse_buf, json_a);
    assert_eq!(reuse_buf.capacity(), cap_before);
    assert_eq!(reuse_buf.as_ptr(), ptr_before);

    // Verify custom config (ignoring locale + higher threshold)
    let custom_cfg = I18nQaConfig::default()
        .with_max_expansion_ratio_permille(6000)
        .with_ignored_locale(Locale::JaJp);
    let custom_report = audit_i18n_qa_with_config(&table_a, &custom_cfg);
    assert!(
        custom_report
            .issues_for_kind(I18nQaIssueKind::ExcessiveExpansion)
            .is_empty()
    );
    assert!(
        !custom_report
            .issues
            .iter()
            .any(|i| i.locale == Locale::JaJp)
    );
    let custom_json = export_i18n_qa_report_json_with_config(&table_a, &custom_cfg);
    export_i18n_qa_report_json_with_config_into(&table_a, &custom_cfg, &mut reuse_buf);
    assert_eq!(reuse_buf, custom_json);
    assert_eq!(reuse_buf.capacity(), cap_before);
    assert_eq!(reuse_buf.as_ptr(), ptr_before);
}
