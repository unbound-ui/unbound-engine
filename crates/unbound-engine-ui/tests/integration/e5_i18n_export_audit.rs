use std::collections::BTreeSet;

use unbound_engine_ui::{
    I18N_AUDIT_JSON_SCHEMA_VERSION, I18N_FALLBACK_ONLY_CODE, LocalizationTable, PluralForms,
    audit_i18n, audit_i18n_with_required_keys, export_i18n_audit_json, export_i18n_audit_json_into,
    export_i18n_diff_csv, export_i18n_diff_csv_into, export_i18n_template_csv,
    export_i18n_template_csv_into, format_i18n_audit_json, format_i18n_audit_json_into,
};
use unbound_i18n::Locale;

#[test]
fn template_csv_is_strictly_sorted_rfc4180_and_insertion_order_independent() {
    let mut table_a =
        LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table_a.insert(Locale::ZhCn, "z.quote", "她说: \"你好, 世界\"\n第二行");
    table_a.insert(
        Locale::EnUs,
        "z.quote",
        "She said: \"Hello, World\"\nLine 2",
    );
    table_a.insert_plural(
        Locale::EnUs,
        "bag.gems",
        PluralForms::with_zero("No gems", "{count:int} gem", "{count:int} gems"),
    );
    table_a.insert_plural(
        Locale::DeDe,
        "bag.gems",
        PluralForms::with_zero(
            "Keine Edelsteine",
            "{count:int} Edelstein",
            "{count:int} Edelsteine",
        ),
    );
    table_a.insert(Locale::JaJp, "a.title", "タイトル, \"テスト\"");
    table_a.insert(Locale::EnUs, "a.title", "Title, \"Test\"");

    let mut table_b =
        LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table_b.insert(Locale::EnUs, "a.title", "Title, \"Test\"");
    table_b.insert(Locale::JaJp, "a.title", "タイトル, \"テスト\"");
    table_b.insert_plural(
        Locale::DeDe,
        "bag.gems",
        PluralForms::with_zero(
            "Keine Edelsteine",
            "{count:int} Edelstein",
            "{count:int} Edelsteine",
        ),
    );
    table_b.insert_plural(
        Locale::EnUs,
        "bag.gems",
        PluralForms::with_zero("No gems", "{count:int} gem", "{count:int} gems"),
    );
    table_b.insert(
        Locale::EnUs,
        "z.quote",
        "She said: \"Hello, World\"\nLine 2",
    );
    table_b.insert(Locale::ZhCn, "z.quote", "她说: \"你好, 世界\"\n第二行");

    let csv_a = export_i18n_template_csv(&table_a);
    let csv_b = export_i18n_template_csv(&table_b);
    assert_eq!(csv_a, csv_b);
    assert_eq!(csv_a, table_a.export_i18n_template_csv());
    assert!(!csv_a.contains("\r\n"));
    assert!(csv_a.ends_with('\n'));

    let expected = concat!(
        "key,form,placeholders,de-DE,en-US,ja-JP,zh-CN\n",
        "a.title,text,,\"\",,\"\"\n",
    );
    assert_ne!(csv_a, expected);

    let exact_expected = concat!(
        "key,form,placeholders,de-DE,en-US,ja-JP,zh-CN\n",
        "a.title,text,,,\"Title, \"\"Test\"\"\",\"タイトル, \"\"テスト\"\"\",\n",
        "bag.gems,one,{count:int},{count:int} Edelstein,{count:int} gem,,\n",
        "bag.gems,other,{count:int},{count:int} Edelsteine,{count:int} gems,,\n",
        "bag.gems,zero,,Keine Edelsteine,No gems,,\n",
        "z.quote,text,,,\"She said: \"\"Hello, World\"\"\nLine 2\",,\"她说: \"\"你好, 世界\"\"\n第二行\"\n",
    );
    assert_eq!(csv_a, exact_expected);

    let mut reused = String::with_capacity(512);
    let cap = reused.capacity();
    let ptr = reused.as_ptr();
    export_i18n_template_csv_into(&table_a, &mut reused);
    assert_eq!(reused, exact_expected);
    assert_eq!(reused.capacity(), cap);
    assert_eq!(reused.as_ptr(), ptr);
}

#[test]
fn diff_csv_detects_fallback_orphan_and_placeholder_mismatch_with_buffer_reuse() {
    let mut table = LocalizationTable::with_locale_chain(Locale::JaJp, Locale::ZhCn, Locale::EnUs);
    table.insert_batch(
        Locale::EnUs,
        [
            ("hud.ok", "OK"),
            ("hud.score", "Score: {points:int}, {player}"),
            ("hud.welcome", "Welcome, \"Hero\""),
        ],
    );
    table.insert_batch(
        Locale::ZhCn,
        [
            ("hud.ok", "确定"),
            ("hud.score", "分数: {points}, {player}"),
            ("hud.orphan_zh", "仅中文孤立键"),
        ],
    );

    let diff_zh = export_i18n_diff_csv(&table, Locale::ZhCn);
    assert_eq!(diff_zh, table.export_i18n_diff_csv(Locale::ZhCn));
    assert!(!diff_zh.contains("\r\n"));
    assert!(!diff_zh.contains("hud.ok"));

    let expected_zh = concat!(
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
        "hud.orphan_zh,text,orphan,en-US,,zh-CN,仅中文孤立键,\n",
        "hud.score,text,placeholder_mismatch,en-US,\"Score: {points:int}, {player}\",zh-CN,\"分数: {points}, {player}\",\"{player}, {points:int}\"\n",
        "hud.welcome,text,fallback_only,en-US,\"Welcome, \"\"Hero\"\"\",zh-CN,,\n",
    );
    assert_eq!(diff_zh, expected_zh);

    let diff_base = export_i18n_diff_csv(&table, Locale::EnUs);
    assert_eq!(
        diff_base,
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n"
    );

    let mut scratch = String::with_capacity(1024);
    scratch.push_str("stale-prefix-data");
    let cap_before = scratch.capacity();
    let ptr_before = scratch.as_ptr();

    export_i18n_diff_csv_into(&table, Locale::ZhCn, &mut scratch);
    assert_eq!(scratch, expected_zh);
    assert_eq!(scratch.capacity(), cap_before);
    assert_eq!(scratch.as_ptr(), ptr_before);

    table.export_i18n_diff_csv_into(Locale::ZhCn, &mut scratch);
    assert_eq!(scratch, expected_zh);
    assert_eq!(scratch.capacity(), cap_before);
    assert_eq!(scratch.as_ptr(), ptr_before);
}

#[test]
fn audit_and_json_export_distinguish_missing_fallback_orphan_mismatch_and_leak() {
    let mut table = LocalizationTable::with_locale_chain(Locale::JaJp, Locale::ZhCn, Locale::EnUs);
    table.insert_batch(
        Locale::EnUs,
        [
            ("hud.hp", "HP: {cur:int}/{max:int}"),
            ("hud.only_base", "Base Only"),
        ],
    );
    table.insert_batch(
        Locale::ZhCn,
        [
            ("hud.hp", "生命: {cur}/{max:int}"),
            ("hud.orphan", "多余键"),
            ("toast.leak", "toast.clipboard.copy_badge"),
        ],
    );
    table.insert(Locale::JaJp, "hud.hp", "HP: {cur:int}/{max:int}");

    let required = BTreeSet::from([
        "hud.hp".to_owned(),
        "hud.only_base".to_owned(),
        "hud.absent_everywhere".to_owned(),
    ]);
    let report = audit_i18n_with_required_keys(&table, &required);
    assert_eq!(report, table.audit_i18n_with_required_keys(&required));
    assert_eq!(report.schema_version, I18N_AUDIT_JSON_SCHEMA_VERSION);
    assert!(!report.is_clean());
    assert_eq!(
        report.locales,
        vec![Locale::EnUs, Locale::JaJp, Locale::ZhCn]
    );
    assert_eq!(report.reference_key_count, 3);

    assert!(
        report
            .missing_keys
            .iter()
            .any(|e| e.locale == Locale::EnUs && e.key == "hud.absent_everywhere")
    );
    assert!(
        report
            .missing_keys
            .iter()
            .any(|e| e.locale == Locale::JaJp && e.key == "hud.absent_everywhere")
    );
    assert!(
        !report
            .fallback_only_keys
            .iter()
            .any(|e| e.key == "hud.absent_everywhere")
    );

    assert!(report.fallback_only_keys.iter().any(|e| {
        e.locale == Locale::JaJp && e.key == "hud.only_base" && e.resolved_locale == Locale::EnUs
    }));
    assert!(report.fallback_only_keys.iter().any(|e| {
        e.locale == Locale::ZhCn && e.key == "hud.only_base" && e.resolved_locale == Locale::EnUs
    }));

    assert!(
        report
            .orphan_keys
            .iter()
            .any(|e| e.locale == Locale::ZhCn && e.key == "hud.orphan")
    );
    assert_eq!(report.placeholder_mismatches.len(), 1);
    assert_eq!(report.placeholder_mismatches[0].locale, Locale::ZhCn);
    assert_eq!(report.placeholder_mismatches[0].key, "hud.hp");
    assert_eq!(
        report.placeholder_mismatches[0].expected_placeholders,
        vec!["{cur:int}".to_owned(), "{max:int}".to_owned()]
    );
    assert_eq!(
        report.placeholder_mismatches[0].actual_placeholders,
        vec!["{cur}".to_owned(), "{max:int}".to_owned()]
    );
    assert_eq!(report.raw_key_leaks.len(), 1);
    assert_eq!(report.raw_key_leaks[0].key, "toast.leak");

    let json_a = format_i18n_audit_json(&report);
    let json_b = report.to_json();
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains("\r\n"));
    assert!(json_a.starts_with("{\n  \"schema_version\": 1,\n"));
    assert!(json_a.ends_with("}\n"));
    assert!(json_a.contains(I18N_FALLBACK_ONLY_CODE));
    assert!(json_a.contains("\"E_LOC_MISSING_KEY\""));
    assert!(json_a.contains("\"W_LOC_UNUSED_KEY\""));
    assert!(json_a.contains("\"E_LOC_PLACEHOLDER_MISMATCH\""));
    assert!(json_a.contains("\"E_LOC_RAW_KEY_LEAK\""));

    let mut json_buf = String::with_capacity(8192);
    let cap_before = json_buf.capacity();
    let ptr_before = json_buf.as_ptr();
    format_i18n_audit_json_into(&report, &mut json_buf);
    assert_eq!(json_buf, json_a);
    assert_eq!(json_buf.capacity(), cap_before);
    assert_eq!(json_buf.as_ptr(), ptr_before);

    let direct_json = export_i18n_audit_json(&table);
    assert_eq!(direct_json, table.export_i18n_audit_json());
    export_i18n_audit_json_into(&table, &mut json_buf);
    assert_eq!(json_buf, direct_json);
    assert_eq!(json_buf.capacity(), cap_before);
    assert_eq!(json_buf.as_ptr(), ptr_before);
}

#[test]
fn empty_and_clean_tables_export_deterministic_empty_diagnostics() {
    let empty = LocalizationTable::new();
    assert_eq!(
        export_i18n_template_csv(&empty),
        "key,form,placeholders,en-US\n"
    );
    assert_eq!(
        export_i18n_diff_csv(&empty, Locale::ZhCn),
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n"
    );
    let empty_report = audit_i18n(&empty);
    assert!(empty_report.is_clean());
    assert_eq!(empty_report.error_count(), 0);
    assert_eq!(empty_report.warning_count(), 0);
    let empty_json = export_i18n_audit_json(&empty);
    assert!(empty_json.contains("\"is_clean\": true"));
    assert!(empty_json.contains("\"missing_keys\": []"));
    assert!(empty_json.contains("\"fallback_only_keys\": []"));
    assert!(empty_json.contains("\"orphan_keys\": []"));
    assert!(empty_json.contains("\"placeholder_mismatches\": []"));
    assert!(empty_json.contains("\"raw_key_leaks\": []"));

    let mut clean = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    clean.insert(Locale::EnUs, "btn.play", "Play {mode}");
    clean.insert(Locale::ZhCn, "btn.play", "开始 {mode}");
    let clean_report = clean.audit_i18n();
    assert!(clean_report.is_clean());
    assert_eq!(clean_report.error_count(), 0);
    assert_eq!(clean_report.warning_count(), 0);
    assert_eq!(
        clean.export_i18n_diff_csv(Locale::ZhCn),
        "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n"
    );
}

#[test]
fn json_escaping_handles_quotes_backslashes_and_control_chars_deterministically() {
    let mut table = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table.insert(Locale::EnUs, "k\"\\a\t\n\x07", "Value");
    table.insert(Locale::ZhCn, "other", "值");

    let json = export_i18n_audit_json(&table);
    assert!(!json.contains("\r\n"));
    assert!(json.contains("\"key\": \"k\\\"\\\\a\\t\\n\\u0007\""));
    assert_eq!(json, export_i18n_audit_json(&table));
}
