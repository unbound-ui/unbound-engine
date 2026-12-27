use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_ui::{
    LOCALE_BUNDLE_SCHEMA_VERSION, LocArg, LocEntry, LocaleBundleDef, LocalizationAuditSeverity,
    LocalizationDiagnosticKind, LocalizationError, LocalizationStatus, LocalizationTable,
    PluralForms, TableMissingKeyPolicy, is_raw_key_leak, parse_template_placeholders,
    resolve_strict_locale_tag,
};
use unbound_i18n::{Locale, MISSING_KEY_PLACEHOLDER, MissingKeyPolicy};

#[test]
fn fallback_chain_resolves_active_then_fallback_then_base() {
    let mut table = LocalizationTable::with_locale_chain(Locale::JaJp, Locale::ZhCn, Locale::EnUs);
    table.insert_batch(
        Locale::EnUs,
        [
            ("ui.title", "Base Title"),
            ("ui.subtitle", "Base Subtitle"),
            ("ui.footer", "Base Footer"),
        ],
    );
    table.insert_batch(
        Locale::ZhCn,
        [("ui.title", "中文标题"), ("ui.subtitle", "中文副标题")],
    );
    table.insert(Locale::JaJp, "ui.title", "日本語タイトル");

    let active_hit = table.lookup_active("ui.title");
    assert_eq!(active_hit.status, LocalizationStatus::Exact);
    assert_eq!(active_hit.resolved_locale, Some(Locale::JaJp));
    assert_eq!(active_hit.text, "日本語タイトル");

    let fallback_hit = table.lookup_active("ui.subtitle");
    assert_eq!(fallback_hit.status, LocalizationStatus::FallbackLocale);
    assert_eq!(fallback_hit.resolved_locale, Some(Locale::ZhCn));
    assert_eq!(fallback_hit.text, "中文副标题");

    let base_hit = table.lookup_active("ui.footer");
    assert_eq!(base_hit.status, LocalizationStatus::FallbackLocale);
    assert_eq!(base_hit.resolved_locale, Some(Locale::EnUs));
    assert_eq!(base_hit.text, "Base Footer");

    table.set_base_locale(Locale::DeDe);
    table.insert(Locale::DeDe, "ui.german_base", "Basis Deutsch");
    let custom_base = table.lookup_active("ui.german_base");
    assert_eq!(custom_base.status, LocalizationStatus::FallbackLocale);
    assert_eq!(custom_base.resolved_locale, Some(Locale::DeDe));
    assert_eq!(custom_base.text, "Basis Deutsch");
}

#[test]
fn plural_selection_and_integer_placeholders_with_format_into_buffer_reuse() {
    let mut table = LocalizationTable::with_locale_chain(Locale::EnUs, Locale::EnUs, Locale::EnUs);
    table.insert_plural(
        Locale::EnUs,
        "bag.gems",
        PluralForms::with_zero(
            "{owner} has no gems",
            "{owner} has {count:int} gem",
            "{owner} has {count:int} gems",
        ),
    );
    table.insert_plural(
        Locale::EnUs,
        "bag.coins",
        PluralForms::new("{count:int} coin", "{count:int} coins"),
    );

    let mut buffer = String::with_capacity(128);
    let initial_ptr = buffer.as_ptr();
    let initial_cap = buffer.capacity();

    let args = [("owner", LocArg::Str("Aria"))];
    let r0 = table.format_plural_into(Locale::EnUs, "bag.gems", 0, &args, &mut buffer);
    assert!(r0.is_exact());
    assert_eq!(r0.missing_placeholder_count, 0);
    assert!(!r0.raw_key_leak_detected);
    assert_eq!(buffer, "Aria has no gems");
    assert_eq!(buffer.capacity(), initial_cap);
    assert_eq!(buffer.as_ptr(), initial_ptr);

    let r1 = table.format_plural_into(Locale::EnUs, "bag.gems", 1, &args, &mut buffer);
    assert!(r1.is_exact());
    assert_eq!(buffer, "Aria has 1 gem");
    assert_eq!(buffer.capacity(), initial_cap);
    assert_eq!(buffer.as_ptr(), initial_ptr);

    let r5 = table.format_plural_into(Locale::EnUs, "bag.gems", 5, &args, &mut buffer);
    assert!(r5.is_exact());
    assert_eq!(buffer, "Aria has 5 gems");
    assert_eq!(buffer.capacity(), initial_cap);
    assert_eq!(buffer.as_ptr(), initial_ptr);

    let r_neg = table.format_plural_into(Locale::EnUs, "bag.gems", -2, &args, &mut buffer);
    assert!(r_neg.is_exact());
    assert_eq!(buffer, "Aria has -2 gems");
    assert_eq!(buffer.capacity(), initial_cap);

    let r_no_zero = table.format_plural_into(Locale::EnUs, "bag.coins", 0, &[], &mut buffer);
    assert!(r_no_zero.is_exact());
    assert_eq!(buffer, "0 coins");
    assert_eq!(buffer.capacity(), initial_cap);

    let bad_int = table.format_into(
        Locale::EnUs,
        "bag.coins",
        &[("count", LocArg::Str("not_an_int"))],
        &mut buffer,
    );
    assert_eq!(bad_int.missing_placeholder_count, 1);
    assert_eq!(buffer, "{count:int} coins");
}

#[test]
fn missing_key_policies_and_raw_key_leak_guard() {
    assert_eq!(
        TableMissingKeyPolicy::from_i18n_policy(MissingKeyPolicy::FallbackToKey),
        TableMissingKeyPolicy::ReturnKey
    );
    assert_eq!(
        TableMissingKeyPolicy::from_i18n_policy(MissingKeyPolicy::FallbackToPlaceholder),
        TableMissingKeyPolicy::Placeholder
    );
    assert_eq!(
        TableMissingKeyPolicy::from_i18n_policy(MissingKeyPolicy::Panic),
        TableMissingKeyPolicy::StrictError
    );

    let mut table = LocalizationTable::new();
    table.insert(Locale::EnUs, "toast.ok", "Saved successfully");
    table.insert(Locale::EnUs, "toast.leaked", "toast.clipboard.copy_badge");

    assert!(is_raw_key_leak("toast.clipboard.copy_badge"));
    assert!(!is_raw_key_leak("Saved successfully"));

    let leaked_res = table.lookup(Locale::EnUs, "toast.leaked");
    assert!(leaked_res.contains_raw_key_leak());
    let clean_res = table.lookup(Locale::EnUs, "toast.ok");
    assert!(!clean_res.contains_raw_key_leak());

    let mut buf = String::with_capacity(64);
    let leaked_outcome = table.format_into(Locale::EnUs, "toast.leaked", &[], &mut buf);
    assert!(leaked_outcome.raw_key_leak_detected);

    table.set_missing_key_policy(TableMissingKeyPolicy::Placeholder);
    let missing_placeholder = table.lookup(Locale::EnUs, "toast.absent.item");
    assert_eq!(missing_placeholder.text, MISSING_KEY_PLACEHOLDER);
    assert!(!missing_placeholder.contains_raw_key_leak());

    table.set_missing_key_policy(TableMissingKeyPolicy::ReturnKey);
    let missing_key = table.lookup(Locale::EnUs, "toast.absent.item");
    assert_eq!(missing_key.text, "toast.absent.item");
    assert!(missing_key.contains_raw_key_leak());

    table.set_missing_key_policy(TableMissingKeyPolicy::StrictError);
    assert!(matches!(
        table.try_format(Locale::EnUs, "toast.absent.item", &[]),
        Err(LocalizationError::MissingKey {
            locale: Locale::EnUs,
            ..
        })
    ));
    assert!(matches!(
        table.try_format_into(Locale::EnUs, "toast.absent.item", &[], &mut buf),
        Err(LocalizationError::MissingKey {
            locale: Locale::EnUs,
            ..
        })
    ));
}

#[test]
fn strict_ron_schema_rejects_invalid_bundles() {
    assert_eq!(resolve_strict_locale_tag("en_US"), Ok(Locale::EnUs));
    assert_eq!(resolve_strict_locale_tag("zh-cn"), Ok(Locale::ZhCn));
    assert!(matches!(
        resolve_strict_locale_tag("xx-ZZ"),
        Err(LocalizationError::InvalidLocaleTag { .. })
    ));

    let bad_version = r#"LocaleBundleDef(
        schema_version: 2,
        locale: "en-US",
        entries: {},
    )"#;
    assert!(matches!(
        LocaleBundleDef::parse_ron_strict(bad_version),
        Err(LocalizationError::UnsupportedSchemaVersion {
            expected: LOCALE_BUNDLE_SCHEMA_VERSION,
            actual: 2
        })
    ));

    let unknown_field = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "en-US",
        unknown_key: true,
        entries: {},
    )"#;
    assert!(matches!(
        LocaleBundleDef::parse_ron_strict(unknown_field),
        Err(LocalizationError::UnknownField {
            context: "LocaleBundleDef",
            ..
        })
    ));

    let empty_key = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "en-US",
        entries: {
            "   ": Text("bad"),
        },
    )"#;
    assert!(matches!(
        LocaleBundleDef::parse_ron_strict(empty_key),
        Err(LocalizationError::EmptyKey)
    ));

    let bad_placeholder = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "en-US",
        entries: {
            "hud.broken": Text("HP: {cur:float}"),
        },
    )"#;
    assert!(matches!(
        LocaleBundleDef::parse_ron_strict(bad_placeholder),
        Err(LocalizationError::InvalidPlaceholderSyntax { .. })
    ));

    let unclosed_brace = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "en-US",
        entries: {
            "hud.unclosed": Text("Score: {score"),
        },
    )"#;
    assert!(matches!(
        LocaleBundleDef::parse_ron_strict(unclosed_brace),
        Err(LocalizationError::InvalidPlaceholderSyntax { .. })
    ));

    let duplicate_key = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "en-US",
        entries: {
            "hud.dup": Text("A"),
            "hud.dup": Text("B"),
        },
    )"#;
    assert!(matches!(
        LocaleBundleDef::parse_ron_strict(duplicate_key),
        Err(LocalizationError::DuplicateKey { .. })
    ));

    assert!(parse_template_placeholders("{{ok}} {name} {count:int}").is_ok());
    assert!(parse_template_placeholders("stray } brace").is_err());
}

#[test]
fn transactional_hot_reload_preserves_previous_table_on_failure() {
    let en_v1 = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "en-US",
        entries: {
            "menu.start": Text("Start Game"),
            "bag.items": Plural(
                zero: Some("Empty"),
                one: "{count:int} item",
                other: "{count:int} items",
            ),
        },
    )"#;
    let zh_v1 = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "zh-CN",
        entries: {
            "menu.start": Text("开始游戏"),
            "bag.items": Plural(
                zero: Some("空"),
                one: "{count:int} 件物品",
                other: "{count:int} 件物品",
            ),
        },
    )"#;

    let mut table = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table
        .reload_all_ron(&[en_v1, zh_v1])
        .expect("initial load must succeed");
    let digest_before = table.content_digest();
    let hash_before = table.state_hash();

    let broken_zh = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "zh-CN",
        entries: {
            "menu.start": Text("损坏 {unclosed"),
        },
    )"#;
    assert!(table.reload_bundle_ron(broken_zh).is_err());
    assert_eq!(table.content_digest(), digest_before);
    assert_eq!(table.state_hash(), hash_before);
    assert_eq!(table.lookup(Locale::ZhCn, "menu.start").text, "开始游戏");

    let valid_en_v2 = r#"LocaleBundleDef(
        schema_version: 1,
        locale: "en-US",
        entries: {
            "menu.start": Text("Play Now"),
        },
    )"#;
    assert!(table.reload_all_ron(&[valid_en_v2, broken_zh]).is_err());
    assert_eq!(table.content_digest(), digest_before);
    assert_eq!(table.state_hash(), hash_before);
    assert_eq!(table.lookup(Locale::EnUs, "menu.start").text, "Start Game");
}

#[test]
fn audit_detects_missing_unused_placeholder_mismatch_and_raw_key_leak_deterministically() {
    let mut table_a =
        LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table_a.insert_batch(
        Locale::EnUs,
        [
            ("hud.score", "Score: {points:int}"),
            ("hud.welcome", "Welcome, {player}!"),
        ],
    );
    table_a.insert_batch(
        Locale::ZhCn,
        [
            ("hud.score", "分数: {points}"),
            ("hud.orphan_only_zh", "孤立键"),
            ("toast.bad_leak", "toast.clipboard.copy_badge"),
        ],
    );

    let report_a = table_a.audit();
    assert!(!report_a.is_clean());
    assert!(report_a.error_count() >= 3);
    assert!(report_a.warning_count() >= 1);

    let missing = report_a.diagnostics_for_kind(LocalizationDiagnosticKind::MissingKey);
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].code(), "E_LOC_MISSING_KEY");
    assert_eq!(missing[0].locale, Locale::ZhCn);
    assert_eq!(missing[0].key, "hud.welcome");

    let unused = report_a.diagnostics_for_kind(LocalizationDiagnosticKind::UnusedKey);
    assert_eq!(unused.len(), 2);
    assert!(unused.iter().all(|d| d.code() == "W_LOC_UNUSED_KEY"));
    assert!(
        unused
            .iter()
            .all(|d| d.severity == LocalizationAuditSeverity::Warning)
    );

    let mismatch = report_a.diagnostics_for_kind(LocalizationDiagnosticKind::PlaceholderMismatch);
    assert_eq!(mismatch.len(), 1);
    assert_eq!(mismatch[0].code(), "E_LOC_PLACEHOLDER_MISMATCH");
    assert_eq!(mismatch[0].key, "hud.score");

    let leaks = report_a.diagnostics_for_kind(LocalizationDiagnosticKind::RawKeyLeak);
    assert_eq!(leaks.len(), 1);
    assert_eq!(leaks[0].code(), "E_LOC_RAW_KEY_LEAK");
    assert_eq!(leaks[0].key, "toast.bad_leak");
    assert_eq!(table_a.detect_raw_key_leaks(), vec![leaks[0].clone()]);

    let mut table_b =
        LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
    table_b.insert_batch(
        Locale::ZhCn,
        [
            ("toast.bad_leak", "toast.clipboard.copy_badge"),
            ("hud.orphan_only_zh", "孤立键"),
            ("hud.score", "分数: {points}"),
        ],
    );
    table_b.insert_batch(
        Locale::EnUs,
        [
            ("hud.welcome", "Welcome, {player}!"),
            ("hud.score", "Score: {points:int}"),
        ],
    );

    assert_eq!(table_a.content_digest(), table_b.content_digest());
    assert_eq!(table_a.content_digest_hex(), table_b.content_digest_hex());
    assert_eq!(table_a.state_hash(), table_b.state_hash());
    assert_eq!(report_a, table_b.audit());

    let required = BTreeSet::from(["hud.score".to_owned(), "hud.required_missing".to_owned()]);
    let req_report = table_a.audit_with_required_keys(&required);
    let req_missing = req_report.diagnostics_for_kind(LocalizationDiagnosticKind::MissingKey);
    assert!(
        req_missing
            .iter()
            .any(|d| d.locale == Locale::EnUs && d.key == "hud.required_missing")
    );
    assert!(
        req_missing
            .iter()
            .any(|d| d.locale == Locale::ZhCn && d.key == "hud.required_missing")
    );

    let mut entries = BTreeMap::new();
    entries.insert("menu.ok".to_owned(), LocEntry::Text("OK".to_owned()));
    let bundle = LocaleBundleDef::new("en-US", entries);
    assert!(bundle.validate().is_ok());
}
