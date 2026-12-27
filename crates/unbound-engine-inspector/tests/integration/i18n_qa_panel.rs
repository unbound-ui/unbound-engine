use std::collections::BTreeMap;

use unbound_engine_inspector::{
    I18N_QA_PANEL_DIGEST_DOMAIN, I18N_QA_PANEL_SCHEMA_VERSION, I18nHotReloadRecord,
    I18nHotReloadStatus, I18nLocaleSortOrder, I18nQaAlert, I18nQaAlertKind, I18nQaPanelFilter,
    I18nQaPanelInput, I18nQaPanelSnapshot, I18nQaSeverity, LocaleCoverageRow,
    PseudoLocalizationState, compute_coverage_permille, diff_i18n_qa_panels,
};

fn build_multi_locale_snapshot() -> I18nQaPanelSnapshot {
    let mut digests = BTreeMap::new();
    digests.insert(String::from("ui.hud"), String::from("1111aaaa"));
    digests.insert(String::from("dialogue.ch1"), String::from("2222bbbb"));
    digests.insert(String::from("quests.side"), String::from("3333cccc"));

    I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
        active_locale: String::from("ja-JP"),
        fallback_chain: vec![
            String::from("ja-JP"),
            String::from("zh-Hans"),
            String::from("en-US"),
            String::from("ja-JP"),
        ],
        pseudo_localization: PseudoLocalizationState {
            enabled: true,
            expansion_permille: 1350,
            accent_marks: true,
            bracket_delimiters: true,
            rtl_mirror: false,
        },
        locale_coverage: vec![
            LocaleCoverageRow::new("en-US", 200, 200, 0, 0),
            LocaleCoverageRow::new("zh-Hans", 200, 180, 10, 10),
            LocaleCoverageRow::new("ja-JP", 200, 150, 30, 20),
            LocaleCoverageRow::new("de-DE", 200, 199, 1, 0),
        ],
        alerts: vec![
            I18nQaAlert::new(
                "ja-JP",
                "dialogue.ch1",
                "intro.line_01",
                I18nQaAlertKind::MissingKey,
                "missing Japanese translation for intro line",
            ),
            I18nQaAlert::new(
                "ja-JP",
                "dialogue.ch1",
                "intro.line_02",
                I18nQaAlertKind::PlaceholderMismatch,
                "expected {hero_name} and {rank}",
            )
            .with_placeholders(["hero_name", "rank"], ["hero_name"]),
            I18nQaAlert::new(
                "de-DE",
                "ui.hud",
                "btn.inventory",
                I18nQaAlertKind::TextExpansionOverflow,
                "German label exceeds button width budget",
            )
            .with_overflow_metrics(29, 20),
            I18nQaAlert::new(
                "zh-Hans",
                "quests.side",
                "quest.reward_desc",
                I18nQaAlertKind::FallbackUsed,
                "resolved via en-US fallback",
            ),
        ],
        hot_reload_records: vec![
            I18nHotReloadRecord {
                revision: 11,
                tick: 1200,
                locale: String::from("ja-JP"),
                namespace: String::from("dialogue.ch1"),
                status: I18nHotReloadStatus::Committed,
                keys_added: 12,
                keys_updated: 5,
                keys_removed: 1,
                content_blake3: Some(String::from("abcdef01")),
                rollback_reason: None,
            },
            I18nHotReloadRecord {
                revision: 12,
                tick: 1260,
                locale: String::from("de-DE"),
                namespace: String::from("ui.hud"),
                status: I18nHotReloadStatus::RolledBack,
                keys_added: 0,
                keys_updated: 4,
                keys_removed: 0,
                content_blake3: None,
                rollback_reason: Some(String::from("unclosed placeholder brace")),
            },
        ],
        namespace_digests: digests,
    })
}

#[test]
fn multi_locale_coverage_summary_and_sort_orders_are_integer_deterministic() {
    let snapshot = build_multi_locale_snapshot();

    assert_eq!(snapshot.schema_version, I18N_QA_PANEL_SCHEMA_VERSION);
    assert_eq!(snapshot.active_locale, "ja-JP");
    assert_eq!(snapshot.fallback_chain, vec!["ja-JP", "zh-Hans", "en-US"]);
    assert_eq!(snapshot.summary.locale_count, 4);
    assert_eq!(snapshot.summary.complete_locale_count, 1);
    assert_eq!(snapshot.summary.incomplete_locale_count, 3);
    assert_eq!(snapshot.summary.total_keys, 800);
    assert_eq!(snapshot.summary.translated_keys, 729);
    assert_eq!(snapshot.summary.missing_keys, 41);
    assert_eq!(snapshot.summary.fallback_keys, 30);
    assert_eq!(
        snapshot.summary.overall_coverage_permille,
        compute_coverage_permille(729, 800)
    );
    assert_eq!(snapshot.summary.overall_coverage_permille, 911);
    assert_eq!(snapshot.summary.health_status, "error");
    assert_eq!(snapshot.summary.highest_severity, Some(I18nQaSeverity::Error));
    assert_eq!(snapshot.summary.latest_revision, Some(12));
    assert_eq!(snapshot.summary.hot_reload_rollback_count, 1);

    let ja = snapshot.coverage_for_locale("ja-JP").expect("ja-JP row");
    assert!(ja.is_active);
    assert_eq!(ja.fallback_rank, Some(0));
    assert_eq!(ja.coverage_permille, 750);
    assert_eq!(ja.alert_count, 2);
    assert_eq!(ja.max_alert_severity, Some(I18nQaSeverity::Error));

    let en = snapshot.coverage_for_locale("en-US").expect("en-US row");
    assert!(!en.is_active);
    assert_eq!(en.fallback_rank, Some(2));
    assert_eq!(en.coverage_permille, 1000);
    assert!(!en.is_incomplete());

    let by_cov_asc = snapshot.filtered(
        &I18nQaPanelFilter::new().with_sort_order(I18nLocaleSortOrder::CoverageAscending),
    );
    let asc_locales: Vec<&str> = by_cov_asc
        .locale_coverage
        .iter()
        .map(|row| row.locale.as_str())
        .collect();
    assert_eq!(asc_locales, vec!["ja-JP", "zh-Hans", "de-DE", "en-US"]);

    let by_alerts_desc = snapshot.filtered(
        &I18nQaPanelFilter::new().with_sort_order(I18nLocaleSortOrder::AlertCountDescending),
    );
    let alert_locales: Vec<&str> = by_alerts_desc
        .locale_coverage
        .iter()
        .map(|row| row.locale.as_str())
        .collect();
    assert_eq!(alert_locales, vec!["ja-JP", "de-DE", "zh-Hans", "en-US"]);
}

#[test]
fn alert_filtering_boundaries_cover_locale_namespace_kind_severity_and_prefix() {
    let snapshot = build_multi_locale_snapshot();

    // Filter by alert kind + key prefix (namespace::key form).
    let overflow_filter = I18nQaPanelFilter::new()
        .with_alert_kind(I18nQaAlertKind::TextExpansionOverflow)
        .with_key_prefix("ui.hud::btn.");
    let overflow_view = snapshot.filtered(&overflow_filter);
    assert_eq!(overflow_view.alerts.len(), 1);
    assert_eq!(overflow_view.alerts[0].locale, "de-DE");
    assert_eq!(overflow_view.alerts[0].expansion_permille, Some(1450));
    assert_eq!(
        overflow_view.summary.alert_counts_by_kind.get("text_expansion_overflow"),
        Some(&1)
    );

    // Filter by exact severity = Warning only (excludes Info and Error).
    let warn_only = snapshot.filtered(
        &I18nQaPanelFilter::new()
            .with_severity(I18nQaSeverity::Warning)
            .with_namespace("ui.hud"),
    );
    assert_eq!(warn_only.alerts.len(), 1);
    assert_eq!(warn_only.alerts[0].severity, I18nQaSeverity::Warning);
    assert_eq!(warn_only.namespace_digests.len(), 1);
    assert!(warn_only.namespace_digests.contains_key("ui.hud"));

    // Filter by min_severity = Error and locale = ja-JP.
    let ja_errors = snapshot.filtered(
        &I18nQaPanelFilter::new()
            .with_locale("ja-JP")
            .with_min_severity(I18nQaSeverity::Error)
            .with_only_incomplete_locales(true),
    );
    assert_eq!(ja_errors.locale_coverage.len(), 1);
    assert_eq!(ja_errors.alerts.len(), 2);
    assert_eq!(ja_errors.hot_reload_records.len(), 1);
    assert_eq!(ja_errors.hot_reload_records[0].revision, 11);

    // Non-matching prefix yields zero alerts cleanly.
    let no_match = snapshot.filtered(
        &I18nQaPanelFilter::new()
            .with_locale("en-US")
            .with_only_incomplete_locales(true),
    );
    assert!(no_match.locale_coverage.is_empty());
    assert!(no_match.alerts.is_empty());
    assert_eq!(no_match.summary.health_status, "clean");
}

#[test]
fn empty_state_and_hot_reload_rollback_records_surface_error_health() {
    let empty = I18nQaPanelSnapshot::empty();
    assert_eq!(empty.summary.health_status, "clean");
    assert_eq!(empty.summary.highest_severity, None);
    assert!(empty.rolled_back_reloads().is_empty());
    assert!(empty.alerts_by_kind(I18nQaAlertKind::MissingKey).is_empty());

    // Even with zero alerts, a rolled-back hot reload must surface "error" health.
    let rollback_only = I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
        active_locale: String::from("en-US"),
        fallback_chain: vec![String::from("en-US")],
        pseudo_localization: PseudoLocalizationState::default(),
        locale_coverage: vec![LocaleCoverageRow::new("en-US", 50, 50, 0, 0)],
        alerts: Vec::new(),
        hot_reload_records: vec![I18nHotReloadRecord {
            revision: 3,
            tick: 42,
            locale: String::from("en-US"),
            namespace: String::from("dialogue.ch1"),
            status: I18nHotReloadStatus::RolledBack,
            keys_added: 1,
            keys_updated: 0,
            keys_removed: 0,
            content_blake3: None,
            rollback_reason: Some(String::from("duplicate key id")),
        }],
        namespace_digests: BTreeMap::new(),
    });

    assert_eq!(rollback_only.summary.health_status, "error");
    assert_eq!(
        rollback_only.summary.highest_severity,
        Some(I18nQaSeverity::Error)
    );
    assert_eq!(rollback_only.rolled_back_reloads().len(), 1);

    let summary_text = rollback_only.one_click_diagnostic_summary();
    assert!(summary_text.contains("I18n QA Diagnostic Summary (error)"));
    assert!(summary_text.contains("status=rolled_back"));
    assert!(!summary_text.contains("\r\n"));
}

#[test]
fn dual_snapshot_diff_tracks_locale_coverage_alerts_pseudo_and_reloads() {
    let before = build_multi_locale_snapshot();

    // Identical snapshots yield an empty diff.
    let self_diff = diff_i18n_qa_panels(&before, &before);
    assert!(self_diff.is_empty());

    let after = I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
        active_locale: String::from("zh-Hans"),
        fallback_chain: vec![String::from("zh-Hans"), String::from("en-US")],
        pseudo_localization: PseudoLocalizationState::default(),
        locale_coverage: vec![
            LocaleCoverageRow::new("en-US", 200, 200, 0, 0),
            LocaleCoverageRow::new("zh-Hans", 200, 196, 4, 0),
            LocaleCoverageRow::new("ja-JP", 200, 170, 20, 10),
            LocaleCoverageRow::new("ko-KR", 200, 120, 80, 0),
        ],
        alerts: vec![
            I18nQaAlert::new(
                "ja-JP",
                "dialogue.ch1",
                "intro.line_01",
                I18nQaAlertKind::MissingKey,
                "still missing",
            ),
            I18nQaAlert::new(
                "ko-KR",
                "ui.hud",
                "btn.play",
                I18nQaAlertKind::MissingKey,
                "new locale missing key",
            ),
        ],
        hot_reload_records: vec![
            I18nHotReloadRecord {
                revision: 12,
                tick: 1260,
                locale: String::from("de-DE"),
                namespace: String::from("ui.hud"),
                status: I18nHotReloadStatus::RolledBack,
                keys_added: 0,
                keys_updated: 4,
                keys_removed: 0,
                content_blake3: None,
                rollback_reason: Some(String::from("unclosed placeholder brace")),
            },
            I18nHotReloadRecord {
                revision: 13,
                tick: 1320,
                locale: String::from("zh-Hans"),
                namespace: String::from("quests.side"),
                status: I18nHotReloadStatus::Committed,
                keys_added: 16,
                keys_updated: 2,
                keys_removed: 0,
                content_blake3: Some(String::from("feedface")),
                rollback_reason: None,
            },
        ],
        namespace_digests: BTreeMap::new(),
    });

    let diff = diff_i18n_qa_panels(&before, &after);
    assert!(!diff.is_empty());
    assert!(diff.state_hash_changed);
    assert!(diff.active_locale_changed);
    assert!(diff.fallback_chain_changed);
    assert!(diff.pseudo_localization_changed);
    assert_eq!(diff.added_locales, vec!["ko-KR"]);
    assert_eq!(diff.removed_locales, vec!["de-DE"]);
    assert_eq!(diff.coverage_permille_deltas.get("ja-JP"), Some(&100));
    assert_eq!(diff.coverage_permille_deltas.get("zh-Hans"), Some(&80));
    assert_eq!(
        diff.added_alerts,
        vec!["ko-KR::ui.hud::btn.play::missing_key"]
    );
    assert_eq!(diff.resolved_alerts.len(), 3);
    assert_eq!(diff.added_reload_revisions, vec![13]);
    assert_eq!(diff.removed_reload_revisions, vec![11]);

    let diff_json = diff.to_deterministic_json().expect("diff json");
    assert!(!diff_json.contains("\r\n"));
    assert!(diff_json.ends_with('\n'));
}

#[test]
fn cross_order_inputs_duplicate_rows_and_buffer_reuse_are_bit_identical() {
    assert!(!I18N_QA_PANEL_DIGEST_DOMAIN.is_empty());

    let snap_a = build_multi_locale_snapshot();

    // Reverse every slice and add duplicate alert/reload/coverage records.
    let mut reversed_rows = snap_a.locale_coverage.clone();
    reversed_rows.reverse();
    reversed_rows.push(LocaleCoverageRow::new("ja-JP", 200, 150, 30, 20));

    let mut reversed_alerts = snap_a.alerts.clone();
    reversed_alerts.reverse();
    reversed_alerts.push(snap_a.alerts[0].clone());

    let mut reversed_reloads = snap_a.hot_reload_records.clone();
    reversed_reloads.reverse();
    reversed_reloads.push(snap_a.hot_reload_records[0].clone());

    let snap_b = I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
        active_locale: String::from("  ja-JP  "),
        fallback_chain: vec![
            String::from("ja-JP"),
            String::from("zh-Hans"),
            String::from("en-US"),
        ],
        pseudo_localization: snap_a.pseudo_localization,
        locale_coverage: reversed_rows,
        alerts: reversed_alerts,
        hot_reload_records: reversed_reloads,
        namespace_digests: snap_a.namespace_digests.clone(),
    });

    assert_eq!(snap_a.compute_state_hash(), snap_b.compute_state_hash());
    assert_eq!(snap_a.state_hash_hex(), snap_b.state_hash_hex());
    assert_eq!(snap_a, snap_b);

    let mut json_buf = vec![0xAA; 64];
    snap_a
        .to_deterministic_json_into(&mut json_buf)
        .expect("serialize a");
    let first_json = json_buf.clone();
    snap_b
        .to_deterministic_json_into(&mut json_buf)
        .expect("serialize b");
    assert_eq!(first_json, json_buf);
    assert!(!first_json.windows(2).any(|w| w == b"\r\n"));
    assert_eq!(first_json.last(), Some(&b'\n'));

    let json_str = std::str::from_utf8(&json_buf).expect("utf8");
    let roundtrip = I18nQaPanelSnapshot::from_json(json_str).expect("from_json");
    assert_eq!(roundtrip, snap_a);

    let mut compact_buf = vec![0x55; 32];
    snap_a
        .to_compact_json_into(&mut compact_buf)
        .expect("compact a");
    let first_compact = compact_buf.clone();
    snap_b
        .to_compact_json_into(&mut compact_buf)
        .expect("compact b");
    assert_eq!(first_compact, compact_buf);
    assert!(!first_compact.contains(&b'\n'));

    let mut hash_scratch = vec![0xFF; 128];
    let h1 = snap_a.compute_state_hash_into(&mut hash_scratch);
    let h2 = snap_b.compute_state_hash_into(&mut hash_scratch);
    assert_eq!(h1, h2);
}
