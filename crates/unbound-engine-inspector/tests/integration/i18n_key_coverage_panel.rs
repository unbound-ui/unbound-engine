use std::collections::BTreeSet;

use unbound_engine_assets::ComponentRegistry;
use unbound_engine_core::EngineApp;
use unbound_engine_inspector::i18n_key_coverage_panel::{
    CoverageAuditSnapshot, CoverageSeverity, CoverageThresholdConfig,
    I18N_KEY_COVERAGE_STATE_HASH_DOMAIN, I18nCoveragePanelError, I18nKeyCoveragePanel, LocKeyId,
    LocaleCoverageRow, LocaleKeyEntry, LocaleTag, compute_key_coverage_permille,
    extract_placeholders,
};
use unbound_engine_inspector::{InspectorComponentRegistry, PieParticipant, PieSession};

fn locale(tag: &str) -> LocaleTag {
    LocaleTag::try_new(tag).expect("valid locale tag")
}

fn key(id: &str) -> LocKeyId {
    LocKeyId::try_new(id).expect("valid key id")
}

#[test]
fn empty_baseline_and_empty_target_locale_return_1000_permille_without_panic() {
    let mut panel = I18nKeyCoveragePanel::new(locale("en-US"), CoverageThresholdConfig::default())
        .expect("create panel");

    // Empty target locale with empty baseline must not divide by zero.
    panel
        .register_locale(locale("zh-CN"))
        .expect("register empty locale");

    let snap = panel.snapshot();
    assert!(snap.verify_digest());
    assert_eq!(snap.baseline_key_count, 0);
    assert_eq!(snap.rows.len(), 1);

    let row: &LocaleCoverageRow = &snap.rows[0];
    assert_eq!(row.locale, locale("zh-CN"));
    assert_eq!(row.baseline_total, 0);
    assert_eq!(row.translated_count, 0);
    assert_eq!(row.missing_count, 0);
    assert_eq!(row.orphan_count, 0);
    assert_eq!(row.coverage_permille, 1_000);
    assert_eq!(row.severity, CoverageSeverity::Pass);

    assert_eq!(compute_key_coverage_permille(0, 0), 1_000);
    assert_eq!(compute_key_coverage_permille(999, 0), 1_000);
}

#[test]
fn missing_orphan_placeholder_mismatch_and_raw_key_leak_diagnostics() {
    let thresholds = CoverageThresholdConfig::try_new(900, 700, 2).expect("valid thresholds");
    let mut panel = I18nKeyCoveragePanel::new(locale("en-US"), thresholds).expect("panel");

    panel
        .register_baseline_template(key("ui.hud.hp"), "HP {current}/{max}")
        .expect("base hp");
    panel
        .register_baseline_template(key("ui.menu.play"), "Play Game")
        .expect("base play");
    panel
        .register_baseline_template(key("ui.menu.quit"), "Quit")
        .expect("base quit");
    panel
        .register_baseline_template(key("ui.menu.settings"), "Settings")
        .expect("base settings");

    // zh-CN: missing 1 key (ui.menu.settings), 1 orphan, 1 placeholder mismatch, 1 raw key leak.
    panel
        .upsert_locale_template(locale("zh-CN"), key("ui.hud.hp"), "生命 {current}", false)
        .expect("zh hp");
    panel
        .upsert_locale_template(locale("zh-CN"), key("ui.menu.play"), "ui.menu.play", false)
        .expect("zh play raw leak");
    panel
        .upsert_locale_template(locale("zh-CN"), key("ui.menu.quit"), "退出", false)
        .expect("zh quit");
    panel
        .upsert_locale_template(locale("zh-CN"), key("ui.legacy.unused"), "旧文案", false)
        .expect("zh orphan");

    // ja-JP: 100% translated, clean placeholders, no orphans -> Pass.
    panel
        .upsert_locale_template(
            locale("ja-JP"),
            key("ui.hud.hp"),
            "HP {max}/{current}",
            false,
        )
        .expect("ja hp");
    panel
        .upsert_locale_template(locale("ja-JP"), key("ui.menu.play"), "プレイ", false)
        .expect("ja play");
    panel
        .upsert_locale_template(locale("ja-JP"), key("ui.menu.quit"), "終了", false)
        .expect("ja quit");
    panel
        .upsert_locale_template(locale("ja-JP"), key("ui.menu.settings"), "設定", false)
        .expect("ja settings");

    // fr-FR: 3/4 translated (750 permille: fail=700 <= 750 < warn=900) -> Warn.
    panel
        .upsert_locale_template(
            locale("fr-FR"),
            key("ui.hud.hp"),
            "PV {current}/{max}",
            false,
        )
        .expect("fr hp");
    panel
        .upsert_locale_template(locale("fr-FR"), key("ui.menu.play"), "Jouer", false)
        .expect("fr play");
    panel
        .upsert_locale_template(locale("fr-FR"), key("ui.menu.quit"), "Quitter", false)
        .expect("fr quit");

    let snap = panel.snapshot();
    assert!(snap.verify_digest());

    // Lexicographical LocaleTag order: fr-FR, ja-JP, zh-CN.
    let ordered_locales: Vec<&str> = snap.rows.iter().map(|r| r.locale.as_str()).collect();
    assert_eq!(ordered_locales, vec!["fr-FR", "ja-JP", "zh-CN"]);
    assert_eq!(snap.pass_count, 1);
    assert_eq!(snap.warn_count, 1);
    assert_eq!(snap.fail_count, 1);

    let fr = &snap.rows[0];
    assert_eq!(fr.coverage_permille, 750);
    assert_eq!(fr.missing_count, 1);
    assert_eq!(fr.missing_keys, vec![key("ui.menu.settings")]);
    assert_eq!(fr.severity, CoverageSeverity::Warn);

    let ja = &snap.rows[1];
    assert_eq!(ja.coverage_permille, 1_000);
    assert_eq!(ja.severity, CoverageSeverity::Pass);

    let zh = &snap.rows[2];
    assert_eq!(zh.coverage_permille, 750);
    assert_eq!(zh.missing_count, 1);
    assert_eq!(zh.orphan_count, 1);
    assert_eq!(zh.orphan_keys, vec![key("ui.legacy.unused")]);
    assert_eq!(zh.placeholder_mismatch_count, 1);
    assert_eq!(zh.placeholder_mismatches[0].key, key("ui.hud.hp"));
    assert_eq!(
        zh.placeholder_mismatches[0].expected_placeholders,
        BTreeSet::from(["current".to_owned(), "max".to_owned()])
    );
    assert_eq!(
        zh.placeholder_mismatches[0].actual_placeholders,
        BTreeSet::from(["current".to_owned()])
    );
    assert_eq!(zh.raw_key_leak_count, 1);
    assert_eq!(zh.raw_key_leak_keys, vec![key("ui.menu.play")]);
    assert_eq!(zh.severity, CoverageSeverity::Fail);

    // Filtering by severity.
    let only_fail = panel.snapshot_by_severity(CoverageSeverity::Fail);
    assert_eq!(only_fail.rows.len(), 1);
    assert_eq!(only_fail.rows[0].locale, locale("zh-CN"));

    let warn_and_above = panel.snapshot_min_severity(CoverageSeverity::Warn);
    let warn_locales: Vec<&str> = warn_and_above
        .rows
        .iter()
        .map(|r| r.locale.as_str())
        .collect();
    assert_eq!(warn_locales, vec!["fr-FR", "zh-CN"]);
}

#[test]
fn invalid_inverted_thresholds_unclosed_placeholders_and_counter_overflow_never_panic() {
    // Inverted thresholds: fail > warn.
    let inverted = CoverageThresholdConfig::try_new(700, 900, 16);
    assert_eq!(
        inverted,
        Err(I18nCoveragePanelError::InvalidThresholdConfig {
            warn_permille: 700,
            fail_permille: 900,
        })
    );

    // Out-of-range thresholds: > 1000.
    let over_max = CoverageThresholdConfig::try_new(1_001, 500, 16);
    assert!(matches!(
        over_max,
        Err(I18nCoveragePanelError::InvalidThresholdConfig { .. })
    ));

    // Empty locale/key rejected explicitly.
    assert_eq!(
        LocaleTag::try_new("   "),
        Err(I18nCoveragePanelError::EmptyLocaleTag)
    );
    assert_eq!(
        LocKeyId::try_new(""),
        Err(I18nCoveragePanelError::EmptyKeyId)
    );

    // Clamped thresholds never panic and enforce 0 <= fail <= warn <= 1000.
    let clamped = CoverageThresholdConfig::clamped(1_500, 1_200, 8);
    assert_eq!(clamped.warn_coverage_permille, 1_000);
    assert_eq!(clamped.fail_coverage_permille, 1_000);

    let mut panel = I18nKeyCoveragePanel::with_clamped_thresholds(
        locale("en-US"),
        CoverageThresholdConfig {
            warn_coverage_permille: 700,
            fail_coverage_permille: 950,
            max_diagnostics: 4,
        },
    );
    assert_eq!(panel.thresholds().warn_coverage_permille, 700);
    assert_eq!(panel.thresholds().fail_coverage_permille, 700);

    // Unclosed `{`, nested `{`, and unmatched `}` return explicit error.
    let k = key("dialog.greeting");
    assert!(matches!(
        extract_placeholders(&k, "Hello {player"),
        Err(I18nCoveragePanelError::UnclosedPlaceholder { .. })
    ));
    assert!(matches!(
        extract_placeholders(&k, "Hello {outer {inner}}"),
        Err(I18nCoveragePanelError::UnclosedPlaceholder { .. })
    ));
    assert!(matches!(
        extract_placeholders(&k, "Hello player}"),
        Err(I18nCoveragePanelError::UnclosedPlaceholder { .. })
    ));
    assert!(matches!(
        panel.upsert_locale_template(locale("de-DE"), k.clone(), "Hallo {name", false),
        Err(I18nCoveragePanelError::UnclosedPlaceholder { .. })
    ));

    // Saturating overflow protection on runtime fallback hit counters.
    panel
        .register_baseline_key(k.clone(), BTreeSet::new())
        .expect("register baseline");
    panel
        .upsert_locale_entry(
            locale("de-DE"),
            LocaleKeyEntry::new(k.clone(), BTreeSet::new(), true, false),
        )
        .expect("upsert static fallback");

    let first = panel
        .record_fallback_hit(locale("de-DE"), k.clone(), u64::MAX - 5)
        .expect("first hit");
    assert_eq!(first, u64::MAX - 5);
    let saturated = panel
        .record_fallback_hit(locale("de-DE"), k, 100)
        .expect("saturated hit");
    assert_eq!(saturated, u64::MAX);

    let snap = panel.snapshot();
    assert_eq!(snap.rows[0].fallback_hit_count, u64::MAX);
    assert_eq!(snap.total_fallback_hits, u64::MAX);
}

#[test]
fn deterministic_state_hash_json_ron_roundtrip_and_locale_export() {
    assert_eq!(
        I18N_KEY_COVERAGE_STATE_HASH_DOMAIN,
        b"unbound.inspector.i18n_key_coverage_panel.v1"
    );

    let cfg = CoverageThresholdConfig::try_new(950, 800, 32).expect("cfg");
    let mut panel_a = I18nKeyCoveragePanel::new(locale("en-US"), cfg).expect("panel a");
    let mut panel_b = I18nKeyCoveragePanel::new(locale("en-US"), cfg).expect("panel b");

    // Insert baseline keys and locales in opposite order across two runs.
    panel_a
        .register_baseline_template(key("a.title"), "Title {id}")
        .expect("a1");
    panel_a
        .register_baseline_template(key("b.body"), "Body")
        .expect("a2");
    panel_a
        .upsert_locale_template(locale("zh-TW"), key("a.title"), "標題 {id}", false)
        .expect("a zh-tw 1");
    panel_a
        .upsert_locale_template(locale("ko-KR"), key("b.body"), "본문", false)
        .expect("a ko 1");
    panel_a
        .record_fallback_hit(locale("ko-KR"), key("a.title"), 3)
        .expect("a hit");

    panel_b
        .register_baseline_template(key("b.body"), "Body")
        .expect("b2");
    panel_b
        .register_baseline_template(key("a.title"), "Title {id}")
        .expect("b1");
    panel_b
        .record_fallback_hit(locale("ko-KR"), key("a.title"), 1)
        .expect("b hit 1");
    panel_b
        .record_fallback_hit(locale("ko-KR"), key("a.title"), 2)
        .expect("b hit 2");
    panel_b
        .upsert_locale_template(locale("ko-KR"), key("b.body"), "본문", false)
        .expect("b ko 1");
    panel_b
        .upsert_locale_template(locale("zh-TW"), key("a.title"), "標題 {id}", false)
        .expect("b zh-tw 1");

    assert_eq!(panel_a.state_hash(), panel_b.state_hash());

    let snap_a = panel_a.snapshot();
    let snap_b = panel_b.snapshot();
    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.digest_hex, snap_b.digest_hex);
    assert!(snap_a.verify_digest());

    let json = snap_a.to_json_pretty().expect("json");
    let from_json = CoverageAuditSnapshot::from_json_str(&json).expect("from json");
    assert_eq!(from_json, snap_a);
    assert!(from_json.verify_digest());

    let ron = snap_a.to_ron_pretty().expect("ron");
    assert!(!ron.contains("\r\n"));
    let from_ron = CoverageAuditSnapshot::from_ron_str(&ron).expect("from ron");
    assert_eq!(from_ron, snap_a);
    assert!(from_ron.verify_digest());

    // Per-locale deterministic JSON/RON export & unknown locale error.
    let ko_json = panel_a
        .export_locale_json(&locale("ko-KR"))
        .expect("ko json");
    let ko_from_json = CoverageAuditSnapshot::from_json_str(&ko_json).expect("parse ko json");
    assert_eq!(ko_from_json.rows.len(), 1);
    assert_eq!(ko_from_json.rows[0].locale, locale("ko-KR"));

    let ko_ron = panel_a.export_locale_ron(&locale("ko-KR")).expect("ko ron");
    let ko_from_ron = CoverageAuditSnapshot::from_ron_str(&ko_ron).expect("parse ko ron");
    assert_eq!(ko_from_ron, ko_from_json);

    assert_eq!(
        panel_a.snapshot_for_locale(&locale("es-ES")),
        Err(I18nCoveragePanelError::LocaleNotFound {
            locale: locale("es-ES"),
        })
    );
}

#[test]
fn pie_participant_zero_leak_on_direct_rollback_and_pie_session_exit() {
    let mut panel = I18nKeyCoveragePanel::new(locale("en-US"), CoverageThresholdConfig::default())
        .expect("panel");
    panel
        .register_baseline_template(key("hud.score"), "Score: {n}")
        .expect("score");
    panel
        .upsert_locale_template(locale("zh-CN"), key("hud.score"), "分数：{n}", false)
        .expect("zh score");

    let initial_hash = panel.state_hash();
    assert_eq!(panel.runtime_fallback_hits_for_locale(&locale("zh-CN")), 0);

    // 1. Direct PieParticipant snapshot -> mutate -> reset -> restore.
    panel.capture_pie_snapshot();
    panel
        .record_fallback_hit(locale("zh-CN"), key("hud.score"), 42)
        .expect("record hit during pie");
    panel
        .record_fallback_hit(locale("fr-FR"), key("hud.score"), 7)
        .expect("record transient locale hit");
    assert_ne!(panel.state_hash(), initial_hash);

    panel.reset_pie_state();
    assert_eq!(panel.runtime_fallback_hits_for_locale(&locale("zh-CN")), 0);
    assert_eq!(panel.runtime_fallback_hits_for_locale(&locale("fr-FR")), 0);

    panel.restore_pie_snapshot();
    assert_eq!(panel.state_hash(), initial_hash);

    // 2. Full PieSession enter -> mutate -> exit verifies participants_clean & is_zero_leak.
    let mut editing_app = EngineApp::default();
    let inspector = InspectorComponentRegistry::new();
    let spawner = ComponentRegistry::new();
    let mut pie = PieSession::new();

    let play_app = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut panel];
        pie.enter(&editing_app, &inspector, &spawner, &mut participants, 0)
            .expect("enter pie")
    };

    panel
        .record_fallback_hit(locale("zh-CN"), key("hud.score"), 99)
        .expect("pie runtime fallback");
    panel
        .upsert_locale_template(locale("zh-CN"), key("hud.temp"), "临时键", true)
        .expect("pie transient entry");
    assert_ne!(panel.state_hash(), initial_hash);

    let report = {
        let mut participants: [&mut dyn PieParticipant; 1] = [&mut panel];
        pie.exit(
            &mut editing_app,
            play_app,
            &inspector,
            &spawner,
            &mut participants,
            0,
        )
        .expect("exit pie")
    };

    assert!(report.is_zero_leak());
    assert!(report.participants_clean);
    assert!(report.leaked_participants.is_empty());
    assert_eq!(panel.runtime_fallback_hits_for_locale(&locale("zh-CN")), 0);
    assert_eq!(panel.state_hash(), initial_hash);
}
