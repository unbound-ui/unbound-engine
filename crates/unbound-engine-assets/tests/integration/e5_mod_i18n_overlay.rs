use std::collections::BTreeSet;

use unbound_engine_assets::{
    ActiveModRecord, BaseI18nCatalog, DEFAULT_FALLBACK_LOCALE, I18nDiagnosticKind,
    I18nDiagnosticSeverity, I18nLayerOrigin, I18nMergeOptions, I18nOverlayError,
    MOD_I18N_OVERLAY_SCHEMA_VERSION, ModCapability, ModId, ModI18nOverlay, ModSemVer,
    build_locale_fallback_chain, merge_mod_i18n_overlays,
    merge_mod_i18n_overlays_for_active_mods,
};

fn active_mod(id: &str, priority: i32, with_overlay_cap: bool) -> ActiveModRecord {
    let mut capabilities = BTreeSet::new();
    if with_overlay_cap {
        capabilities.insert(ModCapability::AssetsOverlay);
    }
    ActiveModRecord {
        id: ModId::parse(id).expect("valid mod id"),
        version: ModSemVer::parse("1.0.0").expect("valid semver"),
        manifest_sha256: "a".repeat(64),
        mount_id: format!("mod:{id}"),
        priority,
        capabilities,
    }
}

#[test]
fn normal_override_shadow_chain_and_locale_fallback_resolution() {
    let mut base = BaseI18nCatalog::new(DEFAULT_FALLBACK_LOCALE);
    base.insert_entry("en", "menu.title", "Unbound Engine");
    base.insert_entry("en", "hud.welcome", "Welcome, {name}!");
    base.insert_entry("en", "hud.ammo", "Ammo: {count}");
    base.insert_entry("zh", "menu.title", "无界引擎");
    base.insert_entry("zh", "hud.welcome", "欢迎，{name}！");
    base.insert_entry("zh-CN", "menu.title", "无界引擎（简体）");

    let mut mod_core = ModI18nOverlay::new(ModId::parse("core_l10n").expect("core id"), 10);
    mod_core.insert_entry("zh_cn", "menu.title", "无界引擎：核心重制");
    mod_core.insert_entry("zh-CN", "hud.welcome", "欢迎回来，{name}！");

    let mut mod_theme = ModI18nOverlay::new(ModId::parse("theme_pack").expect("theme id"), 20);
    mod_theme.insert_entry("zh-CN", "menu.title", "无界引擎：星际主题");

    let snapshot = merge_mod_i18n_overlays(
        &base,
        &[mod_core, mod_theme],
        &I18nMergeOptions::default(),
    )
    .expect("merge overlays");

    assert_eq!(snapshot.schema_version, MOD_I18N_OVERLAY_SCHEMA_VERSION);
    assert!(!snapshot.has_errors());

    let title = snapshot
        .resolve("zh_cn", "menu.title")
        .expect("resolve title")
        .expect("title exists");
    assert_eq!(title.requested_locale, "zh-CN");
    assert_eq!(title.resolved_locale, "zh-CN");
    assert!(!title.used_fallback);
    assert_eq!(title.value, "无界引擎：星际主题");
    assert_eq!(title.fallback_chain, vec!["zh-CN", "zh", "en"]);
    assert_eq!(
        title.owner,
        I18nLayerOrigin::Mod {
            mod_id: ModId::parse("theme_pack").expect("theme id"),
            priority: 20,
        }
    );
    assert_eq!(title.shadowed_sources.len(), 2);
    assert_eq!(
        title.shadowed_sources[0].origin,
        I18nLayerOrigin::Mod {
            mod_id: ModId::parse("core_l10n").expect("core id"),
            priority: 10,
        }
    );
    assert_eq!(title.shadowed_sources[1].origin, I18nLayerOrigin::Base);

    let fallback_zh = snapshot
        .resolve("zh-TW", "hud.welcome")
        .expect("resolve fallback zh")
        .expect("welcome exists");
    assert_eq!(fallback_zh.resolved_locale, "zh");
    assert!(fallback_zh.used_fallback);
    assert_eq!(fallback_zh.value, "欢迎，{name}！");
    assert_eq!(fallback_zh.fallback_chain, vec!["zh-TW", "zh", "en"]);
    assert_eq!(fallback_zh.owner, I18nLayerOrigin::Base);

    let fallback_en = snapshot
        .resolve("zh-CN", "hud.ammo")
        .expect("resolve fallback en")
        .expect("ammo exists");
    assert_eq!(fallback_en.resolved_locale, "en");
    assert!(fallback_en.used_fallback);
    assert_eq!(fallback_en.value, "Ammo: {count}");
    assert_eq!(fallback_en.fallback_chain, vec!["zh-CN", "zh", "en"]);

    assert_eq!(
        build_locale_fallback_chain("zh-Hans-CN", "en").expect("chain"),
        vec!["zh-Hans-CN", "zh-Hans", "zh", "en"]
    );
}

#[test]
fn active_mods_binding_enforces_priority_and_capabilities() {
    let mut base = BaseI18nCatalog::new("en");
    base.insert_entry("en", "item.sword", "Iron Sword");

    let mut mod_a = ModI18nOverlay::new(ModId::parse("alpha_mod").expect("a"), 999);
    mod_a.insert_entry("en", "item.sword", "Alpha Blade");

    let mut mod_b = ModI18nOverlay::new(ModId::parse("beta_mod").expect("b"), 1);
    mod_b.insert_entry("en", "item.sword", "Beta Greatsword");

    let active = vec![active_mod("alpha_mod", 10, true), active_mod("beta_mod", 50, true)];
    let snapshot = merge_mod_i18n_overlays_for_active_mods(
        &base,
        &active,
        &[mod_a.clone(), mod_b.clone()],
        &I18nMergeOptions::default(),
    )
    .expect("merge active");

    let resolved = snapshot
        .resolve("en", "item.sword")
        .expect("resolve")
        .expect("exists");
    assert_eq!(resolved.value, "Beta Greatsword");
    assert_eq!(
        resolved.owner,
        I18nLayerOrigin::Mod {
            mod_id: ModId::parse("beta_mod").expect("b"),
            priority: 50,
        }
    );

    let missing_cap = vec![active_mod("alpha_mod", 10, false)];
    let err = merge_mod_i18n_overlays_for_active_mods(
        &base,
        &missing_cap,
        &[mod_a.clone()],
        &I18nMergeOptions::default(),
    )
    .expect_err("missing capability must fail");
    assert!(matches!(
        err,
        I18nOverlayError::MissingCapability {
            capability: ModCapability::AssetsOverlay,
            ..
        }
    ));

    let err_inactive = merge_mod_i18n_overlays_for_active_mods(
        &base,
        &[active_mod("alpha_mod", 10, true)],
        &[mod_a, mod_b],
        &I18nMergeOptions::default(),
    )
    .expect_err("inactive mod must fail");
    assert!(matches!(err_inactive, I18nOverlayError::InactiveMod { .. }));
}

#[test]
fn detects_multi_mod_override_and_same_priority_conflicts() {
    let mut base = BaseI18nCatalog::new("en");
    base.insert_entry("en", "quest.start", "Begin Quest");
    base.insert_entry("en", "quest.end", "Complete Quest");

    let mut mod_a = ModI18nOverlay::new(ModId::parse("mod_alpha").expect("a"), 10);
    mod_a.insert_entry("en", "quest.start", "Alpha Start");
    mod_a.insert_entry("en", "quest.end", "Alpha End");

    let mut mod_b = ModI18nOverlay::new(ModId::parse("mod_beta").expect("b"), 20);
    mod_b.insert_entry("en", "quest.start", "Beta Start");

    let mut mod_c = ModI18nOverlay::new(ModId::parse("mod_gamma").expect("c"), 10);
    mod_c.insert_entry("en", "quest.end", "Gamma End");

    let snapshot = merge_mod_i18n_overlays(
        &base,
        &[mod_a, mod_b, mod_c],
        &I18nMergeOptions::default(),
    )
    .expect("merge");

    assert!(snapshot.has_conflicts());
    assert_eq!(snapshot.conflicts.len(), 2);
    assert_eq!(snapshot.warning_count, 2);

    let start_conflict = snapshot
        .conflicts
        .iter()
        .find(|c| c.key == "quest.start")
        .expect("quest.start conflict");
    assert!(start_conflict.same_priority_contenders.is_empty());
    assert_eq!(start_conflict.contending_mods.len(), 2);
    assert_eq!(
        start_conflict.winner,
        I18nLayerOrigin::Mod {
            mod_id: ModId::parse("mod_beta").expect("b"),
            priority: 20,
        }
    );

    let end_conflict = snapshot
        .conflicts
        .iter()
        .find(|c| c.key == "quest.end")
        .expect("quest.end conflict");
    assert_eq!(
        end_conflict.same_priority_contenders,
        vec![
            ModId::parse("mod_alpha").expect("a"),
            ModId::parse("mod_gamma").expect("c"),
        ]
    );
    assert!(snapshot.diagnostics.iter().any(|d| {
        d.key == "quest.end"
            && d.kind == I18nDiagnosticKind::SamePriorityModConflict
            && d.severity == I18nDiagnosticSeverity::Warning
    }));
}

#[test]
fn intercepts_placeholder_mismatch_malformed_empty_and_missing_required_keys() {
    let mut base = BaseI18nCatalog::new("en");
    base.insert_entry("en", "combat.damage", "{attacker} dealt {amount} damage");
    base.insert_entry("en", "ui.confirm", "Confirm");
    base.add_required_key("ui.confirm");
    base.add_required_key("ui.missing_critical");

    let mut bad_mod = ModI18nOverlay::new(ModId::parse("faulty_l10n").expect("bad"), 30);
    bad_mod.insert_entry("zh-CN", "combat.damage", "{attacker} 造成了伤害");
    bad_mod.insert_entry("en", "ui.confirm", "   ");
    bad_mod.insert_entry("en", "ui.broken_fmt", "Broken {unclosed");

    let snapshot =
        merge_mod_i18n_overlays(&base, &[bad_mod.clone()], &I18nMergeOptions::default())
            .expect("merge strict");

    assert!(snapshot.has_errors());
    assert_eq!(snapshot.blocked_override_count, 3);
    assert_eq!(snapshot.error_count, 4);

    assert!(snapshot.entry("zh-CN", "combat.damage").is_none());
    let fallback_damage = snapshot
        .resolve("zh-CN", "combat.damage")
        .expect("resolve")
        .expect("fallback to base en");
    assert_eq!(fallback_damage.resolved_locale, "en");
    assert_eq!(fallback_damage.value, "{attacker} dealt {amount} damage");

    let confirm = snapshot.entry("en", "ui.confirm").expect("confirm preserved");
    assert_eq!(confirm.value, "Confirm");
    assert_eq!(confirm.owner, I18nLayerOrigin::Base);

    assert!(snapshot.entry("en", "ui.broken_fmt").is_none());

    assert!(snapshot.diagnostics.iter().any(|d| {
        d.kind == I18nDiagnosticKind::PlaceholderMismatch
            && d.key == "combat.damage"
            && d.blocked
            && d.expected_placeholders.contains("amount")
            && !d.actual_placeholders.contains("amount")
    }));
    assert!(snapshot.diagnostics.iter().any(|d| {
        d.kind == I18nDiagnosticKind::EmptyTranslation && d.key == "ui.confirm" && d.blocked
    }));
    assert!(snapshot.diagnostics.iter().any(|d| {
        d.kind == I18nDiagnosticKind::MalformedPlaceholder
            && d.key == "ui.broken_fmt"
            && d.blocked
    }));
    assert!(snapshot.diagnostics.iter().any(|d| {
        d.kind == I18nDiagnosticKind::MissingRequiredKey && d.key == "ui.missing_critical"
    }));

    let permissive = I18nMergeOptions {
        reject_placeholder_mismatch: false,
        reject_malformed_placeholders: false,
        reject_empty_translations: false,
        required_keys: BTreeSet::new(),
    };
    let permissive_snapshot =
        merge_mod_i18n_overlays(&base, &[bad_mod], &permissive).expect("merge permissive");
    assert_eq!(permissive_snapshot.blocked_override_count, 0);
    assert_eq!(
        permissive_snapshot
            .entry("zh-CN", "combat.damage")
            .expect("applied")
            .value,
        "{attacker} 造成了伤害"
    );
}

#[test]
fn order_independence_and_reusable_buffer_byte_for_byte_determinism() {
    let mut base_a = BaseI18nCatalog::new("EN");
    base_a.insert_entry("en", "hud.score", "Score: {score}");
    base_a.insert_entry("zh_cn", "hud.score", "分数：{score}");
    base_a.add_required_key("hud.score");

    let mut base_b = BaseI18nCatalog::new("en");
    base_b.insert_entry("zh-CN", "hud.score", "分数：{score}");
    base_b.insert_entry("en", "hud.score", "Score: {score}");
    base_b.add_required_key("hud.score");

    let mut mod_one = ModI18nOverlay::new(ModId::parse("mod_one").expect("one"), 10);
    mod_one.insert_entry("zh_cn", "hud.score", "得分：{score}");
    mod_one.insert_entry("zh_cn", "hud.level", "等级 {lv}");

    let mut mod_two = ModI18nOverlay::new(ModId::parse("mod_two").expect("two"), 20);
    mod_two.insert_entry("zh-CN", "hud.score", "总分：{score}");
    mod_two.insert_entry("zh-CN", "hud.bad", "缺少 {missing}");

    let mut mod_three = ModI18nOverlay::new(ModId::parse("mod_three").expect("three"), 10);
    mod_three.insert_entry("zh-CN", "hud.score", "积分：{score}");

    let snap_order_1 = merge_mod_i18n_overlays(
        &base_a,
        &[mod_one.clone(), mod_two.clone(), mod_three.clone()],
        &I18nMergeOptions::default(),
    )
    .expect("merge order 1");

    let snap_order_2 = merge_mod_i18n_overlays(
        &base_b,
        &[mod_three, mod_two, mod_one],
        &I18nMergeOptions::default(),
    )
    .expect("merge order 2");

    assert_eq!(snap_order_1, snap_order_2);
    assert_eq!(
        snap_order_1.snapshot_digest_blake3,
        snap_order_2.snapshot_digest_blake3
    );
    assert_eq!(
        snap_order_1.snapshot_digest_hex(),
        snap_order_2.snapshot_digest_hex()
    );

    let json_pretty_1 = snap_order_1.to_deterministic_json(true);
    let json_pretty_2 = snap_order_2.to_deterministic_json(true);
    assert_eq!(json_pretty_1, json_pretty_2);
    assert!(!json_pretty_1.contains('\r'));
    assert!(json_pretty_1.ends_with('\n'));

    let mut reusable_json = String::from("garbage-prefix-to-be-cleared");
    snap_order_1.to_deterministic_json_into(&mut reusable_json, true);
    assert_eq!(reusable_json, json_pretty_1);

    let json_compact = snap_order_1.to_deterministic_json(false);
    snap_order_2.to_deterministic_json_into(&mut reusable_json, false);
    assert_eq!(reusable_json, json_compact);
    assert!(!reusable_json.contains('\r'));
    assert!(reusable_json.ends_with('\n'));

    let mut scratch = vec![0xFF; 128];
    let digest_1 = snap_order_1.compute_digest_blake3_into(&mut scratch);
    let digest_2 = snap_order_2.compute_digest_blake3_into(&mut scratch);
    assert_eq!(digest_1, digest_2);
    assert_eq!(digest_1, snap_order_1.snapshot_digest_blake3);
}
