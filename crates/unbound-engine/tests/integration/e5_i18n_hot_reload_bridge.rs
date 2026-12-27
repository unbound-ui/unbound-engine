use std::collections::BTreeSet;

use unbound_engine::assets::{
    ActiveModRecord, BaseI18nCatalog, I18nLayerOrigin, ModCapability, ModI18nOverlay, ModId,
    ModSemVer,
};
use unbound_engine::{
    I18nHotReloadBootstrapSpec, I18nHotReloadBridge, I18nHotReloadBridgeError,
    I18nHotReloadDiagnosticSnapshot, I18nHotReloadPolicy, I18nHotReloadRollbackReason,
    I18nHotReloadTxRequest, I18nHotReloadTxStatus, I18nOverrideConflictPolicy,
};

fn build_base_catalog() -> BaseI18nCatalog {
    let mut base = BaseI18nCatalog::new("en");
    base.add_required_key("ui.title");
    base.add_required_key("hud.hp");
    base.insert_entry("en", "ui.title", "Unbound Frontier");
    base.insert_entry("en", "hud.hp", "HP {current}/{max}");
    base.insert_entry("en", "hud.mana", "MP {value}");
    base.insert_entry("en", "menu.settings", "Settings");

    base.insert_entry("zh-Hans", "ui.title", "无界前线");
    base.insert_entry("zh-Hans", "hud.hp", "生命 {current}/{max}");
    base.insert_entry("zh-Hans-CN", "menu.settings", "系统设置");

    base.insert_entry("ja-JP", "ui.title", "アンバウンド・フロンティア");
    base.insert_entry("ja-JP", "hud.hp", "体力 {current}/{max}");
    base
}

fn active_mod(id: &str, priority: i32, capabilities: Vec<ModCapability>) -> ActiveModRecord {
    ActiveModRecord {
        id: ModId::parse(id).expect("valid mod id"),
        version: ModSemVer::new(1, 0, 0),
        priority,
        mount_id: format!("mod:{id}"),
        manifest_sha256: "b".repeat(64),
        capabilities: capabilities.into_iter().collect::<BTreeSet<_>>(),
    }
}

fn mod_overlay(id: &str, priority: i32, entries: &[(&str, &str, &str)]) -> ModI18nOverlay {
    let mut overlay = ModI18nOverlay::new(ModId::parse(id).expect("valid mod id"), priority);
    for &(locale, key, value) in entries {
        overlay.insert_entry(locale, key, value);
    }
    overlay
}

#[test]
fn runtime_locale_hot_switch_bcp47_and_fallback_resolution() {
    let spec = I18nHotReloadBootstrapSpec::new("ZH_hans_cn", build_base_catalog());
    let mut bridge = I18nHotReloadBridge::initialize(spec).expect("initialize bridge");

    assert_eq!(bridge.generation(), 1);
    assert_eq!(bridge.active_locale(), "zh-Hans-CN");
    assert_eq!(
        bridge.fallback_chain(),
        &["zh-Hans-CN", "zh-Hans", "zh", "en"]
    );

    // Exact match in zh-Hans-CN.
    let settings = bridge
        .resolve("menu.settings")
        .expect("resolve settings")
        .expect("settings present");
    assert_eq!(settings.resolved_locale, "zh-Hans-CN");
    assert!(!settings.used_fallback);
    assert_eq!(settings.value, "系统设置");

    // Fallback to zh-Hans.
    let hp = bridge
        .resolve("hud.hp")
        .expect("resolve hp")
        .expect("hp present");
    assert_eq!(hp.resolved_locale, "zh-Hans");
    assert!(hp.used_fallback);
    assert_eq!(hp.value, "生命 {current}/{max}");

    // Fallback all the way to default en.
    let mana = bridge
        .resolve("hud.mana")
        .expect("resolve mana")
        .expect("mana present");
    assert_eq!(mana.resolved_locale, "en");
    assert!(mana.used_fallback);
    assert_eq!(mana.value, "MP {value}");

    // Hot switch to ja_jp (normalized to ja-JP).
    let switch_ja = bridge.switch_locale(20, "ja_jp");
    assert!(switch_ja.is_committed());
    assert_eq!(switch_ja.active_locale, "ja-JP");
    assert_eq!(bridge.generation(), 2);
    assert_eq!(
        bridge.resolve_value("ui.title").expect("resolve ja title"),
        Some(String::from("アンバウンド・フロンティア"))
    );

    // Invalid BCP-47 locale tag rolls back atomically without bumping generation.
    let digest_before = bridge.state_digest_blake3();
    let bad_switch = bridge.switch_locale(21, "bad@@locale");
    assert!(bad_switch.is_rolled_back());
    assert_eq!(
        bad_switch.rollback_reason,
        I18nHotReloadRollbackReason::InvalidLocaleTag
    );
    assert_eq!(bridge.active_locale(), "ja-JP");
    assert_eq!(bridge.generation(), 2);
    assert_eq!(bridge.state_digest_blake3(), digest_before);
}

#[test]
fn multi_mod_overlay_transactional_commit_and_priority_resolution() {
    let active_mods = vec![
        active_mod("core-pack", 10, vec![ModCapability::AssetsOverlay]),
        active_mod("community-zh", 30, vec![ModCapability::AssetsOverlay]),
    ];

    let overlay_core = mod_overlay(
        "core-pack",
        10,
        &[
            ("zh-Hans", "hud.hp", "血量 {current}/{max}"),
            ("en", "menu.settings", "Preferences"),
        ],
    );

    let spec = I18nHotReloadBootstrapSpec::from_active_mods(
        "zh-Hans-CN",
        build_base_catalog(),
        active_mods.clone(),
        vec![overlay_core.clone()],
    );
    let mut bridge = I18nHotReloadBridge::initialize(spec).expect("initialize with core-pack");
    assert_eq!(
        bridge.resolve_value("hud.hp").expect("resolve hp"),
        Some(String::from("血量 {current}/{max}"))
    );

    // Hot reload adding higher-priority community-zh overlay + switching to en-US simultaneously.
    let overlay_community = mod_overlay(
        "community-zh",
        30,
        &[
            ("zh-Hans", "hud.hp", "生命值 {current}/{max}"),
            ("en", "menu.settings", "Game Options"),
        ],
    );

    let outcome = bridge.apply_hot_reload(
        I18nHotReloadTxRequest::new(42, "mod_stack_i18n_upgrade")
            .with_next_mod_overlays(vec![overlay_community, overlay_core])
            .with_next_active_locale("en_us"),
    );

    assert!(outcome.is_committed());
    assert!(!outcome.is_rolled_back());
    assert_eq!(outcome.status, I18nHotReloadTxStatus::Committed);
    assert_eq!(outcome.generation_before, 1);
    assert_eq!(outcome.generation_after, 2);
    assert_eq!(bridge.active_locale(), "en-US");
    assert_eq!(outcome.applied_layer_count, 3);
    assert_eq!(outcome.conflict_count, 2);

    let resolved_en = bridge
        .resolve("menu.settings")
        .expect("resolve settings")
        .expect("settings found");
    assert_eq!(resolved_en.value, "Game Options");
    assert_eq!(
        resolved_en.owner,
        I18nLayerOrigin::Mod {
            mod_id: ModId::parse("community-zh").expect("mod id"),
            priority: 30,
        }
    );

    let resolved_zh = bridge
        .resolve_for_locale("zh-Hans-CN", "hud.hp")
        .expect("resolve zh hp")
        .expect("zh hp found");
    assert_eq!(resolved_zh.value, "生命值 {current}/{max}");
}

#[test]
fn transactional_atomic_rollback_on_placeholder_conflict_and_missing_pack() {
    let active_mods = vec![
        active_mod("mod-alpha", 20, vec![ModCapability::AssetsOverlay]),
        active_mod("mod-beta", 20, vec![ModCapability::AssetsOverlay]),
        active_mod("mod-nocap", 25, vec![]),
    ];

    let base_overlay = mod_overlay(
        "mod-alpha",
        20,
        &[("en", "hud.hp", "Vitality {current}/{max}")],
    );

    let spec = I18nHotReloadBootstrapSpec::from_active_mods(
        "en",
        build_base_catalog(),
        active_mods,
        vec![base_overlay.clone()],
    );
    let mut bridge = I18nHotReloadBridge::initialize(spec).expect("bootstrap");
    let committed_gen = bridge.generation();
    let committed_digest = bridge.state_digest_blake3();

    // Case 1: Malformed placeholder syntax -> atomic rollback.
    let malformed = mod_overlay(
        "mod-alpha",
        20,
        &[("en", "hud.hp", "Vitality {current/{max}")],
    );
    let tx1 = bridge.apply_hot_reload(
        I18nHotReloadTxRequest::new(100, "malformed_placeholder")
            .with_next_mod_overlays(vec![malformed]),
    );
    assert!(tx1.is_rolled_back());
    assert_eq!(
        tx1.rollback_reason,
        I18nHotReloadRollbackReason::PlaceholderValidationFailed
    );
    assert_eq!(bridge.generation(), committed_gen);
    assert_eq!(bridge.state_digest_blake3(), committed_digest);

    // Case 2: Placeholder mismatch -> atomic rollback.
    let mismatch = mod_overlay("mod-alpha", 20, &[("en", "hud.hp", "Vitality {current}")]);
    let tx2 = bridge.apply_hot_reload(
        I18nHotReloadTxRequest::new(101, "placeholder_mismatch")
            .with_next_mod_overlays(vec![mismatch]),
    );
    assert!(tx2.is_rolled_back());
    assert_eq!(
        tx2.rollback_reason,
        I18nHotReloadRollbackReason::PlaceholderValidationFailed
    );
    assert_eq!(bridge.generation(), committed_gen);
    assert_eq!(bridge.state_digest_blake3(), committed_digest);

    // Case 3: Conflict interception under RejectAllModConflicts -> atomic rollback.
    let competing = mod_overlay("mod-beta", 20, &[("en", "hud.hp", "Life {current}/{max}")]);
    let tx3 = bridge.apply_hot_reload(
        I18nHotReloadTxRequest::new(102, "conflict_blocked")
            .with_next_mod_overlays(vec![base_overlay.clone(), competing])
            .with_override_policy(
                I18nHotReloadPolicy::default()
                    .with_conflict_policy(I18nOverrideConflictPolicy::RejectAllModConflicts),
            ),
    );
    assert!(tx3.is_rolled_back());
    assert_eq!(
        tx3.rollback_reason,
        I18nHotReloadRollbackReason::OverrideConflictBlocked
    );
    assert!(
        tx3.diagnostics
            .iter()
            .any(|d| d.code == "I18N_OVERRIDE_CONFLICT_BLOCKED")
    );
    assert_eq!(bridge.generation(), committed_gen);
    assert_eq!(bridge.state_digest_blake3(), committed_digest);

    // Case 4: Missing exact target locale pack -> atomic rollback.
    let tx4 = bridge.apply_hot_reload(
        I18nHotReloadTxRequest::new(103, "missing_fr_pack")
            .with_next_active_locale("fr-FR")
            .with_require_target_locale_pack(true),
    );
    assert!(tx4.is_rolled_back());
    assert_eq!(
        tx4.rollback_reason,
        I18nHotReloadRollbackReason::TargetLocalePackMissing
    );
    assert_eq!(bridge.active_locale(), "en");
    assert_eq!(bridge.generation(), committed_gen);
    assert_eq!(bridge.state_digest_blake3(), committed_digest);

    // Case 5: Mod without AssetsOverlay capability -> OverlayMergeError rollback.
    let unauthorized = mod_overlay("mod-nocap", 25, &[("en", "menu.settings", "Blocked")]);
    let tx5 = bridge.apply_hot_reload(
        I18nHotReloadTxRequest::new(104, "missing_capability")
            .with_next_mod_overlays(vec![base_overlay, unauthorized]),
    );
    assert!(tx5.is_rolled_back());
    assert_eq!(
        tx5.rollback_reason,
        I18nHotReloadRollbackReason::OverlayMergeError
    );
    assert_eq!(bridge.generation(), committed_gen);
    assert_eq!(bridge.state_digest_blake3(), committed_digest);

    // Verify committed value is still intact and all 5 rollbacks are recorded in history.
    assert_eq!(
        bridge.resolve_value("hud.hp").expect("resolve intact hp"),
        Some(String::from("Vitality {current}/{max}"))
    );
    assert_eq!(bridge.rolled_back_tx_count(), 5);
    assert_eq!(bridge.history().len(), 5);
}

#[test]
fn deterministic_diagnostic_snapshot_ron_json_roundtrip_and_buffer_reuse() {
    let mods_1 = vec![
        active_mod("mod-a", 10, vec![ModCapability::AssetsOverlay]),
        active_mod("mod-b", 20, vec![ModCapability::AssetsOverlay]),
    ];
    let mods_2 = vec![
        active_mod("mod-b", 20, vec![ModCapability::AssetsOverlay]),
        active_mod("mod-a", 10, vec![ModCapability::AssetsOverlay]),
    ];

    let ov_a = mod_overlay("mod-a", 10, &[("en", "menu.settings", "Opts A")]);
    let ov_b = mod_overlay("mod-b", 20, &[("en", "menu.settings", "Opts B")]);

    let mut bridge_1 =
        I18nHotReloadBridge::initialize(I18nHotReloadBootstrapSpec::from_active_mods(
            "en",
            build_base_catalog(),
            mods_1,
            vec![ov_a.clone(), ov_b.clone()],
        ))
        .expect("bootstrap 1");

    let mut bridge_2 =
        I18nHotReloadBridge::initialize(I18nHotReloadBootstrapSpec::from_active_mods(
            "EN",
            build_base_catalog(),
            mods_2,
            vec![ov_b.clone(), ov_a.clone()],
        ))
        .expect("bootstrap 2");

    // Apply identical sequence (one commit + one rollback) with reversed overlay input order.
    let bad_a = mod_overlay("mod-a", 10, &[("en", "hud.hp", "HP {wrong}")]);
    let tx1_ok = bridge_1.apply_hot_reload(
        I18nHotReloadTxRequest::new(50, "switch_zh").with_next_active_locale("zh_hans_cn"),
    );
    let tx2_ok = bridge_2.apply_hot_reload(
        I18nHotReloadTxRequest::new(50, "switch_zh").with_next_active_locale("zh-Hans-CN"),
    );
    assert_eq!(tx1_ok.tx_digest_blake3, tx2_ok.tx_digest_blake3);
    assert_eq!(
        tx1_ok.to_canonical_json(true),
        tx2_ok.to_canonical_json(true)
    );
    assert_eq!(tx1_ok.to_canonical_ron(true), tx2_ok.to_canonical_ron(true));

    let tx1_rb = bridge_1.apply_hot_reload(
        I18nHotReloadTxRequest::new(51, "bad_reload")
            .with_next_mod_overlays(vec![bad_a.clone(), ov_b.clone()]),
    );
    let tx2_rb = bridge_2.apply_hot_reload(
        I18nHotReloadTxRequest::new(51, "bad_reload").with_next_mod_overlays(vec![ov_b, bad_a]),
    );
    assert!(tx1_rb.is_rolled_back());
    assert_eq!(tx1_rb.tx_digest_blake3, tx2_rb.tx_digest_blake3);

    let snap_1 = bridge_1.diagnostic_snapshot();
    let snap_2 = bridge_2.diagnostic_snapshot();
    assert_eq!(snap_1, snap_2);

    // Test *_into buffer reuse across dirty prefill + multiple sequential exports.
    let mut json_buf = String::from("PREVIOUS_GARBAGE\r\nLINE2\r\n");
    let mut ron_buf = String::from("PREVIOUS_GARBAGE\r\nLINE2\r\n");
    let mut bytes_buf = vec![0xFFu8; 64];

    bridge_1.export_diagnostic_json_into(&mut json_buf, true);
    let json_first = json_buf.clone();
    bridge_2.export_diagnostic_json_into(&mut json_buf, true);
    assert_eq!(json_buf, json_first);
    assert!(!json_buf.contains('\r'));
    assert!(json_buf.ends_with('\n'));

    bridge_1.export_diagnostic_ron_into(&mut ron_buf, true);
    let ron_first = ron_buf.clone();
    bridge_2.export_diagnostic_ron_into(&mut ron_buf, true);
    assert_eq!(ron_buf, ron_first);
    assert!(!ron_buf.contains('\r'));
    assert!(ron_buf.ends_with('\n'));

    let digest_1 = snap_1.compute_snapshot_digest_blake3_into(&mut bytes_buf);
    let digest_2 = snap_2.compute_snapshot_digest_blake3_into(&mut bytes_buf);
    assert_eq!(digest_1, digest_2);

    // Compact + pretty JSON and RON roundtrip fidelity.
    let parsed_json_pretty =
        I18nHotReloadDiagnosticSnapshot::from_canonical_json(&json_buf).expect("json pretty");
    let parsed_json_compact =
        I18nHotReloadDiagnosticSnapshot::from_canonical_json(&snap_1.to_canonical_json(false))
            .expect("json compact");
    let parsed_ron_pretty =
        I18nHotReloadDiagnosticSnapshot::from_canonical_ron(&ron_buf).expect("ron pretty");
    let parsed_ron_compact =
        I18nHotReloadDiagnosticSnapshot::from_canonical_ron(&snap_1.to_canonical_ron(false))
            .expect("ron compact");

    assert_eq!(parsed_json_pretty, snap_1);
    assert_eq!(parsed_json_compact, snap_1);
    assert_eq!(parsed_ron_pretty, snap_1);
    assert_eq!(parsed_ron_compact, snap_1);

    // Invalid JSON/RON returns structured SerializationFormatError.
    let err = I18nHotReloadDiagnosticSnapshot::from_canonical_ron("(schema_version: 1")
        .expect_err("truncated ron must fail");
    assert!(matches!(
        err,
        I18nHotReloadBridgeError::SerializationFormatError { .. }
    ));
}
