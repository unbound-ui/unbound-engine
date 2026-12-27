use unbound_engine::assets::{
    FontAssetDescriptor, FontFallbackRegistry, FontRole, FontScript, UnicodeRangeSet,
};
use unbound_engine::core::PieParticipant;
use unbound_engine::{
    GlyphCoveragePolicy, I18N_FONT_FALLBACK_BRIDGE_PARTICIPANT_NAME, I18nFontChainDiffStatus,
    I18nFontFallbackChangeKind, I18nFontFallbackChangeReport, I18nFontFallbackDiagnosticKind,
    I18nFontFallbackRegistryPatch, I18nFontFallbackRuntimeBridge,
    I18nFontFallbackRuntimeBridgeError, I18nFontFallbackRuntimePolicy,
    I18nFontFallbackRuntimeSnapshot, I18nFontRuntimeOverride,
};

fn build_demo_registry(reverse_order: bool) -> FontFallbackRegistry {
    let latin = FontAssetDescriptor::new(
        "font.latin.regular",
        "fonts/inter-regular.ttf",
        "Inter",
        FontRole::Primary,
        UnicodeRangeSet::latin_extended(),
    )
    .expect("latin font")
    .with_script(FontScript::Latin)
    .with_locale("en-US")
    .expect("en-US");

    let cjk_hans = FontAssetDescriptor::new(
        "font.cjk.hans",
        "fonts/noto-sans-sc.otf",
        "Noto Sans SC",
        FontRole::ScriptFallback,
        UnicodeRangeSet::cjk_unified(),
    )
    .expect("cjk hans font")
    .with_script(FontScript::HanSimplified)
    .with_locale("zh-CN")
    .expect("zh-CN");

    let cjk_hant = FontAssetDescriptor::new(
        "font.cjk.hant",
        "fonts/noto-sans-tc.otf",
        "Noto Sans TC",
        FontRole::ScriptFallback,
        UnicodeRangeSet::cjk_unified(),
    )
    .expect("cjk hant font")
    .with_script(FontScript::HanTraditional)
    .with_locale("zh-TW")
    .expect("zh-TW");

    let jp_kana = FontAssetDescriptor::new(
        "font.jp.kana",
        "fonts/noto-sans-jp.otf",
        "Noto Sans JP",
        FontRole::ScriptFallback,
        UnicodeRangeSet::japanese_kana().union(&UnicodeRangeSet::cjk_unified()),
    )
    .expect("jp font")
    .with_script(FontScript::Japanese)
    .with_locale("ja-JP")
    .expect("ja-JP");

    let arabic = FontAssetDescriptor::new(
        "font.arabic.regular",
        "fonts/noto-naskh-arabic.ttf",
        "Noto Naskh Arabic",
        FontRole::Primary,
        UnicodeRangeSet::arabic_rtl(),
    )
    .expect("arabic font")
    .with_script(FontScript::Arabic)
    .with_locale("ar-SA")
    .expect("ar-SA");

    let symbols = FontAssetDescriptor::new(
        "font.symbols",
        "fonts/noto-symbols.ttf",
        "Noto Symbols",
        FontRole::SymbolFallback,
        UnicodeRangeSet::common_symbols(),
    )
    .expect("symbols font")
    .with_script(FontScript::Symbols);

    let mut fonts = vec![latin, cjk_hans, cjk_hant, jp_kana, arabic, symbols];
    if reverse_order {
        fonts.reverse();
    }

    let mut locale_rules = vec![
        ("en-US", vec!["font.latin.regular"]),
        ("zh-CN", vec!["font.cjk.hans", "font.latin.regular"]),
        ("zh-TW", vec!["font.cjk.hant", "font.latin.regular"]),
        ("ja-JP", vec!["font.jp.kana", "font.latin.regular"]),
        ("ar-SA", vec!["font.arabic.regular", "font.latin.regular"]),
    ];
    if reverse_order {
        locale_rules.reverse();
    }

    let mut builder = FontFallbackRegistry::builder()
        .with_default_locale("en-US")
        .add_fonts(fonts);
    for (loc, ids) in locale_rules {
        builder = builder.add_locale_rule(loc, ids);
    }
    builder
        .add_script_fallback(FontScript::HanSimplified, ["font.cjk.hans"])
        .add_script_fallback(FontScript::HanTraditional, ["font.cjk.hant"])
        .add_script_fallback(FontScript::Japanese, ["font.jp.kana"])
        .set_global_fallbacks(["font.symbols"])
        .build()
        .expect("demo registry")
}

#[test]
fn font_chain_resolution_rtl_script_override_and_coverage_policies() {
    let mut bridge = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(false),
        "zh-CN",
        I18nFontFallbackRuntimePolicy::default(),
    )
    .expect("bridge init");

    let active_chain = bridge.resolve_active_chain().expect("zh-CN chain");
    assert_eq!(active_chain.normalized_locale, "zh-CN");
    assert_eq!(active_chain.resolved_script, FontScript::HanSimplified);
    assert!(!active_chain.is_rtl);
    assert_eq!(
        active_chain.font_ids(),
        vec!["font.cjk.hans", "font.latin.regular", "font.symbols"]
    );
    assert!(active_chain.verify_self_digest());

    let arabic_chain = bridge
        .resolve_chain_for_locale("ar-SA")
        .expect("ar-SA chain");
    assert_eq!(arabic_chain.resolved_script, FontScript::Arabic);
    assert!(arabic_chain.is_rtl);
    assert_eq!(
        arabic_chain.font_ids(),
        vec!["font.arabic.regular", "font.latin.regular", "font.symbols"]
    );

    let script_report = bridge.switch_script_override(Some(FontScript::Japanese));
    assert_eq!(
        script_report.change_kind,
        I18nFontFallbackChangeKind::ScriptOverrideSwitched
    );
    assert_eq!(bridge.active_script(), FontScript::Japanese);
    let overridden_chain = bridge.resolve_active_chain().expect("overridden chain");
    assert!(overridden_chain.font_ids().contains(&"font.jp.kana"));
    let _ = bridge.switch_script_override(None);

    let mixed = bridge
        .resolve_text("hud.status", "你好 World → 한글")
        .expect("mixed text resolution");
    assert_eq!(mixed.primary_hits, 2);
    assert_eq!(mixed.fallback_hits, 6);
    assert_eq!(mixed.missing_glyphs, 2);
    assert!(!mixed.is_clean());
    assert!(mixed.has_degradation());
    assert!(mixed.verify_self_digest());
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.kind == I18nFontFallbackDiagnosticKind::GlyphFallbackDegraded)
    );
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.kind == I18nFontFallbackDiagnosticKind::MissingGlyphDetected)
    );

    let audit = bridge
        .audit_active_entries([("hud.status", "你好 World → 한글")])
        .expect("audit entries");
    assert!(audit.has_tofu_risk());
    assert_eq!(audit.missing_glyph_occurrences, 2);

    let mut strict_missing = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(false),
        "zh-CN",
        I18nFontFallbackRuntimePolicy::default()
            .with_coverage_policy(GlyphCoveragePolicy::RejectAnyMissingGlyph),
    )
    .expect("strict missing bridge");
    assert!(matches!(
        strict_missing.resolve_text("hud.missing", "你好 한글"),
        Err(I18nFontFallbackRuntimeBridgeError::CoveragePolicyRejected { .. })
    ));

    let mut strict_script = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(false),
        "zh-CN",
        I18nFontFallbackRuntimePolicy::default()
            .with_coverage_policy(GlyphCoveragePolicy::RequirePrimaryOrScriptMatch),
    )
    .expect("strict script bridge");
    assert!(matches!(
        strict_script.resolve_text("hud.symbol", "你好 →"),
        Err(I18nFontFallbackRuntimeBridgeError::CoveragePolicyRejected { .. })
    ));
}

#[test]
fn hot_switch_incremental_patch_fallback_links_and_runtime_overrides() {
    let mut bridge = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(false),
        "en-US",
        I18nFontFallbackRuntimePolicy::default(),
    )
    .expect("bridge init");

    let switch_report = bridge.switch_locale("zh-HK").expect("switch to zh-HK");
    assert_eq!(
        switch_report.change_kind,
        I18nFontFallbackChangeKind::LocaleSwitched
    );
    assert_eq!(switch_report.active_locale, "zh-HK");
    assert_eq!(switch_report.active_script, FontScript::HanTraditional);
    assert!(switch_report.verify_self_digest());

    let link_report = bridge
        .set_locale_fallback_links([("zh-HK", ["zh-TW", "zh-CN"])])
        .expect("set locale fallback link");
    assert_eq!(
        link_report.change_kind,
        I18nFontFallbackChangeKind::FallbackLinksUpdated
    );
    let hk_chain = bridge.resolve_active_chain().expect("zh-HK chain");
    assert!(hk_chain.used_locale_fallback_link);
    assert!(hk_chain.locale_fallback_chain.starts_with(&[
        String::from("zh-HK"),
        String::from("zh-TW"),
        String::from("zh-CN"),
    ]));
    assert_eq!(hk_chain.font_ids()[0], "font.cjk.hant");

    let font_link_report = bridge
        .set_font_fallback_links([("font.cjk.hant", ["font.jp.kana"])])
        .expect("set font fallback link");
    assert!(font_link_report.verify_self_digest());
    let linked_chain = bridge.resolve_active_chain().expect("linked chain");
    assert!(linked_chain.used_font_fallback_link);
    assert_eq!(linked_chain.font_ids()[0], "font.cjk.hant");
    assert_eq!(linked_chain.font_ids()[1], "font.jp.kana");

    let hangul = FontAssetDescriptor::new(
        "font.ko.hangul",
        "fonts/noto-sans-kr.otf",
        "Noto Sans KR",
        FontRole::ScriptFallback,
        UnicodeRangeSet::hangul_syllables(),
    )
    .expect("hangul font")
    .with_script(FontScript::Korean)
    .with_locale("ko-KR")
    .expect("ko-KR");

    let patch = I18nFontFallbackRegistryPatch::new()
        .upsert_font(hangul)
        .set_locale_rule("ko-KR", ["font.ko.hangul", "font.latin.regular"])
        .set_script_fallback(FontScript::Korean, ["font.ko.hangul"]);

    let patch_report = bridge
        .apply_incremental_patch(patch)
        .expect("apply incremental patch");
    assert_eq!(
        patch_report.change_kind,
        I18nFontFallbackChangeKind::RegistryIncrementalPatched
    );
    assert!(patch_report.verify_self_digest());
    assert!(patch_report.changed_chains.iter().any(|diff| {
        diff.locale_tag == "ko-KR" && diff.status == I18nFontChainDiffStatus::Added
    }));

    let _ = bridge.switch_locale("ko-KR").expect("switch to ko-KR");
    let ko_outcome = bridge
        .resolve_text("ui.ko", "한글 Hello")
        .expect("resolve Korean text");
    assert!(ko_outcome.is_clean());
    assert_eq!(ko_outcome.primary_hits, 2);
    assert_eq!(ko_outcome.fallback_hits, 5);

    let ov = I18nFontRuntimeOverride::new(
        "ko-KR",
        None,
        ["font.latin.regular", "font.ko.hangul"],
        "accessibility preview",
    )
    .expect("valid override");
    let ov_report = bridge
        .apply_runtime_override(ov)
        .expect("apply runtime override");
    assert_eq!(
        ov_report.change_kind,
        I18nFontFallbackChangeKind::RuntimeOverrideChanged
    );
    let ov_chain = bridge.resolve_active_chain().expect("overridden ko chain");
    assert!(ov_chain.used_runtime_override);
    assert_eq!(ov_chain.font_ids()[0], "font.latin.regular");

    let removed = bridge
        .remove_runtime_override("ko-KR", None)
        .expect("remove override");
    assert!(removed.is_some());
    let after_remove = bridge
        .resolve_active_chain()
        .expect("ko chain after removal");
    assert!(!after_remove.used_runtime_override);
    assert_eq!(after_remove.font_ids()[0], "font.ko.hangul");

    let fresh_ron = build_demo_registry(true)
        .to_canonical_ron()
        .expect("serialize registry RON");
    let mut bridge2 = I18nFontFallbackRuntimeBridge::from_registry_ron(
        &fresh_ron,
        "en-US",
        I18nFontFallbackRuntimePolicy::default(),
    )
    .expect("init from RON");
    let replace_report = bridge2
        .hot_replace_registry_from_ron(&fresh_ron)
        .expect("hot replace from RON");
    assert_eq!(
        replace_report.change_kind,
        I18nFontFallbackChangeKind::RegistryHotReplaced
    );
    assert!(replace_report.verify_self_digest());
}

#[test]
fn rejects_tampered_registries_illegal_cycles_and_critical_tofu_without_mutating_state() {
    let mut bridge = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(false),
        "zh-CN",
        I18nFontFallbackRuntimePolicy::default().with_reject_registry_with_critical_tofu(true),
    )
    .expect("bridge init");
    bridge.set_probe_texts([("ui.title", "你好世界")]);

    let reg_before = bridge.registry().clone();

    let mut tampered = build_demo_registry(false);
    tampered.config_digest_blake3[0] ^= 0xff;
    let err = bridge.hot_replace_registry(tampered);
    assert!(matches!(
        err,
        Err(I18nFontFallbackRuntimeBridgeError::TamperedRegistryDigest { .. })
    ));
    assert_eq!(bridge.registry(), &reg_before);
    assert_eq!(bridge.stats().rejected_update_count, 1);

    let bad_ron = bridge.hot_replace_registry_from_ron("FontFallbackRegistry(broken");
    assert!(bad_ron.is_err());
    assert_eq!(bridge.registry(), &reg_before);
    assert_eq!(bridge.stats().rejected_update_count, 2);

    let self_cycle = bridge.set_locale_fallback_links([("zh-CN", ["zh-CN"])]);
    assert!(matches!(
        self_cycle,
        Err(I18nFontFallbackRuntimeBridgeError::FallbackCycleDetected {
            domain: "locale",
            ..
        })
    ));
    assert!(bridge.locale_fallback_links().is_empty());
    assert_eq!(bridge.stats().cycle_rejection_count, 1);

    let multi_cycle = bridge.set_font_fallback_links([
        ("font.cjk.hans", ["font.cjk.hant"]),
        ("font.cjk.hant", ["font.jp.kana"]),
        ("font.jp.kana", ["font.cjk.hans"]),
    ]);
    assert!(matches!(
        multi_cycle,
        Err(I18nFontFallbackRuntimeBridgeError::FallbackCycleDetected { domain: "font", .. })
    ));
    assert!(bridge.font_fallback_links().is_empty());
    assert_eq!(bridge.stats().cycle_rejection_count, 2);
    assert!(
        bridge
            .diagnostics()
            .iter()
            .any(|d| d.kind == I18nFontFallbackDiagnosticKind::FallbackCycleRejected)
    );

    let unknown_font_link = bridge.set_font_fallback_links([("font.cjk.hans", ["font.missing"])]);
    assert!(matches!(
        unknown_font_link,
        Err(I18nFontFallbackRuntimeBridgeError::UnknownFontReference { .. })
    ));

    let latin_only = FontFallbackRegistry::builder()
        .with_default_locale("en-US")
        .add_font(
            FontAssetDescriptor::new(
                "font.latin.only",
                "fonts/inter-regular.ttf",
                "Inter",
                FontRole::Primary,
                UnicodeRangeSet::basic_latin(),
            )
            .expect("latin only"),
        )
        .add_locale_rule("en-US", ["font.latin.only"])
        .build()
        .expect("latin only registry");
    let tofu_err = bridge.hot_replace_registry(latin_only);
    assert!(matches!(
        tofu_err,
        Err(I18nFontFallbackRuntimeBridgeError::CriticalTofuRejected { .. })
    ));
    assert_eq!(bridge.registry(), &reg_before);

    let snap = bridge.capture_snapshot();
    let mut tampered_json = snap.to_deterministic_json(false);
    tampered_json = tampered_json.replace("\"zh-CN\"", "\"fr-FR\"");
    assert!(matches!(
        I18nFontFallbackRuntimeSnapshot::from_json_str(&tampered_json),
        Err(I18nFontFallbackRuntimeBridgeError::SelfDigestMismatch { .. })
    ));
}

#[test]
fn pie_session_isolation_and_trait_full_byte_exact_rollback() {
    let mut bridge = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(false),
        "en-US",
        I18nFontFallbackRuntimePolicy::default(),
    )
    .expect("bridge init");
    assert_eq!(
        bridge.participant_name(),
        I18N_FONT_FALLBACK_BRIDGE_PARTICIPANT_NAME
    );

    let pre_digest = bridge.state_digest_blake3();
    let pre_snapshot = bridge.capture_snapshot();
    let pre_ron = pre_snapshot.to_canonical_ron().expect("pre ron");
    let pre_json = pre_snapshot.to_deterministic_json(true);

    assert!(matches!(
        bridge.exit_pie_session(),
        Err(I18nFontFallbackRuntimeBridgeError::PieSessionNotActive)
    ));

    let entered = bridge.enter_pie_session().expect("enter PIE");
    assert_eq!(entered, pre_digest);
    assert!(bridge.is_pie_session_active());
    assert!(matches!(
        bridge.enter_pie_session(),
        Err(I18nFontFallbackRuntimeBridgeError::PieSessionAlreadyActive)
    ));

    let _ = bridge.switch_locale("zh-CN").expect("pie locale switch");
    let _ = bridge.switch_script_override(Some(FontScript::HanTraditional));
    let _ = bridge
        .set_locale_fallback_links([("zh-CN", ["zh-TW"])])
        .expect("pie locale link");
    let _ = bridge
        .set_font_fallback_links([("font.cjk.hans", ["font.cjk.hant"])])
        .expect("pie font link");
    let _ = bridge
        .apply_runtime_override(
            I18nFontRuntimeOverride::new("zh-CN", None, ["font.jp.kana"], "pie experiment")
                .expect("pie override"),
        )
        .expect("apply pie override");
    let _ = bridge
        .resolve_text("pie.probe", "你好 한글")
        .expect("pie resolve");

    assert_ne!(bridge.state_digest_blake3(), pre_digest);

    let restored = bridge.exit_pie_session().expect("exit PIE");
    assert!(!bridge.is_pie_session_active());
    assert_eq!(restored, pre_digest);
    assert_eq!(bridge.state_hash(), pre_digest);

    let post_snapshot = bridge.capture_snapshot();
    assert_eq!(post_snapshot, pre_snapshot);
    assert_eq!(post_snapshot.to_canonical_ron().expect("post ron"), pre_ron);
    assert_eq!(post_snapshot.to_deterministic_json(true), pre_json);

    bridge.capture_pie_snapshot();
    let _ = bridge.switch_locale("ja-JP").expect("trait pie switch");
    assert_ne!(bridge.state_hash(), pre_digest);
    bridge.reset_pie_state();
    assert_eq!(bridge.state_hash(), pre_digest);
    let _ = bridge
        .switch_locale("ar-SA")
        .expect("trait pie second switch");
    assert_ne!(bridge.state_hash(), pre_digest);
    bridge.restore_pie_snapshot();
    assert_eq!(bridge.state_hash(), pre_digest);
    assert!(!bridge.is_pie_session_active());
}

#[test]
fn cross_input_order_determinism_and_ron_json_into_roundtrip_byte_identical() {
    let mut bridge_a = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(false),
        "zh-CN",
        I18nFontFallbackRuntimePolicy::default(),
    )
    .expect("bridge a");
    let mut bridge_b = I18nFontFallbackRuntimeBridge::new(
        build_demo_registry(true),
        "zh-CN",
        I18nFontFallbackRuntimePolicy::default(),
    )
    .expect("bridge b");

    let report_a = bridge_a
        .set_locale_fallback_links([("zh-HK", ["zh-TW"]), ("zh-SG", ["zh-CN"])])
        .expect("links a");
    let report_b = bridge_b
        .set_locale_fallback_links([("zh-SG", ["zh-CN"]), ("zh-HK", ["zh-TW"])])
        .expect("links b");
    assert_eq!(report_a, report_b);
    assert_eq!(report_a.report_digest_blake3, report_b.report_digest_blake3);
    assert_eq!(
        bridge_a.state_digest_blake3(),
        bridge_b.state_digest_blake3()
    );

    let _ = bridge_a
        .resolve_text("ui.mixed", "你好 World →")
        .expect("resolve a");
    let _ = bridge_b
        .resolve_text("ui.mixed", "你好 World →")
        .expect("resolve b");
    assert_eq!(
        bridge_a.state_digest_blake3(),
        bridge_b.state_digest_blake3()
    );

    let snap_a = bridge_a.capture_snapshot();
    let snap_b = bridge_b.capture_snapshot();
    assert_eq!(snap_a, snap_b);
    assert!(snap_a.verify_self_digest());

    let snap_ron = snap_a.to_canonical_ron().expect("snap ron");
    assert!(!snap_ron.contains('\r'));
    let mut ron_buf = String::with_capacity(snap_ron.len() * 2 + 256);
    let ron_cap_before = ron_buf.capacity();
    let ron_ptr_before = ron_buf.as_ptr();
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("snap ron into 1");
    assert_eq!(ron_buf, snap_ron);
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("snap ron into 2");
    assert_eq!(ron_buf, snap_ron);
    assert_eq!(ron_buf.capacity(), ron_cap_before);
    assert_eq!(ron_buf.as_ptr(), ron_ptr_before);
    let decoded_snap_ron =
        I18nFontFallbackRuntimeSnapshot::from_ron_str(&ron_buf).expect("decode snap ron");
    assert_eq!(decoded_snap_ron, snap_a);

    for pretty in [false, true] {
        let snap_json = snap_a.to_deterministic_json(pretty);
        assert!(!snap_json.contains('\r'));
        let mut json_buf = String::with_capacity(snap_json.len() * 2 + 256);
        let json_cap_before = json_buf.capacity();
        let json_ptr_before = json_buf.as_ptr();
        snap_a.to_deterministic_json_into(&mut json_buf, pretty);
        assert_eq!(json_buf, snap_json);
        snap_a.to_deterministic_json_into(&mut json_buf, pretty);
        assert_eq!(json_buf, snap_json);
        assert_eq!(json_buf.capacity(), json_cap_before);
        assert_eq!(json_buf.as_ptr(), json_ptr_before);
        let decoded_snap_json =
            I18nFontFallbackRuntimeSnapshot::from_json_str(&json_buf).expect("decode snap json");
        assert_eq!(decoded_snap_json, snap_a);
    }

    let rep_ron = report_a.to_canonical_ron().expect("report ron");
    let mut rep_ron_buf = String::with_capacity(rep_ron.len() * 2 + 128);
    let rep_cap_before = rep_ron_buf.capacity();
    let rep_ptr_before = rep_ron_buf.as_ptr();
    report_a
        .to_canonical_ron_into(&mut rep_ron_buf)
        .expect("report ron into");
    assert_eq!(rep_ron_buf, rep_ron);
    assert_eq!(rep_ron_buf.capacity(), rep_cap_before);
    assert_eq!(rep_ron_buf.as_ptr(), rep_ptr_before);
    assert_eq!(
        I18nFontFallbackChangeReport::from_ron_str(&rep_ron_buf).expect("decode report ron"),
        report_a
    );

    let rep_json = report_a.to_deterministic_json(true);
    let mut rep_json_buf = String::with_capacity(rep_json.len() * 2 + 128);
    let rep_jcap_before = rep_json_buf.capacity();
    let rep_jptr_before = rep_json_buf.as_ptr();
    report_a.to_deterministic_json_into(&mut rep_json_buf, true);
    assert_eq!(rep_json_buf, rep_json);
    assert_eq!(rep_json_buf.capacity(), rep_jcap_before);
    assert_eq!(rep_json_buf.as_ptr(), rep_jptr_before);
    assert_eq!(
        I18nFontFallbackChangeReport::from_json_str(&rep_json_buf).expect("decode report json"),
        report_a
    );
}
