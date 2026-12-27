use unbound_engine_ui::{
    BIDI_LRI, BIDI_PDI, BIDI_RLI, DEFAULT_COVERAGE_WARNING_THRESHOLD_PERMILLE,
    DEFAULT_LOCALE_FALLBACK_TAG, DEFAULT_MISSING_KEY_MARKER, I18N_LOCALE_SWITCH_DIFF_DIGEST_DOMAIN,
    I18N_LOCALE_SWITCH_SNAPSHOT_DIGEST_DOMAIN, I18N_LOCALE_SWITCH_STATE_DIGEST_DOMAIN,
    I18N_LOCALE_SWITCH_VIEW_SCHEMA_VERSION, LocaleDirectionFilter, LocaleFallbackHopStatus,
    LocaleHotReloadScope, LocalePackAvailability, LocalePackDescriptor, LocalePackFilter,
    LocaleSwitchChangeKind, LocaleSwitchEditError, LocaleSwitchEditOp, LocaleSwitchViewState,
    MAX_PSEUDO_EXPANSION_PERCENT, PseudoTranslationMode, ResolvedTextDirection,
    extract_region_code, format_locale_switch_diff_json, format_locale_switch_diff_json_into,
    format_locale_switch_snapshot_json, format_locale_switch_snapshot_json_into,
    normalize_locale_tag_canonical,
};

fn build_locale_pack_fixture() -> Vec<LocalePackDescriptor> {
    vec![
        LocalePackDescriptor::new("en_us", "English (United States)")
            .with_native_name("English")
            .with_availability(LocalePackAvailability::Builtin)
            .with_key_counts(200, 200)
            .with_tags(["latin", "base"]),
        LocalePackDescriptor::new("zh_hans_cn", "Chinese (Simplified)")
            .with_native_name("简体中文")
            .with_availability(LocalePackAvailability::Builtin)
            .with_key_counts(200, 196)
            .with_missing_keys(["ui.quest.epilogue", "ui.hud.beta_badge"])
            .with_tags(["cjk", "asia"]),
        LocalePackDescriptor::new("zh_hant_tw", "Chinese (Traditional)")
            .with_native_name("繁體中文")
            .with_availability(LocalePackAvailability::Installed)
            .with_key_counts(200, 184)
            .with_missing_keys(["ui.quest.epilogue", "ui.hud.beta_badge", "ui.menu.credits"])
            .with_fallback_hints(["zh-Hans-CN"])
            .with_tags(["cjk", "asia"]),
        LocalePackDescriptor::new("ar_sa", "Arabic (Saudi Arabia)")
            .with_native_name("العربية")
            .with_availability(LocalePackAvailability::Installed)
            .with_key_counts(200, 160)
            .with_missing_keys(["ui.menu.credits", "ui.hud.fps", "ui.dialogue.skip"])
            .with_tags(["rtl", "mena"]),
        LocalePackDescriptor::new("he_il", "Hebrew (Israel)")
            .with_native_name("עברית")
            .with_availability(LocalePackAvailability::Installed)
            .with_key_counts(200, 190)
            .with_tags(["rtl", "mena"]),
        LocalePackDescriptor::new("ja_jp", "Japanese (Japan)")
            .with_native_name("日本語")
            .with_availability(LocalePackAvailability::Builtin)
            .with_key_counts(200, 200)
            .with_tags(["cjk", "asia"]),
    ]
}

#[test]
fn locale_switching_and_fallback_chain_resolution_are_deterministic() {
    assert_eq!(I18N_LOCALE_SWITCH_VIEW_SCHEMA_VERSION, 1);
    assert_eq!(
        I18N_LOCALE_SWITCH_STATE_DIGEST_DOMAIN,
        "unbound-engine-ui.i18n-locale-switch-state.v1"
    );
    assert_eq!(
        I18N_LOCALE_SWITCH_SNAPSHOT_DIGEST_DOMAIN,
        "unbound-engine-ui.i18n-locale-switch-snapshot.v1"
    );
    assert_eq!(
        I18N_LOCALE_SWITCH_DIFF_DIGEST_DOMAIN,
        "unbound-engine-ui.i18n-locale-switch-diff.v1"
    );
    assert_eq!(DEFAULT_LOCALE_FALLBACK_TAG, "en-US");
    assert_eq!(DEFAULT_MISSING_KEY_MARKER, "[MISSING]");
    assert_eq!(DEFAULT_COVERAGE_WARNING_THRESHOLD_PERMILLE, 950);
    assert_eq!(normalize_locale_tag_canonical("zh_hans_cn"), "zh-Hans-CN");
    assert_eq!(extract_region_code("zh-Hans-CN"), "CN");
    assert_eq!(extract_region_code("es-419"), "419");
    assert_eq!(extract_region_code("en"), "");

    let mut state = LocaleSwitchViewState::from_descriptors(
        &build_locale_pack_fixture(),
        "zh-Hant-HK",
        "en-US",
    );
    assert_eq!(state.len(), 6);
    assert!(!state.is_empty());

    // 未配置显式回退链时，zh-Hant-HK -> zh-Hant -> zh -> en-US -> en，命中 en-US
    let initial_chain = state.resolve_fallback_chain();
    assert_eq!(initial_chain.requested_locale, "zh-Hant-HK");
    assert_eq!(initial_chain.effective_locale.as_deref(), Some("en-US"));
    assert!(initial_chain.used_fallback);
    assert_eq!(initial_chain.missing_hop_count, 3);
    assert_eq!(initial_chain.base_direction, ResolvedTextDirection::Ltr);
    assert_eq!(
        initial_chain.effective_direction,
        ResolvedTextDirection::Ltr
    );
    assert!(!initial_chain.bidi_mirrored);

    // 通过草稿设置显式回退链 zh-Hant-TW -> zh-Hans-CN，应立即命中 zh-Hant-TW
    state.begin_draft();
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetExplicitFallbackChain {
            locale_tags: vec!["zh_hant_tw".to_owned(), "zh_hans_cn".to_owned()],
        }),
        Ok(true)
    );
    let explicit_chain = state.resolve_fallback_chain();
    assert_eq!(
        explicit_chain.effective_locale.as_deref(),
        Some("zh-Hant-TW")
    );
    assert!(explicit_chain.used_fallback);
    assert!(
        explicit_chain
            .hops
            .iter()
            .any(|hop| hop.locale_tag == "zh-Hant-TW"
                && hop.status == LocaleFallbackHopStatus::ResolvedPack)
    );
    assert!(
        explicit_chain
            .hops
            .iter()
            .any(|hop| hop.locale_tag == "zh-Hans-CN"
                && hop.status == LocaleFallbackHopStatus::FallbackCandidate)
    );

    // 切换到 RTL 语言 ar-SA，有效方向应自动切换为 RTL，且差分要求布局重排与完整语言重载
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetActiveLocale {
            locale_tag: "ar_sa".to_owned(),
        }),
        Ok(true)
    );
    let rtl_chain = state.resolve_fallback_chain();
    assert_eq!(rtl_chain.effective_locale.as_deref(), Some("ar-SA"));
    assert!(!rtl_chain.used_fallback);
    assert_eq!(rtl_chain.base_direction, ResolvedTextDirection::Rtl);
    assert_eq!(rtl_chain.effective_direction, ResolvedTextDirection::Rtl);

    let diff = state.diff_against_committed();
    assert!(diff.has_changes);
    assert!(diff.requires_layout_reflow);
    assert_eq!(diff.reload_scope, LocaleHotReloadScope::FullLocaleReload);
    assert_eq!(
        diff.committed_effective_direction,
        ResolvedTextDirection::Ltr
    );
    assert_eq!(diff.draft_effective_direction, ResolvedTextDirection::Rtl);
    assert!(
        diff.changes
            .iter()
            .any(|c| c.kind == LocaleSwitchChangeKind::ActiveLocaleChanged)
    );
    assert!(
        diff.changes
            .iter()
            .any(|c| c.kind == LocaleSwitchChangeKind::EffectiveDirectionChanged)
    );

    let outcome = state.commit().expect("commit locale switch draft");
    assert_eq!(outcome.previous_revision, 0);
    assert_eq!(outcome.new_revision, 1);
    assert!(outcome.applied_changes);
    assert!(!state.has_active_draft());
    assert_eq!(state.committed_active_locale(), "ar-SA");

    // 空白目录时回退链应标记为 FallbackExhausted
    let empty_state = LocaleSwitchViewState::from_descriptors(&[], "fr-FR", "en-US");
    let empty_chain = empty_state.resolve_fallback_chain();
    assert!(empty_chain.effective_locale.is_none());
    assert_eq!(
        empty_chain.hops.last().map(|hop| hop.status),
        Some(LocaleFallbackHopStatus::FallbackExhausted)
    );
}

#[test]
fn region_direction_coverage_filters_and_warning_counts_are_exact() {
    let state =
        LocaleSwitchViewState::from_descriptors(&build_locale_pack_fixture(), "ar-SA", "en-US")
            .with_coverage_warning_threshold_permille(950);

    // 全局汇总校验（200, 196, 184, 160, 190, 200 -> 覆盖率千分比 1000, 980, 920, 800, 950, 1000）
    let summary = state.coverage_summary();
    assert_eq!(summary.total_pack_count, 6);
    assert_eq!(summary.ltr_pack_count, 4);
    assert_eq!(summary.rtl_pack_count, 2);
    assert_eq!(summary.complete_pack_count, 2);
    // zh-Hans-CN (4 missing), zh-Hant-TW (16 missing), ar-SA (40 missing), he-IL (10 missing)
    assert_eq!(summary.missing_warning_pack_count, 4);
    assert_eq!(summary.total_missing_key_warnings, 4 + 16 + 40 + 10);
    assert_eq!(
        summary.average_coverage_permille,
        (1000 + 980 + 920 + 800 + 950 + 1000) / 6
    );
    assert_eq!(summary.active_coverage_permille, 800);
    assert_eq!(summary.active_missing_key_count, 40);

    // RTL 过滤
    let rtl_snap = state
        .view_snapshot(&LocalePackFilter::all().with_direction(LocaleDirectionFilter::RtlOnly));
    assert_eq!(rtl_snap.visible_pack_count, 2);
    assert_eq!(
        rtl_snap
            .packs
            .iter()
            .map(|p| p.locale_tag.as_str())
            .collect::<Vec<_>>(),
        vec!["ar-SA", "he-IL"]
    );

    // 区域 + 最低覆盖率过滤
    let tw_snap = state.view_snapshot(
        &LocalePackFilter::all()
            .with_region("tw")
            .with_min_coverage_permille(900),
    );
    assert_eq!(tw_snap.visible_pack_count, 1);
    assert_eq!(tw_snap.packs[0].locale_tag, "zh-Hant-TW");
    assert_eq!(tw_snap.packs[0].coverage_permille, 920);
    assert_eq!(tw_snap.packs[0].missing_key_count, 16);

    // 仅缺词告警 + 关键词过滤
    let missing_cjk = state.view_snapshot(
        &LocalePackFilter::all()
            .with_missing_only(true)
            .with_keyword("cjk"),
    );
    assert_eq!(
        missing_cjk
            .packs
            .iter()
            .map(|p| p.locale_tag.as_str())
            .collect::<Vec<_>>(),
        vec!["zh-Hans-CN", "zh-Hant-TW"]
    );
}

#[test]
fn pseudo_translation_debug_transaction_diff_preview_and_rollback() {
    let mut state =
        LocaleSwitchViewState::from_descriptors(&build_locale_pack_fixture(), "en-US", "en-US");
    let baseline_hash = state.state_hash();

    // 未开启草稿时所有编辑与提交均返回 NoActiveDraft
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetHighlightMissingKeys { enabled: true }),
        Err(LocaleSwitchEditError::NoActiveDraft)
    );
    assert_eq!(state.commit(), Err(LocaleSwitchEditError::NoActiveDraft));
    assert!(!state.discard());

    state.begin_draft();

    // 非法输入校验
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetActiveLocale {
            locale_tag: "   ".to_owned(),
        }),
        Err(LocaleSwitchEditError::EmptyLocaleTag)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetMissingKeyMarker {
            marker: " ".to_owned(),
        }),
        Err(LocaleSwitchEditError::EmptyMissingKeyMarker)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetPseudoExpansionPercent {
            expansion_percent: MAX_PSEUDO_EXPANSION_PERCENT + 1,
        }),
        Err(LocaleSwitchEditError::ExpansionPercentOutOfRange {
            value: MAX_PSEUDO_EXPANSION_PERCENT + 1,
            max: MAX_PSEUDO_EXPANSION_PERCENT,
        })
    );

    // 开启伪翻译膨胀 + 缺词高亮 + 双向镜像模拟 + 强制回退预览
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetPseudoMode {
            mode: PseudoTranslationMode::Expanded,
        }),
        Ok(true)
    );
    assert_eq!(state.debug_settings().pseudo_expansion_percent, 35);
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetPseudoExpansionPercent {
            expansion_percent: 60,
        }),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetHighlightMissingKeys { enabled: true }),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetMissingKeyMarker {
            marker: "!!MISS!!".to_owned(),
        }),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetSimulateBidiMirror { enabled: true }),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetForceFallbackPreview { enabled: true }),
        Ok(true)
    );

    let chain = state.resolve_fallback_chain();
    assert!(chain.bidi_mirrored);
    assert_eq!(chain.base_direction, ResolvedTextDirection::Ltr);
    assert_eq!(chain.effective_direction, ResolvedTextDirection::Rtl);
    assert_eq!(
        chain.hops.last().map(|hop| hop.status),
        Some(LocaleFallbackHopStatus::PseudoOverlay)
    );

    // 预览样本文本：开启 force_fallback_preview + highlight_missing_keys + pseudo + bidi_mirror
    let preview = state.preview_sample_text("ui.start", Some("Start Adventure"), Some("开始冒险"));
    assert!(preview.starts_with(BIDI_RLI));
    assert!(preview.ends_with(BIDI_PDI));
    assert!(preview.contains("!!MISS!! ui.start: "));

    // 关闭 force_fallback_preview 后，已翻译文本直接走伪本地化并带镜像隔离符
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetForceFallbackPreview { enabled: false }),
        Ok(true)
    );
    let mut reused_preview = "OLD_JUNK".to_owned();
    state.preview_sample_text_into(
        "ui.start",
        Some("Start Adventure"),
        Some("Start Adventure"),
        &mut reused_preview,
    );
    assert!(reused_preview.starts_with(BIDI_RLI));
    assert!(reused_preview.ends_with(BIDI_PDI));
    assert!(!reused_preview.contains("OLD_JUNK"));

    let diff = state.diff_against_committed();
    assert!(diff.has_changes);
    assert!(diff.requires_layout_reflow);
    assert_eq!(diff.reload_scope, LocaleHotReloadScope::LayoutReflow);
    assert!(
        diff.changes
            .iter()
            .any(|c| c.kind == LocaleSwitchChangeKind::PseudoModeChanged)
    );
    assert!(
        diff.changes
            .iter()
            .any(|c| c.kind == LocaleSwitchChangeKind::BidiMirrorSimulationChanged)
    );
    assert!(
        diff.changes
            .iter()
            .any(|c| c.kind == LocaleSwitchChangeKind::HighlightMissingKeysChanged)
    );

    // 放弃草稿并验证完整回滚
    assert!(state.discard());
    assert!(!state.has_active_draft());
    assert_eq!(state.state_hash(), baseline_hash);
    assert_eq!(state.committed_revision(), 0);
    assert_eq!(
        state.preview_sample_text("ui.start", Some("Start"), Some("Start")),
        "Start"
    );

    // 再次开启草稿，切到 RTL 语言并开启双向镜像模拟 -> 反向镜像为 LTR（使用 BIDI_LRI）
    state.begin_draft();
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetActiveLocale {
            locale_tag: "ar-SA".to_owned(),
        }),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::SetPseudoMode {
            mode: PseudoTranslationMode::BidiMirror,
        }),
        Ok(true)
    );
    let mirrored_rtl_preview = state.preview_sample_text("ui.ok", Some("OK"), Some("موافق"));
    assert!(mirrored_rtl_preview.starts_with(BIDI_LRI));
    assert!(mirrored_rtl_preview.ends_with(BIDI_PDI));

    // ResetDebugSettings 复位所有调试开关
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::ResetDebugSettings),
        Ok(true)
    );
    assert_eq!(
        state.apply_edit(LocaleSwitchEditOp::ResetDebugSettings),
        Ok(false)
    );
    assert!(!state.debug_settings().pseudo_mode.is_enabled());
    assert!(!state.debug_settings().effective_bidi_mirror());
}

#[test]
fn canonical_json_and_hashes_are_order_independent_and_buffer_reuse_safe() {
    let packs_a = build_locale_pack_fixture();
    let mut packs_b = build_locale_pack_fixture();
    packs_b.reverse();

    let mut state_a = LocaleSwitchViewState::from_descriptors(&packs_a, "zh-Hant-TW", "en-US");
    let mut state_b = LocaleSwitchViewState::from_descriptors(&packs_b, "zh_hant_tw", "en_us");
    assert_eq!(state_a.state_hash(), state_b.state_hash());

    let mut hex_reused = "PREVIOUS_HASH_CONTENT".to_owned();
    state_a.state_hash_hex_into(&mut hex_reused);
    assert_eq!(hex_reused, state_b.state_hash_hex());
    assert_eq!(hex_reused.len(), 64);

    for state in [&mut state_a, &mut state_b] {
        state.begin_draft();
        assert_eq!(
            state.apply_edit(LocaleSwitchEditOp::SetPseudoMode {
                mode: PseudoTranslationMode::Compact,
            }),
            Ok(true)
        );
        assert_eq!(
            state.apply_edit(LocaleSwitchEditOp::SetHighlightMissingKeys { enabled: true }),
            Ok(true)
        );
    }

    let filter = LocalePackFilter::all().with_direction(LocaleDirectionFilter::All);
    let snap_a = state_a.view_snapshot(&filter);
    let snap_b = state_b.view_snapshot(&filter);
    assert_eq!(snap_a.digest_blake3, snap_b.digest_blake3);

    let mut snap_hex_buf = "DIRTY_SNAP_HEX".to_owned();
    snap_a.digest_hex_into(&mut snap_hex_buf);
    assert_eq!(snap_hex_buf, snap_b.digest_hex());

    let snap_json_fresh = format_locale_switch_snapshot_json(&snap_a);
    let mut snap_json_reused = "OLD\r\nDIRTY\r\nJSON".to_owned();
    format_locale_switch_snapshot_json_into(&snap_b, &mut snap_json_reused);
    assert_eq!(snap_json_fresh, snap_json_reused);
    assert!(!snap_json_reused.contains("\r\n"));
    assert!(snap_json_reused.ends_with("}\n"));
    assert!(snap_json_reused.contains("\"schema_version\": 1"));
    assert!(snap_json_reused.contains("\"pseudo_mode\": \"compact\""));

    let diff_a = state_a.diff_against_committed();
    let diff_b = state_b.diff_against_committed();
    assert_eq!(diff_a.digest_blake3, diff_b.digest_blake3);

    let mut diff_hex_buf = "DIRTY_DIFF_HEX".to_owned();
    diff_a.digest_hex_into(&mut diff_hex_buf);
    assert_eq!(diff_hex_buf, diff_b.digest_hex());

    let diff_json_fresh = format_locale_switch_diff_json(&diff_a);
    let mut diff_json_reused = "STALE_DIFF_PAYLOAD\r\n".to_owned();
    format_locale_switch_diff_json_into(&diff_b, &mut diff_json_reused);
    assert_eq!(diff_json_fresh, diff_json_reused);
    assert!(!diff_json_reused.contains("\r\n"));
    assert!(diff_json_reused.ends_with("}\n"));
    assert!(diff_json_reused.contains("\"pseudo_mode_changed\""));
}
