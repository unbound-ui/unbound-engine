use unbound_engine_ui::{
    FontChainValidationStatus, FontFallbackDispositionTarget, FontFallbackHealthStatus,
    FontFallbackHopView, FontFallbackReviewPhase, FontFallbackRiskLevel, FontScriptCoverageInput,
    FontScriptKind, I18N_FONT_FALLBACK_FULL_COVERAGE_BPS, I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION,
    I18nFontFallbackAction, I18nFontFallbackChainInput, I18nFontFallbackCodecError,
    I18nFontFallbackError, I18nFontFallbackFilter, I18nFontFallbackIntent,
    I18nFontFallbackSortOrder, I18nFontFallbackViewModel, MissingGlyphDiagnosticView,
    MissingGlyphSeverity, compute_font_fallback_confirmation_token, compute_script_coverage_bps,
    format_i18n_font_fallback_summary, format_i18n_font_fallback_summary_into,
    format_i18n_font_fallback_view_json, format_i18n_font_fallback_view_json_into,
    format_i18n_font_fallback_view_ron, format_i18n_font_fallback_view_ron_into,
    parse_i18n_font_fallback_view_json_strict, parse_i18n_font_fallback_view_ron_strict,
};

fn digest_hex(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn hop(
    font_id: &str,
    family_name: &str,
    available: bool,
    next_font_id: Option<&str>,
    supported_scripts: Vec<FontScriptKind>,
) -> FontFallbackHopView {
    FontFallbackHopView {
        font_id: font_id.to_string(),
        family_name: family_name.to_string(),
        asset_path: format!("assets/fonts/{font_id}.ttf"),
        font_digest_blake3: digest_hex('a'),
        available,
        next_font_id: next_font_id.map(str::to_string),
        supported_scripts,
    }
}

fn sample_healthy_zh_chain() -> I18nFontFallbackChainInput {
    I18nFontFallbackChainInput {
        chain_id: "chain.zh-hans.v2".to_string(),
        locale_tag: "zh_hans_cn".to_string(),
        profile_version: "2.1.0".to_string(),
        primary_font_id: "font.noto_sans_sc".to_string(),
        max_allowed_depth: 4,
        hops: vec![
            hop(
                "font.noto_sans_sc",
                "Noto Sans SC",
                true,
                Some("font.noto_sans_latin"),
                vec![FontScriptKind::Cjk, FontScriptKind::Latin],
            ),
            hop(
                "font.noto_sans_latin",
                "Noto Sans Latin",
                true,
                Some("font.noto_color_emoji"),
                vec![FontScriptKind::Latin, FontScriptKind::Symbol],
            ),
            hop(
                "font.noto_color_emoji",
                "Noto Color Emoji",
                true,
                None,
                vec![FontScriptKind::Emoji],
            ),
        ],
        script_coverages: vec![
            FontScriptCoverageInput {
                script: FontScriptKind::Cjk,
                is_primary_script: true,
                covered_glyphs: 7_000,
                required_glyphs: 7_000,
            },
            FontScriptCoverageInput {
                script: FontScriptKind::Latin,
                is_primary_script: false,
                covered_glyphs: 512,
                required_glyphs: 512,
            },
        ],
        diagnostics: Vec::new(),
        tags: vec!["release".to_string(), "cjk".to_string()],
    }
}

fn sample_degraded_ja_chain() -> I18nFontFallbackChainInput {
    I18nFontFallbackChainInput {
        chain_id: "chain.ja-jp.v1".to_string(),
        locale_tag: "ja-JP".to_string(),
        profile_version: "1.4.0".to_string(),
        primary_font_id: "font.noto_sans_jp".to_string(),
        max_allowed_depth: 2,
        hops: vec![
            hop(
                "font.noto_sans_jp",
                "Noto Sans JP",
                true,
                Some("font.noto_sans_sc"),
                vec![FontScriptKind::Kana, FontScriptKind::Cjk],
            ),
            hop(
                "font.noto_sans_sc",
                "Noto Sans SC",
                true,
                Some("font.noto_sans_symbols"),
                vec![FontScriptKind::Cjk],
            ),
            hop(
                "font.noto_sans_symbols",
                "Noto Sans Symbols",
                true,
                None,
                vec![FontScriptKind::Symbol],
            ),
        ],
        script_coverages: vec![
            FontScriptCoverageInput {
                script: FontScriptKind::Kana,
                is_primary_script: true,
                covered_glyphs: 196,
                required_glyphs: 200,
            },
            FontScriptCoverageInput {
                script: FontScriptKind::Symbol,
                is_primary_script: false,
                covered_glyphs: 90,
                required_glyphs: 100,
            },
        ],
        diagnostics: vec![MissingGlyphDiagnosticView {
            code: "W_FONT_RARE_SYMBOL".to_string(),
            severity: MissingGlyphSeverity::Warning,
            script: FontScriptKind::Symbol,
            is_primary_script_hit: false,
            sample_codepoint_hex: "U+2694".to_string(),
            context_key: "ui.hud.weapon_badge".to_string(),
            detail: "次要符号缺失，已由回退字体补齐部分字形".to_string(),
        }],
        tags: vec!["cjk".to_string(), "depth-watch".to_string()],
    }
}

fn sample_primary_blocker_ar_chain() -> I18nFontFallbackChainInput {
    I18nFontFallbackChainInput {
        chain_id: "chain.ar-sa.blocker".to_string(),
        locale_tag: "ar-sa".to_string(),
        profile_version: "1.0.0".to_string(),
        primary_font_id: "font.noto_naskh_ar".to_string(),
        max_allowed_depth: 3,
        hops: vec![
            hop(
                "font.noto_naskh_ar",
                "Noto Naskh Arabic",
                true,
                Some("font.noto_sans_latin"),
                vec![FontScriptKind::Arabic],
            ),
            hop(
                "font.noto_sans_latin",
                "Noto Sans Latin",
                true,
                None,
                vec![FontScriptKind::Latin],
            ),
        ],
        script_coverages: vec![FontScriptCoverageInput {
            script: FontScriptKind::Arabic,
            is_primary_script: true,
            covered_glyphs: 820,
            required_glyphs: 1_000,
        }],
        diagnostics: vec![MissingGlyphDiagnosticView {
            code: "E_FONT_TOFU_PRIMARY_ARABIC".to_string(),
            severity: MissingGlyphSeverity::Blocker,
            script: FontScriptKind::Arabic,
            is_primary_script_hit: true,
            sample_codepoint_hex: "U+0627".to_string(),
            context_key: "ui.dialogue.greeting".to_string(),
            detail: "阿拉伯主文字体系连字形缺失，界面出现豆腐块".to_string(),
        }],
        tags: vec!["rtl".to_string(), "tofu".to_string()],
    }
}

fn sample_broken_link_chain() -> I18nFontFallbackChainInput {
    I18nFontFallbackChainInput {
        chain_id: "chain.ko-kr.broken".to_string(),
        locale_tag: "ko-KR".to_string(),
        profile_version: "1.2.0".to_string(),
        primary_font_id: "font.noto_sans_kr".to_string(),
        max_allowed_depth: 3,
        hops: vec![
            hop(
                "font.noto_sans_kr",
                "Noto Sans KR",
                true,
                Some("font.missing_fallback"),
                vec![FontScriptKind::Hangul],
            ),
            hop(
                "font.noto_sans_latin",
                "Noto Sans Latin",
                false,
                None,
                vec![FontScriptKind::Latin],
            ),
        ],
        script_coverages: vec![FontScriptCoverageInput {
            script: FontScriptKind::Hangul,
            is_primary_script: true,
            covered_glyphs: 2_350,
            required_glyphs: 2_350,
        }],
        diagnostics: Vec::new(),
        tags: vec!["broken".to_string()],
    }
}

fn sample_cycle_chain() -> I18nFontFallbackChainInput {
    I18nFontFallbackChainInput {
        chain_id: "chain.th-th.cycle".to_string(),
        locale_tag: "th-TH".to_string(),
        profile_version: "0.9.0".to_string(),
        primary_font_id: "font.noto_sans_thai".to_string(),
        max_allowed_depth: 4,
        hops: vec![
            hop(
                "font.noto_sans_thai",
                "Noto Sans Thai",
                true,
                Some("font.noto_sans_latin"),
                vec![FontScriptKind::Thai],
            ),
            hop(
                "font.noto_sans_latin",
                "Noto Sans Latin",
                true,
                Some("font.noto_sans_thai"),
                vec![FontScriptKind::Latin],
            ),
        ],
        script_coverages: vec![FontScriptCoverageInput {
            script: FontScriptKind::Thai,
            is_primary_script: true,
            covered_glyphs: 120,
            required_glyphs: 120,
        }],
        diagnostics: Vec::new(),
        tags: vec!["cycle".to_string()],
    }
}

fn sample_empty_chain() -> I18nFontFallbackChainInput {
    I18nFontFallbackChainInput {
        chain_id: "chain.hi-in.empty".to_string(),
        locale_tag: "hi-IN".to_string(),
        profile_version: "0.1.0".to_string(),
        primary_font_id: "font.noto_sans_devanagari".to_string(),
        max_allowed_depth: 3,
        hops: Vec::new(),
        script_coverages: vec![FontScriptCoverageInput {
            script: FontScriptKind::Devanagari,
            is_primary_script: true,
            covered_glyphs: 0,
            required_glyphs: 128,
        }],
        diagnostics: Vec::new(),
        tags: vec!["empty".to_string()],
    }
}

#[test]
fn fallback_chain_projection_topology_validation_and_coverage_bps() {
    assert_eq!(
        compute_script_coverage_bps(0, 0),
        I18N_FONT_FALLBACK_FULL_COVERAGE_BPS
    );
    assert_eq!(compute_script_coverage_bps(820, 1_000), 8_200);
    assert_eq!(
        compute_script_coverage_bps(1_200, 1_000),
        I18N_FONT_FALLBACK_FULL_COVERAGE_BPS
    );

    let vm = I18nFontFallbackViewModel::new(vec![
        sample_healthy_zh_chain(),
        sample_degraded_ja_chain(),
        sample_primary_blocker_ar_chain(),
        sample_broken_link_chain(),
        sample_cycle_chain(),
        sample_empty_chain(),
    ]);
    let view = vm.snapshot();

    assert_eq!(view.schema_version, I18N_FONT_FALLBACK_VIEW_SCHEMA_VERSION);
    assert_eq!(view.summary.total_count, 6);
    assert_eq!(view.summary.visible_count, 6);
    assert_eq!(view.summary.healthy_count, 1);
    assert_eq!(view.summary.degraded_count, 1);
    assert_eq!(view.summary.blocked_count, 4);
    assert_eq!(view.summary.broken_link_count, 2);
    assert_eq!(view.summary.cycle_count, 1);
    assert_eq!(view.summary.primary_script_blocked_count, 2);
    assert_eq!(view.summary.critical_risk_count, 3);
    assert_eq!(view.summary.high_risk_count, 1);

    let find = |id: &str| {
        view.items
            .iter()
            .find(|item| item.chain_id == id)
            .expect("item should exist")
    };

    let zh = find("chain.zh-hans.v2");
    assert_eq!(zh.locale_tag, "zh-Hans-CN");
    assert_eq!(zh.validation_status, FontChainValidationStatus::Valid);
    assert_eq!(zh.fallback_depth, 3);
    assert_eq!(zh.health_status, FontFallbackHealthStatus::Healthy);
    assert_eq!(zh.risk_level, FontFallbackRiskLevel::Low);
    assert!(zh.apply_allowed);
    assert!(zh.apply_block_reasons.is_empty());

    let ja = find("chain.ja-jp.v1");
    assert_eq!(
        ja.validation_status,
        FontChainValidationStatus::DepthExceeded
    );
    assert!(ja.depth_exceeded);
    assert_eq!(
        ja.health_status,
        FontFallbackHealthStatus::DegradedWithWarnings
    );
    assert_eq!(ja.risk_level, FontFallbackRiskLevel::Medium);
    assert_eq!(ja.warning_count, 1);
    assert_eq!(ja.blocker_count, 0);
    assert!(ja.apply_allowed);

    let ar = find("chain.ar-sa.blocker");
    assert_eq!(ar.locale_tag, "ar-SA");
    assert_eq!(ar.validation_status, FontChainValidationStatus::Valid);
    assert!(ar.primary_script_blocked);
    assert_eq!(ar.health_status, FontFallbackHealthStatus::Blocked);
    assert_eq!(ar.risk_level, FontFallbackRiskLevel::High);
    assert!(!ar.apply_allowed);
    assert!(
        ar.apply_block_reasons
            .iter()
            .any(|r| r == "glyph:primary_script_blocked")
    );

    let ko = find("chain.ko-kr.broken");
    assert_eq!(ko.validation_status, FontChainValidationStatus::BrokenLink);
    assert!(ko.has_broken_link);
    assert_eq!(ko.risk_level, FontFallbackRiskLevel::Critical);
    assert!(!ko.apply_allowed);

    let th = find("chain.th-th.cycle");
    assert_eq!(
        th.validation_status,
        FontChainValidationStatus::CycleDetected
    );
    assert!(th.has_cycle);
    assert_eq!(th.risk_level, FontFallbackRiskLevel::Critical);
    assert!(!th.apply_allowed);

    let hi = find("chain.hi-in.empty");
    assert_eq!(hi.validation_status, FontChainValidationStatus::EmptyChain);
    assert_eq!(hi.risk_level, FontFallbackRiskLevel::Critical);
    assert!(!hi.apply_allowed);
}

#[test]
fn multi_dimensional_filter_sort_and_cross_order_byte_exact_determinism() {
    let mut zh_reordered = sample_healthy_zh_chain();
    zh_reordered.script_coverages.reverse();
    zh_reordered.tags.reverse();
    zh_reordered.hops[0].supported_scripts.reverse();

    let mut ja_reordered = sample_degraded_ja_chain();
    ja_reordered.script_coverages.reverse();
    ja_reordered.tags.reverse();

    let vm_a = I18nFontFallbackViewModel::new(vec![
        sample_healthy_zh_chain(),
        sample_degraded_ja_chain(),
        sample_primary_blocker_ar_chain(),
        sample_broken_link_chain(),
        sample_cycle_chain(),
    ]);
    let vm_b = I18nFontFallbackViewModel::new(vec![
        sample_cycle_chain(),
        sample_broken_link_chain(),
        sample_primary_blocker_ar_chain(),
        ja_reordered,
        zh_reordered,
    ]);

    assert_eq!(vm_a.state_digest_blake3(), vm_b.state_digest_blake3());
    let snap_a = vm_a.snapshot();
    let snap_b = vm_b.snapshot();
    assert_eq!(snap_a.view_digest_blake3, snap_b.view_digest_blake3);
    assert_eq!(
        format_i18n_font_fallback_view_json(&snap_a),
        format_i18n_font_fallback_view_json(&snap_b)
    );
    assert_eq!(
        format_i18n_font_fallback_view_ron(&snap_a),
        format_i18n_font_fallback_view_ron(&snap_b)
    );

    // 验证全部 6 种排序策略。
    let mut vm = vm_a;
    for (order, expected_first) in [
        (I18nFontFallbackSortOrder::IdAsc, "chain.ar-sa.blocker"),
        (
            I18nFontFallbackSortOrder::LocaleAscThenIdAsc,
            "chain.ar-sa.blocker",
        ),
        (
            I18nFontFallbackSortOrder::MinCoverageAscThenIdAsc,
            "chain.ar-sa.blocker",
        ),
        (
            I18nFontFallbackSortOrder::MissingGlyphDescThenIdAsc,
            "chain.ar-sa.blocker",
        ),
        (
            I18nFontFallbackSortOrder::FallbackDepthDescThenIdAsc,
            "chain.ja-jp.v1",
        ),
        (
            I18nFontFallbackSortOrder::RiskDescThenIdAsc,
            "chain.ko-kr.broken",
        ),
    ] {
        vm.dispatch(I18nFontFallbackAction::SetSortOrder { sort_order: order })
            .expect("set sort order");
        let snap = vm.snapshot();
        assert_eq!(
            snap.items.first().map(|i| i.chain_id.as_str()),
            Some(expected_first),
            "sort order {order:?} first item mismatch"
        );
    }

    // 多维筛选：仅保留缺字命中 + 最低风险 High + Arabic + 关键词。
    vm.dispatch(I18nFontFallbackAction::SetFilter {
        filter: I18nFontFallbackFilter {
            locale_tag: Some("ar_sa".to_string()),
            script: Some(FontScriptKind::Arabic),
            health_status: Some(FontFallbackHealthStatus::Blocked),
            min_risk_level: Some(FontFallbackRiskLevel::High),
            missing_glyph_only: true,
            keyword: "TOFU".to_string(),
        },
    })
    .expect("set multi-dimensional filter");
    let filtered = vm.snapshot();
    assert_eq!(filtered.items.len(), 1);
    assert_eq!(filtered.items[0].chain_id, "chain.ar-sa.blocker");
    assert_eq!(filtered.summary.visible_count, 1);

    vm.dispatch(I18nFontFallbackAction::ResetFilter)
        .expect("reset filter");
    assert_eq!(vm.snapshot().items.len(), 5);
}

#[test]
fn two_phase_review_state_machine_blocks_unsafe_apply_allows_pin_and_reject() {
    let mut vm = I18nFontFallbackViewModel::new(vec![
        sample_healthy_zh_chain(),
        sample_primary_blocker_ar_chain(),
        sample_broken_link_chain(),
        sample_cycle_chain(),
        sample_empty_chain(),
    ]);

    // 1. 对断链、环路、空链、主文字体系阻断缺字方案，Apply 必须被强制拦截。
    for blocked_id in [
        "chain.ar-sa.blocker",
        "chain.ko-kr.broken",
        "chain.th-th.cycle",
        "chain.hi-in.empty",
    ] {
        let err = vm
            .dispatch(I18nFontFallbackAction::PreviewTransition {
                chain_id: blocked_id.to_string(),
                target: FontFallbackDispositionTarget::Apply,
                reason: Some("尝试放行高风险方案".to_string()),
            })
            .expect_err("unsafe chain apply must be blocked");
        match err {
            I18nFontFallbackError::ApplyBlocked { chain_id, reasons } => {
                assert_eq!(chain_id, blocked_id);
                assert!(!reasons.is_empty());
            }
            other => panic!("unexpected error for {blocked_id}: {other:?}"),
        }
    }

    // 2. 允许在被阻断方案上执行 Pin 与 Reject。
    vm.dispatch(I18nFontFallbackAction::PreviewTransition {
        chain_id: "chain.ar-sa.blocker".to_string(),
        target: FontFallbackDispositionTarget::Pin,
        reason: Some("固定基线等待阿语字库修复".to_string()),
    })
    .expect("pin preview allowed on blocked chain");
    let req = vm
        .dispatch(I18nFontFallbackAction::RequestTransitionConfirmation)
        .expect("request confirmation");
    assert_eq!(req.phase, FontFallbackReviewPhase::AwaitingConfirmation);
    let token = req
        .confirmation_token
        .clone()
        .expect("confirmation token issued");

    // 校验确定性 BLAKE3 令牌公式。
    let state_digest = vm.state_digest_blake3();
    let ar_item = vm
        .snapshot()
        .items
        .into_iter()
        .find(|i| i.chain_id == "chain.ar-sa.blocker")
        .expect("ar item");
    assert_eq!(
        token,
        compute_font_fallback_confirmation_token(
            "chain.ar-sa.blocker",
            &ar_item.item_digest_blake3,
            FontFallbackDispositionTarget::Pin,
            &state_digest,
        )
    );

    // 错误令牌被拒绝。
    let bad_err = vm
        .dispatch(I18nFontFallbackAction::ConfirmTransition {
            confirmation_token: digest_hex('0'),
        })
        .expect_err("wrong confirmation token must fail");
    assert!(matches!(
        bad_err,
        I18nFontFallbackError::InvalidConfirmationToken { .. }
    ));

    // 正确令牌提交落盘为 Pinned，并产出意图。
    let committed = vm
        .dispatch(I18nFontFallbackAction::ConfirmTransition {
            confirmation_token: token.clone(),
        })
        .expect("confirm pin");
    assert_eq!(committed.phase, FontFallbackReviewPhase::Pinned);
    assert!(matches!(
        committed.emitted_intent,
        Some(I18nFontFallbackIntent::CommitTransition {
            disposition: FontFallbackDispositionTarget::Pin,
            ..
        })
    ));

    // 3. 拒绝环路方案（Reject）。
    vm.dispatch(I18nFontFallbackAction::PreviewTransition {
        chain_id: "chain.th-th.cycle".to_string(),
        target: FontFallbackDispositionTarget::Reject,
        reason: Some("存在循环回退，驳回该方案".to_string()),
    })
    .expect("reject preview allowed on cycle chain");
    let reject_token = vm
        .dispatch(I18nFontFallbackAction::RequestTransitionConfirmation)
        .expect("request reject confirmation")
        .confirmation_token
        .expect("reject token");
    let reject_out = vm
        .dispatch(I18nFontFallbackAction::ConfirmTransition {
            confirmation_token: reject_token,
        })
        .expect("confirm reject");
    assert_eq!(reject_out.phase, FontFallbackReviewPhase::Rejected);

    // 4. 取消流程（CancelTransition）与复位（ResetTransitionReview）。
    vm.dispatch(I18nFontFallbackAction::PreviewTransition {
        chain_id: "chain.zh-hans.v2".to_string(),
        target: FontFallbackDispositionTarget::Apply,
        reason: Some("先预览再取消".to_string()),
    })
    .expect("preview healthy apply");
    let cancelled = vm
        .dispatch(I18nFontFallbackAction::CancelTransition)
        .expect("cancel transition");
    assert_eq!(cancelled.phase, FontFallbackReviewPhase::Cancelled);
    let reset = vm
        .dispatch(I18nFontFallbackAction::ResetTransitionReview)
        .expect("reset review");
    assert_eq!(reset.phase, FontFallbackReviewPhase::Idle);

    // 5. 健康方案完整 Apply 闭环 + 阈值变更使待确认令牌失效保护。
    vm.dispatch(I18nFontFallbackAction::PreviewTransition {
        chain_id: "chain.zh-hans.v2".to_string(),
        target: FontFallbackDispositionTarget::Apply,
        reason: Some("正式切换简体中文 v2 回退链".to_string()),
    })
    .expect("preview healthy apply");
    vm.dispatch(I18nFontFallbackAction::RequestTransitionConfirmation)
        .expect("request healthy apply confirmation");
    // 修改告警阈值后，原待确认令牌必须失效并回退至 Previewed。
    vm.dispatch(I18nFontFallbackAction::SetCoverageWarnThresholdBps {
        threshold_bps: 9_900,
    })
    .expect("update threshold");
    let after_threshold = vm.snapshot();
    assert_eq!(
        after_threshold.review_state.phase,
        FontFallbackReviewPhase::Previewed
    );
    assert!(after_threshold.review_state.confirmation_token.is_none());

    // 重新发起并确认 Apply。
    vm.dispatch(I18nFontFallbackAction::PreviewTransition {
        chain_id: "chain.zh-hans.v2".to_string(),
        target: FontFallbackDispositionTarget::Apply,
        reason: Some("正式切换简体中文 v2 回退链".to_string()),
    })
    .expect("re-preview healthy apply");
    let apply_token = vm
        .dispatch(I18nFontFallbackAction::RequestTransitionConfirmation)
        .expect("re-request confirmation")
        .confirmation_token
        .expect("apply token");
    let applied = vm
        .dispatch(I18nFontFallbackAction::ConfirmTransition {
            confirmation_token: apply_token,
        })
        .expect("confirm apply");
    assert_eq!(applied.phase, FontFallbackReviewPhase::Applied);

    let snap = vm.snapshot();
    assert_eq!(snap.summary.applied_count, 1);
    assert_eq!(snap.summary.pinned_count, 1);
    assert_eq!(snap.summary.rejected_count, 1);
    assert_eq!(vm.pending_intents().len(), 3);
    let drained = vm.drain_pending_intents();
    assert_eq!(drained.len(), 3);
    assert!(vm.pending_intents().is_empty());
}

#[test]
fn baseline_vs_target_diff_preview_export_into_and_strict_roundtrip_tamper_rejection() {
    let mut vm = I18nFontFallbackViewModel::new(vec![
        sample_healthy_zh_chain(),
        sample_degraded_ja_chain(),
        sample_primary_blocker_ar_chain(),
    ]);

    vm.dispatch(I18nFontFallbackAction::SetDiffBaseline {
        chain_id: Some("chain.ja-jp.v1".to_string()),
    })
    .expect("set baseline");
    vm.dispatch(I18nFontFallbackAction::SelectChain {
        chain_id: Some("chain.zh-hans.v2".to_string()),
    })
    .expect("select target");

    let view = vm.snapshot();
    let diff = view.chain_diff.as_ref().expect("chain_diff should exist");
    assert_eq!(diff.baseline_chain_id, "chain.ja-jp.v1");
    assert_eq!(diff.target_chain_id, "chain.zh-hans.v2");
    assert!(diff.locale_changed);
    assert!(diff.profile_version_changed);
    assert!(diff.primary_font_changed);
    assert!(diff.validation_status_changed);
    assert_eq!(diff.fallback_depth_delta, 0);
    assert_eq!(diff.min_coverage_bps_delta, 1_000);
    assert_eq!(diff.primary_coverage_bps_delta, 200);
    assert_eq!(diff.warning_count_delta, -1);
    assert_eq!(diff.blocker_count_delta, 0);
    assert!(
        diff.added_font_ids
            .iter()
            .any(|id| id == "font.noto_color_emoji")
    );
    assert!(
        diff.removed_font_ids
            .iter()
            .any(|id| id == "font.noto_sans_jp")
    );
    assert!(diff.added_scripts.contains(&FontScriptKind::Latin));
    assert!(diff.removed_scripts.contains(&FontScriptKind::Kana));
    assert!(
        diff.removed_diagnostic_codes
            .iter()
            .any(|code| code == "W_FONT_RARE_SYMBOL")
    );
    assert_eq!(diff.diff_digest_blake3.len(), 64);

    // 验证 *_into 缓冲复用与 LF 规范化导出逐字节一致。
    let summary = format_i18n_font_fallback_summary(&view);
    let mut summary_buf = String::from("dirty-prefix");
    format_i18n_font_fallback_summary_into(&view, &mut summary_buf);
    assert_eq!(summary, summary_buf);
    assert!(!summary.contains('\r'));

    let json = format_i18n_font_fallback_view_json(&view);
    let mut json_buf = String::from("dirty-prefix");
    format_i18n_font_fallback_view_json_into(&view, &mut json_buf);
    assert_eq!(json, json_buf);
    assert!(json.ends_with('\n'));
    assert!(!json.contains('\r'));

    let ron = format_i18n_font_fallback_view_ron(&view);
    let mut ron_buf = String::from("dirty-prefix");
    format_i18n_font_fallback_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(ron.ends_with('\n'));
    assert!(!ron.contains('\r'));

    // 严格往返解析。
    let parsed_json =
        parse_i18n_font_fallback_view_json_strict(&json).expect("strict json roundtrip");
    assert_eq!(parsed_json, view);
    let parsed_ron = parse_i18n_font_fallback_view_ron_strict(&ron).expect("strict ron roundtrip");
    assert_eq!(parsed_ron, view);

    // 拒绝未知字段。
    let unknown_json = json.replacen(
        "\"schema_version\":",
        "\"rogue_field\": 1,\n  \"schema_version\":",
        1,
    );
    assert!(matches!(
        parse_i18n_font_fallback_view_json_strict(&unknown_json),
        Err(I18nFontFallbackCodecError::UnknownField { .. })
    ));

    let unknown_ron = ron.replacen("schema_version:", "rogue_field: 1,\n    schema_version:", 1);
    assert!(matches!(
        parse_i18n_font_fallback_view_ron_strict(&unknown_ron),
        Err(I18nFontFallbackCodecError::UnknownField { .. })
    ));

    // 拒绝非法 Schema 版本。
    let bad_schema_json = if json.contains("\"schema_version\": 1") {
        json.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1)
    } else {
        json.replacen("\"schema_version\":1", "\"schema_version\":99", 1)
    };
    assert!(matches!(
        parse_i18n_font_fallback_view_json_strict(&bad_schema_json),
        Err(I18nFontFallbackCodecError::UnsupportedSchemaVersion { found: 99, .. })
    ));

    let bad_schema_ron = if ron.contains("schema_version: 1") {
        ron.replacen("schema_version: 1", "schema_version: 99", 1)
    } else {
        ron.replacen("schema_version:1", "schema_version:99", 1)
    };
    assert!(matches!(
        parse_i18n_font_fallback_view_ron_strict(&bad_schema_ron),
        Err(I18nFontFallbackCodecError::UnsupportedSchemaVersion { found: 99, .. })
    ));

    // 拒绝篡改视图摘要。
    let tampered_json = json.replacen(&view.view_digest_blake3, &digest_hex('f'), 1);
    assert!(matches!(
        parse_i18n_font_fallback_view_json_strict(&tampered_json),
        Err(I18nFontFallbackCodecError::DigestMismatch { .. })
    ));

    let tampered_ron = ron.replacen(&view.view_digest_blake3, &digest_hex('f'), 1);
    assert!(matches!(
        parse_i18n_font_fallback_view_ron_strict(&tampered_ron),
        Err(I18nFontFallbackCodecError::DigestMismatch { .. })
    ));

    // 拒绝篡改差异摘要。
    let tampered_diff_json = json.replacen(&diff.diff_digest_blake3, &digest_hex('e'), 1);
    assert!(matches!(
        parse_i18n_font_fallback_view_json_strict(&tampered_diff_json),
        Err(I18nFontFallbackCodecError::DigestMismatch { .. })
    ));
}
