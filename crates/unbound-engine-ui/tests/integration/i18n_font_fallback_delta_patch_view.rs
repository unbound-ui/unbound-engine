use unbound_engine_ui::{
    I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE,
    I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_WARN_COVERAGE_BPS,
    I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION, I18nFontFallbackDeltaAction,
    I18nFontFallbackDeltaBatchInput, I18nFontFallbackDeltaCodecError,
    I18nFontFallbackDeltaDisposition, I18nFontFallbackDeltaEntryInput, I18nFontFallbackDeltaError,
    I18nFontFallbackDeltaFilter, I18nFontFallbackDeltaFontSpec, I18nFontFallbackDeltaIntent,
    I18nFontFallbackDeltaOpKind, I18nFontFallbackDeltaPagination,
    I18nFontFallbackDeltaPatchViewModel, I18nFontFallbackDeltaReviewPhase,
    I18nFontFallbackDeltaReviewVerdict, I18nFontFallbackDeltaRiskKind,
    I18nFontFallbackDeltaRiskSeverity, I18nFontFallbackDeltaRole, I18nFontFallbackDeltaScript,
    I18nFontFallbackDeltaSortOrder, I18nFontFallbackDeltaTargetKind,
    compute_i18n_font_fallback_delta_batch_confirmation_token,
    compute_i18n_font_fallback_delta_confirmation_token,
    format_i18n_font_fallback_delta_patch_summary,
    format_i18n_font_fallback_delta_patch_summary_into,
    format_i18n_font_fallback_delta_patch_view_json,
    format_i18n_font_fallback_delta_patch_view_json_into,
    format_i18n_font_fallback_delta_patch_view_ron,
    format_i18n_font_fallback_delta_patch_view_ron_into,
    parse_i18n_font_fallback_delta_patch_view_json_strict,
    parse_i18n_font_fallback_delta_patch_view_ron_strict,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn make_batch(patch_id: &str, seq: u64) -> I18nFontFallbackDeltaBatchInput {
    I18nFontFallbackDeltaBatchInput {
        patch_id: patch_id.to_string(),
        seq,
        logical_tick: 1000 + seq,
        author: "loc-engineer".to_string(),
        base_baseline_id: "font-baseline-v1".to_string(),
        base_baseline_sequence: seq.saturating_sub(1),
        base_baseline_blake3_hex: hex64('a'),
        current_baseline_blake3_hex: Some(hex64('a')),
        target_baseline_sequence: seq,
        target_default_locale: Some("zh-CN".to_string()),
        target_default_fallback_font_id: Some("noto-last-resort".to_string()),
        target_global_fallbacks: Some(vec![
            "noto-sans-cjk".to_string(),
            "noto-last-resort".to_string(),
        ]),
        rollback_of_seq: None,
        rollback_of_patch_id: None,
        parent_state_chain_blake3_hex: hex64('0'),
        content_blake3_hex: hex64('1'),
        expected_content_blake3_hex: Some(hex64('1')),
        state_chain_blake3_hex: hex64('2'),
        expected_state_chain_blake3_hex: Some(hex64('2')),
        approval_token_id: Some("appr-token-01".to_string()),
        approval_reviewer: Some("lead-reviewer".to_string()),
        approval_required: true,
        tags: vec!["cjk".to_string(), "i18n".to_string()],
        notes: "font fallback patch".to_string(),
    }
}

fn make_font_spec(
    family: &str,
    role: I18nFontFallbackDeltaRole,
    scripts: Vec<I18nFontFallbackDeltaScript>,
    locales: Vec<&str>,
    min_coverage_bps: u16,
) -> I18nFontFallbackDeltaFontSpec {
    I18nFontFallbackDeltaFontSpec {
        family_name: family.to_string(),
        asset_virtual_path: format!(
            "fonts/{}.ttf",
            family.to_ascii_lowercase().replace(' ', "_")
        ),
        role,
        weight_class: 400,
        italic: false,
        size_adjust_bps: 10_000,
        scripts,
        locales: locales.into_iter().map(str::to_string).collect(),
        min_coverage_bps,
        font_blake3_hex: hex64('f'),
    }
}

fn sample_fixture() -> (
    Vec<I18nFontFallbackDeltaBatchInput>,
    Vec<I18nFontFallbackDeltaEntryInput>,
) {
    let b1 = make_batch("patch-001", 1);
    let mut b2 = make_batch("patch-002", 2);
    b2.rollback_of_seq = Some(1);
    b2.rollback_of_patch_id = Some("patch-001".to_string());

    let e_font_ready = I18nFontFallbackDeltaEntryInput {
        patch_id: "patch-001".to_string(),
        entry_id: "font:noto-sans-sc".to_string(),
        target_kind: I18nFontFallbackDeltaTargetKind::FontEntry,
        op: I18nFontFallbackDeltaOpKind::Add,
        target_key: "noto-sans-sc".to_string(),
        script: Some(I18nFontFallbackDeltaScript::HanSimplified),
        locale_tag: Some("zh-CN".to_string()),
        before_font: None,
        after_font: Some(make_font_spec(
            "Noto Sans SC",
            I18nFontFallbackDeltaRole::ScriptFallback,
            vec![I18nFontFallbackDeltaScript::HanSimplified],
            vec!["zh-CN"],
            9_900,
        )),
        before_chain: Vec::new(),
        after_chain: Vec::new(),
        reason: "add high coverage SC font".to_string(),
        is_protected_target: false,
    };

    let e_font_low_cov_regress = I18nFontFallbackDeltaEntryInput {
        patch_id: "patch-001".to_string(),
        entry_id: "font:noto-sans-jp".to_string(),
        target_kind: I18nFontFallbackDeltaTargetKind::FontEntry,
        op: I18nFontFallbackDeltaOpKind::Modify,
        target_key: "noto-sans-jp".to_string(),
        script: Some(I18nFontFallbackDeltaScript::Japanese),
        locale_tag: Some("ja-JP".to_string()),
        before_font: Some(make_font_spec(
            "Noto Sans JP",
            I18nFontFallbackDeltaRole::LastResort,
            vec![I18nFontFallbackDeltaScript::Japanese],
            vec!["ja-JP"],
            9_700,
        )),
        after_font: Some(make_font_spec(
            "Noto Sans JP Slim",
            I18nFontFallbackDeltaRole::ScriptFallback,
            vec![I18nFontFallbackDeltaScript::Japanese],
            vec!["ja-JP"],
            8_800,
        )),
        before_chain: Vec::new(),
        after_chain: Vec::new(),
        reason: "trim glyph subset for mobile".to_string(),
        is_protected_target: true,
    };

    let e_locale_chain_shorten = I18nFontFallbackDeltaEntryInput {
        patch_id: "patch-002".to_string(),
        entry_id: "locale:zh-TW".to_string(),
        target_kind: I18nFontFallbackDeltaTargetKind::LocaleChain,
        op: I18nFontFallbackDeltaOpKind::Modify,
        target_key: "zh-TW".to_string(),
        script: Some(I18nFontFallbackDeltaScript::HanTraditional),
        locale_tag: Some("zh-TW".to_string()),
        before_font: None,
        after_font: None,
        before_chain: vec![
            "noto-sans-tc".to_string(),
            "noto-sans-sc".to_string(),
            "noto-last-resort".to_string(),
        ],
        after_chain: vec!["noto-sans-tc".to_string(), "noto-last-resort".to_string()],
        reason: "remove cross-variant fallback".to_string(),
        is_protected_target: false,
    };

    let e_script_chain_ready = I18nFontFallbackDeltaEntryInput {
        patch_id: "patch-001".to_string(),
        entry_id: "script:arabic".to_string(),
        target_kind: I18nFontFallbackDeltaTargetKind::ScriptChain,
        op: I18nFontFallbackDeltaOpKind::Add,
        target_key: "arabic".to_string(),
        script: Some(I18nFontFallbackDeltaScript::Arabic),
        locale_tag: None,
        before_font: None,
        after_font: None,
        before_chain: Vec::new(),
        after_chain: vec!["noto-naskh-arabic".to_string()],
        reason: "add arabic script chain".to_string(),
        is_protected_target: false,
    };

    let e_locale_fallback_cycle = I18nFontFallbackDeltaEntryInput {
        patch_id: "patch-002".to_string(),
        entry_id: "locale_fallback:zh-HK".to_string(),
        target_kind: I18nFontFallbackDeltaTargetKind::LocaleFallbackChain,
        op: I18nFontFallbackDeltaOpKind::Add,
        target_key: "zh-HK".to_string(),
        script: None,
        locale_tag: Some("zh-HK".to_string()),
        before_font: None,
        after_font: None,
        before_chain: Vec::new(),
        after_chain: vec!["zh-TW".to_string(), "zh-HK".to_string()],
        reason: "accidental self-cycle".to_string(),
        is_protected_target: false,
    };

    (
        vec![b1, b2],
        vec![
            e_font_ready,
            e_font_low_cov_regress,
            e_locale_chain_shorten,
            e_script_chain_ready,
            e_locale_fallback_cycle,
        ],
    )
}

#[test]
fn i18n_font_fallback_delta_patch_projection_determinism_coverage_and_diagnostics() {
    let (batches, entries) = sample_fixture();
    let mut rev_batches = batches.clone();
    rev_batches.reverse();
    let mut rev_entries = entries.clone();
    rev_entries.reverse();

    let vm_a = I18nFontFallbackDeltaPatchViewModel::new(batches, entries);
    let vm_b = I18nFontFallbackDeltaPatchViewModel::new(rev_batches, rev_entries);

    let view_a = vm_a.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::SeverityDescEntryAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    let view_b = vm_b.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::SeverityDescEntryAsc,
        I18nFontFallbackDeltaPagination::default(),
    );

    assert_eq!(view_a, view_b);
    assert_eq!(
        view_a.schema_version,
        I18N_FONT_FALLBACK_DELTA_PATCH_VIEW_SCHEMA_VERSION
    );
    assert_eq!(view_a.summary.total_batches, 2);
    assert_eq!(view_a.summary.total_entries, 5);
    assert_eq!(view_a.summary.font_entry_count, 2);
    assert_eq!(view_a.summary.locale_chain_count, 1);
    assert_eq!(view_a.summary.script_chain_count, 1);
    assert_eq!(view_a.summary.locale_fallback_chain_count, 1);
    assert_eq!(view_a.summary.ready_count, 2);
    assert_eq!(view_a.summary.needs_review_count, 2);
    assert_eq!(view_a.summary.blocked_count, 1);

    // Coverage aggregation checks (9900 & 8800 => min 8800, avg 9350, low=1, regression=1)
    assert_eq!(
        view_a.coverage.warn_coverage_bps,
        I18N_FONT_FALLBACK_DELTA_PATCH_DEFAULT_WARN_COVERAGE_BPS
    );
    assert_eq!(view_a.coverage.evaluated_font_count, 2);
    assert_eq!(view_a.coverage.min_coverage_bps, 8_800);
    assert_eq!(view_a.coverage.avg_coverage_bps, 9_350);
    assert_eq!(view_a.coverage.low_coverage_font_count, 1);
    assert_eq!(view_a.coverage.regression_font_count, 1);
    assert_eq!(
        view_a.coverage.covered_scripts,
        vec![
            I18nFontFallbackDeltaScript::HanSimplified,
            I18nFontFallbackDeltaScript::Japanese,
            I18nFontFallbackDeltaScript::Arabic,
        ]
    );
    assert_eq!(view_a.coverage.uncovered_scripts.len(), 11);
    assert_eq!(view_a.coverage.script_coverage_bps, (3 * 10_000) / 14);

    // Severity descending puts Blocking item first
    assert_eq!(view_a.items[0].entry_id, "locale_fallback:zh-HK");
    assert_eq!(
        view_a.items[0].verdict,
        I18nFontFallbackDeltaReviewVerdict::Blocked
    );
    assert!(
        view_a.items[0]
            .risk_flags
            .iter()
            .any(|f| f.kind == I18nFontFallbackDeltaRiskKind::LocaleFallbackSelfCycle)
    );

    // Check forward diff & inverse rollback preview on modified font
    let jp_item = view_a
        .items
        .iter()
        .find(|i| i.entry_id == "font:noto-sans-jp")
        .expect("jp item");
    assert_eq!(jp_item.coverage_delta_bps, Some(-900));
    assert!(
        jp_item
            .risk_flags
            .iter()
            .any(|f| f.kind == I18nFontFallbackDeltaRiskKind::LowCoverageThreshold)
    );
    assert!(
        jp_item
            .risk_flags
            .iter()
            .any(|f| f.kind == I18nFontFallbackDeltaRiskKind::CoverageRegression)
    );
    assert!(
        jp_item
            .risk_flags
            .iter()
            .any(|f| f.kind == I18nFontFallbackDeltaRiskKind::LastResortRoleRemoved)
    );
    assert!(
        jp_item
            .risk_flags
            .iter()
            .any(|f| f.kind == I18nFontFallbackDeltaRiskKind::ProtectedTargetMutation)
    );
    assert_eq!(
        jp_item.rollback_preview.inverse_op,
        I18nFontFallbackDeltaOpKind::Modify
    );
    let cov_forward = jp_item
        .forward_diff
        .iter()
        .find(|d| d.field == "min_coverage_bps")
        .expect("forward cov diff");
    let cov_rollback = jp_item
        .rollback_preview
        .diff_lines
        .iter()
        .find(|d| d.field == "min_coverage_bps")
        .expect("rollback cov diff");
    assert_eq!(cov_forward.before.as_deref(), Some("9700"));
    assert_eq!(cov_forward.after.as_deref(), Some("8800"));
    assert_eq!(cov_rollback.before.as_deref(), Some("8800"));
    assert_eq!(cov_rollback.after.as_deref(), Some("9700"));
}

#[test]
fn i18n_font_fallback_delta_patch_filtering_sorting_and_pagination() {
    let (batches, entries) = sample_fixture();
    let vm = I18nFontFallbackDeltaPatchViewModel::new(batches, entries);

    // Filter by only_low_coverage
    let low_cov_view = vm.project(
        &I18nFontFallbackDeltaFilter {
            only_low_coverage: true,
            ..Default::default()
        },
        I18nFontFallbackDeltaSortOrder::EntryIdAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    assert_eq!(low_cov_view.total_filtered_items, 1);
    assert_eq!(low_cov_view.items[0].entry_id, "font:noto-sans-jp");

    // Filter by ASCII case-insensitive search + patch_id
    let search_view = vm.project(
        &I18nFontFallbackDeltaFilter {
            patch_id: Some("patch-002".to_string()),
            search_query: Some("ZH-tw".to_string()),
            ..Default::default()
        },
        I18nFontFallbackDeltaSortOrder::EntryIdAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    assert_eq!(search_view.total_filtered_items, 1);
    assert_eq!(search_view.items[0].entry_id, "locale:zh-TW");

    // Sort by CoverageAscEntryAsc puts 8800 before 9900
    let cov_sorted = vm.project(
        &I18nFontFallbackDeltaFilter {
            target_kind: Some(I18nFontFallbackDeltaTargetKind::FontEntry),
            ..Default::default()
        },
        I18nFontFallbackDeltaSortOrder::CoverageAscEntryAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    assert_eq!(cov_sorted.items.len(), 2);
    assert_eq!(cov_sorted.items[0].entry_id, "font:noto-sans-jp");
    assert_eq!(cov_sorted.items[1].entry_id, "font:noto-sans-sc");

    // Pagination clamping (page_size=2, 5 items => 3 pages; page_index=99 clamps to 2)
    let clamped = vm.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::EntryIdAsc,
        I18nFontFallbackDeltaPagination {
            page_index: 99,
            page_size: 2,
        },
    );
    assert_eq!(clamped.total_pages, 3);
    assert_eq!(clamped.page_index, 2);
    assert_eq!(clamped.items.len(), 1);
}

#[test]
fn i18n_font_fallback_delta_patch_batch_drift_digest_and_param_blocking() {
    let mut bad_batch = make_batch("patch-bad", 5);
    bad_batch.current_baseline_blake3_hex = Some(hex64('9')); // drift
    bad_batch.expected_content_blake3_hex = Some(hex64('8')); // dual digest mismatch
    bad_batch.approval_token_id = None; // missing approval token

    let mut bad_font = make_font_spec(
        "Broken Font",
        I18nFontFallbackDeltaRole::Primary,
        vec![], // empty scripts
        vec!["en-US"],
        12_000, // > 10_000
    );
    bad_font.weight_class = 1500; // > 1000
    bad_font.size_adjust_bps = 3_000; // < 5_000
    bad_font.font_blake3_hex = "NOT-HEX".to_string();

    let bad_entry = I18nFontFallbackDeltaEntryInput {
        patch_id: "patch-bad".to_string(),
        entry_id: "font:broken".to_string(),
        target_kind: I18nFontFallbackDeltaTargetKind::FontEntry,
        op: I18nFontFallbackDeltaOpKind::Add,
        target_key: "broken".to_string(),
        script: None,
        locale_tag: Some("en-US".to_string()),
        before_font: None,
        after_font: Some(bad_font),
        before_chain: Vec::new(),
        after_chain: Vec::new(),
        reason: "broken payload".to_string(),
        is_protected_target: false,
    };

    let vm = I18nFontFallbackDeltaPatchViewModel::new(vec![bad_batch], vec![bad_entry]);
    let view = vm.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::SeverityDescEntryAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    assert_eq!(
        view.batches[0].verdict,
        I18nFontFallbackDeltaReviewVerdict::Blocked
    );
    assert!(!view.batches[0].dual_digest_valid);
    assert!(view.batches[0].base_baseline_drifted);

    let kinds: Vec<I18nFontFallbackDeltaRiskKind> =
        view.items[0].risk_flags.iter().map(|f| f.kind).collect();
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::DualDigestMismatch));
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::BaseBaselineDrift));
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::MissingApprovalToken));
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::InvalidFontWeightClass));
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::InvalidSizeAdjustBps));
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::InvalidCoverageBps));
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::EmptyScriptCoverage));
    assert!(kinds.contains(&I18nFontFallbackDeltaRiskKind::InvalidDigestFormat));
    assert!(
        view.items[0]
            .risk_flags
            .iter()
            .all(|f| f.severity == I18nFontFallbackDeltaRiskSeverity::Blocking)
    );
}

#[test]
fn i18n_font_fallback_delta_patch_two_phase_single_batch_review_and_annotations() {
    let (batches, entries) = sample_fixture();
    let mut vm = I18nFontFallbackDeltaPatchViewModel::new(batches, entries);

    // Threshold validation
    assert!(matches!(
        vm.set_warn_coverage_bps(I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE + 1),
        Err(I18nFontFallbackDeltaError::InvalidWarnCoverageBps(_))
    ));

    // Blocked entry cannot be approved
    let rev = vm.view_revision();
    assert!(matches!(
        vm.apply_action(I18nFontFallbackDeltaAction::BeginDecision {
            entry_id: "locale_fallback:zh-HK".to_string(),
            target: I18nFontFallbackDeltaDisposition::Approve,
            reason: "force approve".to_string(),
            expected_revision: rev,
        }),
        Err(I18nFontFallbackDeltaError::BlockedEntryCannotApprove(_))
    ));

    // Stale revision rejected
    assert!(matches!(
        vm.apply_action(I18nFontFallbackDeltaAction::BeginDecision {
            entry_id: "font:noto-sans-sc".to_string(),
            target: I18nFontFallbackDeltaDisposition::Approve,
            reason: "ok".to_string(),
            expected_revision: rev + 99,
        }),
        Err(I18nFontFallbackDeltaError::StaleRevision { .. })
    ));

    // Single two-phase approve
    let snap0 = vm.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::EntryIdAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    let sc_item = snap0
        .items
        .iter()
        .find(|i| i.entry_id == "font:noto-sans-sc")
        .expect("sc item");
    let expected_token = compute_i18n_font_fallback_delta_confirmation_token(
        &sc_item.patch_id,
        &sc_item.entry_id,
        I18nFontFallbackDeltaDisposition::Approve,
        &sc_item.item_digest_blake3,
        rev,
    );

    vm.apply_action(I18nFontFallbackDeltaAction::BeginDecision {
        entry_id: "font:noto-sans-sc".to_string(),
        target: I18nFontFallbackDeltaDisposition::Approve,
        reason: "verified CJK glyphs".to_string(),
        expected_revision: rev,
    })
    .expect("begin decision");

    // Wrong token rejected
    let rev = vm.view_revision();
    assert!(matches!(
        vm.apply_action(I18nFontFallbackDeltaAction::ConfirmDecision {
            entry_id: "font:noto-sans-sc".to_string(),
            confirmation_token: "bad-token".to_string(),
            expected_revision: rev,
        }),
        Err(I18nFontFallbackDeltaError::InvalidConfirmationToken { .. })
    ));

    // Correct token commits & produces intent
    vm.apply_action(I18nFontFallbackDeltaAction::ConfirmDecision {
        entry_id: "font:noto-sans-sc".to_string(),
        confirmation_token: expected_token,
        expected_revision: rev,
    })
    .expect("confirm decision");

    let intents = vm.drain_pending_intents();
    assert_eq!(intents.len(), 1);
    assert!(matches!(
        &intents[0],
        I18nFontFallbackDeltaIntent::CommitEntryDecision {
            entry_id,
            target: I18nFontFallbackDeltaDisposition::Approve,
            ..
        } if entry_id == "font:noto-sans-sc"
    ));

    // Batch two-phase review (Reject works even on blocked entries)
    let rev = vm.view_revision();
    let batch_ids = vec![
        "locale_fallback:zh-HK".to_string(),
        "font:noto-sans-jp".to_string(),
    ];
    vm.apply_action(I18nFontFallbackDeltaAction::BeginBatchDecision {
        entry_ids: batch_ids,
        target: I18nFontFallbackDeltaDisposition::Reject,
        reason: "cycle and regression".to_string(),
        expected_revision: rev,
    })
    .expect("begin batch");

    let snap_batch = vm.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::EntryIdAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    assert!(snap_batch.batch_review.active);
    let ordered_ids = vec![
        "font:noto-sans-jp".to_string(),
        "locale_fallback:zh-HK".to_string(),
    ];
    assert_eq!(snap_batch.batch_review.entry_ids, ordered_ids);
    let digests: Vec<String> = ordered_ids
        .iter()
        .map(|id| {
            snap_batch
                .items
                .iter()
                .find(|i| &i.entry_id == id)
                .expect("item")
                .item_digest_blake3
                .clone()
        })
        .collect();
    let batch_token = compute_i18n_font_fallback_delta_batch_confirmation_token(
        &ordered_ids,
        I18nFontFallbackDeltaDisposition::Reject,
        &digests,
        rev,
    );
    assert_eq!(
        snap_batch.batch_review.confirmation_token.as_deref(),
        Some(batch_token.as_str())
    );

    let rev = vm.view_revision();
    vm.apply_action(I18nFontFallbackDeltaAction::ConfirmBatchDecision {
        confirmation_token: batch_token,
        expected_revision: rev,
    })
    .expect("confirm batch");

    let batch_intents = vm.drain_pending_intents();
    assert_eq!(batch_intents.len(), 1);
    assert!(matches!(
        &batch_intents[0],
        I18nFontFallbackDeltaIntent::CommitBatchDecision {
            target: I18nFontFallbackDeltaDisposition::Reject,
            ..
        }
    ));

    // Annotation CRUD
    let rev = vm.view_revision();
    vm.apply_action(I18nFontFallbackDeltaAction::AddAnnotation {
        annotation_id: "ann-001".to_string(),
        entry_id: "font:noto-sans-jp".to_string(),
        author: "qa-lead".to_string(),
        body: "please restore kanji subset".to_string(),
        logical_tick: 2048,
        expected_revision: rev,
    })
    .expect("add annotation");

    let snap_ann = vm.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::EntryIdAsc,
        I18nFontFallbackDeltaPagination::default(),
    );
    assert_eq!(snap_ann.annotations.len(), 1);
    assert_eq!(snap_ann.summary.committed_count, 3);
    assert_eq!(
        snap_ann
            .items
            .iter()
            .find(|i| i.entry_id == "font:noto-sans-jp")
            .expect("jp")
            .review_state
            .phase,
        I18nFontFallbackDeltaReviewPhase::Committed
    );

    let rev = vm.view_revision();
    vm.apply_action(I18nFontFallbackDeltaAction::RemoveAnnotation {
        annotation_id: "ann-001".to_string(),
        expected_revision: rev,
    })
    .expect("remove annotation");
    assert_eq!(vm.drain_pending_intents().len(), 2);
}

#[test]
fn i18n_font_fallback_delta_patch_export_into_and_strict_codecs() {
    let (batches, entries) = sample_fixture();
    let vm = I18nFontFallbackDeltaPatchViewModel::new(batches, entries);
    let view = vm.project(
        &I18nFontFallbackDeltaFilter::default(),
        I18nFontFallbackDeltaSortOrder::SeverityDescEntryAsc,
        I18nFontFallbackDeltaPagination::default(),
    );

    // Summary & buffer reuse
    let summary_a = format_i18n_font_fallback_delta_patch_summary(&view);
    assert!(!summary_a.contains('\r'));
    assert!(summary_a.contains("I18nFontFallbackDeltaPatchView v1"));
    let mut buf = String::from("stale-prefix");
    format_i18n_font_fallback_delta_patch_summary_into(&view, &mut buf);
    assert_eq!(buf, summary_a);

    // JSON roundtrip & buffer reuse
    let json = format_i18n_font_fallback_delta_patch_view_json(&view);
    let mut json_buf = String::from("stale");
    format_i18n_font_fallback_delta_patch_view_json_into(&view, &mut json_buf);
    assert_eq!(json_buf, json);
    let parsed_json = parse_i18n_font_fallback_delta_patch_view_json_strict(&json)
        .expect("strict json roundtrip");
    assert_eq!(parsed_json, view);

    // RON roundtrip & buffer reuse
    let ron = format_i18n_font_fallback_delta_patch_view_ron(&view);
    let mut ron_buf = String::from("stale");
    format_i18n_font_fallback_delta_patch_view_ron_into(&view, &mut ron_buf);
    assert_eq!(ron_buf, ron);
    let parsed_ron =
        parse_i18n_font_fallback_delta_patch_view_ron_strict(&ron).expect("strict ron roundtrip");
    assert_eq!(parsed_ron, view);

    // Strict rejection: unknown field, duplicate field, schema mismatch, float, digest tamper
    let unknown_json = json.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"extra_field\":0",
        1,
    );
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_view_json_strict(&unknown_json),
        Err(I18nFontFallbackDeltaCodecError::UnknownField { .. })
    ));

    let dup_ron = ron.replacen("schema_version:1", "schema_version:1,schema_version:1", 1);
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_view_ron_strict(&dup_ron),
        Err(I18nFontFallbackDeltaCodecError::DuplicateField { .. })
    ));

    let bad_schema = json.replacen("\"schema_version\":1", "\"schema_version\":99", 1);
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_view_json_strict(&bad_schema),
        Err(I18nFontFallbackDeltaCodecError::SchemaVersionMismatch {
            expected: 1,
            actual: 99
        })
    ));

    let float_ron = ron.replacen("view_revision:1", "view_revision:1.25", 1);
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_view_ron_strict(&float_ron),
        Err(I18nFontFallbackDeltaCodecError::FloatNotAllowed { .. })
    ));

    let tampered_ron = ron.replacen("blocked_count:1", "blocked_count:0", 1);
    assert!(matches!(
        parse_i18n_font_fallback_delta_patch_view_ron_strict(&tampered_ron),
        Err(I18nFontFallbackDeltaCodecError::ViewDigestMismatch { .. })
    ));
}
