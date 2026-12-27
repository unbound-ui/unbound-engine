//! Spec #297 Inspector 轨道集成测试：字体回退链增量补丁无头检查面板。

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::i18n_font_fallback::{
    FontAssetDescriptor, FontRole, FontScript, UnicodeRangeSet,
};
use unbound_engine_assets::i18n_font_fallback_delta_patch::{
    FontFallbackDeltaPreflightOptions, FontFallbackPolicyManifest, FontScriptCoveragePolicy,
    apply_i18n_font_fallback_delta_cloned, diagnose_i18n_font_fallback_delta,
    plan_i18n_font_fallback_delta,
};
use unbound_engine_inspector::{
    I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE,
    I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION, I18nFontFallbackAuditFindingInput,
    I18nFontFallbackDeltaApprovalStatusView, I18nFontFallbackDeltaAuditStatusView,
    I18nFontFallbackDeltaEntrySortOrder, I18nFontFallbackDeltaOpKindView,
    I18nFontFallbackDeltaPatchAlertKind, I18nFontFallbackDeltaPatchDiffKindView,
    I18nFontFallbackDeltaPatchFilter, I18nFontFallbackDeltaPatchHealthStatus,
    I18nFontFallbackDeltaPatchPanel, I18nFontFallbackDeltaPatchPanelInput,
    I18nFontFallbackDeltaPatchPanelSnapshot, I18nFontFallbackDeltaPatchQuarantineInput,
    I18nFontFallbackDeltaPatchRecoveryInput, I18nFontFallbackDeltaPatchRecoverySourceView,
    I18nFontFallbackDeltaPatchSeverity, I18nFontFallbackDeltaPatchSnapshotInput,
    I18nFontFallbackDeltaPatchSortOrder, I18nFontFallbackDeltaPlatformView,
    I18nFontFallbackDeltaRiskTransitionKind, I18nFontFallbackDeltaRoleView,
    I18nFontFallbackDeltaRollbackReadiness, I18nFontFallbackDeltaScriptView,
    I18nFontFallbackDeltaValidationReport, I18nFontFallbackDescriptorInput,
    I18nFontFallbackFontDeltaInput, I18nFontFallbackLocaleChainDeltaInput,
    I18nFontFallbackPreflightAuditInput, I18nFontFallbackScriptPolicyDeltaInput,
    classify_font_fallback_delta_alert_severity, classify_font_fallback_delta_approval_severity,
    classify_font_fallback_delta_audit_severity, classify_font_fallback_delta_recovery_severity,
    classify_font_fallback_delta_rollback_severity, diff_i18n_font_fallback_delta_patch_snapshots,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[allow(clippy::too_many_arguments)]
fn descriptor(
    font_id: &str,
    role: I18nFontFallbackDeltaRoleView,
    weight: u16,
    scripts: &[I18nFontFallbackDeltaScriptView],
    locales: &[&str],
    platforms: &[I18nFontFallbackDeltaPlatformView],
    codepoints: u64,
    min_w: Option<u16>,
    max_w: Option<u16>,
) -> I18nFontFallbackDescriptorInput {
    I18nFontFallbackDescriptorInput {
        font_id: font_id.to_owned(),
        asset_path: format!("fonts\\{font_id}.ttf"),
        family_name: format!("Family {font_id}"),
        role,
        weight,
        italic: false,
        scripts: scripts.iter().copied().collect(),
        locales: locales.iter().map(|s| (*s).to_owned()).collect(),
        covered_codepoints: codepoints,
        min_weight_constraint: min_w,
        max_weight_constraint: max_w,
        allowed_platforms: platforms.iter().copied().collect(),
        content_blake3_hex: Some(hex64('f')),
    }
}

fn build_multi_version_input() -> I18nFontFallbackDeltaPatchPanelInput {
    let snap_v1 = I18nFontFallbackDeltaPatchSnapshotInput {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 1,
        logical_patch_version: 10,
        patch_id: "font-fallback-v1".to_owned(),
        base_default_locale: "en-US".to_owned(),
        target_default_locale: "en-US".to_owned(),
        base_default_fallback_font_id: Some("noto_last_resort".to_owned()),
        target_default_fallback_font_id: Some("noto_last_resort".to_owned()),
        base_manifest_blake3_hex: hex64('1'),
        target_manifest_blake3_hex: hex64('2'),
        expected_base_manifest_blake3_hex: Some(hex64('1')),
        font_deltas: vec![
            I18nFontFallbackFontDeltaInput {
                font_id: "noto_sans_sc_400".to_owned(),
                op: I18nFontFallbackDeltaOpKindView::Add,
                base_descriptor: None,
                target_descriptor: Some(descriptor(
                    "noto_sans_sc_400",
                    I18nFontFallbackDeltaRoleView::Primary,
                    400,
                    &[I18nFontFallbackDeltaScriptView::HanSimplified],
                    &["zh-CN"],
                    &[
                        I18nFontFallbackDeltaPlatformView::Windows,
                        I18nFontFallbackDeltaPlatformView::Linux,
                    ],
                    20_000,
                    Some(300),
                    Some(700),
                )),
            },
            I18nFontFallbackFontDeltaInput {
                font_id: "noto_sans_latin_500".to_owned(),
                op: I18nFontFallbackDeltaOpKindView::Modify,
                base_descriptor: Some(descriptor(
                    "noto_sans_latin_500",
                    I18nFontFallbackDeltaRoleView::Primary,
                    400,
                    &[I18nFontFallbackDeltaScriptView::Latin],
                    &["en-US"],
                    &[I18nFontFallbackDeltaPlatformView::Windows],
                    1_024,
                    Some(300),
                    Some(700),
                )),
                target_descriptor: Some(descriptor(
                    "noto_sans_latin_500",
                    I18nFontFallbackDeltaRoleView::Primary,
                    500,
                    &[I18nFontFallbackDeltaScriptView::Latin],
                    &["en-US"],
                    &[I18nFontFallbackDeltaPlatformView::Windows],
                    1_280,
                    Some(300),
                    Some(700),
                )),
            },
        ],
        locale_chain_deltas: vec![I18nFontFallbackLocaleChainDeltaInput {
            locale_tag: "en-US".to_owned(),
            op: I18nFontFallbackDeltaOpKindView::Modify,
            base_chain: Some(vec!["noto_sans_latin_500".to_owned()]),
            target_chain: Some(vec![
                "noto_sans_latin_500".to_owned(),
                "noto_last_resort".to_owned(),
            ]),
        }],
        script_policy_deltas: vec![I18nFontFallbackScriptPolicyDeltaInput {
            script: I18nFontFallbackDeltaScriptView::Latin,
            op: I18nFontFallbackDeltaOpKindView::Modify,
            base_min_coverage_bps: Some(9_500),
            target_min_coverage_bps: Some(9_800),
            observed_coverage_bps: Some(9_950),
            critical: true,
        }],
        preflight_audit: I18nFontFallbackPreflightAuditInput::default(),
        tags: BTreeSet::from(["milestone".to_owned()]),
        metadata: BTreeMap::from([("branch".to_owned(), "main".to_owned())]),
        payload_blake3_hex: hex64('a'),
        content_blake3_hex: hex64('b'),
        expected_payload_blake3_hex: Some(hex64('a')),
        expected_content_blake3_hex: Some(hex64('b')),
    };

    let snap_v2 = I18nFontFallbackDeltaPatchSnapshotInput {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 2,
        logical_patch_version: 11,
        patch_id: "font-fallback-v2-risky".to_owned(),
        base_default_locale: "zh-CN".to_owned(),
        target_default_locale: "zh-CN".to_owned(),
        base_default_fallback_font_id: Some("noto_last_resort".to_owned()),
        target_default_fallback_font_id: None,
        base_manifest_blake3_hex: hex64('9'),
        target_manifest_blake3_hex: hex64('3'),
        expected_base_manifest_blake3_hex: Some(hex64('2')),
        font_deltas: vec![
            I18nFontFallbackFontDeltaInput {
                font_id: "noto_sans_sc_950_bad".to_owned(),
                op: I18nFontFallbackDeltaOpKindView::Add,
                base_descriptor: None,
                target_descriptor: Some(descriptor(
                    "noto_sans_sc_950_bad",
                    I18nFontFallbackDeltaRoleView::ScriptFallback,
                    950,
                    &[I18nFontFallbackDeltaScriptView::HanSimplified],
                    &["zh-CN"],
                    &[I18nFontFallbackDeltaPlatformView::SteamDeck],
                    5_000,
                    Some(300),
                    Some(700),
                )),
            },
            I18nFontFallbackFontDeltaInput {
                font_id: "noto_last_resort".to_owned(),
                op: I18nFontFallbackDeltaOpKindView::Remove,
                base_descriptor: Some(descriptor(
                    "noto_last_resort",
                    I18nFontFallbackDeltaRoleView::LastResort,
                    400,
                    &[I18nFontFallbackDeltaScriptView::Common],
                    &["zh-CN", "en-US"],
                    &[I18nFontFallbackDeltaPlatformView::Windows],
                    65_000,
                    Some(400),
                    Some(400),
                )),
                target_descriptor: None,
            },
        ],
        locale_chain_deltas: vec![I18nFontFallbackLocaleChainDeltaInput {
            locale_tag: "zh-CN".to_owned(),
            op: I18nFontFallbackDeltaOpKindView::Modify,
            base_chain: Some(vec!["noto_sans_sc_400".to_owned()]),
            target_chain: Some(vec!["zh-CN".to_owned(), "noto_sans_sc_950_bad".to_owned()]),
        }],
        script_policy_deltas: vec![I18nFontFallbackScriptPolicyDeltaInput {
            script: I18nFontFallbackDeltaScriptView::HanSimplified,
            op: I18nFontFallbackDeltaOpKindView::Modify,
            base_min_coverage_bps: Some(9_500),
            target_min_coverage_bps: Some(9_000),
            observed_coverage_bps: Some(8_100),
            critical: true,
        }],
        preflight_audit: I18nFontFallbackPreflightAuditInput {
            status: I18nFontFallbackDeltaAuditStatusView::Blocked,
            approval_status: I18nFontFallbackDeltaApprovalStatusView::PendingReview,
            approved_protected_locales: BTreeSet::new(),
            approved_high_risk_fonts: BTreeSet::new(),
            rollback_readiness: I18nFontFallbackDeltaRollbackReadiness::Unavailable,
            rollback_digest_blake3_hex: None,
            findings: vec![I18nFontFallbackAuditFindingInput {
                code: "DanglingFontReference".to_owned(),
                severity: I18nFontFallbackDeltaAuditStatusView::Blocked,
                target_subject: "zh-CN".to_owned(),
                detail: "fallback chain references missing font id".to_owned(),
            }],
        },
        tags: BTreeSet::from(["hotfix".to_owned()]),
        metadata: BTreeMap::from([("branch".to_owned(), "hotfix".to_owned())]),
        payload_blake3_hex: hex64('c'),
        content_blake3_hex: hex64('d'),
        expected_payload_blake3_hex: Some(hex64('c')),
        expected_content_blake3_hex: Some(hex64('e')),
    };

    let snap_v3 = I18nFontFallbackDeltaPatchSnapshotInput {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 3,
        logical_patch_version: 12,
        patch_id: "font-fallback-v3-ja".to_owned(),
        base_default_locale: "ja-JP".to_owned(),
        target_default_locale: "ja-JP".to_owned(),
        base_default_fallback_font_id: Some("noto_last_resort".to_owned()),
        target_default_fallback_font_id: Some("noto_last_resort".to_owned()),
        base_manifest_blake3_hex: hex64('4'),
        target_manifest_blake3_hex: hex64('5'),
        expected_base_manifest_blake3_hex: Some(hex64('4')),
        font_deltas: vec![I18nFontFallbackFontDeltaInput {
            font_id: "noto_sans_jp_700".to_owned(),
            op: I18nFontFallbackDeltaOpKindView::Add,
            base_descriptor: None,
            target_descriptor: Some(descriptor(
                "noto_sans_jp_700",
                I18nFontFallbackDeltaRoleView::ScriptFallback,
                700,
                &[I18nFontFallbackDeltaScriptView::Japanese],
                &["ja-JP"],
                &[I18nFontFallbackDeltaPlatformView::Linux],
                12_000,
                Some(400),
                Some(800),
            )),
        }],
        locale_chain_deltas: vec![],
        script_policy_deltas: vec![],
        preflight_audit: I18nFontFallbackPreflightAuditInput::default(),
        tags: BTreeSet::from(["l10n".to_owned()]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('6'),
        content_blake3_hex: hex64('7'),
        expected_payload_blake3_hex: Some(hex64('6')),
        expected_content_blake3_hex: Some(hex64('7')),
    };

    I18nFontFallbackDeltaPatchPanelInput {
        active_snapshot_seq: Some(3),
        snapshots: vec![snap_v1, snap_v2, snap_v3],
        protected_locales: BTreeSet::from(["zh-CN".to_owned()]),
        recovery: Some(I18nFontFallbackDeltaPatchRecoveryInput {
            source: I18nFontFallbackDeltaPatchRecoverySourceView::BackupRestored,
            recovered_seq: Some(3),
            recovered_patch_id: Some("font-fallback-v3-ja".to_owned()),
            cleaned_temp_files: vec!["store/active.tmp".to_owned()],
            quarantined_files: vec![I18nFontFallbackDeltaPatchQuarantineInput {
                original_path: "store\\active.i18n_font_fallback_patch.ron".to_owned(),
                quarantine_path: "store\\quarantine\\active.quarantine".to_owned(),
                reason: "half-write truncated payload".to_owned(),
            }],
            pruned_quarantine_files: Vec::new(),
        }),
        max_history_retention: Some(16),
        max_quarantine_retention: Some(32),
        compare_before_seq: Some(1),
        compare_after_seq: Some(2),
    }
}

#[test]
fn end_to_end_health_bps_alerts_filtering_sorting_and_diff_transitions() {
    let input = build_multi_version_input();
    let mut panel = I18nFontFallbackDeltaPatchPanel::from_input(&input);
    let snap = panel.snapshot();

    assert_eq!(
        snap.schema_version,
        I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        snap.summary.health,
        I18nFontFallbackDeltaPatchHealthStatus::Blocking
    );
    assert_eq!(snap.summary.total_snapshot_count, 3);
    assert_eq!(snap.summary.visible_snapshot_count, 3);
    assert_eq!(snap.summary.active_snapshot_seq, Some(3));
    assert_eq!(
        snap.summary.active_patch_id.as_deref(),
        Some("font-fallback-v3-ja")
    );
    assert_eq!(snap.summary.total_font_delta_count, 5);
    assert_eq!(snap.summary.tampered_or_drifted_snapshot_count, 1);
    assert_eq!(snap.summary.blocking_snapshot_count, 1);
    assert_eq!(snap.summary.rollback_ready_snapshot_count, 2);
    assert_eq!(snap.summary.quarantined_file_count, 1);
    assert!(snap.summary.high_risk_exposure_bps > 0);
    assert!(
        snap.summary.weight_constraint_compliance_bps
            < I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert!(
        snap.summary.script_coverage_compliance_bps
            < I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(
        snap.quarantined_files[0].original_path,
        "store/active.i18n_font_fallback_patch.ron"
    );

    let alert_kinds: BTreeSet<I18nFontFallbackDeltaPatchAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::BaselineDigestDrift));
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::ContentDigestTampered));
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::FontWeightRangeViolation));
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::UnapprovedHighRiskRemoval));
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::CyclicFallbackChain));
    assert!(
        alert_kinds
            .contains(&I18nFontFallbackDeltaPatchAlertKind::UnapprovedProtectedLocaleMutation)
    );
    assert!(
        alert_kinds
            .contains(&I18nFontFallbackDeltaPatchAlertKind::CriticalScriptCoverageRegression)
    );
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::DanglingFontReference));
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::MissingDefaultFallbackFont));
    assert!(
        alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::RollbackUnavailableOrDegraded)
    );
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::SafeRecoverFallback));
    assert!(alert_kinds.contains(&I18nFontFallbackDeltaPatchAlertKind::QuarantinedCorruptArtifact));

    let diff_1_2 = snap.version_diff.as_ref().expect("auto version diff 1->2");
    assert_eq!(
        diff_1_2.risk_transition.transition,
        I18nFontFallbackDeltaRiskTransitionKind::NewBlocking
    );
    assert!(diff_1_2.has_risk_regression());
    assert!(diff_1_2.verify_digest());
    assert!(diff_1_2.rollback_readiness_changed);
    assert!(diff_1_2.entry_diffs.iter().any(|d| {
        d.font_id == "noto_sans_sc_950_bad"
            && d.diff_kind == I18nFontFallbackDeltaPatchDiffKindView::Added
    }));

    let diff_2_3 = panel
        .compare_sequences(2, 3)
        .expect("explicit compare 2->3");
    assert_eq!(
        diff_2_3.risk_transition.transition,
        I18nFontFallbackDeltaRiskTransitionKind::BlockingCleared
    );
    assert!(!diff_2_3.has_risk_regression());
    assert!(diff_2_3.default_locale_changed);

    let diff_1_3 =
        diff_i18n_font_fallback_delta_patch_snapshots(&snap.snapshots[0], &snap.snapshots[2]);
    assert_eq!(
        diff_1_3.risk_transition.transition,
        I18nFontFallbackDeltaRiskTransitionKind::Unchanged
    );

    // 按区域 + 字重 + 脚本组合过滤
    panel.set_filter(I18nFontFallbackDeltaPatchFilter {
        locale_query: Some("zh-cn".to_owned()),
        min_weight: Some(800),
        scripts: BTreeSet::from([I18nFontFallbackDeltaScriptView::HanSimplified]),
        blocking_only: true,
        snapshot_sort: I18nFontFallbackDeltaPatchSortOrder::SeverityDesc,
        entry_sort: I18nFontFallbackDeltaEntrySortOrder::WeightDesc,
        ..I18nFontFallbackDeltaPatchFilter::new()
    });
    let filtered = panel.snapshot();
    assert_eq!(filtered.summary.visible_snapshot_count, 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(filtered.snapshots[0].entries.len(), 1);
    assert_eq!(
        filtered.snapshots[0].entries[0].font_id,
        "noto_sans_sc_950_bad"
    );
    assert!(filtered.verify_state_hash());

    panel.reset_filter();
    assert!(panel.filter().is_unfiltered());
    assert_eq!(panel.snapshot().summary.visible_snapshot_count, 3);

    // 分类辅助函数校验
    assert_eq!(
        classify_font_fallback_delta_audit_severity(I18nFontFallbackDeltaAuditStatusView::Blocked),
        I18nFontFallbackDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_font_fallback_delta_approval_severity(
            I18nFontFallbackDeltaApprovalStatusView::Approved
        ),
        I18nFontFallbackDeltaPatchSeverity::Info
    );
    assert_eq!(
        classify_font_fallback_delta_recovery_severity(
            I18nFontFallbackDeltaPatchRecoverySourceView::DegradedToEmpty
        ),
        I18nFontFallbackDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_font_fallback_delta_rollback_severity(
            I18nFontFallbackDeltaRollbackReadiness::Unavailable
        ),
        I18nFontFallbackDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_font_fallback_delta_alert_severity(
            I18nFontFallbackDeltaPatchAlertKind::PayloadDigestTampered
        ),
        I18nFontFallbackDeltaPatchSeverity::Blocking
    );
}

#[test]
fn permutation_invariance_buffer_reuse_and_tamper_rejection() {
    let input_a = build_multi_version_input();
    let mut input_b = input_a.clone();
    input_b.snapshots.reverse();
    for snap in &mut input_b.snapshots {
        snap.font_deltas.reverse();
        snap.locale_chain_deltas.reverse();
        snap.script_policy_deltas.reverse();
    }

    let snap_a = I18nFontFallbackDeltaPatchPanel::from_input(&input_a).snapshot();
    let snap_b = I18nFontFallbackDeltaPatchPanel::from_input(&input_b).snapshot();
    assert_eq!(snap_a.state_hash_blake3_hex, snap_b.state_hash_blake3_hex);
    assert_eq!(snap_a, snap_b);

    let mut ron_buf = String::from("stale");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(
        I18nFontFallbackDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron roundtrip"),
        snap_a
    );
    let tampered_ron = ron_buf.replace("font-fallback-v3-ja", "font-fallback-tampered");
    assert!(I18nFontFallbackDeltaPatchPanelSnapshot::from_ron_str(&tampered_ron).is_err());

    let mut json_buf = String::from("stale");
    snap_a
        .to_canonical_json_into(&mut json_buf)
        .expect("compact json into");
    assert_eq!(
        I18nFontFallbackDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("json roundtrip"),
        snap_a
    );

    let report = snap_a.export_validation_report();
    assert!(!report.passed);
    assert!(report.verify_digest());
    let report_json = report.to_deterministic_json().expect("report json");
    assert_eq!(
        I18nFontFallbackDeltaValidationReport::from_json_str(&report_json)
            .expect("report json roundtrip"),
        report
    );
    let tampered_report = report_json.replace("\"passed\": false", "\"passed\": true");
    assert!(I18nFontFallbackDeltaValidationReport::from_json_str(&tampered_report).is_err());

    let mut diag_buf = String::from("stale");
    snap_a.one_click_diagnostic_summary_into(&mut diag_buf);
    assert!(diag_buf.contains("I18nFontFallbackDeltaPatchPanel"));
    assert!(diag_buf.contains(&snap_a.state_hash_blake3_hex));
}

#[test]
fn assets_delta_patch_end_to_end_projection_apply_and_rollback_simulation() {
    let latin_font = FontAssetDescriptor::new(
        "noto_latin",
        "fonts/noto_latin.ttf",
        "Noto Sans",
        FontRole::Primary,
        UnicodeRangeSet::basic_latin(),
    )
    .expect("latin font")
    .with_weight(400)
    .with_script(FontScript::Latin)
    .with_locale("en-US")
    .expect("en-US");

    let cjk_font = FontAssetDescriptor::new(
        "noto_cjk",
        "fonts/noto_cjk.ttf",
        "Noto Sans SC",
        FontRole::ScriptFallback,
        UnicodeRangeSet::cjk_unified(),
    )
    .expect("cjk font")
    .with_weight(500)
    .with_script(FontScript::HanSimplified)
    .with_locale("zh-CN")
    .expect("zh-CN");

    let last_resort = FontAssetDescriptor::new(
        "last_resort",
        "fonts/last_resort.ttf",
        "Last Resort",
        FontRole::LastResort,
        UnicodeRangeSet::common_symbols(),
    )
    .expect("last resort")
    .with_weight(400)
    .with_script(FontScript::Common);

    let base = FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .add_font(latin_font.clone())
        .add_font(last_resort.clone())
        .add_locale_rule("en-US", ["noto_latin", "last_resort"])
        .with_default_fallback_font("last_resort")
        .set_script_coverage_policy(
            FontScript::Latin,
            FontScriptCoveragePolicy::new(UnicodeRangeSet::basic_latin(), 9_500, true)
                .expect("latin policy"),
        )
        .build()
        .expect("base manifest");

    let target = FontFallbackPolicyManifest::builder()
        .with_default_locale("en-US")
        .add_font(latin_font)
        .add_font(cjk_font)
        .add_font(last_resort)
        .add_locale_rule("en-US", ["noto_latin", "last_resort"])
        .add_locale_rule("zh-CN", ["noto_cjk", "noto_latin", "last_resort"])
        .with_default_fallback_font("last_resort")
        .set_script_coverage_policy(
            FontScript::Latin,
            FontScriptCoveragePolicy::new(UnicodeRangeSet::basic_latin(), 9_500, true)
                .expect("latin policy"),
        )
        .build()
        .expect("target manifest");

    let patch = plan_i18n_font_fallback_delta(&base, &target, 1).expect("plan font delta");
    let diag = diagnose_i18n_font_fallback_delta(&base, &patch);
    assert!(!diag.has_errors());

    let sim = I18nFontFallbackDeltaPatchPanel::simulate_apply_and_rollback(
        &base,
        &patch,
        FontFallbackDeltaPreflightOptions::default(),
    );
    assert!(sim.apply_succeeded);
    assert!(sim.rollback_succeeded);
    assert!(sim.rollback_roundtrip_matched);
    assert_eq!(sim.diagnostic_error_count, 0);

    let (_applied, outcome) =
        apply_i18n_font_fallback_delta_cloned(&base, &patch).expect("apply cloned");
    let panel = I18nFontFallbackDeltaPatchPanel::from_assets_apply_outcome(
        1,
        "assets-font-cjk-add-v1",
        &patch,
        Some(&diag),
        &outcome,
        I18nFontFallbackDeltaApprovalStatusView::Approved,
    );
    let projected = panel.snapshot();
    assert_eq!(
        projected.summary.health,
        I18nFontFallbackDeltaPatchHealthStatus::Healthy
    );
    assert_eq!(projected.summary.rollback_ready_snapshot_count, 1);
    assert!(projected.verify_state_hash());
    assert!(projected.export_validation_report().passed);
}
