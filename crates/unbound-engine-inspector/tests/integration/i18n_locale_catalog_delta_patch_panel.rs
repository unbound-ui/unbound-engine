//! Spec #297 Inspector 轨道集成测试：多语言目录增量补丁审计无头检视面板。

use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::i18n_locale_catalog_delta_patch::{
    LocaleCatalogManifest, LocaleMessageEntry, LocaleMessageProtectionPolicy, LocaleMessageStatus,
    LocalePlaceholderType, LocalePluralCategory, diagnose_i18n_locale_catalog_delta,
    plan_i18n_locale_catalog_delta,
};
use unbound_engine_inspector::{
    I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
    I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION, I18nLocaleCatalogAuditFindingInput,
    I18nLocaleCatalogDeltaApprovalStatusView, I18nLocaleCatalogDeltaAuditStatusView,
    I18nLocaleCatalogDeltaEntrySortOrder, I18nLocaleCatalogDeltaOpKindView,
    I18nLocaleCatalogDeltaPatchAlertKind, I18nLocaleCatalogDeltaPatchDiffKindView,
    I18nLocaleCatalogDeltaPatchFilter, I18nLocaleCatalogDeltaPatchHealthStatus,
    I18nLocaleCatalogDeltaPatchPanel, I18nLocaleCatalogDeltaPatchPanelInput,
    I18nLocaleCatalogDeltaPatchPanelSnapshot, I18nLocaleCatalogDeltaPatchQuarantineInput,
    I18nLocaleCatalogDeltaPatchRecoveryInput, I18nLocaleCatalogDeltaPatchRecoverySourceView,
    I18nLocaleCatalogDeltaPatchSeverity, I18nLocaleCatalogDeltaPatchSnapshotInput,
    I18nLocaleCatalogDeltaPatchSortOrder, I18nLocaleCatalogPreflightAuditInput,
    I18nLocaleCatalogRiskTransitionKind, I18nLocaleMessageDeltaInput,
    I18nLocaleMessageProtectionPolicyView, I18nLocaleMessageRecordInput,
    I18nLocaleMessageStatusView, I18nLocalePlaceholderTypeView, I18nLocalePluralCategoryView,
    classify_locale_catalog_alert_severity, classify_locale_catalog_approval_severity,
    classify_locale_catalog_audit_severity, classify_locale_catalog_recovery_severity,
    diff_i18n_locale_catalog_delta_patch_snapshots,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn record(
    key: &str,
    text: &str,
    status: I18nLocaleMessageStatusView,
    policy: I18nLocaleMessageProtectionPolicyView,
    placeholders: &[(&str, I18nLocalePlaceholderTypeView)],
    plurals: &[(I18nLocalePluralCategoryView, &str)],
    max_width: Option<u32>,
) -> I18nLocaleMessageRecordInput {
    I18nLocaleMessageRecordInput {
        message_key: key.to_owned(),
        default_text: text.to_owned(),
        plural_forms: plurals
            .iter()
            .map(|(cat, txt)| (*cat, (*txt).to_owned()))
            .collect(),
        placeholders: placeholders
            .iter()
            .map(|(name, ty)| ((*name).to_owned(), *ty))
            .collect(),
        max_char_width: max_width,
        status,
        protection_policy: policy,
        notes: String::new(),
    }
}

fn build_multi_version_input() -> I18nLocaleCatalogDeltaPatchPanelInput {
    let snap_v1 = I18nLocaleCatalogDeltaPatchSnapshotInput {
        schema_version: I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 1,
        logical_patch_version: 10,
        patch_id: "i18n-zh-v1".to_owned(),
        base_catalog_id: "core_hud".to_owned(),
        target_catalog_id: "core_hud".to_owned(),
        base_locale: "zh-CN".to_owned(),
        target_locale: "zh-CN".to_owned(),
        base_fallback_locale: "en-US".to_owned(),
        target_fallback_locale: "en-US".to_owned(),
        base_catalog_blake3_hex: hex64('1'),
        target_catalog_blake3_hex: hex64('2'),
        expected_base_catalog_blake3_hex: Some(hex64('1')),
        message_deltas: vec![
            I18nLocaleMessageDeltaInput {
                message_key: "hud.gold".to_owned(),
                op: I18nLocaleCatalogDeltaOpKindView::Add,
                base_entry: None,
                target_entry: Some(record(
                    "hud.gold",
                    "金币 {count}",
                    I18nLocaleMessageStatusView::Reviewed,
                    I18nLocaleMessageProtectionPolicyView::Standard,
                    &[("count", I18nLocalePlaceholderTypeView::Integer)],
                    &[
                        (I18nLocalePluralCategoryView::One, "1 金币"),
                        (I18nLocalePluralCategoryView::Other, "{count} 金币"),
                    ],
                    Some(32),
                )),
            },
            I18nLocaleMessageDeltaInput {
                message_key: "hud.title".to_owned(),
                op: I18nLocaleCatalogDeltaOpKindView::Modify,
                base_entry: Some(record(
                    "hud.title",
                    "冒险",
                    I18nLocaleMessageStatusView::Reviewed,
                    I18nLocaleMessageProtectionPolicyView::Standard,
                    &[],
                    &[],
                    Some(24),
                )),
                target_entry: Some(record(
                    "hud.title",
                    "无尽冒险",
                    I18nLocaleMessageStatusView::Reviewed,
                    I18nLocaleMessageProtectionPolicyView::Standard,
                    &[],
                    &[],
                    Some(24),
                )),
            },
        ],
        preflight_audit: I18nLocaleCatalogPreflightAuditInput::default(),
        tags: BTreeSet::from(["milestone".to_owned()]),
        metadata: BTreeMap::from([("branch".to_owned(), "main".to_owned())]),
        payload_blake3_hex: hex64('a'),
        content_blake3_hex: hex64('b'),
        expected_payload_blake3_hex: Some(hex64('a')),
        expected_content_blake3_hex: Some(hex64('b')),
    };

    let snap_v2 = I18nLocaleCatalogDeltaPatchSnapshotInput {
        schema_version: I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 2,
        logical_patch_version: 11,
        patch_id: "i18n-zh-v2-risky".to_owned(),
        base_catalog_id: "core_hud".to_owned(),
        target_catalog_id: "core_hud".to_owned(),
        base_locale: "zh-CN".to_owned(),
        target_locale: "zh-CN".to_owned(),
        base_fallback_locale: "en-US".to_owned(),
        target_fallback_locale: "en-US".to_owned(),
        base_catalog_blake3_hex: hex64('9'),
        target_catalog_blake3_hex: hex64('3'),
        expected_base_catalog_blake3_hex: None,
        message_deltas: vec![
            I18nLocaleMessageDeltaInput {
                message_key: "legal.notice".to_owned(),
                op: I18nLocaleCatalogDeltaOpKindView::Modify,
                base_entry: Some(record(
                    "legal.notice",
                    "版权 {year}",
                    I18nLocaleMessageStatusView::Locked,
                    I18nLocaleMessageProtectionPolicyView::Immutable,
                    &[("year", I18nLocalePlaceholderTypeView::Integer)],
                    &[],
                    Some(16),
                )),
                target_entry: Some(record(
                    "legal.notice",
                    "超长未审批的新版权声明文本 {year}",
                    I18nLocaleMessageStatusView::Locked,
                    I18nLocaleMessageProtectionPolicyView::Immutable,
                    &[("year", I18nLocalePlaceholderTypeView::String)],
                    &[],
                    Some(12),
                )),
            },
            I18nLocaleMessageDeltaInput {
                message_key: "hud.legacy_tip".to_owned(),
                op: I18nLocaleCatalogDeltaOpKindView::Remove,
                base_entry: Some(record(
                    "hud.legacy_tip",
                    "旧提示",
                    I18nLocaleMessageStatusView::Reviewed,
                    I18nLocaleMessageProtectionPolicyView::LockContent,
                    &[],
                    &[],
                    Some(32),
                )),
                target_entry: None,
            },
        ],
        preflight_audit: I18nLocaleCatalogPreflightAuditInput {
            status: I18nLocaleCatalogDeltaAuditStatusView::Blocked,
            approval_status: I18nLocaleCatalogDeltaApprovalStatusView::PendingReview,
            approved_protected_keys: BTreeSet::new(),
            approved_placeholder_drift_keys: BTreeSet::new(),
            approved_protected_locales: BTreeSet::new(),
            findings: vec![I18nLocaleCatalogAuditFindingInput {
                code: "locked_message_mutation_unapproved".to_owned(),
                severity: I18nLocaleCatalogDeltaAuditStatusView::Blocked,
                target_key: "legal.notice".to_owned(),
                detail: "locked key modified without approval".to_owned(),
            }],
        },
        tags: BTreeSet::from(["hotfix".to_owned()]),
        metadata: BTreeMap::from([("branch".to_owned(), "hotfix".to_owned())]),
        payload_blake3_hex: hex64('c'),
        content_blake3_hex: hex64('d'),
        expected_payload_blake3_hex: Some(hex64('c')),
        expected_content_blake3_hex: Some(hex64('e')),
    };

    let snap_v3 = I18nLocaleCatalogDeltaPatchSnapshotInput {
        schema_version: I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        snapshot_seq: 3,
        logical_patch_version: 12,
        patch_id: "i18n-ja-v3".to_owned(),
        base_catalog_id: "core_hud".to_owned(),
        target_catalog_id: "core_hud".to_owned(),
        base_locale: "ja-JP".to_owned(),
        target_locale: "ja-JP".to_owned(),
        base_fallback_locale: "en-US".to_owned(),
        target_fallback_locale: "en-US".to_owned(),
        base_catalog_blake3_hex: hex64('4'),
        target_catalog_blake3_hex: hex64('5'),
        expected_base_catalog_blake3_hex: Some(hex64('4')),
        message_deltas: vec![I18nLocaleMessageDeltaInput {
            message_key: "hud.gold".to_owned(),
            op: I18nLocaleCatalogDeltaOpKindView::Add,
            base_entry: None,
            target_entry: Some(record(
                "hud.gold",
                "ゴールド {count}",
                I18nLocaleMessageStatusView::Reviewed,
                I18nLocaleMessageProtectionPolicyView::Standard,
                &[("count", I18nLocalePlaceholderTypeView::Integer)],
                &[],
                Some(32),
            )),
        }],
        preflight_audit: I18nLocaleCatalogPreflightAuditInput::default(),
        tags: BTreeSet::from(["l10n".to_owned()]),
        metadata: BTreeMap::new(),
        payload_blake3_hex: hex64('6'),
        content_blake3_hex: hex64('7'),
        expected_payload_blake3_hex: Some(hex64('6')),
        expected_content_blake3_hex: Some(hex64('7')),
    };

    I18nLocaleCatalogDeltaPatchPanelInput {
        active_snapshot_seq: Some(3),
        snapshots: vec![snap_v1, snap_v2, snap_v3],
        protected_locales: BTreeSet::from(["zh-CN".to_owned()]),
        recovery: Some(I18nLocaleCatalogDeltaPatchRecoveryInput {
            source: I18nLocaleCatalogDeltaPatchRecoverySourceView::BackupRestored,
            recovered_seq: Some(3),
            recovered_patch_id: Some("i18n-ja-v3".to_owned()),
            cleaned_temp_files: vec!["store/active.tmp".to_owned()],
            quarantined_files: vec![I18nLocaleCatalogDeltaPatchQuarantineInput {
                original_path: "store\\active.i18n_locale_catalog_patch.ron".to_owned(),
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
    let mut panel = I18nLocaleCatalogDeltaPatchPanel::from_input(&input);
    let snap = panel.snapshot();

    assert_eq!(
        snap.schema_version,
        I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        snap.summary.health,
        I18nLocaleCatalogDeltaPatchHealthStatus::Blocking
    );
    assert_eq!(snap.summary.total_snapshot_count, 3);
    assert_eq!(snap.summary.visible_snapshot_count, 3);
    assert_eq!(snap.summary.active_snapshot_seq, Some(3));
    assert_eq!(snap.summary.active_patch_id.as_deref(), Some("i18n-ja-v3"));
    assert_eq!(snap.summary.distinct_locale_count, 2);
    assert_eq!(snap.summary.distinct_catalog_count, 1);
    assert_eq!(snap.summary.total_delta_entry_count, 5);
    assert_eq!(snap.summary.tampered_or_drifted_snapshot_count, 1);
    assert_eq!(snap.summary.blocking_snapshot_count, 1);
    assert_eq!(snap.summary.quarantined_file_count, 1);
    assert!(snap.summary.high_risk_mutation_exposure_bps > 0);
    assert!(
        snap.summary.placeholder_integrity_bps < I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE
    );
    assert_eq!(
        snap.quarantined_files[0].original_path,
        "store/active.i18n_locale_catalog_patch.ron"
    );

    let alert_kinds: BTreeSet<I18nLocaleCatalogDeltaPatchAlertKind> =
        snap.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&I18nLocaleCatalogDeltaPatchAlertKind::BaselineDigestDrift));
    assert!(alert_kinds.contains(&I18nLocaleCatalogDeltaPatchAlertKind::ContentDigestTampered));
    assert!(
        alert_kinds.contains(
            &I18nLocaleCatalogDeltaPatchAlertKind::ProtectedLocaleKeyUnauthorizedMutation
        )
    );
    assert!(alert_kinds.contains(&I18nLocaleCatalogDeltaPatchAlertKind::PlaceholderOrPluralDrift));
    assert!(alert_kinds.contains(&I18nLocaleCatalogDeltaPatchAlertKind::UnapprovedHighRiskRemoval));
    assert!(alert_kinds.contains(&I18nLocaleCatalogDeltaPatchAlertKind::CharWidthBudgetExceeded));
    assert!(alert_kinds.contains(&I18nLocaleCatalogDeltaPatchAlertKind::SafeRecoverFallback));
    assert!(
        alert_kinds.contains(&I18nLocaleCatalogDeltaPatchAlertKind::QuarantinedCorruptArtifact)
    );

    let diff_1_2 = snap.version_diff.as_ref().expect("auto version diff 1->2");
    assert_eq!(
        diff_1_2.risk_transition.transition,
        I18nLocaleCatalogRiskTransitionKind::NewBlocking
    );
    assert!(diff_1_2.has_risk_regression());
    assert!(diff_1_2.verify_digest());
    assert!(diff_1_2.entry_diffs.iter().any(|d| {
        d.message_key == "legal.notice"
            && d.diff_kind == I18nLocaleCatalogDeltaPatchDiffKindView::Added
    }));

    let diff_2_3 = panel
        .compare_sequences(2, 3)
        .expect("explicit compare 2->3");
    assert_eq!(
        diff_2_3.risk_transition.transition,
        I18nLocaleCatalogRiskTransitionKind::BlockingCleared
    );
    assert!(!diff_2_3.has_risk_regression());
    assert!(diff_2_3.locale_changed);

    let diff_1_3 =
        diff_i18n_locale_catalog_delta_patch_snapshots(&snap.snapshots[0], &snap.snapshots[2]);
    assert_eq!(
        diff_1_3.risk_transition.transition,
        I18nLocaleCatalogRiskTransitionKind::Unchanged
    );

    panel.set_filter(I18nLocaleCatalogDeltaPatchFilter {
        locale_query: Some("zh-cn".to_owned()),
        blocking_only: true,
        snapshot_sort: I18nLocaleCatalogDeltaPatchSortOrder::SeverityDesc,
        entry_sort: I18nLocaleCatalogDeltaEntrySortOrder::ProtectionDesc,
        ..I18nLocaleCatalogDeltaPatchFilter::new()
    });
    let filtered = panel.snapshot();
    assert_eq!(filtered.summary.visible_snapshot_count, 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(filtered.snapshots[0].entries[0].message_key, "legal.notice");
    assert!(filtered.verify_state_hash());

    panel.reset_filter();
    assert!(panel.filter().is_unfiltered());
    assert_eq!(panel.snapshot().summary.visible_snapshot_count, 3);

    assert_eq!(
        classify_locale_catalog_audit_severity(I18nLocaleCatalogDeltaAuditStatusView::Blocked),
        I18nLocaleCatalogDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_locale_catalog_approval_severity(
            I18nLocaleCatalogDeltaApprovalStatusView::Approved
        ),
        I18nLocaleCatalogDeltaPatchSeverity::Info
    );
    assert_eq!(
        classify_locale_catalog_recovery_severity(
            I18nLocaleCatalogDeltaPatchRecoverySourceView::DegradedToEmpty
        ),
        I18nLocaleCatalogDeltaPatchSeverity::Blocking
    );
    assert_eq!(
        classify_locale_catalog_alert_severity(
            I18nLocaleCatalogDeltaPatchAlertKind::PayloadDigestTampered
        ),
        I18nLocaleCatalogDeltaPatchSeverity::Blocking
    );
}

#[test]
fn permutation_invariance_buffer_reuse_and_tamper_rejection() {
    let input_a = build_multi_version_input();
    let mut input_b = input_a.clone();
    input_b.snapshots.reverse();
    for snap in &mut input_b.snapshots {
        snap.message_deltas.reverse();
    }

    let snap_a = I18nLocaleCatalogDeltaPatchPanel::from_input(&input_a).snapshot();
    let snap_b = I18nLocaleCatalogDeltaPatchPanel::from_input(&input_b).snapshot();
    assert_eq!(snap_a.state_hash_blake3_hex, snap_b.state_hash_blake3_hex);
    assert_eq!(snap_a, snap_b);

    let mut ron_buf = String::from("stale");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(
        I18nLocaleCatalogDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron roundtrip"),
        snap_a
    );
    let tampered_ron = ron_buf.replace("i18n-ja-v3", "i18n-ja-tampered");
    assert!(I18nLocaleCatalogDeltaPatchPanelSnapshot::from_ron_str(&tampered_ron).is_err());

    let mut json_buf = String::from("stale");
    snap_a
        .to_canonical_json_into(&mut json_buf)
        .expect("compact json into");
    assert_eq!(
        I18nLocaleCatalogDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("json roundtrip"),
        snap_a
    );

    let mut diag_buf = String::from("stale");
    snap_a.one_click_diagnostic_summary_into(&mut diag_buf);
    assert!(diag_buf.contains("I18nLocaleCatalogDeltaPatchPanel"));
    assert!(diag_buf.contains(&snap_a.state_hash_blake3_hex));
}

#[test]
fn assets_delta_patch_end_to_end_projection_and_drift_detection() {
    let base = LocaleCatalogManifest::builder()
        .with_catalog_id("dialogue_ch1")
        .with_locale("en-US")
        .with_fallback_locale("en-US")
        .add_entry(
            LocaleMessageEntry::new(
                "dlg.greet",
                "Hello {hero}",
                BTreeMap::from([
                    (LocalePluralCategory::One, "1 hero {hero}".to_owned()),
                    (LocalePluralCategory::Other, "{hero} arrives".to_owned()),
                ]),
                BTreeMap::from([("hero".to_owned(), LocalePlaceholderType::String)]),
                Some(64),
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContract,
                "",
            )
            .expect("base entry"),
        )
        .build()
        .expect("base manifest");

    let target = LocaleCatalogManifest::builder()
        .with_catalog_id("dialogue_ch1")
        .with_locale("en-US")
        .with_fallback_locale("en-US")
        .add_entry(
            LocaleMessageEntry::new(
                "dlg.greet",
                "Greetings {hero}",
                BTreeMap::from([
                    (LocalePluralCategory::One, "1 hero {hero}".to_owned()),
                    (LocalePluralCategory::Other, "{hero} returns".to_owned()),
                ]),
                BTreeMap::from([("hero".to_owned(), LocalePlaceholderType::Identifier)]),
                Some(64),
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContract,
                "",
            )
            .expect("target entry"),
        )
        .build()
        .expect("target manifest");

    let patch = plan_i18n_locale_catalog_delta(&base, &target, 1).expect("plan patch");
    let diag = diagnose_i18n_locale_catalog_delta(&base, &patch);
    let panel = I18nLocaleCatalogDeltaPatchPanel::from_assets_patch(
        1,
        "assets-drift-v1",
        &patch,
        Some(&diag),
        I18nLocaleCatalogDeltaApprovalStatusView::PendingReview,
    );
    let projected = panel.snapshot();
    assert_eq!(
        projected.summary.health,
        I18nLocaleCatalogDeltaPatchHealthStatus::Blocking
    );
    assert!(
        projected
            .alerts
            .iter()
            .any(|a| { a.kind == I18nLocaleCatalogDeltaPatchAlertKind::PlaceholderOrPluralDrift })
    );
    assert!(projected.alerts.iter().any(|a| {
        a.kind == I18nLocaleCatalogDeltaPatchAlertKind::ProtectedLocaleKeyUnauthorizedMutation
    }));
    assert!(projected.verify_state_hash());
}
