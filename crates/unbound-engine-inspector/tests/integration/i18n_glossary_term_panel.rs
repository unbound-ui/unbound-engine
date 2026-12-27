use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    I18N_GLOSSARY_TERM_PANEL_BPS_SCALE, I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION,
    I18nGlossaryComplianceReviewInput, I18nGlossaryComplianceVerdictView,
    I18nGlossaryConsistencyRuleInput, I18nGlossaryEntrySortOrder, I18nGlossaryLockPolicyView,
    I18nGlossaryRuleKindView, I18nGlossaryRuleSeverityView, I18nGlossaryTermAlertKind,
    I18nGlossaryTermDiffKindView, I18nGlossaryTermEntryInput, I18nGlossaryTermFilter,
    I18nGlossaryTermHealthStatus, I18nGlossaryTermPanel, I18nGlossaryTermPanelInput,
    I18nGlossaryTermPanelSeverity, I18nGlossaryTermPanelSnapshot, I18nGlossaryTermQuarantineInput,
    I18nGlossaryTermRecoveryInput, I18nGlossaryTermRecoverySourceView,
    I18nGlossaryTermSnapshotInput, I18nGlossaryTermSortOrder,
    diff_i18n_glossary_term_panel_snapshots,
};

fn make_term(
    term_id: &str,
    source_text: &str,
    translations: &[(&str, &str)],
    lock_policy: I18nGlossaryLockPolicyView,
    forbidden: &[(&str, &[&str])],
    ambiguous: &[&str],
    domains: &[&str],
) -> I18nGlossaryTermEntryInput {
    I18nGlossaryTermEntryInput {
        term_id: term_id.to_owned(),
        source_locale: "en-US".to_owned(),
        source_text: source_text.to_owned(),
        target_translations: translations
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        lock_policy,
        forbidden_terms: forbidden
            .iter()
            .map(|(loc, list)| {
                (
                    (*loc).to_owned(),
                    list.iter().map(|s| (*s).to_owned()).collect(),
                )
            })
            .collect(),
        ambiguous_terms: ambiguous.iter().map(|s| (*s).to_owned()).collect(),
        domain_tags: domains.iter().map(|s| (*s).to_owned()).collect(),
        notes: format!("note for {term_id}"),
    }
}

fn make_rule(
    rule_id: &str,
    kind: I18nGlossaryRuleKindView,
    severity: I18nGlossaryRuleSeverityView,
    enabled: bool,
    locales: &[&str],
    domains: &[&str],
) -> I18nGlossaryConsistencyRuleInput {
    I18nGlossaryConsistencyRuleInput {
        rule_id: rule_id.to_owned(),
        kind,
        severity,
        enabled,
        target_locales: locales.iter().map(|s| (*s).to_owned()).collect(),
        domain_tags: domains.iter().map(|s| (*s).to_owned()).collect(),
        description: format!("rule {rule_id}"),
    }
}

fn make_review(
    verdict: I18nGlossaryComplianceVerdictView,
    info_count: u32,
    warning_count: u32,
    error_count: u32,
    blocking_count: u32,
    findings: &[&str],
) -> I18nGlossaryComplianceReviewInput {
    I18nGlossaryComplianceReviewInput {
        reviewer_id: "i18n-audit-bot".to_owned(),
        review_epoch: 100,
        verdict,
        info_count,
        warning_count,
        error_count,
        blocking_count,
        findings: findings.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn make_snapshot(
    seq: u64,
    glossary_id: &str,
    terms: Vec<I18nGlossaryTermEntryInput>,
    rules: Vec<I18nGlossaryConsistencyRuleInput>,
    review: I18nGlossaryComplianceReviewInput,
    payload_verified: bool,
    content_verified: bool,
) -> I18nGlossaryTermSnapshotInput {
    I18nGlossaryTermSnapshotInput {
        snapshot_seq: seq,
        glossary_id: glossary_id.to_owned(),
        base_locale: "en-US".to_owned(),
        terms,
        rules,
        compliance_review: review,
        tags: BTreeSet::from(["release".to_owned()]),
        metadata: BTreeMap::from([("owner".to_owned(), "loc-team".to_owned())]),
        payload_blake3_hex: format!("{:064x}", seq * 17 + 1),
        content_blake3_hex: format!("{:064x}", seq * 31 + 2),
        payload_digest_verified: payload_verified,
        content_digest_verified: content_verified,
    }
}

#[test]
fn glossary_panel_projects_healthy_snapshot_and_summary_metrics() {
    let snap = make_snapshot(
        1,
        "glossary.core.v1",
        vec![
            make_term(
                "term.brand.engine",
                "Unbound Engine",
                &[("zh-CN", "Unbound Engine"), ("ja-JP", "Unbound Engine")],
                I18nGlossaryLockPolicyView::DoNotTranslate,
                &[],
                &[],
                &["brand"],
            ),
            make_term(
                "term.combat.crit",
                "Critical Hit",
                &[("zh-CN", "暴击"), ("ja-JP", "クリティカル")],
                I18nGlossaryLockPolicyView::StrictLocked,
                &[("zh-CN", &["致命一击"])],
                &[],
                &["combat"],
            ),
        ],
        vec![make_rule(
            "rule.exact.combat",
            I18nGlossaryRuleKindView::ExactMatch,
            I18nGlossaryRuleSeverityView::Blocking,
            true,
            &["zh-CN", "ja-JP"],
            &["combat"],
        )],
        make_review(
            I18nGlossaryComplianceVerdictView::Compliant,
            0,
            0,
            0,
            0,
            &[],
        ),
        true,
        true,
    );

    let input = I18nGlossaryTermPanelInput::new()
        .with_active_seq(Some(1))
        .with_snapshots(vec![snap])
        .with_expected_target_locales(BTreeSet::from(["zh-CN".to_owned(), "ja-JP".to_owned()]));

    let panel = I18nGlossaryTermPanel::from_input(&input).expect("project healthy glossary panel");
    let view = panel.snapshot();

    assert_eq!(view.schema_version, I18N_GLOSSARY_TERM_PANEL_SCHEMA_VERSION);
    assert!(view.verify_state_hash());
    assert_eq!(
        view.summary.health_status,
        I18nGlossaryTermHealthStatus::Healthy
    );
    assert_eq!(view.summary.total_snapshot_count, 1);
    assert_eq!(view.summary.active_seq, Some(1));
    assert_eq!(view.summary.total_term_count, 2);
    assert_eq!(view.summary.total_rule_count, 1);
    assert_eq!(view.summary.total_conflict_term_count, 0);
    assert_eq!(view.summary.total_forbidden_violation_count, 0);
    assert_eq!(view.summary.total_dnt_mismatch_count, 0);
    assert_eq!(view.summary.total_missing_translation_term_count, 0);
    assert_eq!(
        view.summary.average_coverage_bps,
        I18N_GLOSSARY_TERM_PANEL_BPS_SCALE
    );
    assert_eq!(view.summary.tampered_snapshot_count, 0);
    assert_eq!(view.summary.quarantined_file_count, 0);
    assert!(view.alerts.is_empty());
}

#[test]
fn glossary_panel_detects_conflicts_forbidden_dnt_missing_tamper_and_quarantine() {
    let problematic = make_snapshot(
        2,
        "glossary.audit.v2",
        vec![
            // Conflict pair A: same source_text "Mana", different zh-CN translations
            make_term(
                "term.magic.mana_a",
                "Mana",
                &[("zh-CN", "法力"), ("ja-JP", "マナ")],
                I18nGlossaryLockPolicyView::StrictLocked,
                &[],
                &["MP"],
                &["combat"],
            ),
            // Conflict pair B + forbidden hit ("魔力" is in forbidden_terms for zh-CN) + missing ja-JP
            make_term(
                "term.magic.mana_b",
                "Mana",
                &[("zh-CN", "魔力")],
                I18nGlossaryLockPolicyView::Preferred,
                &[("zh-CN", &["魔力"])],
                &[],
                &["combat"],
            ),
            // DoNotTranslate mismatch (zh-CN translated instead of preserving "Unbound")
            make_term(
                "term.brand.name",
                "Unbound",
                &[("zh-CN", "无界"), ("ja-JP", "Unbound")],
                I18nGlossaryLockPolicyView::DoNotTranslate,
                &[],
                &[],
                &["brand"],
            ),
        ],
        vec![make_rule(
            "rule.forbid.blocking",
            I18nGlossaryRuleKindView::ForbidTerms,
            I18nGlossaryRuleSeverityView::Blocking,
            false,
            &["zh-CN"],
            &["combat"],
        )],
        make_review(
            I18nGlossaryComplianceVerdictView::Rejected,
            0,
            1,
            2,
            1,
            &["forbidden term detected in zh-CN"],
        ),
        false,
        true,
    );

    let quarantine = I18nGlossaryTermQuarantineInput {
        original_path: "history/0000000000000001.ron".to_owned(),
        quarantined_path: "quarantine/0000000000000001.bad.ron".to_owned(),
        raw_blake3_hex: "a".repeat(64),
        error_code: "E_GLOSSARY_DIGEST_MISMATCH".to_owned(),
        reason: "payload digest verification failed".to_owned(),
    };

    let recovery = I18nGlossaryTermRecoveryInput {
        active_recovery_source: I18nGlossaryTermRecoverySourceView::DegradedToEmpty,
        active_seq: Some(2),
        removed_temp_files: vec!["active.tmp".to_owned()],
        cleaned_backups: vec![],
        restored_history_sequences: vec![],
        quarantined_files: vec![quarantine.clone()],
        pruned_quarantine_files: vec![],
    };

    let input = I18nGlossaryTermPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![problematic])
        .with_expected_target_locales(BTreeSet::from(["zh-CN".to_owned(), "ja-JP".to_owned()]))
        .with_quarantined_files(vec![quarantine])
        .with_recovery(recovery);

    let panel = I18nGlossaryTermPanel::from_input(&input).expect("project audited panel");
    let view = panel.snapshot();

    assert_eq!(
        view.summary.health_status,
        I18nGlossaryTermHealthStatus::Unhealthy
    );
    assert_eq!(view.summary.tampered_snapshot_count, 1);
    assert_eq!(view.summary.quarantined_file_count, 1);
    assert!(view.summary.total_conflict_term_count >= 2);
    assert_eq!(view.summary.total_forbidden_violation_count, 1);
    assert_eq!(view.summary.total_dnt_mismatch_count, 1);
    assert_eq!(view.summary.total_missing_translation_term_count, 1);

    let alert_kinds: BTreeSet<I18nGlossaryTermAlertKind> =
        view.alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::TermConflictDetected));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::ForbiddenTermViolation));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::DoNotTranslateMismatch));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::MissingTranslation));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::ComplianceRejected));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::DisabledBlockingRule));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::PayloadDigestMismatch));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::QuarantinedCorruptedFile));
    assert!(alert_kinds.contains(&I18nGlossaryTermAlertKind::ActiveDegradedToEmpty));
}

#[test]
fn glossary_panel_supports_multidimensional_filtering_sorting_and_version_diff() {
    let snap_v1 = make_snapshot(
        1,
        "glossary.main.v1",
        vec![
            make_term(
                "term.ui.play",
                "Play",
                &[("zh-CN", "开始"), ("ja-JP", "プレイ")],
                I18nGlossaryLockPolicyView::StrictLocked,
                &[],
                &[],
                &["ui"],
            ),
            make_term(
                "term.combat.shield",
                "Shield",
                &[("zh-CN", "护盾")],
                I18nGlossaryLockPolicyView::Preferred,
                &[],
                &[],
                &["combat"],
            ),
        ],
        vec![make_rule(
            "rule.ui.exact",
            I18nGlossaryRuleKindView::ExactMatch,
            I18nGlossaryRuleSeverityView::Error,
            true,
            &["zh-CN", "ja-JP"],
            &["ui"],
        )],
        make_review(
            I18nGlossaryComplianceVerdictView::CompliantWithWarnings,
            0,
            1,
            0,
            0,
            &["missing ja-JP for shield"],
        ),
        true,
        true,
    );

    let snap_v2 = make_snapshot(
        2,
        "glossary.main.v2",
        vec![
            make_term(
                "term.ui.play",
                "Play",
                &[("zh-CN", "开始游戏"), ("ja-JP", "プレイ")],
                I18nGlossaryLockPolicyView::StrictLocked,
                &[],
                &[],
                &["ui"],
            ),
            make_term(
                "term.brand.studio",
                "Unbound Studio",
                &[("zh-CN", "Unbound Studio"), ("ja-JP", "Unbound Studio")],
                I18nGlossaryLockPolicyView::DoNotTranslate,
                &[],
                &[],
                &["brand"],
            ),
        ],
        vec![
            make_rule(
                "rule.ui.exact",
                I18nGlossaryRuleKindView::ExactMatch,
                I18nGlossaryRuleSeverityView::Blocking,
                true,
                &["zh-CN", "ja-JP"],
                &["ui"],
            ),
            make_rule(
                "rule.brand.dnt",
                I18nGlossaryRuleKindView::DoNotTranslateMatch,
                I18nGlossaryRuleSeverityView::Blocking,
                true,
                &["zh-CN", "ja-JP"],
                &["brand"],
            ),
        ],
        make_review(
            I18nGlossaryComplianceVerdictView::Compliant,
            0,
            0,
            0,
            0,
            &[],
        ),
        true,
        true,
    );

    let input = I18nGlossaryTermPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![snap_v1.clone(), snap_v2.clone()])
        .with_expected_target_locales(BTreeSet::from(["zh-CN".to_owned(), "ja-JP".to_owned()]))
        .with_compare_pair(1, 2);

    let mut panel = I18nGlossaryTermPanel::from_input(&input).expect("project two-version panel");

    // Verify default version diff (seq 1 -> seq 2)
    let diff = panel
        .snapshot()
        .version_diff
        .as_ref()
        .expect("version_diff should be present")
        .clone();
    assert_eq!(diff.from_seq, 1);
    assert_eq!(diff.to_seq, 2);
    assert!(!diff.is_empty());
    assert!(diff.verdict_changed);
    assert_eq!(diff.added_term_count, 1);
    assert_eq!(diff.removed_term_count, 1);
    assert_eq!(diff.modified_term_count, 1);
    assert_eq!(diff.added_rule_count, 1);
    assert_eq!(diff.modified_rule_count, 1);

    let diff_by_id = panel
        .compare_glossary_ids("glossary.main.v1", "glossary.main.v2")
        .expect("compare by glossary_id");
    assert_eq!(diff_by_id, diff);

    let term_diff_kinds: BTreeMap<&str, I18nGlossaryTermDiffKindView> = diff
        .term_diffs
        .iter()
        .map(|d| (d.term_id.as_str(), d.kind))
        .collect();
    assert_eq!(
        term_diff_kinds.get("term.brand.studio"),
        Some(&I18nGlossaryTermDiffKindView::Added)
    );
    assert_eq!(
        term_diff_kinds.get("term.combat.shield"),
        Some(&I18nGlossaryTermDiffKindView::Removed)
    );
    assert_eq!(
        term_diff_kinds.get("term.ui.play"),
        Some(&I18nGlossaryTermDiffKindView::Modified)
    );

    // Filter by domain tag & sort ascending
    let filter_ui = I18nGlossaryTermFilter::new()
        .with_domain_tag_filter("ui")
        .with_sort_order(I18nGlossaryTermSortOrder::SequenceAsc)
        .with_entry_sort_order(I18nGlossaryEntrySortOrder::TermIdAsc);
    let filtered_view = panel.apply_filter(filter_ui);
    assert_eq!(filtered_view.snapshots.len(), 2);
    assert_eq!(filtered_view.snapshots[0].snapshot_seq, 1);
    assert_eq!(filtered_view.snapshots[1].snapshot_seq, 2);
    assert!(
        filtered_view
            .snapshots
            .iter()
            .all(|s| s.term_rows.iter().all(|t| t.term_id == "term.ui.play"))
    );

    // Filter by only_missing_translations -> only seq 1 ("term.combat.shield") matches
    let missing_view =
        panel.apply_filter(I18nGlossaryTermFilter::new().with_only_missing_translations(true));
    assert_eq!(missing_view.snapshots.len(), 1);
    assert_eq!(missing_view.snapshots[0].snapshot_seq, 1);
    assert_eq!(missing_view.snapshots[0].term_rows.len(), 1);
    assert_eq!(
        missing_view.snapshots[0].term_rows[0].term_id,
        "term.combat.shield"
    );

    // Reset filter restores full snapshot list
    let reset_view = panel.reset_filter();
    assert_eq!(reset_view.snapshots.len(), 2);
    assert_eq!(reset_view.snapshots[0].snapshot_seq, 2);

    // Direct standalone diff helper
    let direct_diff = diff_i18n_glossary_term_panel_snapshots(&snap_v1, &snap_v2);
    assert_eq!(direct_diff, diff);
}

#[test]
fn glossary_panel_is_order_independent_and_roundtrips_canonical_ron_and_json() {
    let term_a = make_term(
        "term.alpha",
        "Alpha",
        &[("zh-CN", "阿尔法"), ("ja-JP", "アルファ")],
        I18nGlossaryLockPolicyView::StrictLocked,
        &[],
        &[],
        &["core"],
    );
    let term_b = make_term(
        "term.beta",
        "Beta",
        &[("zh-CN", "贝塔"), ("ja-JP", "ベータ")],
        I18nGlossaryLockPolicyView::Preferred,
        &[],
        &[],
        &["core"],
    );
    let rule_a = make_rule(
        "rule.a",
        I18nGlossaryRuleKindView::ExactMatch,
        I18nGlossaryRuleSeverityView::Warning,
        true,
        &["zh-CN"],
        &["core"],
    );
    let rule_b = make_rule(
        "rule.b",
        I18nGlossaryRuleKindView::PreservePlaceholders,
        I18nGlossaryRuleSeverityView::Error,
        true,
        &["ja-JP"],
        &["core"],
    );

    let snap_1_fwd = make_snapshot(
        1,
        "glossary.det.v1",
        vec![term_a.clone(), term_b.clone()],
        vec![rule_a.clone(), rule_b.clone()],
        make_review(
            I18nGlossaryComplianceVerdictView::Compliant,
            0,
            0,
            0,
            0,
            &[],
        ),
        true,
        true,
    );
    let snap_2_fwd = make_snapshot(
        2,
        "glossary.det.v2",
        vec![term_a.clone()],
        vec![rule_a.clone()],
        make_review(
            I18nGlossaryComplianceVerdictView::Compliant,
            0,
            0,
            0,
            0,
            &[],
        ),
        true,
        true,
    );

    let snap_1_rev = make_snapshot(
        1,
        "glossary.det.v1",
        vec![term_b, term_a.clone()],
        vec![rule_b, rule_a.clone()],
        make_review(
            I18nGlossaryComplianceVerdictView::Compliant,
            0,
            0,
            0,
            0,
            &[],
        ),
        true,
        true,
    );
    let snap_2_rev = make_snapshot(
        2,
        "glossary.det.v2",
        vec![term_a],
        vec![rule_a],
        make_review(
            I18nGlossaryComplianceVerdictView::Compliant,
            0,
            0,
            0,
            0,
            &[],
        ),
        true,
        true,
    );

    let panel_fwd = I18nGlossaryTermPanel::from_input(
        &I18nGlossaryTermPanelInput::new()
            .with_active_seq(Some(2))
            .with_snapshots(vec![snap_1_fwd, snap_2_fwd]),
    )
    .expect("project forward input");
    let panel_rev = I18nGlossaryTermPanel::from_input(
        &I18nGlossaryTermPanelInput::new()
            .with_active_seq(Some(2))
            .with_snapshots(vec![snap_2_rev, snap_1_rev]),
    )
    .expect("project reversed input");

    assert_eq!(
        panel_fwd.snapshot().state_hash_blake3,
        panel_rev.snapshot().state_hash_blake3
    );
    assert_eq!(
        panel_fwd.to_canonical_ron().expect("ron fwd"),
        panel_rev.to_canonical_ron().expect("ron rev")
    );
    assert_eq!(
        panel_fwd.to_canonical_json().expect("json fwd"),
        panel_rev.to_canonical_json().expect("json rev")
    );

    // Roundtrip & buffer reuse via *_into
    let mut ron_buf = String::from("stale");
    panel_fwd
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron_into");
    let decoded_ron = I18nGlossaryTermPanelSnapshot::from_ron_str(&ron_buf).expect("from_ron_str");
    assert_eq!(decoded_ron, *panel_fwd.snapshot());

    let mut json_buf = String::from("stale");
    panel_fwd
        .to_canonical_json_into(&mut json_buf)
        .expect("json_into");
    let decoded_json =
        I18nGlossaryTermPanelSnapshot::from_json_str(&json_buf).expect("from_json_str");
    assert_eq!(decoded_json, *panel_fwd.snapshot());

    // Tampered state_hash_blake3 must be rejected on decode
    let tampered_json = json_buf.replace(&panel_fwd.snapshot().state_hash_blake3, &"0".repeat(64));
    assert_ne!(tampered_json, json_buf);
    assert!(I18nGlossaryTermPanelSnapshot::from_json_str(&tampered_json).is_err());

    // Diagnostic summary must contain key identifiers
    let summary_text = panel_fwd.one_click_diagnostic_summary();
    assert!(summary_text.contains("glossary.det.v2"));
    assert!(summary_text.contains("healthy"));
    let _ = I18nGlossaryTermPanelSeverity::Info;
}

#[cfg(feature = "debug-overlay")]
#[test]
fn glossary_panel_debug_overlay_reads_persist_store_readonly() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use unbound_engine_persist::{
        I18nGlossaryComplianceReview, I18nGlossaryComplianceVerdict, I18nGlossaryConsistencyRule,
        I18nGlossaryLockPolicy, I18nGlossaryRuleKind, I18nGlossaryRuleSeverity,
        I18nGlossaryTermEntry, I18nGlossaryTermSnapshot, I18nGlossaryTermStore,
        I18nGlossaryTermStoreConfig,
    };

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("monotonic time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "unbound_inspector_glossary_panel_it_{}_{}",
        std::process::id(),
        unique
    ));
    std::fs::create_dir_all(&dir).expect("create temp store dir");

    let store = I18nGlossaryTermStore::with_config(
        &dir,
        I18nGlossaryTermStoreConfig {
            max_history: 8,
            max_quarantine_files: 4,
        },
    )
    .expect("open glossary term store");

    let term_confirm = I18nGlossaryTermEntry {
        term_id: "term.ui.confirm".to_owned(),
        source_locale: "en-US".to_owned(),
        source_text: "Confirm".to_owned(),
        target_translations: BTreeMap::from([
            ("zh-CN".to_owned(), "确认".to_owned()),
            ("ja-JP".to_owned(), "確認".to_owned()),
        ]),
        lock_policy: I18nGlossaryLockPolicy::StrictLocked,
        forbidden_terms: BTreeMap::new(),
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["ui".to_owned()]),
        notes: "primary confirm button".to_owned(),
    };
    let rule_exact = I18nGlossaryConsistencyRule {
        rule_id: "rule.ui.exact".to_owned(),
        kind: I18nGlossaryRuleKind::ExactMatch,
        severity: I18nGlossaryRuleSeverity::Blocking,
        enabled: true,
        target_locales: BTreeSet::from(["zh-CN".to_owned(), "ja-JP".to_owned()]),
        domain_tags: BTreeSet::from(["ui".to_owned()]),
        description: "exact ui glossary match".to_owned(),
    };
    let review = I18nGlossaryComplianceReview {
        reviewer_id: "ci-audit".to_owned(),
        review_epoch: 1,
        verdict: I18nGlossaryComplianceVerdict::Compliant,
        info_count: 0,
        warning_count: 0,
        error_count: 0,
        blocking_count: 0,
        findings: Vec::new(),
    };

    let snap1 = I18nGlossaryTermSnapshot::new(
        1,
        "glossary.persist.v1",
        "en-US",
        vec![term_confirm.clone()],
        vec![rule_exact.clone()],
        review.clone(),
    )
    .expect("build glossary v1");
    let _ = store.save_snapshot(&snap1).expect("save glossary v1");

    let term_brand = I18nGlossaryTermEntry {
        term_id: "term.brand.engine".to_owned(),
        source_locale: "en-US".to_owned(),
        source_text: "Unbound".to_owned(),
        target_translations: BTreeMap::from([
            ("zh-CN".to_owned(), "Unbound".to_owned()),
            ("ja-JP".to_owned(), "Unbound".to_owned()),
        ]),
        lock_policy: I18nGlossaryLockPolicy::DoNotTranslate,
        forbidden_terms: BTreeMap::new(),
        ambiguous_terms: BTreeSet::new(),
        domain_tags: BTreeSet::from(["brand".to_owned()]),
        notes: "brand name".to_owned(),
    };
    let snap2 = I18nGlossaryTermSnapshot::new(
        2,
        "glossary.persist.v2",
        "en-US",
        vec![term_confirm, term_brand],
        vec![rule_exact],
        review,
    )
    .expect("build glossary v2");
    let _ = store.save_snapshot(&snap2).expect("save glossary v2");

    let panel = I18nGlossaryTermPanel::from_persist_store_readonly(&store)
        .expect("readonly projection from persist store");
    let view = panel.snapshot();

    assert!(view.verify_state_hash());
    assert_eq!(
        view.summary.health_status,
        I18nGlossaryTermHealthStatus::Healthy
    );
    assert_eq!(view.summary.total_snapshot_count, 2);
    assert_eq!(view.summary.active_seq, Some(2));
    assert_eq!(view.summary.total_term_count, 3);
    assert_eq!(view.summary.max_history_limit, Some(8));
    let diff = view
        .version_diff
        .as_ref()
        .expect("default diff between v1 and v2");
    assert_eq!(diff.from_seq, 1);
    assert_eq!(diff.to_seq, 2);
    assert_eq!(diff.added_term_count, 1);

    let _ = std::fs::remove_dir_all(&dir);
}
