use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_inspector::{
    I18N_FONT_FALLBACK_PANEL_BPS_SCALE, I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION,
    I18nFontFallbackAlertKind, I18nFontFallbackAlertTransitionKind, I18nFontFallbackDiffKindView,
    I18nFontFallbackEntryInput, I18nFontFallbackFilter, I18nFontFallbackHealthStatus,
    I18nFontFallbackPanel, I18nFontFallbackPanelInput, I18nFontFallbackPanelSnapshot,
    I18nFontFallbackQuarantineInput, I18nFontFallbackRecoveryInput,
    I18nFontFallbackRecoverySourceView, I18nFontFallbackRoleView, I18nFontFallbackScriptProfile,
    I18nFontFallbackSeverity, I18nFontFallbackSnapshotInput, I18nFontFallbackSortOrder,
    I18nFontGlyphCoverageStatus, I18nFontLocaleRowSortOrder, I18nGlyphCoverageDiagnosticInput,
    I18nLocaleFontPolicyInput, classify_font_fallback_alert_severity,
    classify_font_fallback_recovery_severity, classify_glyph_coverage_severity,
};

fn make_font(
    family: &str,
    path: &str,
    script: I18nFontFallbackScriptProfile,
    role: I18nFontFallbackRoleView,
    glyph_count: u32,
) -> I18nFontFallbackEntryInput {
    I18nFontFallbackEntryInput {
        font_family: String::from(family),
        asset_virtual_path: String::from(path),
        script_profile: script,
        role,
        weight_class: 400,
        size_adjust_bps: 10_000,
        font_blake3_hex: String::from(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        glyph_count,
    }
}

fn make_diag(
    locale: &str,
    script: I18nFontFallbackScriptProfile,
    required: u32,
    covered: u32,
    samples: &[u32],
    status: I18nFontGlyphCoverageStatus,
    resolved: &[&str],
) -> I18nGlyphCoverageDiagnosticInput {
    let missing = required.saturating_sub(covered);
    let bps = if required == 0 {
        I18N_FONT_FALLBACK_PANEL_BPS_SCALE
    } else {
        ((u64::from(covered) * u64::from(I18N_FONT_FALLBACK_PANEL_BPS_SCALE)) / u64::from(required))
            as u32
    };
    I18nGlyphCoverageDiagnosticInput {
        locale_tag: String::from(locale),
        script_profile: script,
        required_codepoints: required,
        covered_codepoints: covered,
        missing_codepoints: missing,
        coverage_bps: bps,
        sample_missing_codepoints: samples.iter().copied().collect(),
        status,
        resolved_by_fonts: resolved.iter().map(|s| String::from(*s)).collect(),
    }
}

fn make_healthy_snapshot_v1() -> I18nFontFallbackSnapshotInput {
    let inter = make_font(
        "Inter",
        "fonts/latin/Inter-Regular.ttf",
        I18nFontFallbackScriptProfile::Latin,
        I18nFontFallbackRoleView::Primary,
        2_400,
    );
    let noto_cjk = make_font(
        "Noto Sans CJK SC",
        "fonts/cjk/NotoSansCJKsc-Regular.otf",
        I18nFontFallbackScriptProfile::Cjk,
        I18nFontFallbackRoleView::Primary,
        65_535,
    );
    let noto_emoji = make_font(
        "Noto Color Emoji",
        "fonts/emoji/NotoColorEmoji.ttf",
        I18nFontFallbackScriptProfile::Emoji,
        I18nFontFallbackRoleView::EmojiFallback,
        3_600,
    );

    I18nFontFallbackSnapshotInput {
        snapshot_seq: 1,
        default_locale: String::from("en-US"),
        locale_policies: vec![
            I18nLocaleFontPolicyInput {
                locale_tag: String::from("en-US"),
                primary_script: I18nFontFallbackScriptProfile::Latin,
                is_rtl: false,
                min_acceptable_coverage_bps: 9_900,
                fallback_chain: vec![inter.clone(), noto_emoji.clone()],
            },
            I18nLocaleFontPolicyInput {
                locale_tag: String::from("zh-Hans-CN"),
                primary_script: I18nFontFallbackScriptProfile::Cjk,
                is_rtl: false,
                min_acceptable_coverage_bps: 9_800,
                fallback_chain: vec![noto_cjk, inter, noto_emoji],
            },
        ],
        coverage_diagnostics: vec![
            make_diag(
                "en-US",
                I18nFontFallbackScriptProfile::Latin,
                1000,
                1000,
                &[],
                I18nFontGlyphCoverageStatus::Full,
                &["Inter"],
            ),
            make_diag(
                "zh-Hans-CN",
                I18nFontFallbackScriptProfile::Cjk,
                2000,
                2000,
                &[],
                I18nFontGlyphCoverageStatus::Full,
                &["Noto Sans CJK SC"],
            ),
        ],
        tags: BTreeSet::from([String::from("baseline"), String::from("v1")]),
        metadata: BTreeMap::from([(String::from("pipeline"), String::from("spec-297"))]),
        policy_blake3_hex: String::from(
            "1111111111111111111111111111111111111111111111111111111111111111",
        ),
        content_blake3_hex: String::from(
            "2222222222222222222222222222222222222222222222222222222222222222",
        ),
        policy_digest_verified: true,
        content_digest_verified: true,
    }
}

fn make_snapshot_v2_reordered_with_ar_and_tofu() -> I18nFontFallbackSnapshotInput {
    let inter = make_font(
        "Inter",
        "fonts/latin/Inter-Regular.ttf",
        I18nFontFallbackScriptProfile::Latin,
        I18nFontFallbackRoleView::ScriptFallback,
        2_400,
    );
    let noto_cjk = make_font(
        "Noto Sans CJK SC",
        "fonts/cjk/NotoSansCJKsc-Regular.otf",
        I18nFontFallbackScriptProfile::Cjk,
        I18nFontFallbackRoleView::Primary,
        65_535,
    );
    let noto_ar = make_font(
        "Noto Naskh Arabic",
        "fonts/rtl/NotoNaskhArabic-Regular.ttf",
        I18nFontFallbackScriptProfile::Rtl,
        I18nFontFallbackRoleView::Primary,
        1_800,
    );
    let last_resort = make_font(
        "LastResort",
        "fonts/fallback/LastResort.ttf",
        I18nFontFallbackScriptProfile::Symbol,
        I18nFontFallbackRoleView::LastResort,
        512,
    );

    I18nFontFallbackSnapshotInput {
        snapshot_seq: 2,
        default_locale: String::from("en-US"),
        locale_policies: vec![
            I18nLocaleFontPolicyInput {
                locale_tag: String::from("en-US"),
                primary_script: I18nFontFallbackScriptProfile::Latin,
                is_rtl: false,
                min_acceptable_coverage_bps: 9_900,
                fallback_chain: vec![inter.clone(), last_resort.clone()],
            },
            I18nLocaleFontPolicyInput {
                locale_tag: String::from("zh-Hans-CN"),
                primary_script: I18nFontFallbackScriptProfile::Cjk,
                is_rtl: false,
                min_acceptable_coverage_bps: 9_800,
                // Reordered: Inter moved ahead of Noto Sans CJK SC, Emoji removed, LastResort added
                fallback_chain: vec![inter.clone(), noto_cjk, last_resort.clone()],
            },
            I18nLocaleFontPolicyInput {
                locale_tag: String::from("ar-SA"),
                primary_script: I18nFontFallbackScriptProfile::Rtl,
                is_rtl: true,
                min_acceptable_coverage_bps: 9_500,
                fallback_chain: vec![noto_ar, inter, last_resort],
            },
        ],
        coverage_diagnostics: vec![
            make_diag(
                "en-US",
                I18nFontFallbackScriptProfile::Latin,
                1000,
                1000,
                &[],
                I18nFontGlyphCoverageStatus::Full,
                &["Inter"],
            ),
            make_diag(
                "zh-Hans-CN",
                I18nFontFallbackScriptProfile::Cjk,
                2000,
                1970,
                &[0x9F99, 0x9F9A],
                I18nFontGlyphCoverageStatus::Degraded,
                &["Inter", "Noto Sans CJK SC"],
            ),
            make_diag(
                "ar-SA",
                I18nFontFallbackScriptProfile::Rtl,
                1000,
                880,
                &[0x0627, 0x0628],
                I18nFontGlyphCoverageStatus::MissingRequired,
                &["Noto Naskh Arabic"],
            ),
        ],
        tags: BTreeSet::from([String::from("v2"), String::from("rtl-added")]),
        metadata: BTreeMap::from([(String::from("pipeline"), String::from("spec-297"))]),
        policy_blake3_hex: String::from(
            "3333333333333333333333333333333333333333333333333333333333333333",
        ),
        content_blake3_hex: String::from(
            "4444444444444444444444444444444444444444444444444444444444444444",
        ),
        policy_digest_verified: true,
        content_digest_verified: true,
    }
}

fn make_snapshot_v4_tampered() -> I18nFontFallbackSnapshotInput {
    let mut snap = make_healthy_snapshot_v1();
    snap.snapshot_seq = 4;
    snap.default_locale = String::from("zh-Hans-CN");
    snap.policy_digest_verified = false;
    snap.content_digest_verified = false;
    snap.policy_blake3_hex =
        String::from("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
    snap.content_blake3_hex =
        String::from("cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe");
    snap.locale_policies[0].fallback_chain.clear();
    snap
}

#[test]
fn i18n_font_fallback_panel_healthy_projection_and_summary() {
    let input = I18nFontFallbackPanelInput::new()
        .with_active_seq(Some(1))
        .with_snapshots(vec![make_healthy_snapshot_v1()])
        .with_max_history_limit(16);

    let snapshot = I18nFontFallbackPanel::project(&input).expect("project healthy font fallback");
    assert_eq!(
        snapshot.schema_version,
        I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION
    );
    assert_eq!(snapshot.active_seq, Some(1));
    assert_eq!(
        snapshot.active_recovery_source,
        I18nFontFallbackRecoverySourceView::PrimaryIntact
    );
    assert!(snapshot.verify_state_hash());
    assert!(snapshot.alerts.is_empty());
    assert_eq!(
        snapshot.summary.health_status,
        I18nFontFallbackHealthStatus::Healthy
    );
    assert_eq!(snapshot.summary.health_score_permille, 1000);
    assert_eq!(
        snapshot.summary.min_coverage_bps,
        I18N_FONT_FALLBACK_PANEL_BPS_SCALE
    );
    assert_eq!(snapshot.summary.total_missing_codepoints, 0);
    assert_eq!(snapshot.summary.verified_snapshot_count, 1);
    assert_eq!(snapshot.summary.tampered_snapshot_count, 0);
    assert_eq!(snapshot.summary.history_utilization_bps, Some(625));

    let row = &snapshot.snapshots[0];
    assert!(row.is_active);
    assert!(row.digest_verified);
    assert_eq!(row.locale_count, 2);
    assert_eq!(row.total_fallback_entries, 5);
    assert_eq!(row.locale_rows[0].locale_tag, "en-US");
    assert_eq!(row.locale_rows[1].locale_tag, "zh-Hans-CN");
    assert_eq!(row.locale_rows[1].fallback_chain[0].chain_index, 0);
    assert_eq!(
        row.locale_rows[1].fallback_chain[0].font_family,
        "Noto Sans CJK SC"
    );
}

#[test]
fn i18n_font_fallback_panel_missing_glyph_tamper_and_quarantine_alerts() {
    assert_eq!(
        classify_font_fallback_alert_severity(I18nFontFallbackAlertKind::TempFilesCleaned),
        I18nFontFallbackSeverity::Info
    );
    assert_eq!(
        classify_font_fallback_alert_severity(I18nFontFallbackAlertKind::TofuGlyphDegraded),
        I18nFontFallbackSeverity::Warning
    );
    assert_eq!(
        classify_font_fallback_alert_severity(I18nFontFallbackAlertKind::EmptyFallbackChain),
        I18nFontFallbackSeverity::Error
    );
    assert_eq!(
        classify_font_fallback_alert_severity(I18nFontFallbackAlertKind::PolicyDigestMismatch),
        I18nFontFallbackSeverity::Critical
    );
    assert_eq!(
        classify_font_fallback_recovery_severity(I18nFontFallbackRecoverySourceView::BackupFile),
        I18nFontFallbackSeverity::Warning
    );
    assert_eq!(
        classify_glyph_coverage_severity(I18nFontGlyphCoverageStatus::Degraded, 9_200, 9_500, 8),
        I18nFontFallbackSeverity::Error
    );

    let q_rec = I18nFontFallbackQuarantineInput {
        original_path: String::from("history/seq_00000000000000000003.font_fallback.ron"),
        quarantined_path: String::from("quarantine/seq_3.corrupt.deadbeef.quarantine"),
        raw_blake3_hex: String::from("deadbeef"),
        error_code: String::from("I18N_FONT_FALLBACK_INTEGRITY_MISMATCH"),
        reason: String::from("content_blake3_hex tampered"),
    };

    let recovery = I18nFontFallbackRecoveryInput {
        active_recovery_source: I18nFontFallbackRecoverySourceView::LatestValidHistory,
        active_seq: Some(2),
        removed_temp_files: vec![String::from("active_font_fallback_policy.ron.tmp")],
        cleaned_backups: vec![String::from("active_font_fallback_policy.ron.bak")],
        restored_history_sequences: vec![2],
        quarantined_files: vec![q_rec.clone()],
        pruned_quarantine_files: Vec::new(),
    };

    let input = I18nFontFallbackPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![
            make_healthy_snapshot_v1(),
            make_snapshot_v2_reordered_with_ar_and_tofu(),
            make_snapshot_v2_reordered_with_ar_and_tofu(),
            make_snapshot_v4_tampered(),
        ])
        .with_quarantined_files(vec![q_rec])
        .with_recovery(recovery)
        .with_compare_pair(2, 4);

    let snapshot = I18nFontFallbackPanel::project(&input).expect("project faulted font fallback");
    assert_eq!(snapshot.quarantined_files.len(), 1, "deduplicated");
    assert_eq!(
        snapshot.summary.health_status,
        I18nFontFallbackHealthStatus::Unhealthy
    );
    assert_eq!(
        snapshot.summary.highest_severity,
        Some(I18nFontFallbackSeverity::Critical)
    );
    assert_eq!(snapshot.summary.tampered_snapshot_count, 1);

    let kinds: BTreeSet<I18nFontFallbackAlertKind> =
        snapshot.alerts.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&I18nFontFallbackAlertKind::MissingRequiredGlyphs));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::TofuGlyphDegraded));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::PolicyDigestMismatch));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::ContentDigestMismatch));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::EmptyFallbackChain));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::QuarantinedCorruptedFile));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::ActiveRecoveredFromHistory));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::DuplicateSnapshotSequence));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::SequenceGapDetected));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::DefaultLocaleChanged));
    assert!(kinds.contains(&I18nFontFallbackAlertKind::TempFilesCleaned));

    for pair in snapshot.alerts.windows(2) {
        assert!(pair[0].severity >= pair[1].severity);
    }
}

#[test]
fn i18n_font_fallback_panel_multidimensional_filtering_sorting_and_diff() {
    let input = I18nFontFallbackPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![
            make_healthy_snapshot_v1(),
            make_snapshot_v2_reordered_with_ar_and_tofu(),
            make_snapshot_v4_tampered(),
        ])
        .with_compare_pair(1, 2);

    let mut panel = I18nFontFallbackPanel::from_input(&input).expect("init panel");

    // Verify cross-version diff 1 -> 2
    let diff = panel
        .snapshot()
        .version_diff
        .as_ref()
        .expect("version diff 1 -> 2");
    assert_eq!(diff.from_seq, 1);
    assert_eq!(diff.to_seq, 2);
    assert_eq!(diff.added_locale_count, 1);
    assert_eq!(diff.modified_locale_count, 2);
    assert_eq!(diff.reordered_locale_count, 1);
    assert_eq!(diff.escalated_alert_count, 2);
    assert_eq!(diff.de_escalated_alert_count, 0);
    assert_eq!(diff.diff_blake3_hex.len(), 64);

    let zh_diff = diff
        .locale_diffs
        .iter()
        .find(|d| d.locale_tag == "zh-Hans-CN")
        .expect("zh-Hans-CN locale diff");
    assert_eq!(zh_diff.kind, I18nFontFallbackDiffKindView::Modified);
    assert!(zh_diff.reordered);
    assert!(zh_diff.added_fonts.contains("LastResort"));
    assert!(zh_diff.removed_fonts.contains("Noto Color Emoji"));

    let ar_tr = diff
        .alert_transitions
        .iter()
        .find(|t| t.subject == "ar-SA:rtl")
        .expect("ar-SA alert escalation");
    assert_eq!(
        ar_tr.transition,
        I18nFontFallbackAlertTransitionKind::Escalated
    );
    assert_eq!(
        ar_tr.after_severity,
        Some(I18nFontFallbackSeverity::Critical)
    );

    // Reverse diff 2 -> 1 verifies alert de-escalation
    let rev_diff = panel.compare_versions(2, 1).expect("compare 2 -> 1");
    assert_eq!(rev_diff.de_escalated_alert_count, 2);
    assert_eq!(rev_diff.escalated_alert_count, 0);

    // Filter by locale + font family + coverage range + sort orders
    let filtered = panel.apply_filter(
        I18nFontFallbackFilter::new()
            .with_locale_filter("ar-sa")
            .with_font_family_filter("naskh")
            .with_coverage_bps_range(Some(8_000), Some(9_000))
            .with_only_with_missing_glyphs(true)
            .with_min_alert_severity(I18nFontFallbackSeverity::Critical),
    );
    assert_eq!(filtered.snapshots.len(), 1);
    assert_eq!(filtered.snapshots[0].snapshot_seq, 2);
    assert_eq!(filtered.snapshots[0].locale_rows.len(), 1);
    assert_eq!(filtered.snapshots[0].locale_rows[0].locale_tag, "ar-SA");
    assert!(
        filtered
            .alerts
            .iter()
            .all(|a| a.severity == I18nFontFallbackSeverity::Critical)
    );

    // Filter only tampered
    let tampered = panel.apply_filter(I18nFontFallbackFilter::new().with_only_tampered(true));
    assert_eq!(tampered.snapshots.len(), 1);
    assert_eq!(tampered.snapshots[0].snapshot_seq, 4);

    // Sort snapshots by coverage ascending and locale rows by missing glyphs descending
    let sorted = panel.apply_filter(
        I18nFontFallbackFilter::new()
            .with_sort_order(I18nFontFallbackSortOrder::CoverageBpsAsc)
            .with_locale_sort_order(I18nFontLocaleRowSortOrder::MissingGlyphsDesc),
    );
    assert_eq!(sorted.snapshots[0].snapshot_seq, 2);
    assert_eq!(sorted.snapshots[0].locale_rows[0].locale_tag, "ar-SA");

    // Reset filter and switch compare pair
    let _ = panel.reset_filter();
    assert!(panel.filter().is_empty());
    let _ = panel.set_compare_pair(2, 1).expect("set reverse compare");
    assert_eq!(
        panel.snapshot().version_diff.as_ref().map(|d| d.from_seq),
        Some(2)
    );
}

#[test]
fn i18n_font_fallback_panel_determinism_roundtrip_tamper_rejection_and_into_consistency() {
    let mut v2_permuted = make_snapshot_v2_reordered_with_ar_and_tofu();
    v2_permuted.locale_policies.reverse();
    v2_permuted.coverage_diagnostics.reverse();

    let q_a = I18nFontFallbackQuarantineInput {
        original_path: String::from("history/seq_9.font_fallback.ron"),
        quarantined_path: String::from("quarantine/a.quarantine"),
        raw_blake3_hex: String::from("1111"),
        error_code: String::from("E_CORRUPT"),
        reason: String::from("truncated"),
    };
    let q_b = I18nFontFallbackQuarantineInput {
        original_path: String::from("history/seq_8.font_fallback.ron"),
        quarantined_path: String::from("quarantine/b.quarantine"),
        raw_blake3_hex: String::from("2222"),
        error_code: String::from("E_TAMPERED"),
        reason: String::from("digest mismatch"),
    };

    let input_a = I18nFontFallbackPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![
            make_healthy_snapshot_v1(),
            make_snapshot_v2_reordered_with_ar_and_tofu(),
        ])
        .with_quarantined_files(vec![q_a.clone(), q_b.clone()])
        .with_max_history_limit(16);

    let input_b = I18nFontFallbackPanelInput::new()
        .with_active_seq(Some(2))
        .with_snapshots(vec![v2_permuted, make_healthy_snapshot_v1()])
        .with_quarantined_files(vec![q_b, q_a])
        .with_max_history_limit(16);

    let snap_a = I18nFontFallbackPanel::project(&input_a).expect("project a");
    let snap_b = I18nFontFallbackPanel::project(&input_b).expect("project b");
    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);

    // Canonical LF-only RON roundtrip + *_into consistency
    let ron_a = snap_a.to_canonical_ron().expect("ron a");
    let ron_b = snap_b.to_canonical_ron().expect("ron b");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains('\r'));
    assert!(ron_a.ends_with('\n'));
    let parsed_ron = I18nFontFallbackPanelSnapshot::from_ron_str(&ron_a).expect("from ron");
    assert_eq!(parsed_ron, snap_a);

    let mut ron_buf = String::from("stale-buffer-content");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf.as_bytes(), ron_a.as_bytes());

    // Canonical LF-only JSON roundtrip + *_into consistency
    let json_a = snap_a.to_canonical_json().expect("json a");
    let json_b = snap_b.to_canonical_json().expect("json b");
    assert_eq!(json_a, json_b);
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));
    let parsed_json = I18nFontFallbackPanelSnapshot::from_json_str(&json_a).expect("from json");
    assert_eq!(parsed_json, snap_a);

    let mut json_buf = String::from("stale-json");
    snap_a
        .to_canonical_json_into(&mut json_buf)
        .expect("json into");
    assert_eq!(json_buf.as_bytes(), json_a.as_bytes());

    let compact_json = snap_a.to_deterministic_json(false).expect("compact json");
    let mut compact_buf = String::from("stale-compact");
    snap_a
        .to_deterministic_json_into(&mut compact_buf, false)
        .expect("compact into");
    assert_eq!(compact_buf.as_bytes(), compact_json.as_bytes());

    // One-click diagnostic summary + *_into consistency
    let summary_str = snap_a.one_click_diagnostic_summary();
    let mut summary_buf = String::from("stale-summary");
    snap_a.one_click_diagnostic_summary_into(&mut summary_buf);
    assert_eq!(summary_buf.as_bytes(), summary_str.as_bytes());
    assert!(summary_str.contains("I18n Font Fallback Chain & Glyph Coverage Summary"));
    assert!(summary_str.contains(&snap_a.state_hash_blake3));

    // Scratch-buffer hash consistency
    let mut scratch = vec![0xAA_u8; 64];
    assert_eq!(
        snap_a.compute_state_hash_into(&mut scratch),
        snap_a.compute_state_hash()
    );

    // Tamper & bad schema_version rejection
    let tampered_json = json_a.replace(&snap_a.state_hash_blake3, "0000000000000000");
    assert!(I18nFontFallbackPanelSnapshot::from_json_str(&tampered_json).is_err());

    let bad_schema_ron = ron_a.replacen("schema_version: 1", "schema_version: 99", 1);
    assert!(I18nFontFallbackPanelSnapshot::from_ron_str(&bad_schema_ron).is_err());
}

#[cfg(feature = "debug-overlay")]
#[test]
fn i18n_font_fallback_panel_bridges_from_persist_store_snapshot() {
    use unbound_engine_persist::{
        I18nFontFallbackEntry, I18nFontFallbackPolicySnapshot, I18nFontFallbackRole,
        I18nFontScriptProfile, I18nGlyphCoverageDiagnostic, I18nGlyphCoverageStatus,
        I18nLocaleFontPolicy,
    };

    let entry = I18nFontFallbackEntry::new(
        "Inter",
        "fonts/latin/Inter-Regular.ttf",
        I18nFontScriptProfile::Latin,
        I18nFontFallbackRole::Primary,
        400,
        10_000,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        2_048,
    )
    .expect("valid font entry");
    let policy = I18nLocaleFontPolicy::new(
        "en-US",
        I18nFontScriptProfile::Latin,
        false,
        9_900,
        vec![entry],
    )
    .expect("valid locale policy");
    let diag = I18nGlyphCoverageDiagnostic::new(
        "en-US",
        I18nFontScriptProfile::Latin,
        500,
        500,
        BTreeSet::new(),
        I18nGlyphCoverageStatus::Full,
        vec![String::from("Inter")],
    )
    .expect("valid diagnostic");

    let persist_snap = I18nFontFallbackPolicySnapshot::new(1, "en-US", vec![policy], vec![diag])
        .expect("valid persist snapshot");
    let input_snap = I18nFontFallbackSnapshotInput::from(&persist_snap);
    assert!(input_snap.policy_digest_verified);
    assert!(input_snap.content_digest_verified);

    let panel_snap = I18nFontFallbackPanel::project(
        &I18nFontFallbackPanelInput::new()
            .with_active_seq(Some(1))
            .with_snapshots(vec![input_snap]),
    )
    .expect("project bridged snapshot");
    assert_eq!(
        panel_snap.summary.health_status,
        I18nFontFallbackHealthStatus::Healthy
    );
    assert!(panel_snap.verify_state_hash());
}
