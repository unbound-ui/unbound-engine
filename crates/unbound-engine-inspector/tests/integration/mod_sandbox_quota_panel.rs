use std::collections::BTreeSet;

use unbound_engine_assets::{
    ModAuditAssetEntry, ModAuditPackageInput, ModDeltaEntryAction, ModId, ModPackageKind,
    ModSandboxAuditSeverity, ModSandboxAuditVerdict, ModSandboxQuotaPolicy, ModSandboxQuotaPreset,
    ModSandboxViolationKind, audit_mod_sandbox_quota,
};
use unbound_engine_inspector::{
    MOD_SANDBOX_QUOTA_PANEL_DIGEST_DOMAIN, MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION,
    ModSandboxIntegrityAlertKind, ModSandboxMetricStatus, ModSandboxQuotaFilter,
    ModSandboxQuotaPanel, ModSandboxQuotaPanelInput, ModSandboxQuotaPanelSnapshot,
    ModSandboxQuotaSeverity, ModSandboxQuotaSortOrder, ModSandboxQuotaVerdict,
    ModSandboxViolationCategory, classify_violation_category, classify_violation_severity,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn valid_hex_digest(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[test]
fn full_projection_clean_full_bundle_and_delta_patch_with_presets() {
    let strict = ModSandboxQuotaPolicy::strict();
    let full_input = ModAuditPackageInput::full_bundle(
        mod_id("community.armory"),
        vec![
            ModAuditAssetEntry::new("data/weapons.ron", 4096)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest('a')),
            ModAuditAssetEntry::new("textures/sword.png", 32_768)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest('b')),
            ModAuditAssetEntry::new("audio/slash.ogg", 16_384)
                .with_mount_domain("mod")
                .with_content_blake3_hex(valid_hex_digest('c')),
        ],
    );

    let panel = ModSandboxQuotaPanel::from_audit(
        &full_input,
        strict.clone(),
        Some(String::from("armory-strict-v1")),
    )
    .expect("from_audit strict full bundle");
    let snap = panel.snapshot();

    assert_eq!(snap.schema_version, MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION);
    assert_eq!(
        MOD_SANDBOX_QUOTA_PANEL_DIGEST_DOMAIN,
        b"unbound-engine-inspector:mod-sandbox-quota-panel:v1\0"
    );
    assert_eq!(snap.bundle_label.as_deref(), Some("armory-strict-v1"));
    assert_eq!(snap.mod_id, mod_id("community.armory"));
    assert_eq!(snap.package_kind, ModPackageKind::FullBundle);
    assert_eq!(snap.policy_preset, ModSandboxQuotaPreset::Strict);
    assert!(snap.report_self_digest_valid);
    assert!(panel.report_self_digest_valid());
    assert_eq!(panel.panel_verdict(), ModSandboxQuotaVerdict::Pass);
    assert!(panel.can_admit());
    assert_eq!(snap.summary.report_verdict, ModSandboxAuditVerdict::Pass);
    assert_eq!(snap.summary.policy_digest_matched, Some(true));
    assert_eq!(snap.summary.health_score_permille, 1000);
    assert_eq!(snap.summary.risk_score_permille, 0);
    assert_eq!(snap.summary.total_audited_paths, 3);
    assert_eq!(snap.utilization.file_count, 3);
    assert_eq!(snap.utilization.total_bytes, 53_248);
    assert_eq!(
        snap.utilization.file_count_status,
        ModSandboxMetricStatus::Healthy
    );
    assert_eq!(
        snap.utilization.total_bytes_status,
        ModSandboxMetricStatus::Healthy
    );
    assert_eq!(snap.domain_stats.len(), 1);
    assert_eq!(snap.domain_stats[0].domain, "mod");
    assert_eq!(snap.domain_stats[0].file_count, 3);
    assert_eq!(snap.domain_stats[0].total_bytes, 53_248);
    assert_eq!(snap.extension_stats.len(), 3);
    assert!(snap.policy_overview.is_some());
    assert!(snap.verify_self_digest());

    let diag = snap.one_click_diagnostic_summary();
    assert!(diag.contains("pass"));
    assert!(diag.contains("community.armory"));
    assert!(diag.contains("FullBundle"));
    assert!(!diag.contains('\r'));

    // Delta patch scenario: Remove entry ignores bytes & digest requirement.
    let delta_input = ModAuditPackageInput::delta_patch(
        mod_id("community.armory"),
        vec![
            ModAuditAssetEntry::new("textures/obsolete.png", 128 * 1024 * 1024)
                .with_mount_domain("mod_patch")
                .with_delta_action(ModDeltaEntryAction::Remove),
            ModAuditAssetEntry::new("data/weapons.ron", 8192)
                .with_mount_domain("mod_patch")
                .with_delta_action(ModDeltaEntryAction::Modify)
                .with_content_blake3_hex(valid_hex_digest('d')),
            ModAuditAssetEntry::new("audio/new_hit.ogg", 4096)
                .with_mount_domain("mod_patch")
                .with_delta_action(ModDeltaEntryAction::Add)
                .with_content_blake3_hex(valid_hex_digest('e')),
        ],
    );
    let delta_snap = ModSandboxQuotaPanel::audit_and_project(
        &delta_input,
        &strict,
        Some(String::from("armory-delta-1.1")),
    )
    .expect("delta audit");
    assert_eq!(delta_snap.package_kind, ModPackageKind::DeltaPatch);
    assert_eq!(delta_snap.utilization.file_count, 3);
    assert_eq!(delta_snap.utilization.total_bytes, 12_288);
    assert_eq!(
        delta_snap.summary.panel_verdict,
        ModSandboxQuotaVerdict::Pass
    );
    assert!(delta_snap.summary.can_admit);
    assert!(delta_snap.verify_self_digest());
}

#[test]
fn warning_and_blocking_grading_covers_quota_and_security_boundaries() {
    assert_eq!(
        classify_violation_category(ModSandboxViolationKind::TotalBytesQuotaExceeded),
        ModSandboxViolationCategory::QuotaLimit
    );
    assert_eq!(
        classify_violation_category(ModSandboxViolationKind::QuotaWarningThresholdReached),
        ModSandboxViolationCategory::QuotaWarning
    );
    assert_eq!(
        classify_violation_category(ModSandboxViolationKind::PathTraversalOrReserved),
        ModSandboxViolationCategory::PathSecurity
    );
    assert_eq!(
        classify_violation_category(ModSandboxViolationKind::DisallowedExtension),
        ModSandboxViolationCategory::ExtensionPolicy
    );
    assert_eq!(
        classify_violation_category(ModSandboxViolationKind::InvalidContentDigest),
        ModSandboxViolationCategory::ContentIntegrity
    );

    assert_eq!(
        classify_violation_severity(
            ModSandboxViolationKind::QuotaWarningThresholdReached,
            ModSandboxAuditSeverity::Warning
        ),
        ModSandboxQuotaSeverity::Warning
    );
    assert_eq!(
        classify_violation_severity(
            ModSandboxViolationKind::TotalBytesQuotaExceeded,
            ModSandboxAuditSeverity::Block
        ),
        ModSandboxQuotaSeverity::Error
    );
    assert_eq!(
        classify_violation_severity(
            ModSandboxViolationKind::PathTraversalOrReserved,
            ModSandboxAuditSeverity::Block
        ),
        ModSandboxQuotaSeverity::Critical
    );

    // Case 1: Warning threshold reached -> Warn verdict (allowed).
    let mut warn_policy = ModSandboxQuotaPolicy::standard();
    warn_policy.preset = ModSandboxQuotaPreset::Custom;
    warn_policy.max_file_count = 10;
    warn_policy.max_total_bytes = 10_000;
    warn_policy.max_single_file_bytes = 10_000;
    warn_policy.warning_threshold_bps = 8_000;

    let warn_pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.warn_mod"),
        vec![ModAuditAssetEntry::new("data/large.ron", 8_500)],
    );
    let warn_snap =
        ModSandboxQuotaPanel::audit_and_project(&warn_pkg, &warn_policy, None).expect("warn audit");
    assert_eq!(
        warn_snap.summary.panel_verdict,
        ModSandboxQuotaVerdict::Warn
    );
    assert!(warn_snap.summary.can_admit);
    assert_eq!(warn_snap.summary.blocking_violation_count, 0);
    assert!(warn_snap.summary.warning_violation_count >= 1);
    assert_eq!(
        warn_snap.summary.highest_severity,
        Some(ModSandboxQuotaSeverity::Warning)
    );
    assert_eq!(
        warn_snap.utilization.total_bytes_status,
        ModSandboxMetricStatus::Warning
    );
    assert_eq!(
        warn_snap.summary.health_score_permille + warn_snap.summary.risk_score_permille,
        1000
    );

    // Case 2: Quota limit exceeded (no security violations) -> BlockedQuota.
    let mut quota_policy = ModSandboxQuotaPolicy::permissive();
    quota_policy.preset = ModSandboxQuotaPreset::Custom;
    quota_policy.max_file_count = 2;
    quota_policy.max_total_bytes = 2_000;
    quota_policy.max_single_file_bytes = 1_000;

    let quota_pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.over_quota"),
        vec![
            ModAuditAssetEntry::new("data/a.ron", 1_500),
            ModAuditAssetEntry::new("data/b.ron", 800),
            ModAuditAssetEntry::new("data/c.ron", 500),
        ],
    );
    let quota_snap = ModSandboxQuotaPanel::audit_and_project(&quota_pkg, &quota_policy, None)
        .expect("quota audit");
    assert_eq!(
        quota_snap.summary.panel_verdict,
        ModSandboxQuotaVerdict::BlockedQuota
    );
    assert!(!quota_snap.summary.can_admit);
    assert_eq!(
        quota_snap.summary.highest_severity,
        Some(ModSandboxQuotaSeverity::Error)
    );
    assert_eq!(
        quota_snap.utilization.file_count_status,
        ModSandboxMetricStatus::Exceeded
    );
    assert_eq!(
        quota_snap.utilization.total_bytes_status,
        ModSandboxMetricStatus::Exceeded
    );
    assert_eq!(
        quota_snap.utilization.largest_file_status,
        ModSandboxMetricStatus::Exceeded
    );

    // Case 3: Security boundary violations -> BlockedSecurity (Critical).
    let strict = ModSandboxQuotaPolicy::strict();
    let sec_pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.unsafe_mod"),
        vec![
            ModAuditAssetEntry::new("../escape/payload.exe", 512)
                .with_mount_domain("host")
                .with_content_blake3_hex("not-a-valid-hex"),
            ModAuditAssetEntry::new("engine/internal/boot.dll", 256)
                .with_mount_domain("engine_internal"),
        ],
    );
    let sec_snap =
        ModSandboxQuotaPanel::audit_and_project(&sec_pkg, &strict, None).expect("sec audit");
    assert_eq!(
        sec_snap.summary.panel_verdict,
        ModSandboxQuotaVerdict::BlockedSecurity
    );
    assert!(!sec_snap.summary.can_admit);
    assert_eq!(
        sec_snap.summary.highest_severity,
        Some(ModSandboxQuotaSeverity::Critical)
    );
    let kinds: BTreeSet<ModSandboxViolationKind> =
        sec_snap.violations.iter().map(|v| v.kind).collect();
    assert!(kinds.contains(&ModSandboxViolationKind::PathTraversalOrReserved));
    assert!(kinds.contains(&ModSandboxViolationKind::ForbiddenMountPrefix));
    assert!(kinds.contains(&ModSandboxViolationKind::DisallowedExtension));
    assert!(kinds.contains(&ModSandboxViolationKind::InvalidContentDigest));
}

#[test]
fn multi_dimensional_filtering_and_deterministic_sorting() {
    let mut policy = ModSandboxQuotaPolicy::strict();
    policy.preset = ModSandboxQuotaPreset::Custom;
    policy.max_file_count = 4;
    policy.max_total_bytes = 2_000;
    policy.max_single_file_bytes = 1_500;
    policy.warning_threshold_bps = 7_500;

    let pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.mixed_mod"),
        vec![
            ModAuditAssetEntry::new("data/ok.ron", 1_600)
                .with_content_blake3_hex(valid_hex_digest('a')),
            ModAuditAssetEntry::new("textures/bad.exe", 100)
                .with_content_blake3_hex(valid_hex_digest('b')),
            ModAuditAssetEntry::new("system/forbidden.png", 100)
                .with_content_blake3_hex(valid_hex_digest('c')),
        ],
    );

    let mut panel =
        ModSandboxQuotaPanel::from_audit(&pkg, policy, Some(String::from("mixed"))).expect("audit");
    let full = panel.snapshot();
    assert!(full.violations.len() >= 4);

    // Filter 1: only_warnings
    let warnings_only = full.filtered(&ModSandboxQuotaFilter::new().with_only_warnings(true));
    assert!(!warnings_only.violations.is_empty());
    assert!(
        warnings_only
            .violations
            .iter()
            .all(|v| v.asset_severity == ModSandboxAuditSeverity::Warning)
    );
    assert_eq!(
        warnings_only.summary.panel_verdict,
        ModSandboxQuotaVerdict::Warn
    );
    assert!(warnings_only.verify_self_digest());

    // Filter 2: Critical severity + ExtensionPolicy category
    let ext_critical = full.filtered(
        &ModSandboxQuotaFilter::new()
            .with_min_severity(ModSandboxQuotaSeverity::Critical)
            .with_category(ModSandboxViolationCategory::ExtensionPolicy),
    );
    assert_eq!(ext_critical.violations.len(), 1);
    assert_eq!(
        ext_critical.violations[0].kind,
        ModSandboxViolationKind::DisallowedExtension
    );
    assert_eq!(
        ext_critical.violations[0].path.as_deref(),
        Some("textures/bad.exe")
    );

    // Filter 3: domain_keyword + PathAscending
    let system_only = full.filtered(
        &ModSandboxQuotaFilter::new()
            .with_domain_keyword("SYSTEM")
            .with_sort_order(ModSandboxQuotaSortOrder::PathAscending),
    );
    assert!(!system_only.violations.is_empty());
    assert!(
        system_only
            .violations
            .iter()
            .all(|v| v.domain.as_deref() == Some("system"))
    );

    // Filter 4: path_keyword matching detail/extension
    let exe_hits = full.filtered(&ModSandboxQuotaFilter::new().with_path_keyword("EXE"));
    assert_eq!(exe_hits.violations.len(), 1);
    assert_eq!(exe_hits.violations[0].extension.as_deref(), Some("exe"));

    // Sort orders: CategoryThenKind and KindAscending
    let by_cat = full.filtered(
        &ModSandboxQuotaFilter::new().with_sort_order(ModSandboxQuotaSortOrder::CategoryThenKind),
    );
    assert!(
        by_cat
            .violations
            .windows(2)
            .all(|w| { (w[0].category, w[0].kind) <= (w[1].category, w[1].kind) })
    );

    let by_kind = full.filtered(
        &ModSandboxQuotaFilter::new().with_sort_order(ModSandboxQuotaSortOrder::KindAscending),
    );
    assert!(
        by_kind
            .violations
            .windows(2)
            .all(|w| w[0].kind <= w[1].kind)
    );

    // Stateful panel active_snapshot
    panel.set_filter(
        ModSandboxQuotaFilter::new()
            .with_only_blocking(true)
            .with_violation_kind(ModSandboxViolationKind::SingleFileSizeExceeded),
    );
    let active = panel.active_snapshot();
    assert_eq!(active.violations.len(), 1);
    assert_eq!(
        active.violations[0].kind,
        ModSandboxViolationKind::SingleFileSizeExceeded
    );
    panel.clear_filter();
    assert!(panel.filter().is_empty());
}

#[test]
fn tamper_detection_flags_corrupted_report_policy_mismatch_and_stats_drift() {
    let strict = ModSandboxQuotaPolicy::strict();
    let standard = ModSandboxQuotaPolicy::standard();
    let pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.tamper_target"),
        vec![
            ModAuditAssetEntry::new("data/weapons.ron", 2048)
                .with_content_blake3_hex(valid_hex_digest('a')),
        ],
    );
    let report = audit_mod_sandbox_quota(&pkg, &strict).expect("clean report");

    // 1. Report self-digest tampered + embedded stats drift + mismatched attached policy.
    let mut tampered = report.clone();
    tampered.report_digest_blake3[0] ^= 0xff;
    tampered.warning_count = 7;

    let snap = ModSandboxQuotaPanel::project(
        &ModSandboxQuotaPanelInput::new(&tampered)
            .with_bundle_label("tampered-case")
            .with_policy(&standard),
    );
    assert!(!snap.report_self_digest_valid);
    assert_eq!(snap.summary.policy_digest_matched, Some(false));
    assert_eq!(
        snap.summary.panel_verdict,
        ModSandboxQuotaVerdict::BlockedTampered
    );
    assert!(!snap.summary.can_admit);
    assert_eq!(
        snap.summary.highest_severity,
        Some(ModSandboxQuotaSeverity::Critical)
    );

    let alert_kinds: BTreeSet<ModSandboxIntegrityAlertKind> =
        snap.integrity_alerts.iter().map(|a| a.kind).collect();
    assert!(alert_kinds.contains(&ModSandboxIntegrityAlertKind::ReportDigestTampered));
    assert!(alert_kinds.contains(&ModSandboxIntegrityAlertKind::ReportStatsMismatch));
    assert!(alert_kinds.contains(&ModSandboxIntegrityAlertKind::PolicyDigestMismatch));
    assert!(snap.verify_self_digest());
}

#[test]
fn cross_input_order_produces_byte_identical_snapshots_and_digests() {
    let policy = ModSandboxQuotaPolicy::strict();

    let pkg_a = ModAuditPackageInput::full_bundle(
        mod_id("community.order_check"),
        vec![
            ModAuditAssetEntry::new("textures/sword.png", 4096)
                .with_content_blake3_hex(valid_hex_digest('b')),
            ModAuditAssetEntry::new("data/weapons.ron", 1024)
                .with_content_blake3_hex(valid_hex_digest('a')),
            ModAuditAssetEntry::new("scripts/bad.exe", 512)
                .with_content_blake3_hex(valid_hex_digest('c')),
        ],
    );
    let pkg_b = ModAuditPackageInput::full_bundle(
        mod_id("community.order_check"),
        vec![
            ModAuditAssetEntry::new("./scripts\\bad.exe", 512)
                .with_content_blake3_hex(valid_hex_digest('c')),
            ModAuditAssetEntry::new("data/weapons.ron", 1024)
                .with_content_blake3_hex(valid_hex_digest('a')),
            ModAuditAssetEntry::new("./textures/sword.png", 4096)
                .with_content_blake3_hex(valid_hex_digest('b')),
        ],
    );

    let snap_a =
        ModSandboxQuotaPanel::audit_and_project(&pkg_a, &policy, Some(String::from("determinism")))
            .expect("snap_a");
    let snap_b =
        ModSandboxQuotaPanel::audit_and_project(&pkg_b, &policy, Some(String::from("determinism")))
            .expect("snap_b");

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
    assert_eq!(
        snap_a.to_canonical_ron().expect("ron a"),
        snap_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        snap_a.to_canonical_json().expect("json a"),
        snap_b.to_canonical_json().expect("json b")
    );
}

#[test]
fn ron_and_json_roundtrip_tamper_rejection_and_into_buffer_reuse() {
    let policy = ModSandboxQuotaPolicy::standard();
    let pkg = ModAuditPackageInput::delta_patch(
        mod_id("community.roundtrip"),
        vec![
            ModAuditAssetEntry::new("data/balance.ron", 2048)
                .with_delta_action(ModDeltaEntryAction::Modify)
                .with_overrides_baseline(true),
            ModAuditAssetEntry::new("textures/bad.dll", 128)
                .with_delta_action(ModDeltaEntryAction::Add),
        ],
    );

    let panel = ModSandboxQuotaPanel::from_audit(&pkg, policy, Some(String::from("roundtrip-qa")))
        .expect("from_audit");
    let snapshot = panel.snapshot();

    // RON roundtrip & reusable buffer byte-parity
    let ron_fresh = panel.to_canonical_ron().expect("panel ron");
    let mut ron_buf = String::from("stale-ron-prefix-must-be-cleared");
    panel
        .to_canonical_ron_into(&mut ron_buf)
        .expect("panel ron_into");
    assert_eq!(ron_fresh, ron_buf);
    assert!(!ron_fresh.contains('\r'));
    assert!(ron_fresh.ends_with('\n'));
    let parsed_ron = ModSandboxQuotaPanelSnapshot::from_ron_str(&ron_fresh).expect("from_ron");
    assert_eq!(parsed_ron, *snapshot);

    // JSON pretty & compact roundtrip & reusable buffer byte-parity
    let json_pretty = panel.to_canonical_json().expect("panel json pretty");
    let mut json_buf = String::from("stale-json-prefix");
    panel
        .to_canonical_json_into(&mut json_buf)
        .expect("panel json_into");
    assert_eq!(json_pretty, json_buf);
    assert!(!json_pretty.contains('\r'));
    assert!(json_pretty.ends_with('\n'));
    let parsed_json_pretty =
        ModSandboxQuotaPanelSnapshot::from_json_str(&json_pretty).expect("from_json pretty");
    assert_eq!(parsed_json_pretty, *snapshot);

    let json_compact = panel.to_deterministic_json(false).expect("json compact");
    panel
        .to_deterministic_json_into(&mut json_buf, false)
        .expect("json compact into");
    assert_eq!(json_compact, json_buf);
    let parsed_json_compact =
        ModSandboxQuotaPanelSnapshot::from_json_str(&json_compact).expect("from_json compact");
    assert_eq!(parsed_json_compact, *snapshot);

    // Tampered payload & unsupported schema version must be rejected
    let tampered_json = json_pretty.replace("\"roundtrip-qa\"", "\"tampered-label\"");
    assert!(ModSandboxQuotaPanelSnapshot::from_json_str(&tampered_json).is_err());

    let bad_schema_ron = ron_fresh.replace("schema_version: 1", "schema_version: 99");
    assert!(ModSandboxQuotaPanelSnapshot::from_ron_str(&bad_schema_ron).is_err());
}
