use std::collections::BTreeSet;

use unbound_engine_assets::{
    ModAuditAssetEntry, ModAuditPackageInput, ModDeltaEntryAction, ModId, ModPackageKind,
    ModSandboxAttestationDecision, ModSandboxAttestationDiagnosticKind,
    ModSandboxAttestationDiagnosticSeverity, ModSandboxAttestationIssueOptions,
    ModSandboxAttestationVerifyOptions, ModSandboxAuditSeverity, ModSandboxAuditVerdict,
    ModSandboxQuotaPolicy, ModSandboxQuotaPreset, ModSandboxRevocationList,
    ModSandboxViolationKind, issue_mod_sandbox_attestation, verify_mod_sandbox_attestation,
};
use unbound_engine_inspector::{
    MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_PANEL_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION, ModSandboxAttestationDiagnosticCategory,
    ModSandboxAttestationEpochStatus, ModSandboxAttestationFilter, ModSandboxAttestationPanel,
    ModSandboxAttestationPanelInput, ModSandboxAttestationPanelSeverity,
    ModSandboxAttestationPanelSnapshot, ModSandboxAttestationPanelVerdict,
    ModSandboxAttestationRevocationScope, ModSandboxAttestationSortOrder,
    classify_attestation_diagnostic_category, classify_attestation_diagnostic_severity,
    classify_attestation_violation_severity, diff_mod_sandbox_attestation_panels,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn hex_digest(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[test]
fn clean_full_bundle_and_delta_patch_project_allow_and_export_summaries() {
    let strict = ModSandboxQuotaPolicy::strict();
    let full_pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.armory"),
        vec![
            ModAuditAssetEntry::new("data/weapons.ron", 4096)
                .with_mount_domain("mod")
                .with_content_blake3_hex(hex_digest('a')),
            ModAuditAssetEntry::new("textures/sword.png", 16_384)
                .with_mount_domain("mod")
                .with_content_blake3_hex(hex_digest('b')),
        ],
    );
    let issue_opts = ModSandboxAttestationIssueOptions::new("official-release-ci", 100, 500)
        .with_tag("release", "1.0.0");
    let bundle =
        issue_mod_sandbox_attestation(&full_pkg, &strict, &issue_opts).expect("issue full bundle");

    let verify_opts = ModSandboxAttestationVerifyOptions::at_epoch(250)
        .with_expected_policy(strict.clone())
        .with_expected_package_input(full_pkg);
    let snap = ModSandboxAttestationPanel::verify_and_project(
        &bundle,
        &verify_opts,
        Some(String::from("armory-attestation-v1")),
    );

    assert_eq!(
        snap.schema_version,
        MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        MOD_SANDBOX_ATTESTATION_PANEL_DIGEST_DOMAIN,
        b"unbound-engine-inspector:mod-sandbox-attestation-panel:v1\0"
    );
    assert_eq!(
        MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN,
        b"unbound-engine-inspector:mod-sandbox-attestation-diff:v1\0"
    );
    assert_eq!(snap.bundle_label.as_deref(), Some("armory-attestation-v1"));
    assert_eq!(snap.mod_id, mod_id("community.armory"));
    assert_eq!(snap.package_kind, ModPackageKind::FullBundle);
    assert!(snap.integrity.bundle_self_digest_valid);
    assert!(snap.integrity.report_self_digest_valid);
    assert!(snap.integrity.report_matches_bundle_digest);
    assert_eq!(
        snap.integrity.epoch_status,
        ModSandboxAttestationEpochStatus::Active
    );
    assert_eq!(snap.integrity.remaining_valid_epochs, 250);
    assert_eq!(snap.integrity.bundle_verdict, ModSandboxAuditVerdict::Pass);
    assert_eq!(
        snap.integrity.verification_decision,
        ModSandboxAttestationDecision::Allow
    );
    assert_eq!(
        snap.summary.panel_verdict,
        ModSandboxAttestationPanelVerdict::Allow
    );
    assert!(snap.summary.can_admit);
    assert!(!snap.revocation_view.is_revoked);
    assert_eq!(snap.summary.health_score_permille, 1000);
    assert_eq!(snap.summary.risk_score_permille, 0);
    assert!(snap.verify_self_digest());

    let text = snap.export_text_summary();
    assert!(text.contains("Mod Sandbox Attestation & Offline Audit Summary (allow)"));
    assert!(text.contains("community.armory"));
    assert!(text.contains("official-release-ci"));
    assert!(!text.contains('\r'));

    let delta_pkg = ModAuditPackageInput::delta_patch(
        mod_id("community.armory"),
        vec![
            ModAuditAssetEntry::new("textures/obsolete.png", 64 * 1024 * 1024)
                .with_mount_domain("mod_patch")
                .with_delta_action(ModDeltaEntryAction::Remove),
            ModAuditAssetEntry::new("data/weapons.ron", 2048)
                .with_mount_domain("mod_patch")
                .with_delta_action(ModDeltaEntryAction::Modify)
                .with_content_blake3_hex(hex_digest('c')),
        ],
    );
    let delta_bundle = issue_mod_sandbox_attestation(&delta_pkg, &strict, &issue_opts)
        .expect("issue delta bundle");
    let delta_verify = ModSandboxAttestationVerifyOptions::at_epoch(300)
        .with_expected_policy(strict)
        .with_expected_package_input(delta_pkg);
    let delta_snap =
        ModSandboxAttestationPanel::verify_and_project(&delta_bundle, &delta_verify, None);
    assert_eq!(delta_snap.package_kind, ModPackageKind::DeltaPatch);
    assert_eq!(
        delta_snap.summary.panel_verdict,
        ModSandboxAttestationPanelVerdict::Allow
    );
    assert!(delta_snap.summary.can_admit);
    assert!(delta_snap.verify_self_digest());
}

#[test]
fn classification_revocations_epoch_windows_and_tamper_detection() {
    assert_eq!(
        classify_attestation_diagnostic_category(
            ModSandboxAttestationDiagnosticKind::SelfDigestTampered
        ),
        ModSandboxAttestationDiagnosticCategory::CryptographicIntegrity
    );
    assert_eq!(
        classify_attestation_diagnostic_category(
            ModSandboxAttestationDiagnosticKind::RevocationHit
        ),
        ModSandboxAttestationDiagnosticCategory::Revocation
    );
    assert_eq!(
        classify_attestation_diagnostic_category(ModSandboxAttestationDiagnosticKind::ExpiredEpoch),
        ModSandboxAttestationDiagnosticCategory::ValidityWindow
    );
    assert_eq!(
        classify_attestation_diagnostic_severity(
            ModSandboxAttestationDiagnosticKind::RevocationHit,
            ModSandboxAttestationDiagnosticSeverity::Error
        ),
        ModSandboxAttestationPanelSeverity::Critical
    );
    assert_eq!(
        classify_attestation_diagnostic_severity(
            ModSandboxAttestationDiagnosticKind::VerdictHasWarnings,
            ModSandboxAttestationDiagnosticSeverity::Warning
        ),
        ModSandboxAttestationPanelSeverity::Warning
    );
    assert_eq!(
        classify_attestation_violation_severity(
            ModSandboxViolationKind::DisallowedExtension,
            ModSandboxAuditSeverity::Block
        ),
        ModSandboxAttestationPanelSeverity::Critical
    );

    let policy = ModSandboxQuotaPolicy::strict();
    let pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.revoked_mod"),
        vec![
            ModAuditAssetEntry::new("data/items.ron", 1024)
                .with_content_blake3_hex(hex_digest('a')),
        ],
    );
    let issue_opts = ModSandboxAttestationIssueOptions::new("signer-alpha", 100, 200);
    let bundle = issue_mod_sandbox_attestation(&pkg, &policy, &issue_opts).expect("issue");

    // 1. Revocation hits across all 4 scopes -> DenyRevoked
    let revocations = ModSandboxRevocationList::new()
        .revoke_attestation_digest(bundle.attestation_digest_hex())
        .revoke_package_digest(bundle.package_digest_hex())
        .revoke_mod_id(mod_id("community.revoked_mod"))
        .revoke_issuer("signer-alpha");
    let rev_opts = ModSandboxAttestationVerifyOptions::at_epoch(150)
        .with_expected_policy(policy.clone())
        .with_revocations(revocations);
    let rev_snap = ModSandboxAttestationPanel::verify_and_project(&bundle, &rev_opts, None);
    assert_eq!(
        rev_snap.summary.panel_verdict,
        ModSandboxAttestationPanelVerdict::DenyRevoked
    );
    assert!(!rev_snap.summary.can_admit);
    assert!(rev_snap.revocation_view.is_revoked);
    assert_eq!(rev_snap.revocation_view.total_revocation_rules, 4);
    assert_eq!(rev_snap.revocation_view.hits.len(), 4);
    let scopes: BTreeSet<ModSandboxAttestationRevocationScope> = rev_snap
        .revocation_view
        .hits
        .iter()
        .map(|h| h.scope)
        .collect();
    assert!(scopes.contains(&ModSandboxAttestationRevocationScope::AttestationDigest));
    assert!(scopes.contains(&ModSandboxAttestationRevocationScope::PackageDigest));
    assert!(scopes.contains(&ModSandboxAttestationRevocationScope::ModId));
    assert!(scopes.contains(&ModSandboxAttestationRevocationScope::Issuer));

    // 2. Expired epoch -> DenyExpiredOrInvalidWindow
    let expired_opts =
        ModSandboxAttestationVerifyOptions::at_epoch(201).with_expected_policy(policy.clone());
    let expired_snap = ModSandboxAttestationPanel::verify_and_project(&bundle, &expired_opts, None);
    assert_eq!(
        expired_snap.integrity.epoch_status,
        ModSandboxAttestationEpochStatus::Expired
    );
    assert_eq!(expired_snap.integrity.remaining_valid_epochs, 0);
    assert_eq!(
        expired_snap.summary.panel_verdict,
        ModSandboxAttestationPanelVerdict::DenyExpiredOrInvalidWindow
    );
    assert!(!expired_snap.summary.can_admit);

    // 3. NotYetValid epoch -> DenyExpiredOrInvalidWindow
    let early_opts = ModSandboxAttestationVerifyOptions::at_epoch(50);
    let early_snap = ModSandboxAttestationPanel::verify_and_project(&bundle, &early_opts, None);
    assert_eq!(
        early_snap.integrity.epoch_status,
        ModSandboxAttestationEpochStatus::NotYetValid
    );
    assert_eq!(
        early_snap.summary.panel_verdict,
        ModSandboxAttestationPanelVerdict::DenyExpiredOrInvalidWindow
    );

    // 4. Tampered bundle self-digest + tampered pre-computed verification report -> DenyTampered
    let mut tampered_bundle = bundle.clone();
    tampered_bundle.attestation_digest_blake3[0] ^= 0xff;
    let mut tampered_report =
        verify_mod_sandbox_attestation(&bundle, &ModSandboxAttestationVerifyOptions::at_epoch(150));
    tampered_report.report_digest_blake3[0] ^= 0xaa;

    let tampered_snap = ModSandboxAttestationPanel::project(
        &ModSandboxAttestationPanelInput::new(&tampered_bundle)
            .with_verification_report(&tampered_report),
    );
    assert!(!tampered_snap.integrity.bundle_self_digest_valid);
    assert!(!tampered_snap.integrity.report_self_digest_valid);
    assert!(!tampered_snap.integrity.report_matches_bundle_digest);
    assert_eq!(
        tampered_snap.summary.panel_verdict,
        ModSandboxAttestationPanelVerdict::DenyTampered
    );
    assert!(!tampered_snap.summary.can_admit);
    assert!(tampered_snap.verify_self_digest());
}

#[test]
fn filtering_deterministic_sorting_and_baseline_comparison_diff() {
    let mut policy = ModSandboxQuotaPolicy::strict();
    policy.preset = ModSandboxQuotaPreset::Custom;
    policy.max_file_count = 4;
    policy.max_total_bytes = 2_000;
    policy.max_single_file_bytes = 1_500;
    policy.warning_threshold_bps = 7_500;

    let clean_pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.evolve"),
        vec![ModAuditAssetEntry::new("data/ok.ron", 500).with_content_blake3_hex(hex_digest('a'))],
    );
    let issue_v1 =
        ModSandboxAttestationIssueOptions::new("signer-ci", 100, 500).with_tag("version", "1.0.0");
    let bundle_v1 =
        issue_mod_sandbox_attestation(&clean_pkg, &policy, &issue_v1).expect("issue v1");
    let opts_v1 = ModSandboxAttestationVerifyOptions::at_epoch(150)
        .with_expected_policy(policy.clone())
        .with_expected_package_input(clean_pkg);

    let mut panel = ModSandboxAttestationPanel::new(bundle_v1, opts_v1);
    panel.capture_current_as_baseline();
    let no_change_diff = panel.diff_from_baseline().expect("baseline exists");
    assert!(!no_change_diff.has_changes());
    assert!(!no_change_diff.is_regression());
    assert!(no_change_diff.verify_self_digest());

    // Regressed bundle: introduces warnings + security blocker + revocation + policy drift
    let bad_pkg = ModAuditPackageInput::full_bundle(
        mod_id("community.evolve"),
        vec![
            ModAuditAssetEntry::new("data/ok.ron", 1_600).with_content_blake3_hex(hex_digest('a')),
            ModAuditAssetEntry::new("textures/bad.exe", 100)
                .with_content_blake3_hex(hex_digest('b')),
        ],
    );
    let issue_v2 =
        ModSandboxAttestationIssueOptions::new("signer-ci", 100, 500).with_tag("version", "2.0.0");
    let bundle_v2 = issue_mod_sandbox_attestation(&bad_pkg, &policy, &issue_v2).expect("issue v2");
    let opts_v2 = ModSandboxAttestationVerifyOptions::at_epoch(600)
        .with_expected_policy(ModSandboxQuotaPolicy::standard())
        .with_revocations(ModSandboxRevocationList::new().revoke_issuer("signer-ci"));

    panel.update_bundle(bundle_v2);
    panel.update_verify_options(opts_v2);

    let diff = panel.diff_from_baseline().expect("baseline diff");
    assert!(diff.has_changes());
    assert!(diff.is_regression());
    assert!(diff.verdict_changed);
    assert!(diff.decision_changed);
    assert!(diff.epoch_status_changed);
    assert!(diff.package_digest_changed);
    assert!(diff.attestation_digest_changed);
    assert!(diff.health_score_delta_permille < 0);
    assert!(!diff.added_diagnostics.is_empty());
    assert!(!diff.added_violations.is_empty());
    assert_eq!(diff.added_revocation_hits.len(), 1);
    assert_eq!(
        diff.added_audited_paths,
        vec![String::from("textures/bad.exe")]
    );
    assert_eq!(
        diff.changed_tags.get("version"),
        Some(&(Some(String::from("1.0.0")), Some(String::from("2.0.0"))))
    );
    assert!(diff.verify_self_digest());

    let diff_text = diff.export_text_summary();
    assert!(diff_text.contains("changed=true regression=true"));
    assert!(!diff_text.contains('\r'));
    let diff_json = diff.to_deterministic_json(true).expect("diff json");
    assert!(diff_json.contains("\"diff_digest_blake3\""));
    assert!(!diff_json.contains('\r'));

    // Multi-dimensional filtering & sorting
    let full = panel.snapshot();
    let rev_only =
        full.filtered(&ModSandboxAttestationFilter::new().with_only_revocation_hits(true));
    assert_eq!(rev_only.diagnostics.len(), 1);
    assert_eq!(
        rev_only.diagnostics[0].kind,
        ModSandboxAttestationDiagnosticKind::RevocationHit
    );
    assert!(rev_only.violations.is_empty());
    assert!(rev_only.verify_self_digest());

    let by_kind = full.filtered(
        &ModSandboxAttestationFilter::new()
            .with_sort_order(ModSandboxAttestationSortOrder::KindAscending),
    );
    assert!(
        by_kind
            .diagnostics
            .windows(2)
            .all(|w| w[0].kind <= w[1].kind)
    );
    assert!(
        by_kind
            .violations
            .windows(2)
            .all(|w| w[0].kind <= w[1].kind)
    );

    let by_cat = full.filtered(
        &ModSandboxAttestationFilter::new()
            .with_sort_order(ModSandboxAttestationSortOrder::CategoryThenKind),
    );
    assert!(
        by_cat
            .diagnostics
            .windows(2)
            .all(|w| (w[0].category, w[0].kind) <= (w[1].category, w[1].kind))
    );

    panel.set_filter(
        ModSandboxAttestationFilter::new()
            .with_keyword("bad.exe")
            .with_only_blocking(true),
    );
    let active = panel.active_snapshot();
    assert_eq!(active.violations.len(), 1);
    assert_eq!(
        active.violations[0].path.as_deref(),
        Some("textures/bad.exe")
    );
    panel.clear_filter();
    assert!(panel.filter().is_empty());
}

#[test]
fn cross_input_order_determinism_and_ron_json_roundtrip() {
    let policy = ModSandboxQuotaPolicy::strict();
    let pkg_a = ModAuditPackageInput::full_bundle(
        mod_id("community.order_attest"),
        vec![
            ModAuditAssetEntry::new("textures/b.png", 2048)
                .with_content_blake3_hex(hex_digest('b')),
            ModAuditAssetEntry::new("data/a.ron", 1024).with_content_blake3_hex(hex_digest('a')),
        ],
    );
    let pkg_b = ModAuditPackageInput::full_bundle(
        mod_id("community.order_attest"),
        vec![
            ModAuditAssetEntry::new("./data\\a.ron", 1024).with_content_blake3_hex(hex_digest('a')),
            ModAuditAssetEntry::new("./textures/b.png", 2048)
                .with_content_blake3_hex(hex_digest('b')),
        ],
    );
    let issue_opts = ModSandboxAttestationIssueOptions::new("ci-signer", 10, 50)
        .with_tag("z", "last")
        .with_tag("a", "first");
    let bundle_a = issue_mod_sandbox_attestation(&pkg_a, &policy, &issue_opts).expect("bundle_a");
    let bundle_b = issue_mod_sandbox_attestation(&pkg_b, &policy, &issue_opts).expect("bundle_b");

    let verify_opts = ModSandboxAttestationVerifyOptions::at_epoch(20).with_expected_policy(policy);
    let snap_a = ModSandboxAttestationPanel::verify_and_project(
        &bundle_a,
        &verify_opts,
        Some(String::from("order-check")),
    );
    let snap_b = ModSandboxAttestationPanel::verify_and_project(
        &bundle_b,
        &verify_opts,
        Some(String::from("order-check")),
    );

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
    assert_eq!(
        snap_a.to_canonical_json().expect("json a"),
        snap_b.to_canonical_json().expect("json b")
    );
    assert_eq!(
        snap_a.to_canonical_ron().expect("ron a"),
        snap_b.to_canonical_ron().expect("ron b")
    );

    let diff = diff_mod_sandbox_attestation_panels(&snap_a, &snap_b);
    assert!(!diff.has_changes());
    assert!(diff.verify_self_digest());

    // Reusable-buffer *_into parity & tamper rejection
    let mut json_buf = String::from("stale-prefix");
    snap_a
        .to_canonical_json_into(&mut json_buf)
        .expect("json into");
    assert_eq!(json_buf, snap_a.to_canonical_json().expect("json"));
    assert_eq!(
        ModSandboxAttestationPanelSnapshot::from_json_str(&json_buf).expect("parse json"),
        snap_a
    );

    let mut ron_buf = String::from("stale-prefix");
    snap_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("ron into");
    assert_eq!(ron_buf, snap_a.to_canonical_ron().expect("ron"));
    assert_eq!(
        ModSandboxAttestationPanelSnapshot::from_ron_str(&ron_buf).expect("parse ron"),
        snap_a
    );

    let tampered_json = json_buf.replace("\"order-check\"", "\"tampered\"");
    assert!(ModSandboxAttestationPanelSnapshot::from_json_str(&tampered_json).is_err());

    let bad_schema_ron = ron_buf.replace("schema_version: 1", "schema_version: 99");
    assert!(ModSandboxAttestationPanelSnapshot::from_ron_str(&bad_schema_ron).is_err());
}
