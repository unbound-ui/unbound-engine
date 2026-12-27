use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    MAX_MOD_SANDBOX_ATTESTATION_BYTES, MOD_MANIFEST_SCHEMA_VERSION,
    MOD_SANDBOX_ATTESTATION_BUNDLE_DIGEST_DOMAIN, MOD_SANDBOX_ATTESTATION_PACKAGE_DIGEST_DOMAIN,
    MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION, MOD_SANDBOX_ATTESTATION_VERIFY_REPORT_DIGEST_DOMAIN,
    ModAuditAssetEntry, ModAuditPackageInput, ModBundlePackOptions, ModCapability,
    ModDeltaFileDigest, ModDeltaManifest, ModFileDigest, ModId, ModIntegrityAlgorithm,
    ModIntegrityManifest, ModManifest, ModPackageKind, ModSandboxAttestationBundle,
    ModSandboxAttestationDecision, ModSandboxAttestationDiagnosticKind,
    ModSandboxAttestationDiagnosticSeverity, ModSandboxAttestationError,
    ModSandboxAttestationIssueOptions, ModSandboxAttestationVerificationReport,
    ModSandboxAttestationVerifyOptions, ModSandboxAuditSeverity, ModSandboxAuditVerdict,
    ModSandboxQuotaPolicy, ModSandboxQuotaPreset, ModSandboxRevocationList, ModSandboxViolation,
    ModSandboxViolationKind, ModSemVer, audit_input_from_mod_bundle,
    audit_input_from_mod_delta_plan, blake3_hex, compute_audit_package_digest_blake3,
    compute_audit_package_digest_blake3_into, issue_mod_sandbox_attestation,
    issue_mod_sandbox_attestation_for_bundle, issue_mod_sandbox_attestation_for_delta_plan,
    pack_mod_bundle, plan_mod_delta, sha256_hex, verify_mod_sandbox_attestation,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn digest_hex(data: &[u8]) -> String {
    blake3_hex(data)
}

fn build_manifest(id: &str, version: ModSemVer, files: &[(&str, &[u8])]) -> ModManifest {
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
        integrity_files.insert(
            (*path).to_owned(),
            ModFileDigest {
                bytes: bytes.len() as u64,
                sha256: sha256_hex(bytes),
                blake3: Some(blake3_hex(bytes)),
            },
        );
    }
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: mod_id(id),
        name: format!("Attestation Test Mod {id}"),
        version,
        engine_compat: String::from(">=0.1.0, <1.0.0"),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: integrity_files,
            bundle_sha256: None,
        },
    }
}

fn build_delta_manifest(id: &str, version: ModSemVer, files: &[(&str, &[u8])]) -> ModDeltaManifest {
    ModDeltaManifest::build(
        mod_id(id),
        version,
        files
            .iter()
            .map(|(path, bytes)| ModDeltaFileDigest::from_bytes(*path, bytes)),
    )
    .expect("valid delta manifest")
}

#[test]
fn full_bundle_and_delta_patch_attestation_issue_and_offline_verify_pass() {
    assert_eq!(MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION, 1);
    assert_eq!(MAX_MOD_SANDBOX_ATTESTATION_BYTES, 8 * 1024 * 1024);
    assert!(MOD_SANDBOX_ATTESTATION_PACKAGE_DIGEST_DOMAIN.ends_with(b"\0"));
    assert!(MOD_SANDBOX_ATTESTATION_BUNDLE_DIGEST_DOMAIN.ends_with(b"\0"));
    assert!(MOD_SANDBOX_ATTESTATION_VERIFY_REPORT_DIGEST_DOMAIN.ends_with(b"\0"));

    let files: &[(&str, &[u8])] = &[
        ("config/weapons.ron", b"sword: 12\nbow: 9\n"),
        ("textures/icons/sword.png", b"png-icon-payload-01"),
        ("audio/sfx/hit.ogg", b"ogg-hit-payload-02"),
        ("i18n/zh-cn/items.json", b"{\"sword\":\"iron\"}\n"),
        ("ui/hud/layout.ron", b"(hud: true)\n"),
        ("data/loot/table.csv", b"id,weight\n1,10\n"),
    ];
    let manifest = build_manifest("gameplay.balance", ModSemVer::new(1, 0, 0), files);
    let mod_bundle = pack_mod_bundle(
        &manifest,
        files.iter().map(|(p, b)| (*p, *b)),
        &ModBundlePackOptions::default(),
    )
    .expect("pack mod bundle");

    let mut baselines = BTreeSet::new();
    baselines.insert(String::from("textures/icons/sword.png"));

    let strict = ModSandboxQuotaPolicy::strict();
    let issue_opts = ModSandboxAttestationIssueOptions::new("ci-auditor-v1", 100, 500)
        .with_tag("channel", "stable")
        .with_tag("build", "spec-293");

    let attestation = issue_mod_sandbox_attestation_for_bundle(
        &mod_bundle,
        "mod",
        &baselines,
        &strict,
        &issue_opts,
    )
    .expect("issue bundle attestation");

    assert_eq!(attestation.package_kind, ModPackageKind::FullBundle);
    assert_eq!(attestation.verdict, ModSandboxAuditVerdict::Pass);
    assert!(attestation.is_passed());
    assert!(!attestation.is_blocked());
    assert!(!attestation.has_warnings());
    assert_eq!(attestation.warning_count, 0);
    assert_eq!(attestation.block_count, 0);
    assert!(attestation.warnings.is_empty());
    assert!(attestation.blockers.is_empty());
    assert!(attestation.verify_self_digest());
    assert_eq!(attestation.package_digest_hex(), mod_bundle.bundle_blake3);
    assert_eq!(
        attestation.policy_digest_blake3,
        strict.compute_digest_blake3()
    );

    let (expected_input, expected_bundle_digest) =
        audit_input_from_mod_bundle(&mod_bundle, "mod", &baselines).expect("extract bundle input");
    let verify_opts = ModSandboxAttestationVerifyOptions::at_epoch(250)
        .with_expected_policy(strict.clone())
        .with_expected_package_digest(expected_bundle_digest)
        .with_expected_package_input(expected_input);

    let report = attestation.verify_offline(&verify_opts);
    assert_eq!(report.decision, ModSandboxAttestationDecision::Allow);
    assert!(report.is_allowed());
    assert!(!report.is_denied());
    assert_eq!(report.error_count, 0);
    assert_eq!(report.warning_count, 0);
    assert!(report.diagnostics.is_empty());
    assert!(report.verify_self_digest());

    let base_delta = build_delta_manifest(
        "gameplay.balance",
        ModSemVer::new(1, 0, 0),
        &[
            ("config/weapons.ron", b"sword: 12\nbow: 9\n"),
            ("textures/icons/old.png", b"legacy-icon"),
        ],
    );
    let target_delta = build_delta_manifest(
        "gameplay.balance",
        ModSemVer::new(1, 1, 0),
        &[
            ("config/weapons.ron", b"sword: 15\nbow: 11\n"),
            ("audio/sfx/parry.ogg", b"parry-sfx-bytes"),
            ("data/drop_table.csv", b"id,weight\n1,10\n"),
            ("ui/hud.ron", b"(hud: true)\n"),
            ("scenes/arena.ron", b"(arena: 1)\n"),
            ("prefabs/boss.ron", b"(hp: 500)\n"),
            ("i18n/en-us/items.json", b"{\"sword\":\"steel\"}\n"),
            ("textures/icons/new.png", b"new-icon-bytes"),
            ("assets/extra_a.txt", b"extra-a"),
            ("assets/extra_b.txt", b"extra-b"),
        ],
    );
    let delta_plan = plan_mod_delta(&base_delta, &target_delta).expect("plan delta");
    let delta_att = issue_mod_sandbox_attestation_for_delta_plan(
        &delta_plan,
        "mod_patch",
        &strict,
        &issue_opts,
    )
    .expect("issue delta attestation");

    assert_eq!(delta_att.package_kind, ModPackageKind::DeltaPatch);
    assert_eq!(delta_att.verdict, ModSandboxAuditVerdict::Pass);
    assert_eq!(
        delta_att.package_digest_blake3,
        delta_plan.plan_digest_blake3
    );
    assert!(delta_att.verify_self_digest());

    let (delta_input, delta_digest) = audit_input_from_mod_delta_plan(&delta_plan, "mod_patch");
    let delta_verify_opts = ModSandboxAttestationVerifyOptions::at_epoch(100)
        .with_expected_policy(strict)
        .with_expected_package_digest(delta_digest)
        .with_expected_package_input(delta_input);
    let delta_report = verify_mod_sandbox_attestation(&delta_att, &delta_verify_opts);
    assert_eq!(delta_report.decision, ModSandboxAttestationDecision::Allow);
    assert!(delta_report.diagnostics.is_empty());
    assert!(delta_report.verify_self_digest());
}

#[test]
fn offline_verifier_blocks_drift_tampering_expiry_omissions_revocations_and_ordering() {
    let mut warn_policy = ModSandboxQuotaPolicy::standard();
    warn_policy.preset = ModSandboxQuotaPreset::Custom;
    warn_policy.max_file_count = 10;
    warn_policy.max_total_bytes = 1_000;
    warn_policy.max_single_file_bytes = 1_000;
    warn_policy.warning_threshold_bps = 8_000;

    let warn_input = ModAuditPackageInput::full_bundle(
        mod_id("ui.warning_pack"),
        vec![
            ModAuditAssetEntry::new("ui/panel.ron", 850)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest_hex(b"panel-ron")),
        ],
    );
    let issue_opts = ModSandboxAttestationIssueOptions::new("auditor-alpha", 10, 50);
    let warn_att =
        issue_mod_sandbox_attestation(&warn_input, &warn_policy, &issue_opts).expect("warn att");
    assert_eq!(warn_att.verdict, ModSandboxAuditVerdict::Warn);
    assert_eq!(warn_att.warning_count, 2);
    assert_eq!(warn_att.block_count, 0);

    let warn_allow_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20)
            .with_allow_warnings(true)
            .with_expected_policy(warn_policy.clone())
            .with_expected_package_input(warn_input.clone()),
    );
    assert_eq!(
        warn_allow_report.decision,
        ModSandboxAttestationDecision::AllowWithWarnings
    );
    assert!(warn_allow_report.is_allowed());
    assert!(
        warn_allow_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::VerdictHasWarnings)
    );
    assert_eq!(warn_allow_report.error_count, 0);
    assert_eq!(warn_allow_report.warning_count, 1);

    let warn_deny_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20)
            .with_allow_warnings(false)
            .with_expected_policy(warn_policy.clone())
            .with_expected_package_input(warn_input.clone()),
    );
    assert_eq!(
        warn_deny_report.decision,
        ModSandboxAttestationDecision::Deny
    );
    assert!(warn_deny_report.is_denied());
    assert!(
        warn_deny_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::VerdictHasWarnings)
    );

    let mut drifted_policy = warn_policy.clone();
    drifted_policy.max_total_bytes = 2_000;
    let drift_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20).with_expected_policy(drifted_policy),
    );
    assert!(drift_report.is_denied());
    assert!(drift_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::PolicyDrift));

    let tampered_pkg_input = ModAuditPackageInput::full_bundle(
        mod_id("ui.warning_pack"),
        vec![
            ModAuditAssetEntry::new("ui/panel.ron", 850)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest_hex(b"panel-ron-tampered")),
        ],
    );
    let pkg_mismatch_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20)
            .with_expected_package_input(tampered_pkg_input),
    );
    assert!(pkg_mismatch_report.is_denied());
    assert!(
        pkg_mismatch_report
            .has_diagnostic(ModSandboxAttestationDiagnosticKind::PackageDigestMismatch)
    );

    let mut self_tampered = warn_att.clone();
    self_tampered.valid_until_epoch = 999;
    let self_tamper_report =
        self_tampered.verify_offline(&ModSandboxAttestationVerifyOptions::at_epoch(20));
    assert!(self_tamper_report.is_denied());
    assert!(
        self_tamper_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::SelfDigestTampered)
    );

    let expired_report = warn_att.verify_offline(&ModSandboxAttestationVerifyOptions::at_epoch(51));
    assert!(expired_report.is_denied());
    assert!(expired_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::ExpiredEpoch));

    let not_yet_valid_report =
        warn_att.verify_offline(&ModSandboxAttestationVerifyOptions::at_epoch(9));
    assert!(not_yet_valid_report.is_denied());
    assert!(
        not_yet_valid_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::NotYetValidEpoch)
    );

    let mut inverted = warn_att.clone();
    inverted.issued_epoch = 60;
    inverted.valid_until_epoch = 50;
    inverted.attestation_digest_blake3 = inverted.compute_digest_blake3();
    let inverted_report =
        inverted.verify_offline(&ModSandboxAttestationVerifyOptions::at_epoch(55));
    assert!(inverted_report.is_denied());
    assert!(
        inverted_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::EpochWindowInverted)
    );

    let rev_by_att = ModSandboxRevocationList::new()
        .revoke_attestation_digest(warn_att.attestation_digest_hex().to_ascii_uppercase());
    let rev_att_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20).with_revocations(rev_by_att),
    );
    assert!(rev_att_report.is_denied());
    assert!(rev_att_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::RevocationHit));

    let rev_by_pkg =
        ModSandboxRevocationList::new().revoke_package_digest(warn_att.package_digest_hex());
    let rev_pkg_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20).with_revocations(rev_by_pkg),
    );
    assert!(rev_pkg_report.is_denied());
    assert!(rev_pkg_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::RevocationHit));

    let rev_by_mod = ModSandboxRevocationList::new().revoke_mod_id(mod_id("ui.warning_pack"));
    let rev_mod_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20).with_revocations(rev_by_mod),
    );
    assert!(rev_mod_report.is_denied());
    assert!(rev_mod_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::RevocationHit));

    let rev_by_issuer = ModSandboxRevocationList::new().revoke_issuer("auditor-alpha");
    let rev_issuer_report = warn_att.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20).with_revocations(rev_by_issuer),
    );
    assert!(rev_issuer_report.is_denied());
    assert!(rev_issuer_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::RevocationHit));

    let strict = ModSandboxQuotaPolicy::strict();
    let blocked_input = ModAuditPackageInput::full_bundle(
        mod_id("bad.mod"),
        vec![
            ModAuditAssetEntry::new("engine/internal/secret.ron", 64)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest_hex(b"secret")),
            ModAuditAssetEntry::new("config/payload.exe", 64)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest_hex(b"exe")),
        ],
    );
    let blocked_att =
        issue_mod_sandbox_attestation(&blocked_input, &strict, &issue_opts).expect("blocked att");
    assert_eq!(blocked_att.verdict, ModSandboxAuditVerdict::Block);
    assert!(blocked_att.block_count >= 2);

    let mut omitted = blocked_att.clone();
    omitted.blockers.pop();
    omitted.block_count = omitted.blockers.len() as u64;
    omitted.attestation_digest_blake3 = omitted.compute_digest_blake3();
    let omitted_report = omitted.verify_offline(
        &ModSandboxAttestationVerifyOptions::at_epoch(20)
            .with_expected_policy(strict)
            .with_expected_package_input(blocked_input),
    );
    assert!(omitted_report.is_denied());
    assert!(omitted_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::BlockerOmitted));
    assert!(omitted_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::VerdictBlocked));

    let mut non_canonical = blocked_att.clone();
    non_canonical.blockers.reverse();
    non_canonical.attestation_digest_blake3 = non_canonical.compute_digest_blake3();
    let non_canon_report =
        non_canonical.verify_offline(&ModSandboxAttestationVerifyOptions::at_epoch(20));
    assert!(non_canon_report.is_denied());
    assert!(
        non_canon_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering)
    );

    let mut dup_warnings = warn_att;
    dup_warnings.warnings.push(ModSandboxViolation {
        kind: ModSandboxViolationKind::QuotaWarningThresholdReached,
        severity: ModSandboxAuditSeverity::Warning,
        path: None,
        detail: dup_warnings.warnings[0].detail.clone(),
    });
    dup_warnings.warning_count = dup_warnings.warnings.len() as u64;
    dup_warnings.attestation_digest_blake3 = dup_warnings.compute_digest_blake3();
    let dup_report = dup_warnings.verify_offline(&ModSandboxAttestationVerifyOptions::at_epoch(20));
    assert!(dup_report.is_denied());
    assert!(dup_report.has_diagnostic(ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering));
    assert!(
        dup_report
            .diagnostics
            .iter()
            .any(|d| d.severity == ModSandboxAttestationDiagnosticSeverity::Error)
    );

    assert!(matches!(
        issue_mod_sandbox_attestation(
            &ModAuditPackageInput::full_bundle(mod_id("bad.epoch"), vec![]),
            &ModSandboxQuotaPolicy::standard(),
            &ModSandboxAttestationIssueOptions::new("issuer", 100, 99),
        ),
        Err(ModSandboxAttestationError::InvalidEpochWindow {
            issued_epoch: 100,
            valid_until_epoch: 99
        })
    ));
}

#[test]
fn cross_order_crlf_lf_determinism_ron_json_roundtrip_and_zero_realloc_into() {
    let policy = ModSandboxQuotaPolicy::strict();

    let entries_a = vec![
        ModAuditAssetEntry::new("textures/a.png", 1_024)
            .with_mount_domain("MOD")
            .with_content_blake3_hex(digest_hex(b"a")),
        ModAuditAssetEntry::new("audio/b.ogg", 2_048)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest_hex(b"b")),
        ModAuditAssetEntry::new("./config\\c.ron", 512)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest_hex(b"c")),
        ModAuditAssetEntry::new("i18n/zh-cn/d.json", 256)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest_hex(b"d")),
    ];
    let mut entries_b = vec![
        ModAuditAssetEntry::new("i18n/zh-cn/d.json", 256)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest_hex(b"d")),
        ModAuditAssetEntry::new("config/c.ron", 512)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest_hex(b"c")),
        ModAuditAssetEntry::new("audio/b.ogg", 2_048)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest_hex(b"b")),
        ModAuditAssetEntry::new("./textures\\a.png", 1_024)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest_hex(b"a")),
    ];
    entries_b.reverse();

    let input_a = ModAuditPackageInput::full_bundle(mod_id("det.attestation"), entries_a);
    let input_b = ModAuditPackageInput::full_bundle(mod_id("det.attestation"), entries_b);

    let mut pkg_scratch = Vec::with_capacity(4096);
    let pkg_ptr = pkg_scratch.as_ptr();
    let pkg_cap = pkg_scratch.capacity();
    let digest_a_into = compute_audit_package_digest_blake3_into(&input_a, &mut pkg_scratch);
    assert_eq!(pkg_scratch.as_ptr(), pkg_ptr);
    assert_eq!(pkg_scratch.capacity(), pkg_cap);
    assert_eq!(digest_a_into, compute_audit_package_digest_blake3(&input_a));
    assert_eq!(digest_a_into, compute_audit_package_digest_blake3(&input_b));

    let opts_lf = ModSandboxAttestationIssueOptions::new("ci-auditor", 10, 100)
        .with_tag("notes", "line1\nline2\n");
    let opts_crlf = ModSandboxAttestationIssueOptions::new("ci-auditor", 10, 100)
        .with_tag("notes", "line1\r\nline2\r\n");

    let bundle_a = issue_mod_sandbox_attestation(&input_a, &policy, &opts_lf).expect("bundle a");
    let bundle_b = issue_mod_sandbox_attestation(&input_b, &policy, &opts_crlf).expect("bundle b");

    assert_eq!(bundle_a, bundle_b);
    assert_eq!(
        bundle_a.attestation_digest_blake3,
        bundle_b.attestation_digest_blake3
    );

    let mut bytes_buf = Vec::with_capacity(8192);
    let bytes_ptr = bytes_buf.as_ptr();
    let bytes_cap = bytes_buf.capacity();
    let computed_into = bundle_a.compute_digest_blake3_into(&mut bytes_buf);
    assert_eq!(bytes_buf.as_ptr(), bytes_ptr);
    assert_eq!(bytes_buf.capacity(), bytes_cap);
    assert_eq!(computed_into, bundle_a.attestation_digest_blake3);

    let ron_a = bundle_a.to_canonical_ron().expect("bundle ron");
    let ron_b = bundle_b.to_canonical_ron().expect("bundle b ron");
    assert_eq!(ron_a, ron_b);
    assert!(!ron_a.contains('\r'));

    let mut ron_buf = String::with_capacity(ron_a.len() + 256);
    ron_buf.push_str("stale-prefix");
    let ron_ptr = ron_buf.as_ptr();
    let ron_cap = ron_buf.capacity();
    bundle_a
        .to_canonical_ron_into(&mut ron_buf)
        .expect("bundle ron into");
    assert_eq!(ron_buf.as_ptr(), ron_ptr);
    assert_eq!(ron_buf.capacity(), ron_cap);
    assert_eq!(ron_buf, ron_a);

    let ron_crlf = ron_a.replace('\n', "\r\n");
    let parsed_ron_lf = ModSandboxAttestationBundle::from_ron_str(&ron_a).expect("from ron lf");
    let parsed_ron_crlf =
        ModSandboxAttestationBundle::from_ron_str(&ron_crlf).expect("from ron crlf");
    assert_eq!(parsed_ron_lf, bundle_a);
    assert_eq!(parsed_ron_crlf, bundle_a);
    assert_eq!(parsed_ron_crlf.to_canonical_ron().expect("re-ron"), ron_a);

    let json_pretty = bundle_a.to_deterministic_json(true);
    assert!(!json_pretty.contains('\r'));
    let mut json_buf = String::with_capacity(json_pretty.len() + 256);
    json_buf.push_str("stale-json");
    let json_ptr = json_buf.as_ptr();
    let json_cap = json_buf.capacity();
    bundle_a.to_deterministic_json_into(&mut json_buf, true);
    assert_eq!(json_buf.as_ptr(), json_ptr);
    assert_eq!(json_buf.capacity(), json_cap);
    assert_eq!(json_buf, json_pretty);

    let json_pretty_crlf = json_pretty.replace('\n', "\r\n");
    let parsed_json_pretty =
        ModSandboxAttestationBundle::from_json_str(&json_pretty).expect("from json pretty");
    let parsed_json_crlf =
        ModSandboxAttestationBundle::from_json_str(&json_pretty_crlf).expect("from json crlf");
    assert_eq!(parsed_json_pretty, bundle_a);
    assert_eq!(parsed_json_crlf, bundle_a);
    assert_eq!(parsed_json_crlf.to_deterministic_json(true), json_pretty);

    let json_compact = bundle_a.to_deterministic_json(false);
    bundle_a.to_deterministic_json_into(&mut json_buf, false);
    assert_eq!(json_buf.as_ptr(), json_ptr);
    assert_eq!(json_buf.capacity(), json_cap);
    assert_eq!(json_buf, json_compact);
    assert_eq!(
        ModSandboxAttestationBundle::from_json_str(&json_compact).expect("from json compact"),
        bundle_a
    );

    let tampered_json = json_compact.replace(
        &bundle_a.attestation_digest_hex(),
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert!(matches!(
        ModSandboxAttestationBundle::from_json_str(&tampered_json),
        Err(ModSandboxAttestationError::SelfDigestMismatch { .. })
    ));
    let unverified = ModSandboxAttestationBundle::from_json_str_unverified(&tampered_json)
        .expect("from_json_str_unverified");
    let tamper_verify =
        unverified.verify_offline(&ModSandboxAttestationVerifyOptions::at_epoch(50));
    assert!(tamper_verify.is_denied());
    assert!(tamper_verify.has_diagnostic(ModSandboxAttestationDiagnosticKind::SelfDigestTampered));

    let rep_ron = tamper_verify.to_canonical_ron().expect("report ron");
    assert!(!rep_ron.contains('\r'));
    let mut rep_ron_buf = String::with_capacity(rep_ron.len() + 256);
    let rep_ron_ptr = rep_ron_buf.as_ptr();
    let rep_ron_cap = rep_ron_buf.capacity();
    tamper_verify
        .to_canonical_ron_into(&mut rep_ron_buf)
        .expect("report ron into");
    assert_eq!(rep_ron_buf.as_ptr(), rep_ron_ptr);
    assert_eq!(rep_ron_buf.capacity(), rep_ron_cap);
    assert_eq!(rep_ron_buf, rep_ron);
    assert_eq!(
        ModSandboxAttestationVerificationReport::from_ron_str(&rep_ron.replace('\n', "\r\n"))
            .expect("report from ron crlf"),
        tamper_verify
    );

    let rep_json = tamper_verify.to_deterministic_json(true);
    let mut rep_json_buf = String::with_capacity(rep_json.len() + 256);
    let rep_json_ptr = rep_json_buf.as_ptr();
    let rep_json_cap = rep_json_buf.capacity();
    tamper_verify.to_deterministic_json_into(&mut rep_json_buf, true);
    assert_eq!(rep_json_buf.as_ptr(), rep_json_ptr);
    assert_eq!(rep_json_buf.capacity(), rep_json_cap);
    assert_eq!(rep_json_buf, rep_json);
    assert_eq!(
        ModSandboxAttestationVerificationReport::from_json_str(&rep_json.replace('\n', "\r\n"))
            .expect("report from json crlf"),
        tamper_verify
    );

    let rep_json_compact = tamper_verify.to_deterministic_json(false);
    tamper_verify.to_deterministic_json_into(&mut rep_json_buf, false);
    assert_eq!(rep_json_buf, rep_json_compact);
    assert_eq!(
        ModSandboxAttestationVerificationReport::from_json_str(&rep_json_compact)
            .expect("report from compact json"),
        tamper_verify
    );
}
