use unbound_engine_assets::{
    MOD_SANDBOX_AUDIT_REPORT_DIGEST_DOMAIN, MOD_SANDBOX_BASIS_POINTS_SCALE,
    MOD_SANDBOX_POLICY_DIGEST_DOMAIN, MOD_SANDBOX_QUOTA_SCHEMA_VERSION, ModAuditAssetEntry,
    ModAuditPackageInput, ModDeltaEntryAction, ModId, ModPackageKind, ModSandboxAuditReport,
    ModSandboxAuditSeverity, ModSandboxAuditVerdict, ModSandboxQuotaError, ModSandboxQuotaPolicy,
    ModSandboxQuotaPreset, ModSandboxViolationKind, audit_mod_sandbox_quota, blake3_hex,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn digest(data: &[u8]) -> String {
    blake3_hex(data)
}

#[test]
fn presets_pass_clean_full_bundle_and_delta_patch() {
    assert_eq!(MOD_SANDBOX_QUOTA_SCHEMA_VERSION, 1);
    assert_eq!(MOD_SANDBOX_BASIS_POINTS_SCALE, 10_000);
    assert!(MOD_SANDBOX_POLICY_DIGEST_DOMAIN.ends_with(b"\0"));
    assert!(MOD_SANDBOX_AUDIT_REPORT_DIGEST_DOMAIN.ends_with(b"\0"));

    let full_input = ModAuditPackageInput::full_bundle(
        mod_id("gameplay.balance"),
        vec![
            ModAuditAssetEntry::new("config/weapons.ron", 4_096)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"weapons-v1")),
            ModAuditAssetEntry::new("textures/icons/sword.png", 16_384)
                .with_mount_domain("mod")
                .with_overrides_baseline(true)
                .with_content_blake3_hex(digest(b"sword-png")),
            ModAuditAssetEntry::new("audio/sfx/hit.ogg", 32_768)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"hit-ogg")),
            ModAuditAssetEntry::new("i18n/zh-cn/items.json", 2_048)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"items-zh")),
            ModAuditAssetEntry::new("data/loot/table.csv", 1_024)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"loot-csv")),
            ModAuditAssetEntry::new("ui/hud/layout.ron", 1_024)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"hud-ron")),
            ModAuditAssetEntry::new("scenes/arena/main.ron", 2_048)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"arena-ron")),
            ModAuditAssetEntry::new("prefabs/hero.ron", 1_024)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"hero-ron")),
        ],
    );

    for preset in [
        ModSandboxQuotaPreset::Strict,
        ModSandboxQuotaPreset::Standard,
        ModSandboxQuotaPreset::Permissive,
    ] {
        let policy = ModSandboxQuotaPolicy::from_preset(preset);
        policy.validate().expect("built-in preset must be valid");
        let report = audit_mod_sandbox_quota(&full_input, &policy).expect("audit succeeds");
        assert_eq!(report.verdict, ModSandboxAuditVerdict::Pass);
        assert!(report.is_passed());
        assert!(!report.is_blocked());
        assert!(!report.has_warnings());
        assert_eq!(report.warning_count, 0);
        assert_eq!(report.block_count, 0);
        assert!(report.violations.is_empty());
        assert!(report.verify_self_digest());
        assert_eq!(report.policy_preset, preset);
        assert_eq!(report.policy_digest_blake3, policy.compute_digest_blake3());
        assert_eq!(report.utilization.file_count, 8);
        assert_eq!(report.utilization.total_bytes, 60_416);
        assert_eq!(report.utilization.largest_file_bytes, 32_768);
        assert_eq!(report.utilization.max_observed_path_depth, 3);
        assert_eq!(report.utilization.override_entry_count, 1);
        assert_eq!(report.utilization.override_ratio_bps, 1_250);
    }

    let delta_input = ModAuditPackageInput::delta_patch(
        mod_id("gameplay.balance"),
        vec![
            ModAuditAssetEntry::new("config/weapons.ron", 8_192)
                .with_mount_domain("mod_patch")
                .with_delta_action(ModDeltaEntryAction::Modify)
                .with_content_blake3_hex(digest(b"weapons-v2")),
            ModAuditAssetEntry::new("textures/icons/legacy.png", 999_999_999)
                .with_mount_domain("mod_patch")
                .with_delta_action(ModDeltaEntryAction::Remove),
        ],
    );

    let strict = ModSandboxQuotaPolicy::strict();
    let delta_report = strict.audit(&delta_input).expect("delta audit succeeds");
    assert_eq!(delta_report.package_kind, ModPackageKind::DeltaPatch);
    assert_eq!(delta_report.verdict, ModSandboxAuditVerdict::Pass);
    assert_eq!(delta_report.utilization.file_count, 2);
    assert_eq!(delta_report.utilization.total_bytes, 8_192);
    assert_eq!(delta_report.utilization.largest_file_bytes, 8_192);
    assert!(delta_report.verify_self_digest());
}

#[test]
fn detects_warning_threshold_and_all_blocking_security_and_quota_violations() {
    // 1. Warning-only verdict when utilization reaches warning threshold without exceeding hard limits.
    let mut warn_policy = ModSandboxQuotaPolicy::standard();
    warn_policy.preset = ModSandboxQuotaPreset::Custom;
    warn_policy.max_file_count = 10;
    warn_policy.max_total_bytes = 1_000;
    warn_policy.max_single_file_bytes = 1_000;
    warn_policy.warning_threshold_bps = 8_000;

    let warn_input = ModAuditPackageInput::full_bundle(
        mod_id("ui.warn"),
        vec![ModAuditAssetEntry::new("ui/panel.ron", 850).with_mount_domain("mod")],
    );
    let warn_report = audit_mod_sandbox_quota(&warn_input, &warn_policy).expect("warn audit");
    assert_eq!(warn_report.verdict, ModSandboxAuditVerdict::Warn);
    assert!(!warn_report.is_passed());
    assert!(!warn_report.is_blocked());
    assert!(warn_report.has_warnings());
    assert_eq!(warn_report.block_count, 0);
    assert!(warn_report.warning_count >= 1);
    assert_eq!(warn_report.utilization.total_bytes_bps, 8_500);
    assert!(warn_report.violations.iter().all(|v| {
        v.kind == ModSandboxViolationKind::QuotaWarningThresholdReached
            && v.severity == ModSandboxAuditSeverity::Warning
    }));

    // 2. Blocking violations across every security boundary and quota category.
    let mut tight_policy = ModSandboxQuotaPolicy::strict();
    tight_policy.preset = ModSandboxQuotaPreset::Custom;
    tight_policy.max_file_count = 3;
    tight_policy.max_total_bytes = 1_000;
    tight_policy.max_single_file_bytes = 500;
    tight_policy.max_path_depth = 3;
    tight_policy.max_override_ratio_bps = 1_000;
    tight_policy.require_content_digest = true;

    let bad_input = ModAuditPackageInput::full_bundle(
        mod_id("evil.pack"),
        vec![
            // Path traversal
            ModAuditAssetEntry::new("../escape.ron", 10)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"1")),
            // Engine reserved namespace + forbidden prefix
            ModAuditAssetEntry::new("engine/internal/core.ron", 10)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"2")),
            // Windows reserved device name
            ModAuditAssetEntry::new("config/CON.ron", 10)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"3")),
            // Depth exceeded (5 > 3) + disallowed extension (.exe) + forbidden mount domain
            ModAuditAssetEntry::new("assets/a/b/c/payload.exe", 600)
                .with_mount_domain("engine_internal")
                .with_overrides_baseline(true)
                .with_content_blake3_hex("NOT-A-VALID-HEX-DIGEST"),
            // Duplicate canonical path (both normalize to textures/hero.png) + missing digest
            ModAuditAssetEntry::new("textures/hero.png", 300)
                .with_mount_domain("mod")
                .with_overrides_baseline(true),
            ModAuditAssetEntry::new("./textures\\hero.png", 300)
                .with_mount_domain("mod")
                .with_overrides_baseline(true)
                .with_content_blake3_hex(digest(b"hero")),
            // Prefix outside strict allowlist
            ModAuditAssetEntry::new("scripts/custom.ron", 50)
                .with_mount_domain("mod")
                .with_content_blake3_hex(digest(b"custom")),
        ],
    );

    let bad_report = audit_mod_sandbox_quota(&bad_input, &tight_policy).expect("bad audit");
    assert_eq!(bad_report.verdict, ModSandboxAuditVerdict::Block);
    assert!(bad_report.is_blocked());
    assert!(bad_report.verify_self_digest());

    for expected_kind in [
        ModSandboxViolationKind::FileCountQuotaExceeded,
        ModSandboxViolationKind::TotalBytesQuotaExceeded,
        ModSandboxViolationKind::OverrideRatioQuotaExceeded,
        ModSandboxViolationKind::SingleFileSizeExceeded,
        ModSandboxViolationKind::PathDepthExceeded,
        ModSandboxViolationKind::DisallowedExtension,
        ModSandboxViolationKind::ForbiddenMountPrefix,
        ModSandboxViolationKind::PathTraversalOrReserved,
        ModSandboxViolationKind::DuplicateCanonicalPath,
        ModSandboxViolationKind::InvalidContentDigest,
    ] {
        assert!(
            bad_report.violation_counts.contains_key(&expected_kind),
            "expected violation kind {expected_kind:?} in report: {:?}",
            bad_report.violations
        );
    }
}

#[test]
fn ron_json_roundtrip_into_buffers_and_cross_input_order_determinism() {
    let policy = ModSandboxQuotaPolicy::strict();

    let policy_ron = policy.to_canonical_ron().expect("policy ron");
    let mut policy_ron_buf = String::from("stale-prefix");
    policy
        .to_canonical_ron_into(&mut policy_ron_buf)
        .expect("policy ron into");
    assert_eq!(policy_ron_buf, policy_ron);
    assert!(!policy_ron.contains('\r'));
    assert_eq!(
        ModSandboxQuotaPolicy::from_ron_str(&policy_ron).expect("policy from ron"),
        policy
    );

    let policy_json_pretty = policy.to_deterministic_json(true);
    let mut policy_json_buf = String::from("stale-json");
    policy.to_deterministic_json_into(&mut policy_json_buf, true);
    assert_eq!(policy_json_buf, policy_json_pretty);
    assert_eq!(
        ModSandboxQuotaPolicy::from_json_str(&policy_json_pretty).expect("policy from json"),
        policy
    );

    let policy_json_compact = policy.to_deterministic_json(false);
    policy.to_deterministic_json_into(&mut policy_json_buf, false);
    assert_eq!(policy_json_buf, policy_json_compact);
    assert_eq!(
        ModSandboxQuotaPolicy::from_json_str(&policy_json_compact)
            .expect("policy from compact json"),
        policy
    );

    let entries_a = vec![
        ModAuditAssetEntry::new("textures/a.png", 1_024)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest(b"a")),
        ModAuditAssetEntry::new("audio/b.ogg", 2_048)
            .with_mount_domain("mod")
            .with_overrides_baseline(true)
            .with_content_blake3_hex(digest(b"b")),
        ModAuditAssetEntry::new("./textures\\a.png", 512)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest(b"a-dup")),
        ModAuditAssetEntry::new("../escape.ron", 64)
            .with_mount_domain("mod")
            .with_content_blake3_hex("bad-hex"),
        ModAuditAssetEntry::new("config/c.ron", 4_096)
            .with_mount_domain("mod")
            .with_content_blake3_hex(digest(b"c")),
    ];
    let mut entries_b = entries_a.clone();
    entries_b.reverse();

    let report_a = audit_mod_sandbox_quota(
        &ModAuditPackageInput::full_bundle(mod_id("det.order"), entries_a),
        &policy,
    )
    .expect("report a");
    let report_b = audit_mod_sandbox_quota(
        &ModAuditPackageInput::full_bundle(mod_id("det.order"), entries_b),
        &policy,
    )
    .expect("report b");

    assert_eq!(report_a, report_b);
    assert_eq!(report_a.report_digest_blake3, report_b.report_digest_blake3);

    let ron_a = report_a.to_canonical_ron().expect("ron a");
    let ron_b = report_b.to_canonical_ron().expect("ron b");
    assert_eq!(ron_a, ron_b);

    let mut ron_into = String::from("garbage");
    report_a
        .to_canonical_ron_into(&mut ron_into)
        .expect("ron into");
    assert_eq!(ron_into, ron_a);
    assert_eq!(
        ModSandboxAuditReport::from_ron_str(&ron_a).expect("report from ron"),
        report_a
    );

    let json_pretty_a = report_a.to_deterministic_json(true);
    let json_pretty_b = report_b.to_deterministic_json(true);
    assert_eq!(json_pretty_a, json_pretty_b);

    let mut json_into = String::from("garbage");
    report_a.to_deterministic_json_into(&mut json_into, true);
    assert_eq!(json_into, json_pretty_a);
    assert_eq!(
        ModSandboxAuditReport::from_json_str(&json_pretty_a).expect("report from pretty json"),
        report_a
    );

    let json_compact_a = report_a.to_deterministic_json(false);
    report_a.to_deterministic_json_into(&mut json_into, false);
    assert_eq!(json_into, json_compact_a);
    assert_eq!(
        ModSandboxAuditReport::from_json_str(&json_compact_a).expect("report from compact json"),
        report_a
    );

    // Tampering with serialized report digest is rejected on deserialization.
    let tampered_json = json_compact_a.replace(
        &report_a.report_digest_hex(),
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert!(matches!(
        ModSandboxAuditReport::from_json_str(&tampered_json),
        Err(ModSandboxQuotaError::SelfDigestMismatch { .. })
    ));

    // Invalid policy is rejected.
    let mut invalid_policy = ModSandboxQuotaPolicy::standard();
    invalid_policy.max_single_file_bytes = invalid_policy.max_total_bytes + 1;
    assert!(matches!(
        invalid_policy.validate(),
        Err(ModSandboxQuotaError::InvalidPolicy { .. })
    ));
}
