use std::collections::BTreeSet;

use unbound_engine_assets::{
    MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION, ModCapabilityPolicyEntry,
    ModCapabilityPolicyEntryDelta, ModCapabilityPolicyManifest, ModCapabilityPolicyPatch,
    ModCapabilityPolicyPatchError, ModCapabilityPolicyPreflightOptions,
    ModCapabilityPolicyPreflightReport, ModCapabilityPolicyRollbackPlan, ModHostApiCapability,
    ModHostCapabilityDelta, ModId, ModPolicyDeltaOpKind, ModPolicyDomainDelta,
    ModPolicyPatchDiagnosticCode, ModPolicyScopeDelta, ModPolicySetOpKind, ModScriptBudgetDelta,
    ModScriptBudgetPolicy, apply_mod_capability_policy_patch,
    apply_mod_capability_policy_patch_with_options, apply_mod_capability_policy_rollback,
    plan_mod_capability_policy_patch, preflight_mod_capability_policy_patch,
    preflight_mod_capability_policy_patch_with_options, validate_policy_fs_scope,
    validate_policy_network_domain,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn entry(
    id: &str,
    fs_read: &[&str],
    fs_write: &[&str],
    domains: &[&str],
    budget: ModScriptBudgetPolicy,
    caps: &[ModHostApiCapability],
) -> ModCapabilityPolicyEntry {
    ModCapabilityPolicyEntry {
        mod_id: mod_id(id),
        fs_read_scopes: fs_read.iter().map(|s| (*s).to_owned()).collect(),
        fs_write_scopes: fs_write.iter().map(|s| (*s).to_owned()).collect(),
        network_domain_allowlist: domains.iter().map(|d| (*d).to_owned()).collect(),
        script_budget: budget,
        host_capabilities: caps.iter().copied().collect(),
    }
}

fn budget(ops: u64, heap: u64, frame_us: u64, depth: u32) -> ModScriptBudgetPolicy {
    ModScriptBudgetPolicy {
        max_ops_per_tick: ops,
        max_heap_bytes: heap,
        max_frame_budget_us: frame_us,
        max_call_depth: depth,
    }
}

#[test]
fn end_to_end_plan_preflight_atomic_apply_and_rollback_lifecycle() {
    let base = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "core.weapons",
            &["mods/core.weapons/assets", "shared/tables"],
            &["saves/core.weapons"],
            &["cdn.example.com"],
            budget(50_000, 4 * 1024 * 1024, 1_500, 32),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::EmitGameplayEvents,
                ModHostApiCapability::OutboundNetworkHttp,
            ],
        ))
        .add_entry(entry(
            "legacy.hud",
            &["mods/legacy.hud/ui"],
            &[],
            &[],
            budget(20_000, 2 * 1024 * 1024, 1_000, 16),
            &[ModHostApiCapability::RegisterUiWidget],
        ))
        .build()
        .expect("build base manifest");

    let target = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "core.weapons",
            &["mods/core.weapons/assets", "mods/core.weapons/audio"],
            &["saves/core.weapons", "saves/core.weapons/cache"],
            &["api.example.com"],
            budget(60_000, 6 * 1024 * 1024, 2_000, 40),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::DispatchAudioCue,
            ],
        ))
        .add_entry(entry(
            "biome.tundra",
            &["mods/biome.tundra/scenes"],
            &["saves/biome.tundra"],
            &[],
            budget(40_000, 4 * 1024 * 1024, 1_200, 24),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::QueryDeterministicTime,
            ],
        ))
        .build()
        .expect("build target manifest");

    let patch = plan_mod_capability_policy_patch(&base, &target, 1).expect("plan patch");
    assert_eq!(
        patch.schema_version,
        MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION
    );
    assert_eq!(patch.logical_patch_version, 1);
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(patch.stats.mods_added, 1);
    assert_eq!(patch.stats.mods_removed, 1);
    assert_eq!(patch.stats.mods_modified, 1);
    assert_eq!(patch.stats.script_budget_updates, 1);
    assert_eq!(patch.stats.dangerous_capability_grants, 0);

    let preflight = preflight_mod_capability_policy_patch(&base, &patch);
    assert!(
        preflight.passed,
        "unexpected diagnostics: {:?}",
        preflight.diagnostics
    );
    assert_eq!(preflight.summary.error_count, 0);
    assert!(preflight.verify_self_digest());

    let mut live = base.clone();
    let outcome = apply_mod_capability_policy_patch(&mut live, &patch).expect("apply patch");
    assert!(outcome.preflight.passed);
    assert_eq!(live, target);
    assert_eq!(live.manifest_digest_blake3, target.manifest_digest_blake3);
    assert!(outcome.rollback.verify_self_digest());

    let rb_report =
        apply_mod_capability_policy_rollback(&mut live, &outcome.rollback).expect("rollback");
    assert!(rb_report.passed);
    assert_eq!(live, base);
    assert_eq!(live.manifest_digest_blake3, base.manifest_digest_blake3);

    let noop = plan_mod_capability_policy_patch(&base, &base, 2).expect("plan noop");
    assert!(noop.is_no_op());
    let noop_outcome = apply_mod_capability_policy_patch(&mut live, &noop).expect("apply noop");
    assert!(noop_outcome.preflight.passed);
    assert_eq!(live, base);
}

#[test]
fn cross_input_order_determinism_produces_identical_digests_and_wire_bytes() {
    let base_a = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.alpha",
            &["mods/alpha/a", "mods/alpha/b"],
            &["saves/alpha/slot1", "saves/alpha/slot2"],
            &["API.Example.COM", "cdn.example.com"],
            budget(30_000, 4 * 1024 * 1024, 1_500, 24),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::QueryWorldSnapshot,
            ],
        ))
        .add_entry(entry(
            "mod.beta",
            &["mods/beta/data"],
            &[],
            &[],
            budget(25_000, 2 * 1024 * 1024, 1_000, 16),
            &[ModHostApiCapability::ReadConfigOverlay],
        ))
        .build()
        .expect("base a");

    let base_b = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.beta",
            &["mods/beta/data"],
            &[],
            &[],
            budget(25_000, 2 * 1024 * 1024, 1_000, 16),
            &[ModHostApiCapability::ReadConfigOverlay],
        ))
        .add_entry(entry(
            "mod.alpha",
            &["mods/alpha/b", "mods/alpha/a"],
            &["saves/alpha/slot2", "saves/alpha/slot1"],
            &["cdn.example.com", "api.example.com"],
            budget(30_000, 4 * 1024 * 1024, 1_500, 24),
            &[
                ModHostApiCapability::QueryWorldSnapshot,
                ModHostApiCapability::ReadVfsAssets,
            ],
        ))
        .build()
        .expect("base b");

    assert_eq!(base_a, base_b);
    assert_eq!(base_a.manifest_digest_blake3, base_b.manifest_digest_blake3);
    assert_eq!(
        base_a.to_canonical_ron().expect("ron a"),
        base_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        base_a.to_deterministic_json(true),
        base_b.to_deterministic_json(true)
    );

    let target_a = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.gamma",
            &["mods/gamma/x"],
            &["saves/gamma"],
            &["updates.example.org"],
            budget(45_000, 4 * 1024 * 1024, 2_000, 32),
            &[ModHostApiCapability::ReadVfsAssets],
        ))
        .add_entry(entry(
            "mod.alpha",
            &["mods/alpha/a", "mods/alpha/c"],
            &["saves/alpha/slot1"],
            &["api.example.com"],
            budget(35_000, 4 * 1024 * 1024, 1_800, 24),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::DispatchAudioCue,
            ],
        ))
        .build()
        .expect("target a");

    let target_b = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.alpha",
            &["mods/alpha/c", "mods/alpha/a"],
            &["saves/alpha/slot1"],
            &["API.EXAMPLE.COM"],
            budget(35_000, 4 * 1024 * 1024, 1_800, 24),
            &[
                ModHostApiCapability::DispatchAudioCue,
                ModHostApiCapability::ReadVfsAssets,
            ],
        ))
        .add_entry(entry(
            "mod.gamma",
            &["mods/gamma/x"],
            &["saves/gamma"],
            &["UPDATES.EXAMPLE.ORG"],
            budget(45_000, 4 * 1024 * 1024, 2_000, 32),
            &[ModHostApiCapability::ReadVfsAssets],
        ))
        .build()
        .expect("target b");

    let patch_a = plan_mod_capability_policy_patch(&base_a, &target_a, 7).expect("patch a");
    let patch_b = plan_mod_capability_policy_patch(&base_b, &target_b, 7).expect("patch b");

    assert_eq!(patch_a, patch_b);
    assert_eq!(patch_a.patch_digest_blake3, patch_b.patch_digest_blake3);
    assert_eq!(
        patch_a.to_canonical_ron().expect("patch ron a"),
        patch_b.to_canonical_ron().expect("patch ron b")
    );
    assert_eq!(
        patch_a.to_deterministic_json(false),
        patch_b.to_deterministic_json(false)
    );
}

#[test]
fn offline_preflight_blocks_drift_tamper_escapes_wildcards_elevation_quotas_and_conflicts_zero_side_effects()
 {
    assert!(matches!(
        validate_policy_fs_scope("../secret"),
        Err(ModCapabilityPolicyPatchError::PathEscapeViolation { .. })
    ));
    assert!(matches!(
        validate_policy_fs_scope("/etc/passwd"),
        Err(ModCapabilityPolicyPatchError::PathEscapeViolation { .. })
    ));
    assert!(matches!(
        validate_policy_fs_scope("C:\\Windows\\System32"),
        Err(ModCapabilityPolicyPatchError::PathEscapeViolation { .. })
    ));
    assert!(matches!(
        validate_policy_fs_scope("engine/internal/core.ron"),
        Err(ModCapabilityPolicyPatchError::PathEscapeViolation { .. })
    ));
    assert!(matches!(
        validate_policy_fs_scope("assets/*"),
        Err(ModCapabilityPolicyPatchError::WildcardPrivilegeEscalation { .. })
    ));
    assert!(matches!(
        validate_policy_network_domain("*.example.com"),
        Err(ModCapabilityPolicyPatchError::WildcardPrivilegeEscalation { .. })
    ));
    assert!(matches!(
        validate_policy_network_domain("localhost"),
        Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain { .. })
    ));
    assert!(matches!(
        validate_policy_network_domain("127.0.0.1"),
        Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain { .. })
    ));
    assert!(matches!(
        validate_policy_network_domain("https://api.example.com"),
        Err(ModCapabilityPolicyPatchError::InvalidNetworkDomain { .. })
    ));

    let base = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.secure",
            &["mods/mod.secure/assets"],
            &["saves/mod.secure"],
            &["api.example.com"],
            budget(40_000, 4 * 1024 * 1024, 1_500, 32),
            &[ModHostApiCapability::ReadVfsAssets],
        ))
        .build()
        .expect("base");

    let target_safe = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.secure",
            &["mods/mod.secure/assets", "mods/mod.secure/audio"],
            &["saves/mod.secure"],
            &["api.example.com"],
            budget(40_000, 4 * 1024 * 1024, 1_500, 32),
            &[ModHostApiCapability::ReadVfsAssets],
        ))
        .build()
        .expect("target safe");

    assert!(matches!(
        plan_mod_capability_policy_patch(&base, &target_safe, 0),
        Err(ModCapabilityPolicyPatchError::InvalidPatchVersion { version: 0 })
    ));

    let valid_patch = plan_mod_capability_policy_patch(&base, &target_safe, 1).expect("valid");

    let drifted_base = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.secure",
            &["mods/mod.secure/other"],
            &["saves/mod.secure"],
            &["api.example.com"],
            budget(40_000, 4 * 1024 * 1024, 1_500, 32),
            &[ModHostApiCapability::ReadVfsAssets],
        ))
        .build()
        .expect("drifted base");
    let mut drifted_live = drifted_base.clone();
    let drift_report = preflight_mod_capability_policy_patch(&drifted_live, &valid_patch);
    assert!(!drift_report.passed);
    assert!(
        drift_report.count_by_code(ModPolicyPatchDiagnosticCode::BaseManifestDigestMismatch) >= 1
    );
    assert!(apply_mod_capability_policy_patch(&mut drifted_live, &valid_patch).is_err());
    assert_eq!(drifted_live, drifted_base);

    let mut tampered = valid_patch.clone();
    tampered.patch_digest_blake3[0] ^= 0xff;
    let mut live = base.clone();
    let tamper_report = preflight_mod_capability_policy_patch(&live, &tampered);
    assert!(!tamper_report.passed);
    assert_eq!(
        tamper_report.count_by_code(ModPolicyPatchDiagnosticCode::SelfDigestMismatch),
        1
    );
    assert!(apply_mod_capability_policy_patch(&mut live, &tampered).is_err());
    assert_eq!(live, base);

    let target_elevated = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.secure",
            &["mods/mod.secure/assets"],
            &["saves/mod.secure"],
            &["api.example.com"],
            budget(40_000, 4 * 1024 * 1024, 1_500, 32),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::LoadNativePlugin,
            ],
        ))
        .build()
        .expect("target elevated");
    let elevation_patch =
        plan_mod_capability_policy_patch(&base, &target_elevated, 2).expect("elevation patch");
    assert_eq!(elevation_patch.stats.dangerous_capability_grants, 1);

    let elev_report = preflight_mod_capability_policy_patch(&live, &elevation_patch);
    assert!(!elev_report.passed);
    assert_eq!(
        elev_report
            .count_by_code(ModPolicyPatchDiagnosticCode::UnapprovedDangerousCapabilityElevation),
        1
    );
    assert!(apply_mod_capability_policy_patch(&mut live, &elevation_patch).is_err());
    assert_eq!(live, base);

    let approved_opts = ModCapabilityPolicyPreflightOptions::default()
        .approve_dangerous_capability(mod_id("mod.secure"), ModHostApiCapability::LoadNativePlugin);
    let approved_report =
        preflight_mod_capability_policy_patch_with_options(&live, &elevation_patch, &approved_opts);
    assert!(approved_report.passed);
    let mut approved_live = base.clone();
    apply_mod_capability_policy_patch_with_options(
        &mut approved_live,
        &elevation_patch,
        &approved_opts,
    )
    .expect("approved elevation succeeds");
    assert_eq!(approved_live, target_elevated);

    let target_over_quota = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.secure",
            &["mods/mod.secure/assets"],
            &["saves/mod.secure"],
            &["api.example.com"],
            budget(999_999, 64 * 1024 * 1024, 20_000, 256),
            &[ModHostApiCapability::ReadVfsAssets],
        ))
        .build()
        .expect("target over quota");
    let quota_patch =
        plan_mod_capability_policy_patch(&base, &target_over_quota, 3).expect("quota patch");
    let quota_report = preflight_mod_capability_policy_patch(&live, &quota_patch);
    assert!(!quota_report.passed);
    assert_eq!(
        quota_report.count_by_code(ModPolicyPatchDiagnosticCode::QuotaLimitExceeded),
        4
    );
    assert!(apply_mod_capability_policy_patch(&mut live, &quota_patch).is_err());
    assert_eq!(live, base);

    let mut malicious_patch = ModCapabilityPolicyPatch {
        schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
        logical_patch_version: 4,
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: base.manifest_digest_blake3,
        mod_deltas: vec![ModCapabilityPolicyEntryDelta {
            mod_id: mod_id("mod.secure"),
            op: ModPolicyDeltaOpKind::Modify,
            added_entry: None,
            removed_entry: None,
            fs_read_deltas: vec![
                ModPolicyScopeDelta {
                    op: ModPolicySetOpKind::Grant,
                    scope: String::from("../escape"),
                },
                ModPolicyScopeDelta {
                    op: ModPolicySetOpKind::Grant,
                    scope: String::from("mods/mod.secure/*"),
                },
                ModPolicyScopeDelta {
                    op: ModPolicySetOpKind::Revoke,
                    scope: String::from("mods/mod.secure/*"),
                },
            ],
            fs_write_deltas: Vec::new(),
            network_domain_deltas: vec![ModPolicyDomainDelta {
                op: ModPolicySetOpKind::Grant,
                domain: String::from("*.evil.com"),
            }],
            script_budget_delta: Some(ModScriptBudgetDelta {
                previous: budget(40_000, 4 * 1024 * 1024, 1_500, 32),
                next: budget(0, 4 * 1024 * 1024, 1_500, 32),
            }),
            host_capability_deltas: vec![
                ModHostCapabilityDelta {
                    op: ModPolicySetOpKind::Grant,
                    capability: ModHostApiCapability::CrossModIpc,
                },
                ModHostCapabilityDelta {
                    op: ModPolicySetOpKind::Revoke,
                    capability: ModHostApiCapability::CrossModIpc,
                },
            ],
        }],
        stats: valid_patch.stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::new();
    malicious_patch.patch_digest_blake3 = malicious_patch.compute_digest_blake3_into(&mut scratch);

    let mal_report = preflight_mod_capability_policy_patch(&live, &malicious_patch);
    assert!(!mal_report.passed);
    assert!(mal_report.count_by_code(ModPolicyPatchDiagnosticCode::PathEscapeViolation) >= 1);
    assert!(
        mal_report.count_by_code(ModPolicyPatchDiagnosticCode::WildcardPrivilegeEscalation) >= 2
    );
    assert!(mal_report.count_by_code(ModPolicyPatchDiagnosticCode::DuplicateConflictingEntry) >= 2);
    assert!(mal_report.count_by_code(ModPolicyPatchDiagnosticCode::InvalidScriptBudget) >= 1);
    assert!(
        mal_report
            .count_by_code(ModPolicyPatchDiagnosticCode::UnapprovedDangerousCapabilityElevation)
            >= 1
    );
    assert!(mal_report.count_by_code(ModPolicyPatchDiagnosticCode::StatsMismatch) >= 1);
    assert!(apply_mod_capability_policy_patch(&mut live, &malicious_patch).is_err());
    assert_eq!(live, base);
}

#[test]
fn strict_lf_ron_json_roundtrip_crlf_equivalence_and_buffer_reuse_for_all_records() {
    let base = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.story",
            &["mods/mod.story/dialogue"],
            &["saves/mod.story"],
            &["story.example.net"],
            budget(25_000, 2 * 1024 * 1024, 1_000, 20),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::PersistModSaveData,
            ],
        ))
        .build()
        .expect("base");

    let target = ModCapabilityPolicyManifest::builder()
        .add_entry(entry(
            "mod.story",
            &["mods/mod.story/dialogue", "mods/mod.story/voices"],
            &["saves/mod.story"],
            &["story.example.net"],
            budget(35_000, 3 * 1024 * 1024, 1_200, 24),
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::PersistModSaveData,
                ModHostApiCapability::DispatchAudioCue,
            ],
        ))
        .build()
        .expect("target");

    let patch = plan_mod_capability_policy_patch(&base, &target, 11).expect("plan");
    let mut live = base.clone();
    let outcome = apply_mod_capability_policy_patch(&mut live, &patch).expect("apply");
    let report = outcome.preflight;
    let rollback = outcome.rollback;

    let mut ron_buf = String::from("dirty-prefix-must-be-cleared");
    let mut json_buf = String::from("dirty-json-prefix");

    base.to_canonical_ron_into(&mut ron_buf)
        .expect("manifest ron into");
    assert!(ron_buf.ends_with('\n') && !ron_buf.contains('\r'));
    assert_eq!(ron_buf, base.to_canonical_ron().expect("manifest ron"));
    assert_eq!(
        ModCapabilityPolicyManifest::from_ron_str(&ron_buf.replace('\n', "\r\n"))
            .expect("manifest ron crlf"),
        base
    );

    base.to_deterministic_json_into(&mut json_buf, true);
    assert!(json_buf.ends_with('\n') && !json_buf.contains('\r'));
    assert_eq!(json_buf, base.to_deterministic_json(true));
    assert_eq!(
        ModCapabilityPolicyManifest::from_json_str(&json_buf.replace('\n', "\r\n"))
            .expect("manifest json crlf"),
        base
    );

    patch
        .to_canonical_ron_into(&mut ron_buf)
        .expect("patch ron into");
    assert!(ron_buf.ends_with('\n') && !ron_buf.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyPatch::from_ron_str(&ron_buf.replace('\n', "\r\n"))
            .expect("patch ron crlf"),
        patch
    );

    patch.to_deterministic_json_into(&mut json_buf, false);
    assert!(json_buf.ends_with('\n') && !json_buf.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyPatch::from_json_str(&json_buf.replace('\n', "\r\n"))
            .expect("patch json crlf"),
        patch
    );

    report
        .to_canonical_ron_into(&mut ron_buf)
        .expect("report ron into");
    assert!(ron_buf.ends_with('\n') && !ron_buf.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyPreflightReport::from_ron_str(&ron_buf.replace('\n', "\r\n"))
            .expect("report ron crlf"),
        report
    );

    report.to_deterministic_json_into(&mut json_buf, true);
    assert!(json_buf.ends_with('\n') && !json_buf.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyPreflightReport::from_json_str(&json_buf.replace('\n', "\r\n"))
            .expect("report json crlf"),
        report
    );

    rollback
        .to_canonical_ron_into(&mut ron_buf)
        .expect("rollback ron into");
    assert!(ron_buf.ends_with('\n') && !ron_buf.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyRollbackPlan::from_ron_str(&ron_buf.replace('\n', "\r\n"))
            .expect("rollback ron crlf"),
        rollback
    );

    rollback.to_deterministic_json_into(&mut json_buf, true);
    assert!(json_buf.ends_with('\n') && !json_buf.contains('\r'));
    assert_eq!(
        ModCapabilityPolicyRollbackPlan::from_json_str(&json_buf.replace('\n', "\r\n"))
            .expect("rollback json crlf"),
        rollback
    );

    let bad_ron = base.to_canonical_ron().expect("ron").replacen(
        "schema_version: 1,",
        "schema_version: 1, rogue_field: 1,",
        1,
    );
    assert!(matches!(
        ModCapabilityPolicyManifest::from_ron_str(&bad_ron),
        Err(ModCapabilityPolicyPatchError::Deserialize { format: "RON", .. })
    ));

    let bad_json = base.to_deterministic_json(false).replacen(
        "\"schema_version\":1,",
        "\"schema_version\":1,\"rogue_field\":true,",
        1,
    );
    assert!(matches!(
        ModCapabilityPolicyManifest::from_json_str(&bad_json),
        Err(ModCapabilityPolicyPatchError::Deserialize { format: "JSON", .. })
    ));

    let mut scratch = Vec::new();
    let d1 = patch.compute_digest_blake3_into(&mut scratch);
    let d2 = patch.compute_digest_blake3_into(&mut scratch);
    assert_eq!(d1, d2);
    assert_eq!(d1, patch.patch_digest_blake3);

    let mut caps = BTreeSet::new();
    caps.insert(ModHostApiCapability::ReadVfsAssets);
    assert!(!ModHostApiCapability::ReadVfsAssets.is_dangerous());
    assert!(ModHostApiCapability::LoadNativePlugin.is_dangerous());
    assert_eq!(caps.len(), 1);
}
