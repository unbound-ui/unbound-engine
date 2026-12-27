use unbound_engine_assets::{
    MOD_PROFILE_DELTA_SCHEMA_VERSION, ModId, ModProfileCoreModDelta, ModProfileCoreModDeltaOp,
    ModProfileDeltaDiagnosticCode, ModProfileDeltaError, ModProfileDeltaPatch,
    ModProfileDeltaPreflightOptions, ModProfileDeltaRollbackPlan,
    ModProfileDeltaVerificationReport, ModProfileModEntry, ModProfileProtectionPolicy,
    ModProfileRecord, ModProfileRecordDelta, ModProfileRecordDeltaOp, ModProfileScalarDelta,
    ModProfileSetSnapshot, apply_mod_profile_delta, apply_mod_profile_delta_cloned,
    apply_mod_profile_delta_rollback, apply_mod_profile_delta_with_options,
    build_mod_profile_rollback_plan, diagnose_mod_profile_delta, plan_mod_profile_delta,
    plan_mod_profile_delta_with_rollback, preflight_mod_profile_delta,
    preflight_mod_profile_delta_with_options, verify_mod_profile_delta,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn build_v1_snapshot() -> ModProfileSetSnapshot {
    let default_profile = ModProfileRecord::new("default", "Vanilla Core")
        .with_description("Protected baseline profile")
        .with_protection(ModProfileProtectionPolicy::SystemDefault)
        .with_tag("baseline")
        .with_mod(
            ModProfileModEntry::new(mod_id("core.engine"), true, true, 10, "1.0.0")
                .with_tag("core"),
        );

    let locked_tournament = ModProfileRecord::new("tournament", "Tournament Ruleset")
        .with_description("Locked esports profile")
        .with_protection(ModProfileProtectionPolicy::Locked)
        .with_tag("competitive")
        .with_metadata("season", "2026-s1")
        .with_mod(ModProfileModEntry::new(
            mod_id("core.engine"),
            true,
            true,
            10,
            "1.0.0",
        ))
        .with_mod(
            ModProfileModEntry::new(mod_id("rules.fairplay"), true, true, 20, "3.0.1")
                .with_config_override("replay.strict", "true"),
        );

    let campaign = ModProfileRecord::new("campaign", "Story Campaign")
        .with_description("Single-player story loadout")
        .with_protection(ModProfileProtectionPolicy::Standard)
        .with_tag("story")
        .with_metadata("difficulty", "normal")
        .with_mod(ModProfileModEntry::new(
            mod_id("core.engine"),
            true,
            true,
            10,
            "1.0.0",
        ))
        .with_mod(
            ModProfileModEntry::new(mod_id("ui.minimap"), true, false, 20, "1.2.0")
                .with_config_override("minimap.zoom", "120"),
        );

    let experimental = ModProfileRecord::new("experimental", "Lab Prototype")
        .with_protection(ModProfileProtectionPolicy::Standard)
        .with_tag("wip")
        .with_mod(ModProfileModEntry::new(
            mod_id("lab.physics_tweaks"),
            true,
            false,
            50,
            "0.2.0-alpha.1",
        ));

    ModProfileSetSnapshot::builder("survivor.profiles", 1)
        .default_profile_id("default")
        .active_profile_id("campaign")
        .profile(default_profile)
        .profile(locked_tournament)
        .profile(campaign)
        .profile(experimental)
        .core_mod(mod_id("core.engine"))
        .build()
        .expect("v1 snapshot should build")
}

fn build_v2_snapshot() -> ModProfileSetSnapshot {
    let default_profile = ModProfileRecord::new("default", "Vanilla Core")
        .with_description("Protected baseline profile")
        .with_protection(ModProfileProtectionPolicy::SystemDefault)
        .with_tag("baseline")
        .with_mod(
            ModProfileModEntry::new(mod_id("core.engine"), true, true, 10, "1.0.0")
                .with_tag("core"),
        );

    let locked_tournament = ModProfileRecord::new("tournament", "Tournament Ruleset")
        .with_description("Locked esports profile")
        .with_protection(ModProfileProtectionPolicy::Locked)
        .with_tag("competitive")
        .with_metadata("season", "2026-s1")
        .with_mod(ModProfileModEntry::new(
            mod_id("core.engine"),
            true,
            true,
            10,
            "1.0.0",
        ))
        .with_mod(
            ModProfileModEntry::new(mod_id("rules.fairplay"), true, true, 20, "3.0.1")
                .with_config_override("replay.strict", "true"),
        );

    let campaign = ModProfileRecord::new("campaign", "Story Campaign Extended")
        .with_description("Single-player story loadout with combat overhaul")
        .with_protection(ModProfileProtectionPolicy::Standard)
        .with_tag("story")
        .with_tag("overhaul")
        .with_metadata("difficulty", "veteran")
        .with_mod(ModProfileModEntry::new(
            mod_id("core.engine"),
            true,
            true,
            10,
            "1.0.0",
        ))
        .with_mod(
            ModProfileModEntry::new(mod_id("ui.minimap"), true, false, 20, "1.3.0")
                .with_config_override("minimap.zoom", "140")
                .with_config_override("minimap.north_lock", "true"),
        )
        .with_mod(
            ModProfileModEntry::new(mod_id("gameplay.boss_rush"), true, false, 30, "2.0.0")
                .with_tag("combat"),
        );

    let coop = ModProfileRecord::new("coop", "Four-Player Co-op")
        .with_protection(ModProfileProtectionPolicy::Standard)
        .with_tag("multiplayer")
        .with_mod(ModProfileModEntry::new(
            mod_id("core.engine"),
            true,
            true,
            10,
            "1.0.0",
        ))
        .with_mod(ModProfileModEntry::new(
            mod_id("net.lockstep_sync"),
            true,
            true,
            15,
            "1.1.0",
        ));

    ModProfileSetSnapshot::builder("survivor.profiles", 2)
        .default_profile_id("default")
        .active_profile_id("coop")
        .profile(default_profile)
        .profile(locked_tournament)
        .profile(campaign)
        .profile(coop)
        .core_mod(mod_id("core.engine"))
        .build()
        .expect("v2 snapshot should build")
}

fn reseal_patch(patch: &mut ModProfileDeltaPatch) {
    let mut scratch = Vec::with_capacity(512);
    patch.stats = patch.recompute_stats();
    patch.payload_digest_blake3 = patch.compute_payload_digest_blake3_into(&mut scratch);
    patch.patch_digest_blake3 = patch.compute_patch_digest_blake3_into(&mut scratch);
}

#[test]
fn e5_mod_profile_delta_e2e_plan_preflight_apply_rollback_and_determinism() {
    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();

    let (patch_a, rb_a) = plan_mod_profile_delta_with_rollback(&v1, &v2).expect("plan a");
    let (patch_b, rb_b) = plan_mod_profile_delta_with_rollback(&v1, &v2).expect("plan b");
    assert_eq!(
        patch_a, patch_b,
        "planning must be bit-for-bit deterministic"
    );
    assert_eq!(rb_a, rb_b, "rollback planning must be deterministic");
    assert_eq!(
        rb_a,
        build_mod_profile_rollback_plan(&v1, &v2).expect("standalone rollback")
    );

    assert_eq!(patch_a.schema_version, MOD_PROFILE_DELTA_SCHEMA_VERSION);
    assert!(patch_a.verify_self_digest());
    assert!(rb_a.verify_self_digest());
    assert_eq!(patch_a.stats.added_profiles, 1);
    assert_eq!(patch_a.stats.updated_profiles, 1);
    assert_eq!(patch_a.stats.removed_profiles, 1);
    assert!(patch_a.stats.active_profile_changed);
    assert!(!patch_a.stats.default_profile_changed);

    // Offline preflight & verification.
    let diag = preflight_mod_profile_delta(&v1, &patch_a);
    assert!(
        diag.passed,
        "unexpected diagnostics: {:?}",
        diag.diagnostics
    );
    assert_eq!(diag, diagnose_mod_profile_delta(&v1, &patch_a));
    let receipt = verify_mod_profile_delta(&v1, &patch_a).expect("verify");
    assert!(receipt.verify_self_digest());

    // Cloned apply & in-place apply must match target snapshot identically.
    let cloned_out = apply_mod_profile_delta_cloned(&v1, &patch_a).expect("cloned apply");
    assert_eq!(cloned_out.applied_snapshot, v2);
    assert_eq!(cloned_out.rollback_plan, rb_a);
    assert_eq!(cloned_out.verification_report, receipt);

    let mut live = v1.clone();
    let in_place = apply_mod_profile_delta(&mut live, &patch_a).expect("in-place apply");
    assert_eq!(live, v2);
    assert_eq!(live.snapshot_digest_blake3, v2.snapshot_digest_blake3);

    // Single-step reversible rollback must restore exact v1 snapshot & digest.
    let rb_receipt =
        apply_mod_profile_delta_rollback(&mut live, &in_place.rollback_plan).expect("rollback");
    assert!(rb_receipt.verify_self_digest());
    assert_eq!(live, v1);
    assert_eq!(live.snapshot_digest_blake3, v1.snapshot_digest_blake3);
}

#[test]
fn e5_mod_profile_delta_enforces_locked_profile_and_core_mod_policies() {
    let v1 = build_v1_snapshot();

    // 1. Unauthorized deletion of Locked profile `tournament` + removal of core mod policy.
    let mut builder = ModProfileSetSnapshot::builder("survivor.profiles", 2)
        .default_profile_id("default")
        .active_profile_id("campaign");
    for (id, rec) in &v1.profiles {
        if id != "tournament" {
            builder = builder.profile(rec.clone());
        }
    }
    let target = builder
        .build()
        .expect("target without tournament and core mod");
    let patch = plan_mod_profile_delta(&v1, &target).expect("plan");

    let diag = preflight_mod_profile_delta(&v1, &patch);
    assert!(!diag.passed);
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::LockedProfileMutationDenied));
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::CoreModMutationDenied));
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::CoreModPolicyMutationDenied));

    let mut live = v1.clone();
    let err = apply_mod_profile_delta(&mut live, &patch).expect_err("must reject");
    assert!(matches!(err, ModProfileDeltaError::PreflightFailed { .. }));
    assert_eq!(live, v1, "rejected apply must leave snapshot untouched");

    // 2. With explicit policy overrides, apply succeeds and rollback restores locked profile & core mod.
    let opts = ModProfileDeltaPreflightOptions {
        allow_locked_profile_mutation: true,
        allow_core_mod_disable_or_remove: true,
        allow_core_mod_policy_change: true,
        ..ModProfileDeltaPreflightOptions::default()
    };
    let diag_ok = preflight_mod_profile_delta_with_options(&v1, &patch, &opts);
    assert!(diag_ok.passed, "diagnostics: {:?}", diag_ok.diagnostics);

    let outcome =
        apply_mod_profile_delta_with_options(&mut live, &patch, &opts).expect("approved apply");
    assert_eq!(live, target);
    apply_mod_profile_delta_rollback(&mut live, &outcome.rollback_plan)
        .expect("rollback restores locked profile and core mod policy");
    assert_eq!(live, v1);
}

#[test]
fn e5_mod_profile_delta_rejects_dangling_refs_noop_duplicates_and_missing_targets() {
    let v1 = build_v1_snapshot();

    // 1. No-op patch rejected when allow_noop_patch = false.
    let noop = plan_mod_profile_delta(&v1, &v1).expect("noop plan");
    let strict_opts = ModProfileDeltaPreflightOptions {
        allow_noop_patch: false,
        ..ModProfileDeltaPreflightOptions::default()
    };
    let noop_diag = preflight_mod_profile_delta_with_options(&v1, &noop, &strict_opts);
    assert!(!noop_diag.passed);
    assert!(noop_diag.has_code(ModProfileDeltaDiagnosticCode::NoOpPatchDisallowed));

    // 2. Crafted patch attempting dangling active_profile_id, missing removal target,
    // duplicate add target, and unsorted profile_deltas.
    let mut crafted = noop.clone();
    crafted.target_revision = 2;
    crafted.active_profile_delta = Some(ModProfileScalarDelta {
        before: "campaign".to_owned(),
        after: "ghost_profile".to_owned(),
    });
    crafted.profile_deltas = vec![
        ModProfileRecordDelta {
            profile_id: "nonexistent".to_owned(),
            op: ModProfileRecordDeltaOp::Remove {
                before: ModProfileRecord::new("nonexistent", "Ghost"),
            },
        },
        ModProfileRecordDelta {
            profile_id: "campaign".to_owned(),
            op: ModProfileRecordDeltaOp::Add {
                after: ModProfileRecord::new("campaign", "Duplicate"),
            },
        },
    ];
    crafted.core_mod_deltas = vec![ModProfileCoreModDelta {
        mod_id: mod_id("core.engine"),
        op: ModProfileCoreModDeltaOp::Add,
    }];
    reseal_patch(&mut crafted);

    let diag = preflight_mod_profile_delta(&v1, &crafted);
    assert!(!diag.passed);
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::UnsortedOrDuplicateDelta));
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::MissingTargetForRemoval));
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::DuplicateTargetOnAdd));
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::DanglingActiveProfile));
    assert!(diag.has_code(ModProfileDeltaDiagnosticCode::CoreModPolicyMutationDenied));
}

#[test]
fn e5_mod_profile_delta_ron_json_roundtrip_and_tamper_rejection() {
    let v1 = build_v1_snapshot();
    let v2 = build_v2_snapshot();
    let (patch, rb) = plan_mod_profile_delta_with_rollback(&v1, &v2).expect("plan");
    let receipt = verify_mod_profile_delta(&v1, &patch).expect("verify");

    let mut buf = String::new();
    patch.to_canonical_ron_into(&mut buf).expect("ron");
    assert!(!buf.contains('\r'));
    let patch_from_ron = ModProfileDeltaPatch::from_ron_str(&buf).expect("parse ron");
    assert_eq!(patch_from_ron, patch);

    patch.to_deterministic_json_into(&mut buf);
    assert!(!buf.contains('\r'));
    let patch_from_json = ModProfileDeltaPatch::from_json_str(&buf).expect("parse json");
    assert_eq!(patch_from_json, patch);

    // Reject unknown JSON field (deny_unknown_fields equivalence).
    let with_unknown = buf.replacen(
        "\"workspace_id\":",
        "\"rogue_field\":1,\"workspace_id\":",
        1,
    );
    assert!(ModProfileDeltaPatch::from_json_str(&with_unknown).is_err());

    // Reject tampered digest on RON/JSON deserialize for rollback plan & receipt.
    let rb_json = rb.to_deterministic_json();
    assert_eq!(
        ModProfileDeltaRollbackPlan::from_json_str(&rb_json).expect("rb parse"),
        rb
    );
    let tampered_rb = rb_json.replacen("\"to_revision\":1", "\"to_revision\":9", 1);
    assert!(matches!(
        ModProfileDeltaRollbackPlan::from_json_str(&tampered_rb),
        Err(ModProfileDeltaError::DigestMismatch { .. })
    ));

    let receipt_ron = receipt.to_canonical_ron().expect("receipt ron");
    assert_eq!(
        ModProfileDeltaVerificationReport::from_ron_str(&receipt_ron).expect("receipt parse"),
        receipt
    );
}
