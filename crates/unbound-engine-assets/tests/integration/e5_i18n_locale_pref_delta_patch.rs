use unbound_engine_assets::{
    LOCK_KEY_FALLBACK_CHAIN, LOCK_KEY_PRIMARY_LOCALE, LocalePrefDeltaDiagnosticCode,
    LocalePrefDeltaError, LocalePrefDeltaPatch, LocalePrefDeltaPreflightOptions,
    LocalePrefDeltaRollbackPlan, LocalePrefDeltaVerificationReport, LocalePrefDomain,
    LocalePrefFallbackChainDelta, LocalePrefOverrideDelta, LocalePrefOverrideDeltaOp,
    LocalePrefOverrideEntry, LocalePrefScalarDelta, LocalePrefSnapshot,
    apply_i18n_locale_pref_delta, apply_i18n_locale_pref_delta_cloned,
    apply_i18n_locale_pref_delta_rollback, apply_i18n_locale_pref_delta_rollback_cloned,
    apply_i18n_locale_pref_delta_with_options, diagnose_i18n_locale_pref_delta,
    plan_i18n_locale_pref_delta, plan_i18n_locale_pref_delta_with_rollback,
    preflight_i18n_locale_pref_delta, verify_i18n_locale_pref_delta,
};

fn build_base_profile() -> LocalePrefSnapshot {
    LocalePrefSnapshot::builder("player.main_profile", 10)
        .primary_locale("zh-Hans")
        .fallback_chain(["zh-Hant", "en-US", "en"])
        .override_entry(
            "region.measurement",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Region, "metric")
                .with_locale_scope("zh-Hans")
                .with_priority(50)
                .with_tag("system"),
        )
        .override_entry(
            "font.ui_primary",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Font, "SourceHanSansSC")
                .with_priority(100)
                .with_tag("cjk"),
        )
        .override_entry(
            "subtitle.locale",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Subtitle, "zh-Hans"),
        )
        .override_entry(
            "voiceover.locale",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Voiceover, "ja-JP"),
        )
        .override_entry(
            "number.decimal_style",
            LocalePrefOverrideEntry::new(LocalePrefDomain::NumberFormat, "ascii_dot"),
        )
        .lock_key("region.measurement")
        .lock_key(LOCK_KEY_PRIMARY_LOCALE)
        .build()
        .expect("base profile should build cleanly")
}

fn build_evolved_profile() -> LocalePrefSnapshot {
    LocalePrefSnapshot::builder("player.main_profile", 11)
        .primary_locale("zh-Hans")
        .fallback_chain(["zh-Hant", "ja-JP", "en"])
        .override_entry(
            "region.measurement",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Region, "metric")
                .with_locale_scope("zh-Hans")
                .with_priority(50)
                .with_tag("system"),
        )
        .override_entry(
            "font.ui_primary",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Font, "NotoSansSC-Medium")
                .with_priority(120)
                .with_tag("cjk")
                .with_tag("high_dpi"),
        )
        .override_entry(
            "subtitle.locale",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Subtitle, "zh-Hant"),
        )
        .override_entry(
            "subtitle.bg_opacity_pct",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Subtitle, "75"),
        )
        .override_entry(
            "number.decimal_style",
            LocalePrefOverrideEntry::new(LocalePrefDomain::NumberFormat, "ascii_dot"),
        )
        .lock_key("region.measurement")
        .lock_key(LOCK_KEY_PRIMARY_LOCALE)
        .build()
        .expect("evolved profile should build cleanly")
}

#[test]
fn e2e_plan_preflight_apply_and_single_step_rollback_roundtrip() {
    let base = build_base_profile();
    let target = build_evolved_profile();

    let (patch, preplanned_rollback) =
        plan_i18n_locale_pref_delta_with_rollback(&base, &target).expect("planning should succeed");
    assert!(patch.verify_self_digest());
    assert!(preplanned_rollback.verify_self_digest());
    assert!(!patch.stats.primary_locale_changed);
    assert!(patch.stats.fallback_chain_changed);
    assert_eq!(patch.stats.added_overrides, 1);
    assert_eq!(patch.stats.updated_overrides, 2);
    assert_eq!(patch.stats.removed_overrides, 1);
    assert_eq!(patch.stats.total_operations, 5);

    let preflight = preflight_i18n_locale_pref_delta(&base, &patch);
    assert!(
        preflight.passed,
        "preflight should pass, got {:?}",
        preflight.diagnostics
    );
    assert_eq!(
        preflight.report_digest_blake3,
        diagnose_i18n_locale_pref_delta(&base, &patch).report_digest_blake3
    );

    let verification = verify_i18n_locale_pref_delta(&base, &patch).expect("verify should pass");
    assert!(verification.verify_self_digest());
    assert_eq!(
        verification.target_digest_blake3,
        target.snapshot_digest_blake3
    );

    let cloned_outcome =
        apply_i18n_locale_pref_delta_cloned(&base, &patch).expect("cloned apply should pass");
    assert_eq!(cloned_outcome.applied_snapshot, target);
    assert_eq!(
        cloned_outcome.rollback_plan.rollback_digest_blake3,
        preplanned_rollback.rollback_digest_blake3
    );

    let mut live = base.clone();
    let live_outcome =
        apply_i18n_locale_pref_delta(&mut live, &patch).expect("in-place apply should pass");
    assert_eq!(live, target);

    let (restored_clone, _) =
        apply_i18n_locale_pref_delta_rollback_cloned(&live, &live_outcome.rollback_plan)
            .expect("cloned rollback should pass");
    assert_eq!(restored_clone, base);

    let rb_report = apply_i18n_locale_pref_delta_rollback(&mut live, &live_outcome.rollback_plan)
        .expect("in-place rollback should pass");
    assert!(rb_report.verify_self_digest());
    assert_eq!(live, base);
    assert_eq!(live.snapshot_digest_blake3, base.snapshot_digest_blake3);
}

#[test]
fn e2e_locked_keys_and_lock_policy_changes_are_intercepted_atomically() {
    let base = build_base_profile();
    let unauthorized_target = LocalePrefSnapshot::builder("player.main_profile", 11)
        .primary_locale("en-US")
        .fallback_chain(["en"])
        .override_entry(
            "region.measurement",
            LocalePrefOverrideEntry::new(LocalePrefDomain::Region, "imperial"),
        )
        .lock_key(LOCK_KEY_FALLBACK_CHAIN)
        .build()
        .expect("target should build");

    let patch = plan_i18n_locale_pref_delta(&base, &unauthorized_target).expect("plan ok");
    let diag = preflight_i18n_locale_pref_delta(&base, &patch);
    assert!(!diag.passed);
    assert!(diag.has_code(LocalePrefDeltaDiagnosticCode::LockedKeyMutationDenied));
    assert!(diag.has_code(LocalePrefDeltaDiagnosticCode::LockPolicyMutationDenied));

    let mut live = base.clone();
    let err = apply_i18n_locale_pref_delta(&mut live, &patch).expect_err("must block locked keys");
    assert!(matches!(err, LocalePrefDeltaError::PreflightFailed { .. }));
    assert_eq!(
        live, base,
        "failed apply must guarantee zero side effects on live snapshot"
    );

    let privileged = LocalePrefDeltaPreflightOptions {
        allow_locked_key_mutation: true,
        allow_lock_policy_change: true,
        ..LocalePrefDeltaPreflightOptions::default()
    };
    let outcome = apply_i18n_locale_pref_delta_with_options(&mut live, &patch, privileged)
        .expect("privileged apply should succeed");
    assert_eq!(live, unauthorized_target);

    // Rollback restores both locked keys and lock policy seamlessly.
    apply_i18n_locale_pref_delta_rollback(&mut live, &outcome.rollback_plan)
        .expect("rollback should restore locked state");
    assert_eq!(live, base);
}

#[test]
fn e2e_invalid_bcp47_and_fallback_chain_cycles_or_duplicates_are_blocked() {
    let base = build_base_profile();

    // Build a crafted patch containing an invalid BCP-47 tag and a cycle in fallback_chain.
    let mut cycle_patch = plan_i18n_locale_pref_delta(&base, &base).expect("noop plan");
    cycle_patch.target_revision = 11;
    cycle_patch.fallback_chain_delta = Some(LocalePrefFallbackChainDelta {
        before: base.fallback_chain.clone(),
        after: vec!["ja-JP".to_owned(), "en-US".to_owned(), "ja-JP".to_owned()],
    });
    cycle_patch.stats = cycle_patch.recompute_stats();
    let mut scratch = Vec::new();
    cycle_patch.payload_digest_blake3 =
        cycle_patch.compute_payload_digest_blake3_into(&mut scratch);
    cycle_patch.patch_digest_blake3 = cycle_patch.compute_patch_digest_blake3_into(&mut scratch);

    let cycle_diag = preflight_i18n_locale_pref_delta(&base, &cycle_patch);
    assert!(!cycle_diag.passed);
    assert!(cycle_diag.has_code(LocalePrefDeltaDiagnosticCode::FallbackChainCycle));

    // Primary locale redundancy inside fallback_chain.
    let mut primary_dup_patch = plan_i18n_locale_pref_delta(&base, &base).expect("noop plan");
    primary_dup_patch.target_revision = 11;
    primary_dup_patch.fallback_chain_delta = Some(LocalePrefFallbackChainDelta {
        before: base.fallback_chain.clone(),
        after: vec!["en".to_owned(), "zh-Hans".to_owned()],
    });
    primary_dup_patch.stats = primary_dup_patch.recompute_stats();
    primary_dup_patch.payload_digest_blake3 =
        primary_dup_patch.compute_payload_digest_blake3_into(&mut scratch);
    primary_dup_patch.patch_digest_blake3 =
        primary_dup_patch.compute_patch_digest_blake3_into(&mut scratch);

    let dup_diag = preflight_i18n_locale_pref_delta(&base, &primary_dup_patch);
    assert!(!dup_diag.passed);
    assert!(dup_diag.has_code(LocalePrefDeltaDiagnosticCode::FallbackChainIncludesPrimary));

    // Invalid BCP-47 tag (underscore) + empty target + nonexistent key removal.
    let mut invalid_tag_patch = plan_i18n_locale_pref_delta(&base, &base).expect("noop plan");
    invalid_tag_patch.target_revision = 11;
    invalid_tag_patch.primary_locale_delta = Some(LocalePrefScalarDelta {
        before: base.primary_locale.clone(),
        after: "bad_locale_999".to_owned(),
    });
    invalid_tag_patch
        .override_deltas
        .push(LocalePrefOverrideDelta {
            key: "voiceover.ghost_key".to_owned(),
            op: LocalePrefOverrideDeltaOp::Remove {
                before: LocalePrefOverrideEntry::new(LocalePrefDomain::Voiceover, "en-US"),
            },
        });
    invalid_tag_patch.stats = invalid_tag_patch.recompute_stats();
    invalid_tag_patch.payload_digest_blake3 =
        invalid_tag_patch.compute_payload_digest_blake3_into(&mut scratch);
    invalid_tag_patch.patch_digest_blake3 =
        invalid_tag_patch.compute_patch_digest_blake3_into(&mut scratch);

    let invalid_diag = preflight_i18n_locale_pref_delta(&base, &invalid_tag_patch);
    assert!(!invalid_diag.passed);
    assert!(invalid_diag.has_code(LocalePrefDeltaDiagnosticCode::InvalidLocaleTag));
    assert!(invalid_diag.has_code(LocalePrefDeltaDiagnosticCode::MissingKeyForRemoval));
}

#[test]
fn e2e_dual_layer_digest_tampering_and_baseline_drift_are_blocked() {
    let base = build_base_profile();
    let target = build_evolved_profile();
    let clean_patch = plan_i18n_locale_pref_delta(&base, &target).expect("plan ok");

    // 1. Payload tampering (inner layer)
    let mut payload_tampered = clean_patch.clone();
    payload_tampered.override_deltas.pop();
    let payload_diag = preflight_i18n_locale_pref_delta(&base, &payload_tampered);
    assert!(!payload_diag.passed);
    assert!(payload_diag.has_code(LocalePrefDeltaDiagnosticCode::PayloadDigestMismatch));
    assert!(payload_diag.has_code(LocalePrefDeltaDiagnosticCode::StatsMismatch));

    // 2. Envelope tampering (outer layer only)
    let mut envelope_tampered = clean_patch.clone();
    envelope_tampered.patch_digest_blake3[0] ^= 0xff;
    let envelope_diag = preflight_i18n_locale_pref_delta(&base, &envelope_tampered);
    assert!(!envelope_diag.passed);
    assert!(envelope_diag.has_code(LocalePrefDeltaDiagnosticCode::PatchDigestMismatch));

    // 3. Baseline drift (different revision / digest)
    let drifted_base = LocalePrefSnapshot::builder("player.main_profile", 12)
        .primary_locale("zh-Hans")
        .fallback_chain(["en"])
        .build()
        .expect("drifted base");
    let drift_diag = preflight_i18n_locale_pref_delta(&drifted_base, &clean_patch);
    assert!(!drift_diag.passed);
    assert!(drift_diag.has_code(LocalePrefDeltaDiagnosticCode::RevisionDrift));
    assert!(drift_diag.has_code(LocalePrefDeltaDiagnosticCode::BaseDigestDrift));
}

#[test]
fn e2e_canonical_lf_ron_and_json_roundtrip_with_buffer_reuse() {
    let base = build_base_profile();
    let target = build_evolved_profile();
    let (patch, rollback) =
        plan_i18n_locale_pref_delta_with_rollback(&base, &target).expect("plan ok");
    let verification = verify_i18n_locale_pref_delta(&base, &patch).expect("verify ok");

    // Canonical LF RON & JSON outputs must be byte-identical across calls and *_into reuse.
    let mut scratch = String::from("dirty buffer");
    patch.to_canonical_ron_into(&mut scratch).expect("ron_into");
    let patch_ron = patch.to_canonical_ron().expect("ron");
    assert_eq!(scratch, patch_ron);
    assert!(!patch_ron.contains('\r'));
    assert!(patch_ron.ends_with('\n'));
    assert_eq!(
        LocalePrefDeltaPatch::from_ron_str(&patch_ron).expect("ron parse"),
        patch
    );

    patch.to_deterministic_json_into(&mut scratch);
    let patch_json = patch.to_deterministic_json();
    assert_eq!(scratch, patch_json);
    assert!(!patch_json.contains('\r'));
    assert!(patch_json.ends_with('\n'));
    assert_eq!(
        LocalePrefDeltaPatch::from_json_str(&patch_json).expect("json parse"),
        patch
    );

    rollback.to_deterministic_json_into(&mut scratch);
    assert_eq!(
        LocalePrefDeltaRollbackPlan::from_json_str(&scratch).expect("rollback json parse"),
        rollback
    );

    verification
        .to_canonical_ron_into(&mut scratch)
        .expect("verification ron_into");
    assert_eq!(
        LocalePrefDeltaVerificationReport::from_ron_str(&scratch).expect("verification ron parse"),
        verification
    );

    base.to_deterministic_json_into(&mut scratch);
    assert_eq!(
        LocalePrefSnapshot::from_json_str(&scratch).expect("snapshot json parse"),
        base
    );

    // Unknown fields in RON/JSON must be rejected.
    let bad_json = patch_json.replacen("{", "{\"unexpected_field\":1,", 1);
    assert!(matches!(
        LocalePrefDeltaPatch::from_json_str(&bad_json),
        Err(LocalePrefDeltaError::Deserialize { .. })
    ));
}
