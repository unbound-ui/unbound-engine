use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    ModId, ModLockedAssetEntry, ModLockfileAssetChecksum, ModLockfileCompatConstraint,
    ModLockfileDependencyRef, ModLockfileModInput, ModLockfileSignatureStatus,
    ModLockfileSourceKind, ModLockfileSourceRecord, ModManifestLockLevel,
    ModManifestLockfileConflictKind, ModManifestLockfileDeltaDiagnosticCode,
    ModManifestLockfileDeltaError, ModManifestLockfileDeltaPatch,
    ModManifestLockfileDeltaPreflightOptions, ModManifestLockfileDeltaRollbackPlan,
    ModManifestLockfileEntry, ModManifestLockfileSnapshot, ModSemVer,
    apply_mod_manifest_lockfile_delta, apply_mod_manifest_lockfile_delta_cloned,
    apply_mod_manifest_lockfile_delta_rollback, apply_mod_manifest_lockfile_delta_rollback_cloned,
    apply_mod_manifest_lockfile_delta_with_options, build_mod_lockfile,
    detect_mod_manifest_lockfile_patch_conflicts, diagnose_mod_manifest_lockfile_delta,
    plan_mod_manifest_lockfile_delta, plan_mod_manifest_lockfile_delta_with_rollback,
    preflight_mod_manifest_lockfile_delta, preflight_mod_manifest_lockfile_delta_with_options,
    verify_mod_manifest_lockfile_delta,
};

fn digest_hex(seed: &str) -> String {
    let bytes = blake3::hash(seed.as_bytes());
    let mut out = String::with_capacity(64);
    for b in bytes.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn make_lockfile_entry(
    id: &str,
    version: (u32, u32, u32),
    load_order: u32,
    lock_level: ModManifestLockLevel,
    deps: Vec<ModLockfileDependencyRef>,
) -> ModManifestLockfileEntry {
    let mut assets = BTreeMap::new();
    assets.insert(
        format!("assets/{id}/manifest.ron"),
        ModLockfileAssetChecksum::from_bytes(format!("manifest:{id}:{version:?}").as_bytes()),
    );
    assets.insert(
        format!("assets/{id}/data.bin"),
        ModLockfileAssetChecksum::from_bytes(format!("data:{id}:{version:?}").as_bytes()),
    );
    ModManifestLockfileEntry {
        mod_id: ModId::parse(id.to_owned()).expect("valid mod id"),
        version: ModSemVer::new(version.0, version.1, version.2),
        load_order,
        lock_level,
        manifest_blake3_hex: digest_hex(&format!("m:{id}:{version:?}")),
        content_blake3_hex: digest_hex(&format!("c:{id}:{version:?}")),
        assets,
        source: ModLockfileSourceRecord {
            source_kind: ModLockfileSourceKind::OfficialRegistry,
            source_uri: format!("https://registry.unbound.dev/mods/{id}"),
            signature_status: ModLockfileSignatureStatus::PinnedKeySignature,
            signer_fingerprint_hex: Some(digest_hex("official-root-key")),
            signature_blake3_hex: Some(digest_hex(&format!("sig:{id}:{version:?}"))),
        },
        compat: ModLockfileCompatConstraint {
            min_engine_version: ModSemVer::new(0, 1, 0),
            max_engine_version: Some(ModSemVer::new(3, 0, 0)),
        },
        dependencies: deps,
        tags: BTreeSet::from(["verified".to_owned(), "release".to_owned()]),
        metadata: BTreeMap::from([("tier".to_owned(), "prod".to_owned())]),
    }
}

#[test]
fn end_to_end_plan_verify_apply_audit_and_rollback_roundtrip() {
    let core = make_lockfile_entry(
        "engine-core-mod",
        (1, 0, 0),
        0,
        ModManifestLockLevel::Protected,
        Vec::new(),
    );
    let hud = make_lockfile_entry(
        "tactical-hud",
        (2, 0, 0),
        1,
        ModManifestLockLevel::Standard,
        vec![ModLockfileDependencyRef {
            mod_id: core.mod_id.clone(),
            min_version: ModSemVer::new(1, 0, 0),
            optional: false,
        }],
    );

    let base = ModManifestLockfileSnapshot::builder("prod-cluster-01", 10, ModSemVer::new(1, 0, 0))
        .with_entry(core.clone())
        .with_entry(hud.clone())
        .with_protected_mod(core.mod_id.clone())
        .build()
        .expect("build base");

    let hud_v2 = make_lockfile_entry(
        "tactical-hud",
        (2, 1, 0),
        1,
        ModManifestLockLevel::Pinned,
        vec![ModLockfileDependencyRef {
            mod_id: core.mod_id.clone(),
            min_version: ModSemVer::new(1, 0, 0),
            optional: false,
        }],
    );
    let weather = make_lockfile_entry(
        "dynamic-weather",
        (0, 4, 2),
        2,
        ModManifestLockLevel::Advisory,
        vec![ModLockfileDependencyRef {
            mod_id: core.mod_id.clone(),
            min_version: ModSemVer::new(1, 0, 0),
            optional: false,
        }],
    );

    let target =
        ModManifestLockfileSnapshot::builder("prod-cluster-01", 11, ModSemVer::new(1, 1, 0))
            .with_entry(core.clone())
            .with_entry(hud_v2)
            .with_entry(weather)
            .with_protected_mod(core.mod_id.clone())
            .build()
            .expect("build target");

    let (patch, rollback) =
        plan_mod_manifest_lockfile_delta_with_rollback(&base, &target).expect("plan with rollback");
    assert_eq!(patch.stats.entries_added, 1);
    assert_eq!(patch.stats.entries_updated, 1);
    assert_eq!(patch.stats.entries_removed, 0);
    assert!(patch.stats.engine_version_changed);

    // Offline verification & diagnostics pass cleanly.
    let verify = verify_mod_manifest_lockfile_delta(&base, &patch);
    assert!(verify.valid);
    assert!(!verify.idempotent_replay);
    assert_eq!(verify.diagnostic_summary.error_count, 0);

    let diag = diagnose_mod_manifest_lockfile_delta(&base, &patch);
    assert!(diag.passed);

    // Canonical LF RON & strict deterministic JSON round-trip for snapshot, patch, rollback.
    let mut scratch = String::from("dirty");
    base.to_canonical_ron_into(&mut scratch).expect("base ron");
    assert!(scratch.ends_with('\n') && !scratch.contains('\r'));
    assert_eq!(
        ModManifestLockfileSnapshot::from_ron_str(&scratch).expect("base ron rt"),
        base
    );

    base.to_deterministic_json_into(&mut scratch)
        .expect("base json");
    assert_eq!(
        ModManifestLockfileSnapshot::from_json_str(&scratch).expect("base json rt"),
        base
    );

    patch
        .to_canonical_ron_into(&mut scratch)
        .expect("patch ron");
    assert_eq!(
        ModManifestLockfileDeltaPatch::from_ron_str(&scratch).expect("patch ron rt"),
        patch
    );

    patch
        .to_deterministic_json_into(&mut scratch)
        .expect("patch json");
    assert_eq!(
        ModManifestLockfileDeltaPatch::from_json_str(&scratch).expect("patch json rt"),
        patch
    );

    rollback
        .to_canonical_ron_into(&mut scratch)
        .expect("rollback ron");
    assert_eq!(
        ModManifestLockfileDeltaRollbackPlan::from_ron_str(&scratch).expect("rollback ron rt"),
        rollback
    );

    rollback
        .to_deterministic_json_into(&mut scratch)
        .expect("rollback json");
    assert_eq!(
        ModManifestLockfileDeltaRollbackPlan::from_json_str(&scratch).expect("rollback json rt"),
        rollback
    );

    // Cloned apply & audit summary check.
    let (applied, outcome) =
        apply_mod_manifest_lockfile_delta_cloned(&base, &patch).expect("apply");
    assert_eq!(applied, target);
    assert_eq!(outcome.audit_summary.total_entries, 3);
    assert_eq!(outcome.audit_summary.protected_count, 1);
    assert_eq!(outcome.audit_summary.pinned_count, 1);
    assert_eq!(outcome.audit_summary.advisory_count, 1);
    assert_eq!(outcome.audit_summary.signed_count, 3);
    assert_eq!(outcome.audit_summary.total_locked_assets, 6);
    assert_eq!(outcome.audit_summary.total_dependency_edges, 2);

    // Idempotent replay on already-applied snapshot.
    let replay_verify = verify_mod_manifest_lockfile_delta(&applied, &patch);
    assert!(replay_verify.valid);
    assert!(replay_verify.idempotent_replay);

    // Cloned rollback restores exact base snapshot.
    let (restored, rb_outcome) =
        apply_mod_manifest_lockfile_delta_rollback_cloned(&applied, &rollback).expect("rollback");
    assert_eq!(restored, base);
    assert_eq!(rb_outcome.new_revision, 10);
}

#[test]
fn bridge_from_mod_manifest_lockfile_works_deterministically() {
    let mut mod_a = ModLockfileModInput::new(
        ModId::parse("bridge-alpha".to_owned()).expect("id"),
        ModSemVer::new(1, 0, 0),
        0,
    )
    .with_manifest_bytes(b"manifest-alpha-v1");
    mod_a.assets.push(ModLockedAssetEntry::from_bytes(
        "textures/a.png",
        b"alpha-tex",
    ));

    let lockfile = build_mod_lockfile(vec![mod_a]).expect("build lockfile");
    let snap = ModManifestLockfileSnapshot::from_manifest_lockfile(
        "bridge-ws",
        1,
        ModSemVer::new(1, 0, 0),
        &lockfile,
        "local://mods",
    )
    .expect("from_manifest_lockfile");

    assert_eq!(snap.entries.len(), 1);
    let summary = snap.audit_summary();
    assert_eq!(summary.total_entries, 1);
    assert_eq!(summary.total_locked_assets, 1);
    assert_eq!(summary.unsigned_count, 1);
}

#[test]
fn safety_gates_reject_drift_tampering_protected_removal_bad_checksum_and_dangling_deps() {
    let core = make_lockfile_entry(
        "core-lock",
        (1, 0, 0),
        0,
        ModManifestLockLevel::Protected,
        Vec::new(),
    );
    let plugin = make_lockfile_entry(
        "plugin-ext",
        (1, 0, 0),
        1,
        ModManifestLockLevel::Standard,
        vec![ModLockfileDependencyRef {
            mod_id: core.mod_id.clone(),
            min_version: ModSemVer::new(1, 0, 0),
            optional: false,
        }],
    );

    let base = ModManifestLockfileSnapshot::builder("gate-ws", 1, ModSemVer::new(1, 0, 0))
        .with_entry(core.clone())
        .with_entry(plugin.clone())
        .with_protected_mod(core.mod_id.clone())
        .build()
        .expect("base");

    // 1. Baseline digest drift.
    let drifted_base = ModManifestLockfileSnapshot::builder("gate-ws", 1, ModSemVer::new(1, 0, 0))
        .with_entry(core.clone())
        .with_protected_mod(core.mod_id.clone())
        .build()
        .expect("drifted");

    let target_ok = ModManifestLockfileSnapshot::builder("gate-ws", 2, ModSemVer::new(1, 0, 0))
        .with_entry(core.clone())
        .with_entry(make_lockfile_entry(
            "plugin-ext",
            (1, 1, 0),
            1,
            ModManifestLockLevel::Standard,
            vec![ModLockfileDependencyRef {
                mod_id: core.mod_id.clone(),
                min_version: ModSemVer::new(1, 0, 0),
                optional: false,
            }],
        ))
        .with_protected_mod(core.mod_id.clone())
        .build()
        .expect("target_ok");

    let patch_ok = plan_mod_manifest_lockfile_delta(&base, &target_ok).expect("plan");
    let drift_report = preflight_mod_manifest_lockfile_delta(&drifted_base, &patch_ok);
    assert!(!drift_report.passed);
    assert!(
        drift_report
            .diagnostics
            .iter()
            .any(|d| { d.code == ModManifestLockfileDeltaDiagnosticCode::BaselineDigestDrift })
    );

    // 2. Unauthorized removal of Protected entry & protected_mod_ids member.
    let target_rm_core =
        ModManifestLockfileSnapshot::builder("gate-ws", 2, ModSemVer::new(1, 0, 0))
            .build()
            .expect("empty target");

    let patch_rm_core = plan_mod_manifest_lockfile_delta(&base, &target_rm_core).expect("plan rm");
    let mut working = base.clone();
    let err = apply_mod_manifest_lockfile_delta(&mut working, &patch_rm_core)
        .expect_err("must reject protected removal");
    assert_eq!(working, base, "zero side effects on rejection");
    match err {
        ModManifestLockfileDeltaError::PreflightRejected { report } => {
            assert!(report.diagnostics.iter().any(|d| {
                d.code == ModManifestLockfileDeltaDiagnosticCode::ProtectedEntryRemovalDenied
            }));
            assert!(report.diagnostics.iter().any(|d| {
                d.code == ModManifestLockfileDeltaDiagnosticCode::ProtectedModSetRemovalDenied
            }));
        }
        other => panic!("unexpected error: {other}"),
    }

    // Invalid short approval token is rejected.
    let bad_opts = ModManifestLockfileDeltaPreflightOptions::default().with_approval_token("short");
    let bad_tok_report =
        preflight_mod_manifest_lockfile_delta_with_options(&base, &patch_rm_core, &bad_opts);
    assert!(!bad_tok_report.passed);
    assert!(
        bad_tok_report
            .diagnostics
            .iter()
            .any(|d| { d.code == ModManifestLockfileDeltaDiagnosticCode::InvalidApprovalToken })
    );

    // Valid approval token authorizes protected removal.
    let good_opts =
        ModManifestLockfileDeltaPreflightOptions::default().with_approval_token("TICKET-SEC-9981");
    apply_mod_manifest_lockfile_delta_with_options(&mut working, &patch_rm_core, &good_opts)
        .expect("approved removal succeeds");
    assert_eq!(working, target_rm_core);

    // 3. Tampered outer envelope digest.
    let mut tampered_env = patch_ok.clone();
    tampered_env.patch_digest_blake3[31] ^= 0x01;
    let env_report = preflight_mod_manifest_lockfile_delta(&base, &tampered_env);
    assert!(!env_report.passed);
    assert!(
        env_report
            .diagnostics
            .iter()
            .any(|d| { d.code == ModManifestLockfileDeltaDiagnosticCode::PatchDigestTampered })
    );

    // 4. Invalid checksum format in builder and preflight.
    let mut bad_checksum_entry = plugin.clone();
    bad_checksum_entry.manifest_blake3_hex = "NOT_HEX_UPPERCASE_INVALID".to_owned();
    let bad_build = ModManifestLockfileSnapshot::builder("gate-ws", 2, ModSemVer::new(1, 0, 0))
        .with_entry(core.clone())
        .with_entry(bad_checksum_entry)
        .build();
    assert!(matches!(
        bad_build,
        Err(ModManifestLockfileDeltaError::InvalidChecksumFormat { .. })
    ));

    // 5. Duplicate dependency & dangling dependency rejection.
    let mut dup_dep_entry = plugin.clone();
    dup_dep_entry.dependencies.push(ModLockfileDependencyRef {
        mod_id: core.mod_id.clone(),
        min_version: ModSemVer::new(1, 0, 0),
        optional: false,
    });
    let dup_build = ModManifestLockfileSnapshot::builder("gate-ws", 2, ModSemVer::new(1, 0, 0))
        .with_entry(core.clone())
        .with_entry(dup_dep_entry)
        .build();
    assert!(matches!(
        dup_build,
        Err(ModManifestLockfileDeltaError::DuplicateOrSelfDependency { .. })
    ));

    let dangling_build =
        ModManifestLockfileSnapshot::builder("gate-ws", 2, ModSemVer::new(1, 0, 0))
            .with_entry(plugin)
            .build();
    assert!(matches!(
        dangling_build,
        Err(ModManifestLockfileDeltaError::DanglingDependency { .. })
    ));

    // 6. Rollback of approved removal restores exact base.
    let rollback = plan_mod_manifest_lockfile_delta_with_rollback(&base, &target_rm_core)
        .expect("plan")
        .1;
    let mut restored = working;
    apply_mod_manifest_lockfile_delta_rollback(&mut restored, &rollback).expect("rollback");
    assert_eq!(restored, base);
}

#[test]
fn concurrent_conflict_detection_covers_disjoint_and_conflicting_patches() {
    let mod_a = make_lockfile_entry(
        "alpha-mod",
        (1, 0, 0),
        0,
        ModManifestLockLevel::Standard,
        Vec::new(),
    );
    let mod_b = make_lockfile_entry(
        "beta-mod",
        (1, 0, 0),
        1,
        ModManifestLockLevel::Standard,
        Vec::new(),
    );

    let base = ModManifestLockfileSnapshot::builder("conflict-ws", 1, ModSemVer::new(1, 0, 0))
        .with_entry(mod_a.clone())
        .with_entry(mod_b.clone())
        .build()
        .expect("base");

    // Disjoint patches: left updates alpha, right updates beta -> zero conflicts.
    let left_disjoint =
        ModManifestLockfileSnapshot::builder("conflict-ws", 2, ModSemVer::new(1, 0, 0))
            .with_entry(make_lockfile_entry(
                "alpha-mod",
                (1, 1, 0),
                0,
                ModManifestLockLevel::Standard,
                Vec::new(),
            ))
            .with_entry(mod_b.clone())
            .build()
            .expect("left_disjoint");

    let right_disjoint =
        ModManifestLockfileSnapshot::builder("conflict-ws", 2, ModSemVer::new(1, 0, 0))
            .with_entry(mod_a.clone())
            .with_entry(make_lockfile_entry(
                "beta-mod",
                (1, 1, 0),
                1,
                ModManifestLockLevel::Standard,
                Vec::new(),
            ))
            .build()
            .expect("right_disjoint");

    let p_left = plan_mod_manifest_lockfile_delta(&base, &left_disjoint).expect("p_left");
    let p_right = plan_mod_manifest_lockfile_delta(&base, &right_disjoint).expect("p_right");
    let no_conflict =
        detect_mod_manifest_lockfile_patch_conflicts(&p_left, &p_right).expect("detect");
    assert!(!no_conflict.has_conflicts);
    assert!(no_conflict.conflicts.is_empty());

    // Conflicting engine version + same entry concurrent mutation.
    let right_conflict =
        ModManifestLockfileSnapshot::builder("conflict-ws", 2, ModSemVer::new(1, 2, 0))
            .with_entry(make_lockfile_entry(
                "alpha-mod",
                (1, 9, 0),
                0,
                ModManifestLockLevel::Standard,
                Vec::new(),
            ))
            .with_entry(mod_b)
            .build()
            .expect("right_conflict");

    let left_ev = ModManifestLockfileSnapshot::builder("conflict-ws", 2, ModSemVer::new(1, 1, 0))
        .with_entry(make_lockfile_entry(
            "alpha-mod",
            (1, 1, 0),
            0,
            ModManifestLockLevel::Standard,
            Vec::new(),
        ))
        .with_entry(make_lockfile_entry(
            "beta-mod",
            (1, 0, 0),
            1,
            ModManifestLockLevel::Standard,
            Vec::new(),
        ))
        .build()
        .expect("left_ev");

    let p_left_ev = plan_mod_manifest_lockfile_delta(&base, &left_ev).expect("p_left_ev");
    let p_right_c = plan_mod_manifest_lockfile_delta(&base, &right_conflict).expect("p_right_c");
    let report =
        detect_mod_manifest_lockfile_patch_conflicts(&p_left_ev, &p_right_c).expect("detect");
    assert!(report.has_conflicts);
    assert!(
        report
            .conflicts
            .iter()
            .any(|c| { c.kind == ModManifestLockfileConflictKind::EngineVersionConflict })
    );
    assert!(report.conflicts.iter().any(|c| {
        c.kind == ModManifestLockfileConflictKind::EntryConcurrentMutation
            && c.subject == "alpha-mod"
    }));
}
