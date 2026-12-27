use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION, ModDependency, ModDependencyConstraintOpKind,
    ModDependencyLockPatch, ModDependencyLockPatchError, ModDependencyLockPatchOptions,
    ModDependencyLockPreflightReport, ModDependencyLockRollbackPlan, ModDependencyLockSnapshot,
    ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder, ModLockPatchDiagnosticCode,
    ModLockPatchDiagnosticSeverity, ModLockPatchOpKind, ModLockfileModInput, ModManifest,
    ModSemVer, apply_mod_dependency_lock_patch, apply_mod_dependency_lock_patch_cloned,
    apply_mod_dependency_lock_patch_with_options, apply_mod_dependency_lock_rollback,
    apply_mod_dependency_lock_rollback_cloned, build_mod_lockfile, plan_mod_dependency_lock_patch,
    preflight_mod_dependency_lock_patch, preflight_mod_dependency_lock_patch_with_options,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn dep(version_req: &str, optional: bool, order: ModLoadOrder) -> ModDependency {
    ModDependency {
        version_req: String::from(version_req),
        optional,
        order,
    }
}

fn mod_input(
    id: &str,
    version: (u32, u32, u32),
    load_order: usize,
    assets: &[(&str, &[u8])],
) -> ModLockfileModInput {
    let manifest_bytes = format!(
        "{id}:{}.{}.{}:{load_order}",
        version.0, version.1, version.2
    );
    let mut input = ModLockfileModInput::new(
        mod_id(id),
        ModSemVer::new(version.0, version.1, version.2),
        load_order,
    )
    .with_manifest_bytes(manifest_bytes.as_bytes());
    for (path, payload) in assets {
        input = input.with_asset_bytes(*path, *payload);
    }
    input
}

fn make_manifest(
    id: &str,
    version: (u32, u32, u32),
    deps: &[(&str, &str)],
    conflicts: &[&str],
) -> ModManifest {
    let mut dependencies = BTreeMap::new();
    for (dep_id, req) in deps {
        dependencies.insert(mod_id(dep_id), dep(req, false, ModLoadOrder::LoadAfter));
    }
    let conflicts_set: BTreeSet<ModId> = conflicts.iter().map(|c| mod_id(c)).collect();
    ModManifest {
        schema_version: 1,
        id: mod_id(id),
        name: String::from(id),
        version: ModSemVer::new(version.0, version.1, version.2),
        engine_compat: String::from(">=0.1.0"),
        game_compat: None,
        dependencies,
        conflicts: conflicts_set,
        capabilities: BTreeSet::new(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

#[test]
fn end_to_end_plan_preflight_atomic_apply_and_rollback_lifecycle() {
    let base_inputs = vec![
        mod_input(
            "core_lib",
            (1, 0, 0),
            10,
            &[
                ("scripts/core.cha", b"core-v1"),
                ("data/shared.ron", b"shared-v1"),
            ],
        ),
        mod_input(
            "combat_pack",
            (1, 2, 0),
            20,
            &[("textures/sword.png", b"sword-v1")],
        ),
        mod_input("legacy_ui", (2, 0, 0), 30, &[("ui/hud.ron", b"hud-v2")]),
        mod_input("obsolete_mod", (1, 0, 0), 40, &[("config/old.ron", b"old")]),
    ];
    let base_lockfile = build_mod_lockfile(base_inputs).expect("base lockfile");
    let base_manifests = vec![
        make_manifest("core_lib", (1, 0, 0), &[], &[]),
        make_manifest("combat_pack", (1, 2, 0), &[("core_lib", "^1.0.0")], &[]),
        make_manifest("legacy_ui", (2, 0, 0), &[("core_lib", ">=1.0.0")], &[]),
        make_manifest("obsolete_mod", (1, 0, 0), &[], &[]),
    ];
    let base_snapshot =
        ModDependencyLockSnapshot::from_lockfile_and_manifests(base_lockfile, &base_manifests)
            .expect("base snapshot");

    let target_inputs = vec![
        mod_input(
            "core_lib",
            (1, 3, 0),
            10,
            &[
                ("scripts/core.cha", b"core-v1.3"),
                ("data/shared.ron", b"shared-v1"),
                ("scripts/new_api.cha", b"api-v1.3"),
            ],
        ),
        mod_input(
            "combat_pack",
            (1, 2, 0),
            25,
            &[("textures/sword.png", b"sword-v1-rebalanced")],
        ),
        mod_input("legacy_ui", (1, 9, 0), 30, &[("ui/hud.ron", b"hud-v1.9")]),
        mod_input("audio_pack", (1, 0, 0), 50, &[("audio/bgm.ogg", b"bgm-v1")]),
    ];
    let target_lockfile = build_mod_lockfile(target_inputs).expect("target lockfile");
    let target_manifests = vec![
        make_manifest("core_lib", (1, 3, 0), &[], &[]),
        make_manifest("combat_pack", (1, 2, 0), &[("core_lib", "^1.2.0")], &[]),
        make_manifest("legacy_ui", (1, 9, 0), &[("core_lib", ">=1.0.0")], &[]),
        make_manifest(
            "audio_pack",
            (1, 0, 0),
            &[("core_lib", "^1.3.0")],
            &["obsolete_mod"],
        ),
    ];
    let target_snapshot =
        ModDependencyLockSnapshot::from_lockfile_and_manifests(target_lockfile, &target_manifests)
            .expect("target snapshot");

    let patch =
        plan_mod_dependency_lock_patch(&base_snapshot, &target_snapshot, 7).expect("plan patch");
    assert_eq!(
        patch.schema_version,
        MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION
    );
    assert_eq!(patch.logical_patch_version, 7);
    assert!(!patch.is_no_op());
    assert!(patch.verify_self_digest());
    assert_eq!(
        patch.base_snapshot_digest_blake3,
        base_snapshot.snapshot_digest_blake3
    );
    assert_eq!(
        patch.target_snapshot_digest_blake3,
        target_snapshot.snapshot_digest_blake3
    );
    assert_eq!(patch.stats.mods_added, 1);
    assert_eq!(patch.stats.mods_upgraded, 1);
    assert_eq!(patch.stats.mods_downgraded, 1);
    assert_eq!(patch.stats.mods_modified, 1);
    assert_eq!(patch.stats.mods_removed, 1);
    assert_eq!(patch.stats.dependencies_added, 1);
    assert_eq!(patch.stats.dependencies_modified, 1);
    assert_eq!(patch.stats.conflicts_added, 1);

    let op_by_mod: BTreeMap<&str, ModLockPatchOpKind> = patch
        .mod_deltas
        .iter()
        .map(|d| (d.id.as_str(), d.op))
        .collect();
    assert_eq!(op_by_mod.get("audio_pack"), Some(&ModLockPatchOpKind::Add));
    assert_eq!(
        op_by_mod.get("core_lib"),
        Some(&ModLockPatchOpKind::Upgrade)
    );
    assert_eq!(
        op_by_mod.get("legacy_ui"),
        Some(&ModLockPatchOpKind::Downgrade)
    );
    assert_eq!(
        op_by_mod.get("combat_pack"),
        Some(&ModLockPatchOpKind::Modify)
    );
    assert_eq!(
        op_by_mod.get("obsolete_mod"),
        Some(&ModLockPatchOpKind::Remove)
    );

    assert!(patch.dependency_deltas.iter().any(|d| {
        d.owner_id.as_str() == "combat_pack"
            && d.target_id.as_str() == "core_lib"
            && d.op == ModDependencyConstraintOpKind::Modify
    }));
    assert!(patch.conflict_deltas.iter().any(|d| {
        d.owner_id.as_str() == "audio_pack"
            && d.target_id.as_str() == "obsolete_mod"
            && d.op == ModDependencyConstraintOpKind::Add
    }));

    let strict_preflight = preflight_mod_dependency_lock_patch(&base_snapshot, &patch);
    assert!(!strict_preflight.is_passed());
    assert_eq!(
        strict_preflight.count_by_code(ModLockPatchDiagnosticCode::DowngradeRisk),
        1
    );
    assert!(strict_preflight.diagnostics.iter().any(|d| {
        d.code == ModLockPatchDiagnosticCode::DowngradeRisk
            && d.severity == ModLockPatchDiagnosticSeverity::Error
    }));

    let mut untouched = base_snapshot.clone();
    let reject = apply_mod_dependency_lock_patch(&mut untouched, &patch);
    assert!(matches!(
        reject,
        Err(ModDependencyLockPatchError::PreflightRejected { .. })
    ));
    assert_eq!(untouched, base_snapshot);

    let allow_downgrade_opts = ModDependencyLockPatchOptions {
        allow_downgrade: true,
        ..ModDependencyLockPatchOptions::default()
    };
    let permissive_preflight = preflight_mod_dependency_lock_patch_with_options(
        &base_snapshot,
        &patch,
        &allow_downgrade_opts,
    );
    assert!(permissive_preflight.is_passed());
    assert!(permissive_preflight.verify_self_digest());
    assert_eq!(permissive_preflight.summary.error_count, 0);
    assert_eq!(permissive_preflight.summary.warning_count, 1);

    let mut live_snapshot = base_snapshot.clone();
    let outcome = apply_mod_dependency_lock_patch_with_options(
        &mut live_snapshot,
        &patch,
        &allow_downgrade_opts,
    )
    .expect("apply with allow_downgrade");
    assert_eq!(live_snapshot, target_snapshot);
    assert!(outcome.preflight.is_passed());
    assert!(outcome.rollback.verify_self_digest());
    assert_eq!(
        outcome.rollback.post_apply_snapshot_digest_blake3,
        target_snapshot.snapshot_digest_blake3
    );
    assert_eq!(
        outcome.rollback.pre_apply_snapshot_digest_blake3,
        base_snapshot.snapshot_digest_blake3
    );

    let (cloned_after, cloned_outcome) =
        apply_mod_dependency_lock_patch_cloned(&base_snapshot, &patch, &allow_downgrade_opts)
            .expect("cloned apply");
    assert_eq!(cloned_after, target_snapshot);
    assert_eq!(cloned_outcome.rollback, outcome.rollback);

    let (restored_cloned, restored_report) =
        apply_mod_dependency_lock_rollback_cloned(&cloned_after, &cloned_outcome.rollback)
            .expect("cloned rollback");
    assert!(restored_report.is_passed());
    assert_eq!(restored_cloned, base_snapshot);

    let live_rollback_report =
        apply_mod_dependency_lock_rollback(&mut live_snapshot, &outcome.rollback)
            .expect("in-place rollback");
    assert!(live_rollback_report.is_passed());
    assert_eq!(live_snapshot, base_snapshot);
}

#[test]
fn cross_input_order_determinism_produces_identical_digests_and_wire_bytes() {
    let mod_a_1 = mod_input(
        "alpha_core",
        (1, 0, 0),
        10,
        &[("a/z.ron", b"z"), ("a/a.ron", b"a"), ("a/m.ron", b"m")],
    );
    let mod_a_1_rev = mod_input(
        "alpha_core",
        (1, 0, 0),
        10,
        &[("a/m.ron", b"m"), ("a/a.ron", b"a"), ("a/z.ron", b"z")],
    );
    let mod_b_1 = mod_input(
        "beta_pack",
        (1, 0, 0),
        20,
        &[("b/2.png", b"2"), ("b/1.png", b"1")],
    );
    let mod_b_1_rev = mod_input(
        "beta_pack",
        (1, 0, 0),
        20,
        &[("b/1.png", b"1"), ("b/2.png", b"2")],
    );

    let mod_a_2 = mod_input(
        "alpha_core",
        (1, 1, 0),
        10,
        &[("a/m.ron", b"m2"), ("a/a.ron", b"a")],
    );
    let mod_b_2 = mod_input(
        "beta_pack",
        (1, 2, 0),
        20,
        &[("b/1.png", b"1"), ("b/3.png", b"3")],
    );
    let mod_c_2 = mod_input("gamma_ext", (0, 5, 0), 30, &[("g/1.cha", b"g1")]);

    let base_a = ModDependencyLockSnapshot::builder()
        .add_mod(mod_a_1)
        .add_mod(mod_b_1)
        .add_dependency(
            mod_id("beta_pack"),
            mod_id("alpha_core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .add_conflict(mod_id("beta_pack"), mod_id("zzz_old"))
        .build()
        .expect("base a");

    let base_b = ModDependencyLockSnapshot::builder()
        .add_mod(mod_b_1_rev)
        .add_mod(mod_a_1_rev)
        .add_conflict(mod_id("beta_pack"), mod_id("zzz_old"))
        .add_dependency(
            mod_id("beta_pack"),
            mod_id("alpha_core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("base b");

    assert_eq!(base_a.snapshot_digest_blake3, base_b.snapshot_digest_blake3);
    assert_eq!(
        base_a.to_canonical_ron().expect("ron a"),
        base_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        base_a.to_deterministic_json(true),
        base_b.to_deterministic_json(true)
    );

    let target_a = ModDependencyLockSnapshot::builder()
        .add_mods([mod_a_2.clone(), mod_b_2.clone(), mod_c_2.clone()])
        .add_dependency(
            mod_id("beta_pack"),
            mod_id("alpha_core"),
            dep("^1.1.0", false, ModLoadOrder::LoadAfter),
        )
        .add_dependency(
            mod_id("gamma_ext"),
            mod_id("beta_pack"),
            dep(">=1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("target a");

    let target_b = ModDependencyLockSnapshot::builder()
        .add_mods([mod_c_2, mod_b_2, mod_a_2])
        .add_dependency(
            mod_id("gamma_ext"),
            mod_id("beta_pack"),
            dep(">=1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .add_dependency(
            mod_id("beta_pack"),
            mod_id("alpha_core"),
            dep("^1.1.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("target b");

    let patch_a = plan_mod_dependency_lock_patch(&base_a, &target_a, 3).expect("patch a");
    let patch_b = plan_mod_dependency_lock_patch(&base_b, &target_b, 3).expect("patch b");
    assert_eq!(patch_a, patch_b);
    assert_eq!(patch_a.patch_digest_hex(), patch_b.patch_digest_hex());
    assert_eq!(
        patch_a.to_canonical_ron().expect("patch ron a"),
        patch_b.to_canonical_ron().expect("patch ron b")
    );
    assert_eq!(
        patch_a.to_deterministic_json(false),
        patch_b.to_deterministic_json(false)
    );

    let preflight_a = preflight_mod_dependency_lock_patch(&base_a, &patch_a);
    let preflight_b = preflight_mod_dependency_lock_patch(&base_b, &patch_b);
    assert_eq!(preflight_a, preflight_b);
    assert_eq!(
        preflight_a.report_digest_hex(),
        preflight_b.report_digest_hex()
    );

    let default_opts = ModDependencyLockPatchOptions::default();
    let (_, outcome_a) =
        apply_mod_dependency_lock_patch_cloned(&base_a, &patch_a, &default_opts).expect("apply a");
    let (_, outcome_b) =
        apply_mod_dependency_lock_patch_cloned(&base_b, &patch_b, &default_opts).expect("apply b");
    assert_eq!(outcome_a.rollback, outcome_b.rollback);
    assert_eq!(
        outcome_a.rollback.rollback_digest_hex(),
        outcome_b.rollback.rollback_digest_hex()
    );
}

#[test]
fn offline_preflight_blocks_drift_tamper_cycles_missing_deps_version_and_conflicts_with_zero_side_effects()
 {
    let base = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("core", (1, 0, 0), 10, &[("c.ron", b"c1")]))
        .add_mod(mod_input("feat_a", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("feat_a"),
            mod_id("core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("base");

    let valid_target = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("core", (1, 1, 0), 10, &[("c.ron", b"c2")]))
        .add_mod(mod_input("feat_a", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("feat_a"),
            mod_id("core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("valid target");

    assert!(matches!(
        plan_mod_dependency_lock_patch(&base, &valid_target, 0),
        Err(ModDependencyLockPatchError::InvalidPatchVersion { version: 0 })
    ));

    let valid_patch = plan_mod_dependency_lock_patch(&base, &valid_target, 1).expect("valid patch");

    let drifted_base = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input(
            "core",
            (1, 0, 0),
            10,
            &[("c.ron", b"c1-drifted")],
        ))
        .add_mod(mod_input("feat_a", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("feat_a"),
            mod_id("core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("drifted base");
    let drift_report = preflight_mod_dependency_lock_patch(&drifted_base, &valid_patch);
    assert!(!drift_report.is_passed());
    assert!(
        drift_report.count_by_code(ModLockPatchDiagnosticCode::BaseSnapshotDigestMismatch) >= 1
    );
    let mut drift_mut = drifted_base.clone();
    assert!(apply_mod_dependency_lock_patch(&mut drift_mut, &valid_patch).is_err());
    assert_eq!(drift_mut, drifted_base);

    let mut tampered = valid_patch.clone();
    tampered.patch_digest_blake3[0] ^= 0xff;
    assert!(!tampered.verify_self_digest());
    let tamper_report = preflight_mod_dependency_lock_patch(&base, &tampered);
    assert!(!tamper_report.is_passed());
    assert_eq!(
        tamper_report.count_by_code(ModLockPatchDiagnosticCode::SelfDigestMismatch),
        1
    );
    let mut tamper_mut = base.clone();
    assert!(apply_mod_dependency_lock_patch(&mut tamper_mut, &tampered).is_err());
    assert_eq!(tamper_mut, base);

    let cyclic_target = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("core", (1, 0, 0), 10, &[("c.ron", b"c1")]))
        .add_mod(mod_input("feat_a", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("feat_a"),
            mod_id("core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .add_dependency(
            mod_id("core"),
            mod_id("feat_a"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("cyclic target");
    let cyclic_patch =
        plan_mod_dependency_lock_patch(&base, &cyclic_target, 2).expect("cyclic patch");
    let cyclic_report = preflight_mod_dependency_lock_patch(&base, &cyclic_patch);
    assert!(!cyclic_report.is_passed());
    assert_eq!(
        cyclic_report.count_by_code(ModLockPatchDiagnosticCode::DependencyCycle),
        1
    );
    let cycle_diag = cyclic_report
        .diagnostics
        .iter()
        .find(|d| d.code == ModLockPatchDiagnosticCode::DependencyCycle)
        .expect("cycle diagnostic");
    assert_eq!(cycle_diag.cycle_path.first(), Some(&mod_id("core")));
    let mut cyclic_mut = base.clone();
    assert!(apply_mod_dependency_lock_patch(&mut cyclic_mut, &cyclic_patch).is_err());
    assert_eq!(cyclic_mut, base);

    let missing_dep_target = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("feat_a", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("feat_a"),
            mod_id("core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("missing dep target");
    let missing_dep_patch =
        plan_mod_dependency_lock_patch(&base, &missing_dep_target, 3).expect("missing dep patch");
    let missing_report = preflight_mod_dependency_lock_patch(&base, &missing_dep_patch);
    assert!(!missing_report.is_passed());
    assert_eq!(
        missing_report.count_by_code(ModLockPatchDiagnosticCode::MissingDependency),
        1
    );

    let version_conflict_target = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("core", (2, 0, 0), 10, &[("c.ron", b"c2")]))
        .add_mod(mod_input("feat_a", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("feat_a"),
            mod_id("core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("version conflict target");
    let version_conflict_patch = plan_mod_dependency_lock_patch(&base, &version_conflict_target, 4)
        .expect("version conflict patch");
    let version_report = preflight_mod_dependency_lock_patch(&base, &version_conflict_patch);
    assert!(!version_report.is_passed());
    assert_eq!(
        version_report.count_by_code(ModLockPatchDiagnosticCode::VersionConstraintConflict),
        1
    );

    let mutual_conflict_target = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("core", (1, 0, 0), 10, &[("c.ron", b"c1")]))
        .add_mod(mod_input("feat_a", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("feat_a"),
            mod_id("core"),
            dep("^1.0.0", false, ModLoadOrder::LoadAfter),
        )
        .add_conflict(mod_id("feat_a"), mod_id("core"))
        .build()
        .expect("mutual conflict target");
    let mutual_conflict_patch = plan_mod_dependency_lock_patch(&base, &mutual_conflict_target, 5)
        .expect("mutual conflict patch");
    let mutual_report = preflight_mod_dependency_lock_patch(&base, &mutual_conflict_patch);
    assert!(!mutual_report.is_passed());
    assert_eq!(
        mutual_report.count_by_code(ModLockPatchDiagnosticCode::MutualConflict),
        1
    );
}

#[test]
fn strict_lf_ron_json_roundtrip_and_buffer_reuse_for_all_records() {
    let base = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("core", (1, 0, 0), 10, &[("c.ron", b"v1")]))
        .build()
        .expect("base");
    let target = ModDependencyLockSnapshot::builder()
        .add_mod(mod_input("core", (1, 2, 0), 10, &[("c.ron", b"v2")]))
        .add_mod(mod_input("addon", (1, 0, 0), 20, &[("a.ron", b"a1")]))
        .add_dependency(
            mod_id("addon"),
            mod_id("core"),
            dep("^1.2.0", false, ModLoadOrder::LoadAfter),
        )
        .build()
        .expect("target");

    let patch = plan_mod_dependency_lock_patch(&base, &target, 42).expect("patch");
    let preflight = preflight_mod_dependency_lock_patch(&base, &patch);
    let default_opts = ModDependencyLockPatchOptions::default();
    let (_, outcome) =
        apply_mod_dependency_lock_patch_cloned(&base, &patch, &default_opts).expect("apply");
    let rollback = outcome.rollback;

    let mut buf = String::from("dirty-prefix-must-be-cleared");

    base.to_canonical_ron_into(&mut buf).expect("snap ron into");
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockSnapshot::from_ron_str(&buf).expect("snap ron roundtrip"),
        base
    );

    buf.push_str("dirty-tail");
    base.to_deterministic_json_into(&mut buf, true);
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockSnapshot::from_json_str(&buf).expect("snap json roundtrip"),
        base
    );

    buf = String::from("dirty");
    patch
        .to_canonical_ron_into(&mut buf)
        .expect("patch ron into");
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockPatch::from_ron_str(&buf).expect("patch ron roundtrip"),
        patch
    );

    buf = String::from("dirty");
    patch.to_deterministic_json_into(&mut buf, false);
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockPatch::from_json_str(&buf).expect("patch json roundtrip"),
        patch
    );

    buf = String::from("dirty");
    preflight
        .to_canonical_ron_into(&mut buf)
        .expect("preflight ron into");
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockPreflightReport::from_ron_str(&buf).expect("preflight ron roundtrip"),
        preflight
    );

    buf = String::from("dirty");
    preflight.to_deterministic_json_into(&mut buf, true);
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockPreflightReport::from_json_str(&buf).expect("preflight json roundtrip"),
        preflight
    );

    buf = String::from("dirty");
    rollback
        .to_canonical_ron_into(&mut buf)
        .expect("rollback ron into");
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockRollbackPlan::from_ron_str(&buf).expect("rollback ron roundtrip"),
        rollback
    );

    buf = String::from("dirty");
    rollback.to_deterministic_json_into(&mut buf, false);
    assert!(!buf.contains('\r') && buf.ends_with('\n'));
    assert_eq!(
        ModDependencyLockRollbackPlan::from_json_str(&buf).expect("rollback json roundtrip"),
        rollback
    );

    let bad_ron = patch.to_canonical_ron().expect("patch ron").replacen(
        "logical_patch_version: 42,",
        "logical_patch_version: 42, rogue_field: true,",
        1,
    );
    assert!(ModDependencyLockPatch::from_ron_str(&bad_ron).is_err());

    let bad_json = patch.to_deterministic_json(false).replacen(
        "\"logical_patch_version\":42,",
        "\"logical_patch_version\":42,\"rogue\":1,",
        1,
    );
    assert!(ModDependencyLockPatch::from_json_str(&bad_json).is_err());
}
