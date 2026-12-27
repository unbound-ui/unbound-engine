use std::collections::{BTreeMap, BTreeSet};

use unbound_engine::assets::{
    CONFIG_PATCH_SCHEMA_VERSION, ComponentRegistry, ConfigPatchConflictKind, ConfigPatchError,
    ConfigPatchOp, ConfigPatchValue, MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_MOD, MemoryMount, ModCapability, ModConfigPatch, ModDependency, ModFileDigest,
    ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder, ModManifest, ModMountInput,
    ModSemVer, ModStackController, ModStackFingerprint as AssetsModStackFingerprint,
    ModStackSnapshot, ModValidationOptions, VirtualMountStack, sha256_hex,
};
use unbound_engine::core::{PieParticipant, Transform, Vec3};
use unbound_engine::{
    EngineModMismatchPolicy, EnginePieParticipants, ModConfigConflictPolicy, ModHotReloadCandidate,
    ModHotReloadCoordinator, ModHotReloadError, assemble_headless_app,
    check_cross_subsystem_mod_compatibility, compute_world_hash_with_mod_state,
};
use unbound_engine_inspector::{InspectorComponentRegistry, PieSession};

type TestResult<T = ()> = Result<T, String>;

fn build_base_vfs_stack() -> TestResult<VirtualMountStack> {
    let mut stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert(
        "data/balance.ron",
        b"(max_hp: 100, move_speed: 5, weapon: (damage: 10, cooldown_ms: 500))\n".to_vec(),
    )
    .map_err(|err| err.to_string())?;
    base.insert(
        "data/economy.ron",
        b"(gold_rate: 100, drop_bonus: 1)\n".to_vec(),
    )
    .map_err(|err| err.to_string())?;
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .map_err(|err| err.to_string())?;
    Ok(stack)
}

fn build_base_configs() -> BTreeMap<String, BTreeMap<String, ConfigPatchValue>> {
    let mut weapon = BTreeMap::new();
    weapon.insert(String::from("damage"), ConfigPatchValue::Int(10));
    weapon.insert(String::from("cooldown_ms"), ConfigPatchValue::Int(500));

    let mut balance = BTreeMap::new();
    balance.insert(String::from("max_hp"), ConfigPatchValue::Int(100));
    balance.insert(String::from("move_speed"), ConfigPatchValue::Int(5));
    balance.insert(String::from("weapon"), ConfigPatchValue::Map(weapon));

    let mut economy = BTreeMap::new();
    economy.insert(String::from("gold_rate"), ConfigPatchValue::Int(100));
    economy.insert(String::from("drop_bonus"), ConfigPatchValue::Int(1));

    let mut all = BTreeMap::new();
    all.insert(String::from("data/balance.ron"), balance);
    all.insert(String::from("data/economy.ron"), economy);
    all
}

fn build_memory_mod(
    id: &str,
    version: ModSemVer,
    with_config_patch_cap: bool,
    files: &[(&str, &[u8])],
    deps: &[(&str, ModLoadOrder)],
) -> TestResult<ModMountInput> {
    let mut mount = MemoryMount::new();
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
        mount
            .insert(*path, bytes.to_vec())
            .map_err(|err| err.to_string())?;
        integrity_files.insert(
            (*path).to_owned(),
            ModFileDigest {
                bytes: bytes.len() as u64,
                sha256: sha256_hex(bytes),
                blake3: None,
            },
        );
    }

    let mut dependencies = BTreeMap::new();
    for (dep_id, order) in deps {
        let parsed_id = ModId::parse(*dep_id).map_err(|err| err.to_string())?;
        dependencies.insert(
            parsed_id,
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }

    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    if with_config_patch_cap {
        capabilities.insert(ModCapability::ConfigPatch);
    }

    let parsed_id = ModId::parse(id).map_err(|err| err.to_string())?;
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: parsed_id,
        name: format!("HotReload Mod {id}"),
        version,
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        game_compat: None,
        dependencies,
        conflicts: BTreeSet::new(),
        capabilities,
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: integrity_files,
            bundle_sha256: None,
        },
    };

    let manifest_ron = manifest.to_ron_pretty().map_err(|err| err.to_string())?;
    let manifest_sha256 = sha256_hex(manifest_ron.as_bytes());

    Ok(ModMountInput {
        manifest,
        manifest_sha256,
        backend: Box::new(mount),
    })
}

fn mount_snapshot(inputs: Vec<ModMountInput>) -> TestResult<ModStackSnapshot> {
    let mut stack = build_base_vfs_stack()?;
    let mut controller = ModStackController::new();
    controller
        .mount_mods(&mut stack, inputs, &ModValidationOptions::default())
        .map_err(|err| err.to_string())
}

fn make_patch(
    patch_id: &str,
    mod_id: &str,
    target_config: &str,
    priority: i32,
    ops: Vec<ConfigPatchOp>,
) -> TestResult<ModConfigPatch> {
    Ok(ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: patch_id.to_owned(),
        mod_id: ModId::parse(mod_id).map_err(|err| err.to_string())?,
        priority,
        target_config: target_config.to_owned(),
        extends: BTreeSet::new(),
        ops,
    })
}

fn read_int_config(
    coordinator: &ModHotReloadCoordinator,
    target_config: &str,
    key_path: &str,
) -> i64 {
    match coordinator.active().config_value(target_config, key_path) {
        Some(ConfigPatchValue::Int(val)) => *val,
        _ => 0,
    }
}

#[test]
fn safepoint_hot_reload_commits_with_monotonic_generation_and_audit_keys() -> TestResult {
    let base_vfs = build_base_vfs_stack()?;
    let vanilla_hash = base_vfs.snapshot_blake3().map_err(|err| err.to_string())?;
    let mut coordinator = ModHotReloadCoordinator::vanilla(vanilla_hash, build_base_configs())
        .map_err(|err| err.to_string())?;

    assert_eq!(coordinator.generation(), 0);
    assert!(coordinator.is_at_safepoint());
    assert!(coordinator.active().assets_fingerprint.is_vanilla());

    // Round 1: mount alpha.core and patch balance + economy
    let snap_v1 = mount_snapshot(vec![build_memory_mod(
        "alpha.core",
        ModSemVer::new(1, 0, 0),
        true,
        &[("data/alpha.txt", b"v1")],
        &[],
    )?])?;
    let fp_v1 = snap_v1.to_fingerprint().map_err(|err| err.to_string())?;

    let mut patches_v1 = BTreeMap::new();
    patches_v1.insert(
        String::from("data/balance.ron"),
        vec![make_patch(
            "alpha.balance.v1",
            "alpha.core",
            "data/balance.ron",
            MOUNT_PRIORITY_MOD,
            vec![
                ConfigPatchOp::Set {
                    path: String::from("max_hp"),
                    value: ConfigPatchValue::Int(140),
                },
                ConfigPatchOp::Set {
                    path: String::from("weapon.damage"),
                    value: ConfigPatchValue::Int(18),
                },
            ],
        )?],
    );
    patches_v1.insert(
        String::from("data/economy.ron"),
        vec![make_patch(
            "alpha.economy.v1",
            "alpha.core",
            "data/economy.ron",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("gold_rate"),
                value: ConfigPatchValue::Int(125),
            }],
        )?],
    );

    let candidate_v1 = ModHotReloadCandidate::new(snap_v1, patches_v1)
        .with_expected_fingerprint(fp_v1.clone())
        .with_conflict_policy(ModConfigConflictPolicy::Strict);

    // Mid-step commit must be rejected; staging is allowed and commits after end_step.
    coordinator.begin_step(10).map_err(|err| err.to_string())?;
    let mid_err = coordinator.commit_candidate_at_safepoint(candidate_v1.clone());
    assert!(matches!(
        mid_err,
        Err(ModHotReloadError::NotAtSafepoint { active_tick: 10 })
    ));
    coordinator.stage_candidate(candidate_v1);
    assert!(coordinator.has_staged_candidate());
    coordinator.end_step(10).map_err(|err| err.to_string())?;

    let ev1 = coordinator
        .commit_staged_at_safepoint()
        .map_err(|err| err.to_string())?;
    assert_eq!(ev1.generation_before, 0);
    assert_eq!(ev1.generation_after, 1);
    assert_eq!(ev1.applied_at_tick, 10);
    assert_eq!(ev1.new_stack_digest_blake3, fp_v1.stack_digest_blake3);
    assert!(!ev1.has_warnings());
    assert_eq!(ev1.total_affected_keys(), 3);
    assert_eq!(
        ev1.affected_config_keys.get("data/balance.ron"),
        Some(&BTreeSet::from([
            String::from("max_hp"),
            String::from("weapon.damage"),
        ]))
    );
    assert_eq!(
        ev1.affected_config_keys.get("data/economy.ron"),
        Some(&BTreeSet::from([String::from("gold_rate")]))
    );
    assert_eq!(coordinator.generation(), 1);
    assert_eq!(
        read_int_config(&coordinator, "data/balance.ron", "max_hp"),
        140
    );
    assert_eq!(
        read_int_config(&coordinator, "data/balance.ron", "weapon.damage"),
        18
    );

    // Cross-subsystem bridge fingerprints stay synchronized and compatible.
    let pair = &coordinator.active().bridge_fingerprints;
    let compat = check_cross_subsystem_mod_compatibility(
        Some(&pair.persist),
        Some(&pair.replay),
        Some(pair),
        EngineModMismatchPolicy::Strict,
    )
    .map_err(|err| err.to_string())?;
    assert!(compat.is_compatible());
    assert!(compat.verdict_consistent);
    assert!(compat.five_kind_diagnostics_aligned);

    // Round 2: add non-conflicting beta.mobility mod at next safepoint.
    coordinator.begin_step(11).map_err(|err| err.to_string())?;
    coordinator.end_step(11).map_err(|err| err.to_string())?;

    let snap_v2 = mount_snapshot(vec![
        build_memory_mod(
            "alpha.core",
            ModSemVer::new(1, 0, 0),
            true,
            &[("data/alpha.txt", b"v1")],
            &[],
        )?,
        build_memory_mod(
            "beta.mobility",
            ModSemVer::new(1, 1, 0),
            true,
            &[("data/beta.txt", b"v1")],
            &[("alpha.core", ModLoadOrder::After)],
        )?,
    ])?;
    let mut patches_v2 = BTreeMap::new();
    patches_v2.insert(
        String::from("data/balance.ron"),
        vec![
            make_patch(
                "alpha.balance.v1",
                "alpha.core",
                "data/balance.ron",
                MOUNT_PRIORITY_MOD,
                vec![
                    ConfigPatchOp::Set {
                        path: String::from("max_hp"),
                        value: ConfigPatchValue::Int(140),
                    },
                    ConfigPatchOp::Set {
                        path: String::from("weapon.damage"),
                        value: ConfigPatchValue::Int(18),
                    },
                ],
            )?,
            make_patch(
                "beta.speed.v1",
                "beta.mobility",
                "data/balance.ron",
                MOUNT_PRIORITY_MOD + 1,
                vec![ConfigPatchOp::Set {
                    path: String::from("move_speed"),
                    value: ConfigPatchValue::Int(9),
                }],
            )?,
        ],
    );

    let ev2 = coordinator
        .commit_candidate_at_safepoint(ModHotReloadCandidate::new(snap_v2, patches_v2))
        .map_err(|err| err.to_string())?;
    assert_eq!(ev2.generation_before, 1);
    assert_eq!(ev2.generation_after, 2);
    assert_eq!(ev2.applied_at_tick, 11);
    assert_eq!(
        ev2.previous_stack_digest_blake3,
        ev1.new_stack_digest_blake3
    );
    assert_eq!(
        ev2.affected_config_keys.get("data/balance.ron"),
        Some(&BTreeSet::from([String::from("move_speed")]))
    );
    assert_eq!(
        ev2.affected_config_keys.get("data/economy.ron"),
        Some(&BTreeSet::from([String::from("gold_rate")]))
    );
    assert_eq!(coordinator.audit_log().len(), 2);
    Ok(())
}

#[test]
fn strict_conflict_malformed_patch_and_fingerprint_failure_rollback_zero_pollution() -> TestResult {
    let mut app = assemble_headless_app(0x57A1_0001);
    let engine = EnginePieParticipants::new_headless(0x57A1_0001);
    app.world_mut().spawn((Transform::from_xyz(1.0, 2.0, 3.0),));

    let snap_v1 = mount_snapshot(vec![build_memory_mod(
        "alpha.core",
        ModSemVer::new(1, 0, 0),
        true,
        &[("data/alpha.txt", b"v1")],
        &[],
    )?])?;
    let mut init_patches = BTreeMap::new();
    init_patches.insert(
        String::from("data/balance.ron"),
        vec![make_patch(
            "alpha.init",
            "alpha.core",
            "data/balance.ron",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("max_hp"),
                value: ConfigPatchValue::Int(120),
            }],
        )?],
    );

    let mut coordinator = ModHotReloadCoordinator::new(
        snap_v1,
        build_base_configs(),
        init_patches,
        ModConfigConflictPolicy::Strict,
    )
    .map_err(|err| err.to_string())?;

    let pre_world_hash = engine.layered_world_hash(&app);
    let pre_mod_hash = coordinator.state_hash();
    let pre_combined = compute_world_hash_with_mod_state(&pre_world_hash, &coordinator);
    let pre_active = coordinator.active().clone();

    // Case A: Strict conflict (two mods override weapon.damage)
    let conflict_snap = mount_snapshot(vec![
        build_memory_mod(
            "alpha.core",
            ModSemVer::new(1, 0, 0),
            true,
            &[("data/alpha.txt", b"v2")],
            &[],
        )?,
        build_memory_mod(
            "beta.overhaul",
            ModSemVer::new(1, 0, 0),
            true,
            &[("data/beta.txt", b"v2")],
            &[("alpha.core", ModLoadOrder::After)],
        )?,
    ])?;
    let mut conflict_patches = BTreeMap::new();
    conflict_patches.insert(
        String::from("data/balance.ron"),
        vec![
            make_patch(
                "alpha.dmg",
                "alpha.core",
                "data/balance.ron",
                MOUNT_PRIORITY_MOD,
                vec![ConfigPatchOp::Set {
                    path: String::from("weapon.damage"),
                    value: ConfigPatchValue::Int(22),
                }],
            )?,
            make_patch(
                "beta.dmg",
                "beta.overhaul",
                "data/balance.ron",
                MOUNT_PRIORITY_MOD + 1,
                vec![ConfigPatchOp::Set {
                    path: String::from("weapon.damage"),
                    value: ConfigPatchValue::Int(45),
                }],
            )?,
        ],
    );

    let strict_err = coordinator.commit_candidate_at_safepoint(
        ModHotReloadCandidate::new(conflict_snap.clone(), conflict_patches)
            .with_conflict_policy(ModConfigConflictPolicy::Strict),
    );
    assert!(matches!(
        strict_err,
        Err(ModHotReloadError::StrictConflictRejected { ref target_config, ref conflicts })
            if target_config == "data/balance.ron" && conflicts.len() == 1
    ));
    assert_eq!(coordinator.state_hash(), pre_mod_hash);
    assert_eq!(coordinator.active(), &pre_active);
    assert_eq!(engine.layered_world_hash(&app), pre_world_hash);
    assert_eq!(
        compute_world_hash_with_mod_state(&engine.layered_world_hash(&app), &coordinator),
        pre_combined
    );

    // Case B: Malformed patch targeting reserved namespace
    let mut malformed_patches = BTreeMap::new();
    malformed_patches.insert(
        String::from("data/balance.ron"),
        vec![make_patch(
            "alpha.bad",
            "alpha.core",
            "data/balance.ron",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("engine.internal.seed"),
                value: ConfigPatchValue::Int(999),
            }],
        )?],
    );
    let malformed_err = coordinator.commit_candidate_at_safepoint(ModHotReloadCandidate::new(
        conflict_snap.clone(),
        malformed_patches,
    ));
    assert!(matches!(
        malformed_err,
        Err(ModHotReloadError::PatchAuditFailed {
            error: ConfigPatchError::ReservedConfigPath { .. },
            ..
        })
    ));
    assert_eq!(coordinator.state_hash(), pre_mod_hash);
    assert_eq!(coordinator.active(), &pre_active);

    // Case C: Missing ConfigPatch capability
    let no_cap_snap = mount_snapshot(vec![build_memory_mod(
        "gamma.nocap",
        ModSemVer::new(1, 0, 0),
        false,
        &[("data/gamma.txt", b"v1")],
        &[],
    )?])?;
    let mut nocap_patches = BTreeMap::new();
    nocap_patches.insert(
        String::from("data/balance.ron"),
        vec![make_patch(
            "gamma.hp",
            "gamma.nocap",
            "data/balance.ron",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("max_hp"),
                value: ConfigPatchValue::Int(999),
            }],
        )?],
    );
    let cap_err = coordinator
        .commit_candidate_at_safepoint(ModHotReloadCandidate::new(no_cap_snap, nocap_patches));
    assert!(matches!(
        cap_err,
        Err(ModHotReloadError::PatchAuditFailed {
            error: ConfigPatchError::MissingCapability { .. },
            ..
        })
    ));
    assert_eq!(coordinator.state_hash(), pre_mod_hash);
    assert_eq!(coordinator.active(), &pre_active);

    // Case D: Tampered expected ModStackFingerprint
    let mut tampered_fp = conflict_snap
        .to_fingerprint()
        .map_err(|err| err.to_string())?;
    tampered_fp.stack_digest_blake3[0] ^= 0xFF;
    let tamper_err = coordinator.commit_candidate_at_safepoint(
        ModHotReloadCandidate::new(conflict_snap.clone(), BTreeMap::new())
            .with_expected_fingerprint(tampered_fp),
    );
    assert!(matches!(
        tamper_err,
        Err(ModHotReloadError::FingerprintValidationFailed { .. })
    ));
    assert_eq!(coordinator.state_hash(), pre_mod_hash);
    assert_eq!(coordinator.active(), &pre_active);

    // Case E: Valid but mismatched ModStackFingerprint
    let mismatched_fp = AssetsModStackFingerprint::vanilla([0xAB; 32]);
    let mismatch_err = coordinator.commit_candidate_at_safepoint(
        ModHotReloadCandidate::new(conflict_snap, BTreeMap::new())
            .with_expected_fingerprint(mismatched_fp),
    );
    assert!(matches!(
        mismatch_err,
        Err(ModHotReloadError::FingerprintMismatch { .. })
    ));
    assert_eq!(coordinator.state_hash(), pre_mod_hash);
    assert_eq!(coordinator.active(), &pre_active);
    assert!(coordinator.audit_log().is_empty());
    assert_eq!(
        compute_world_hash_with_mod_state(&engine.layered_world_hash(&app), &coordinator),
        pre_combined
    );
    Ok(())
}

#[test]
fn warn_policy_allows_override_conflicts_and_records_deterministic_diagnostics() -> TestResult {
    let base_vfs = build_base_vfs_stack()?;
    let vanilla_hash = base_vfs.snapshot_blake3().map_err(|err| err.to_string())?;
    let mut coordinator = ModHotReloadCoordinator::vanilla(vanilla_hash, build_base_configs())
        .map_err(|err| err.to_string())?;

    let snap = mount_snapshot(vec![
        build_memory_mod(
            "alpha.core",
            ModSemVer::new(1, 0, 0),
            true,
            &[("data/alpha.txt", b"a")],
            &[],
        )?,
        build_memory_mod(
            "beta.overhaul",
            ModSemVer::new(1, 0, 0),
            true,
            &[("data/beta.txt", b"b")],
            &[("alpha.core", ModLoadOrder::After)],
        )?,
    ])?;

    let mut patches = BTreeMap::new();
    patches.insert(
        String::from("data/balance.ron"),
        vec![
            make_patch(
                "alpha.dmg",
                "alpha.core",
                "data/balance.ron",
                MOUNT_PRIORITY_MOD,
                vec![ConfigPatchOp::Set {
                    path: String::from("weapon.damage"),
                    value: ConfigPatchValue::Int(24),
                }],
            )?,
            make_patch(
                "beta.dmg",
                "beta.overhaul",
                "data/balance.ron",
                MOUNT_PRIORITY_MOD + 1,
                vec![ConfigPatchOp::Set {
                    path: String::from("weapon.damage"),
                    value: ConfigPatchValue::Int(42),
                }],
            )?,
        ],
    );

    let event = coordinator
        .commit_candidate_at_safepoint(
            ModHotReloadCandidate::new(snap, patches)
                .with_conflict_policy(ModConfigConflictPolicy::Warn),
        )
        .map_err(|err| err.to_string())?;

    assert_eq!(event.generation_after, 1);
    assert_eq!(event.conflict_policy, ModConfigConflictPolicy::Warn);
    assert!(event.has_warnings());
    assert_eq!(event.warnings.len(), 1);
    assert_eq!(event.warnings[0].path, "weapon.damage");
    assert_eq!(
        event.warnings[0].kind,
        ConfigPatchConflictKind::ValueOverridden
    );
    assert_eq!(event.warnings[0].winning_mod_id.as_str(), "beta.overhaul");
    assert_eq!(event.warnings[0].winning_patch_id, "beta.dmg");
    assert_eq!(
        event.warnings[0].winning_value,
        Some(ConfigPatchValue::Int(42))
    );
    assert_eq!(
        read_int_config(&coordinator, "data/balance.ron", "weapon.damage"),
        42
    );
    Ok(())
}

#[test]
fn pie_session_exit_and_time_machine_checkpoint_restore_baseline_mod_stack() -> TestResult {
    let mut editing_app = assemble_headless_app(0x91E0_2930);
    editing_app
        .world_mut()
        .spawn((Transform::from_xyz(0.0, 1.0, 0.0),));
    let inspector = InspectorComponentRegistry::new();
    let spawner = ComponentRegistry::new();
    let mut session = PieSession::new();
    let mut engine = EnginePieParticipants::new_headless(0x91E0_2930);

    let base_vfs = build_base_vfs_stack()?;
    let vanilla_hash = base_vfs.snapshot_blake3().map_err(|err| err.to_string())?;
    let mut coordinator = ModHotReloadCoordinator::vanilla(vanilla_hash, build_base_configs())
        .map_err(|err| err.to_string())?;

    let pre_mod_hash = coordinator.state_hash();
    let pre_world_hash = engine.layered_world_hash(&editing_app);
    let pre_combined = compute_world_hash_with_mod_state(&pre_world_hash, &coordinator);

    let play_app = {
        let mut bundle = engine.bundle().with_mod_hot_reload(&mut coordinator);
        let hashes = bundle.participant_hashes();
        assert!(hashes.contains_key("mod_hot_reload"));
        session
            .enter(&editing_app, &inspector, &spawner, bundle.as_mut_slice(), 0)
            .map_err(|err| err.to_string())?
    };

    // During PIE: apply hot-reload generation 1
    coordinator.begin_step(1).map_err(|err| err.to_string())?;
    coordinator.end_step(1).map_err(|err| err.to_string())?;

    let snap_v1 = mount_snapshot(vec![build_memory_mod(
        "alpha.core",
        ModSemVer::new(1, 0, 0),
        true,
        &[("data/alpha.txt", b"pie-v1")],
        &[],
    )?])?;
    let mut patches_v1 = BTreeMap::new();
    patches_v1.insert(
        String::from("data/balance.ron"),
        vec![make_patch(
            "alpha.pie.v1",
            "alpha.core",
            "data/balance.ron",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("max_hp"),
                value: ConfigPatchValue::Int(180),
            }],
        )?],
    );
    let _ = coordinator
        .commit_candidate_at_safepoint(ModHotReloadCandidate::new(snap_v1.clone(), patches_v1))
        .map_err(|err| err.to_string())?;
    assert_eq!(coordinator.generation(), 1);
    assert_eq!(
        read_int_config(&coordinator, "data/balance.ron", "max_hp"),
        180
    );

    // Capture Time Machine checkpoint at generation 1
    let checkpoint_gen1 = coordinator.capture_checkpoint();
    let gen1_hash = coordinator.state_hash();

    // Advance to generation 2 inside PIE
    coordinator.begin_step(2).map_err(|err| err.to_string())?;
    coordinator.end_step(2).map_err(|err| err.to_string())?;
    let mut patches_v2 = BTreeMap::new();
    patches_v2.insert(
        String::from("data/balance.ron"),
        vec![make_patch(
            "alpha.pie.v2",
            "alpha.core",
            "data/balance.ron",
            MOUNT_PRIORITY_MOD,
            vec![ConfigPatchOp::Set {
                path: String::from("max_hp"),
                value: ConfigPatchValue::Int(320),
            }],
        )?],
    );
    let _ = coordinator
        .commit_candidate_at_safepoint(ModHotReloadCandidate::new(snap_v1.clone(), patches_v2))
        .map_err(|err| err.to_string())?;
    assert_eq!(coordinator.generation(), 2);
    assert_ne!(coordinator.state_hash(), gen1_hash);

    // Roll back to Time Machine checkpoint at generation 1
    coordinator
        .restore_checkpoint(&checkpoint_gen1)
        .map_err(|err| err.to_string())?;
    assert_eq!(coordinator.generation(), 1);
    assert_eq!(coordinator.current_tick(), 1);
    assert_eq!(coordinator.state_hash(), gen1_hash);
    assert_eq!(
        read_int_config(&coordinator, "data/balance.ron", "max_hp"),
        180
    );

    // Stage an uncommitted candidate before exiting PIE to ensure zero transient leak.
    coordinator.stage_candidate(ModHotReloadCandidate::new(snap_v1, BTreeMap::new()));
    assert!(coordinator.has_staged_candidate());

    // Exit PIE: baseline mod stack & config snapshot must be fully restored.
    let exit_report = {
        let mut bundle = engine.bundle().with_mod_hot_reload(&mut coordinator);
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector,
                &spawner,
                bundle.as_mut_slice(),
                0,
            )
            .map_err(|err| err.to_string())?
    };

    assert!(exit_report.is_zero_leak());
    assert_eq!(coordinator.generation(), 0);
    assert_eq!(coordinator.current_tick(), 0);
    assert!(coordinator.audit_log().is_empty());
    assert!(!coordinator.has_staged_candidate());
    assert!(coordinator.is_at_safepoint());
    assert_eq!(coordinator.state_hash(), pre_mod_hash);
    assert_eq!(
        read_int_config(&coordinator, "data/balance.ron", "max_hp"),
        100
    );
    assert_eq!(engine.layered_world_hash(&editing_app), pre_world_hash);
    assert_eq!(
        compute_world_hash_with_mod_state(&engine.layered_world_hash(&editing_app), &coordinator),
        pre_combined
    );
    Ok(())
}

struct DualRunSummary {
    final_world_hash: [u8; 32],
    final_mod_hash: [u8; 32],
    final_combined_hash: [u8; 32],
    final_stack_digest: [u8; 32],
    audit_event_digests: Vec<[u8; 32]>,
    tick_combined_hashes: Vec<[u8; 32]>,
}

fn execute_multi_round_hot_reload_simulation() -> TestResult<DualRunSummary> {
    let mut app = assemble_headless_app(0xD0A1_2930);
    let engine = EnginePieParticipants::new_headless(0xD0A1_2930);
    let actor = app
        .world_mut()
        .spawn((Transform::from_xyz(0.0, 0.0, 0.0),))
        .id();

    let base_vfs = build_base_vfs_stack()?;
    let vanilla_hash = base_vfs.snapshot_blake3().map_err(|err| err.to_string())?;
    let mut coordinator = ModHotReloadCoordinator::vanilla(vanilla_hash, build_base_configs())
        .map_err(|err| err.to_string())?;

    let mut tick_combined_hashes = Vec::new();
    let mut checkpoint_after_round1 = None;

    for tick in 1..=12_u64 {
        coordinator
            .begin_step(tick)
            .map_err(|err| err.to_string())?;

        let speed = read_int_config(&coordinator, "data/balance.ron", "move_speed") as f32;
        let damage = read_int_config(&coordinator, "data/balance.ron", "weapon.damage") as f32;
        if let Some(mut transform) = app.world_mut().get_mut::<Transform>(actor) {
            transform.translation += Vec3::new(speed * 0.1, damage * 0.01, 0.25);
        }

        coordinator.end_step(tick).map_err(|err| err.to_string())?;

        match tick {
            2 => {
                // Round 1: clean Strict hot-reload
                let snap = mount_snapshot(vec![build_memory_mod(
                    "alpha.core",
                    ModSemVer::new(1, 0, 0),
                    true,
                    &[("data/alpha.txt", b"round1")],
                    &[],
                )?])?;
                let mut patches = BTreeMap::new();
                patches.insert(
                    String::from("data/balance.ron"),
                    vec![make_patch(
                        "alpha.r1",
                        "alpha.core",
                        "data/balance.ron",
                        MOUNT_PRIORITY_MOD,
                        vec![
                            ConfigPatchOp::Set {
                                path: String::from("move_speed"),
                                value: ConfigPatchValue::Int(8),
                            },
                            ConfigPatchOp::Set {
                                path: String::from("weapon.damage"),
                                value: ConfigPatchValue::Int(16),
                            },
                        ],
                    )?],
                );
                let _ = coordinator
                    .commit_candidate_at_safepoint(ModHotReloadCandidate::new(snap, patches))
                    .map_err(|err| err.to_string())?;
                checkpoint_after_round1 = Some(coordinator.capture_checkpoint());
            }
            4 => {
                // Round 2: Strict conflict rejected -> zero pollution rollback
                let snap = mount_snapshot(vec![
                    build_memory_mod(
                        "alpha.core",
                        ModSemVer::new(1, 0, 0),
                        true,
                        &[("data/alpha.txt", b"round2")],
                        &[],
                    )?,
                    build_memory_mod(
                        "beta.clash",
                        ModSemVer::new(1, 0, 0),
                        true,
                        &[("data/beta.txt", b"round2")],
                        &[("alpha.core", ModLoadOrder::After)],
                    )?,
                ])?;
                let mut patches = BTreeMap::new();
                patches.insert(
                    String::from("data/balance.ron"),
                    vec![
                        make_patch(
                            "alpha.r2",
                            "alpha.core",
                            "data/balance.ron",
                            MOUNT_PRIORITY_MOD,
                            vec![ConfigPatchOp::Set {
                                path: String::from("weapon.damage"),
                                value: ConfigPatchValue::Int(20),
                            }],
                        )?,
                        make_patch(
                            "beta.r2",
                            "beta.clash",
                            "data/balance.ron",
                            MOUNT_PRIORITY_MOD + 1,
                            vec![ConfigPatchOp::Set {
                                path: String::from("weapon.damage"),
                                value: ConfigPatchValue::Int(30),
                            }],
                        )?,
                    ],
                );
                let before_hash = coordinator.state_hash();
                let res = coordinator.commit_candidate_at_safepoint(
                    ModHotReloadCandidate::new(snap, patches)
                        .with_conflict_policy(ModConfigConflictPolicy::Strict),
                );
                assert!(matches!(
                    res,
                    Err(ModHotReloadError::StrictConflictRejected { .. })
                ));
                assert_eq!(coordinator.state_hash(), before_hash);
            }
            6 => {
                // Round 3: Warn policy accepts conflict with deterministic diagnostics
                let snap = mount_snapshot(vec![
                    build_memory_mod(
                        "alpha.core",
                        ModSemVer::new(1, 0, 0),
                        true,
                        &[("data/alpha.txt", b"round3")],
                        &[],
                    )?,
                    build_memory_mod(
                        "beta.clash",
                        ModSemVer::new(1, 0, 0),
                        true,
                        &[("data/beta.txt", b"round3")],
                        &[("alpha.core", ModLoadOrder::After)],
                    )?,
                ])?;
                let mut patches = BTreeMap::new();
                patches.insert(
                    String::from("data/balance.ron"),
                    vec![
                        make_patch(
                            "alpha.r3",
                            "alpha.core",
                            "data/balance.ron",
                            MOUNT_PRIORITY_MOD,
                            vec![ConfigPatchOp::Set {
                                path: String::from("weapon.damage"),
                                value: ConfigPatchValue::Int(20),
                            }],
                        )?,
                        make_patch(
                            "beta.r3",
                            "beta.clash",
                            "data/balance.ron",
                            MOUNT_PRIORITY_MOD + 1,
                            vec![ConfigPatchOp::Set {
                                path: String::from("weapon.damage"),
                                value: ConfigPatchValue::Int(30),
                            }],
                        )?,
                    ],
                );
                let ev = coordinator
                    .commit_candidate_at_safepoint(
                        ModHotReloadCandidate::new(snap, patches)
                            .with_conflict_policy(ModConfigConflictPolicy::Warn),
                    )
                    .map_err(|err| err.to_string())?;
                assert!(ev.has_warnings());
            }
            9 => {
                // Round 4: Checkpoint rollback to Round 1, then apply clean Round 5 upgrade
                if let Some(cp) = &checkpoint_after_round1 {
                    coordinator
                        .restore_checkpoint(cp)
                        .map_err(|err| err.to_string())?;
                }
                let snap = mount_snapshot(vec![build_memory_mod(
                    "alpha.core",
                    ModSemVer::new(1, 2, 0),
                    true,
                    &[("data/alpha.txt", b"round5")],
                    &[],
                )?])?;
                let mut patches = BTreeMap::new();
                patches.insert(
                    String::from("data/balance.ron"),
                    vec![make_patch(
                        "alpha.r5",
                        "alpha.core",
                        "data/balance.ron",
                        MOUNT_PRIORITY_MOD,
                        vec![
                            ConfigPatchOp::Set {
                                path: String::from("move_speed"),
                                value: ConfigPatchValue::Int(12),
                            },
                            ConfigPatchOp::Remove {
                                path: String::from("weapon.cooldown_ms"),
                            },
                        ],
                    )?],
                );
                let _ = coordinator
                    .commit_candidate_at_safepoint(ModHotReloadCandidate::new(snap, patches))
                    .map_err(|err| err.to_string())?;
            }
            _ => {}
        }

        let world_hash = engine.layered_world_hash(&app);
        tick_combined_hashes.push(compute_world_hash_with_mod_state(&world_hash, &coordinator));
    }

    let final_world_hash = engine.layered_world_hash(&app).compute_world_hash();
    let final_mod_hash = coordinator.state_hash();
    let final_combined_hash =
        compute_world_hash_with_mod_state(&engine.layered_world_hash(&app), &coordinator);
    let final_stack_digest = coordinator.active().assets_fingerprint.stack_digest_blake3;
    let audit_event_digests = coordinator
        .audit_log()
        .iter()
        .map(|ev| ev.event_digest_blake3)
        .collect();

    Ok(DualRunSummary {
        final_world_hash,
        final_mod_hash,
        final_combined_hash,
        final_stack_digest,
        audit_event_digests,
        tick_combined_hashes,
    })
}

#[test]
fn multi_round_hot_reload_dual_run_reproduces_identical_final_world_and_mod_hashes() -> TestResult {
    let run_a = execute_multi_round_hot_reload_simulation()?;
    let run_b = execute_multi_round_hot_reload_simulation()?;

    assert_eq!(run_a.tick_combined_hashes, run_b.tick_combined_hashes);
    assert_eq!(run_a.final_world_hash, run_b.final_world_hash);
    assert_eq!(run_a.final_mod_hash, run_b.final_mod_hash);
    assert_eq!(run_a.final_combined_hash, run_b.final_combined_hash);
    assert_eq!(run_a.final_stack_digest, run_b.final_stack_digest);
    assert_eq!(run_a.audit_event_digests, run_b.audit_event_digests);
    assert_eq!(run_a.audit_event_digests.len(), 2);
    Ok(())
}
