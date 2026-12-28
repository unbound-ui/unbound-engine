use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetInvalidationReason, MOD_HOT_RELOAD_CHECKPOINT_DIGEST_DOMAIN,
    MOD_HOT_RELOAD_PLAN_DIGEST_DOMAIN, MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION,
    MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH,
    MemoryMount, ModCapability, ModChangeEvent, ModChangeEventKind, ModDependency, ModFileDigest,
    ModHotReloadPlan, ModHotReloadPlanOptions, ModHotReloadStrategy, ModId, ModImpactKind,
    ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder, ModManifest, ModResolveInput,
    ModResolveOptions, ModSemVer, VirtualMountStack, audit_virtual_mount_stack, blake3_hex,
    plan_mod_hot_reload, plan_mod_hot_reload_with_options, resolve_mod_plan, sha256_hex,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn build_manifest(
    id: &str,
    version: ModSemVer,
    files: &[(&str, &[u8])],
    deps: &[(&str, ModLoadOrder)],
) -> ModManifest {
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

    let mut dependencies = BTreeMap::new();
    for (dep_id, order) in deps {
        dependencies.insert(
            mod_id(dep_id),
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }

    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);

    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: mod_id(id),
        name: format!("Mod {id}"),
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
    }
}

fn build_diamond_world() -> (
    unbound_engine_assets::ModLoadPlan,
    unbound_engine_assets::ModOverlaySnapshot,
) {
    let core_files: &[(&str, &[u8])] = &[
        ("data/core_rules.ron", b"core-rules-v1"),
        ("textures/shared_atlas.png", b"core-atlas-v1"),
    ];
    let gameplay_files: &[(&str, &[u8])] = &[
        ("data/combat.ron", b"gameplay-combat-v1"),
        ("textures/hero.png", b"gameplay-hero-v1"),
    ];
    let audio_files: &[(&str, &[u8])] = &[("audio/theme.ogg", b"audio-theme-v1")];
    let expansion_files: &[(&str, &[u8])] = &[
        ("scenes/boss_arena.ron", b"expansion-arena-v1"),
        ("textures/boss.png", b"expansion-boss-v1"),
    ];
    let standalone_files: &[(&str, &[u8])] = &[
        ("textures/ui_cursor.png", b"standalone-cursor-v1"),
        ("textures/shared_atlas.png", b"standalone-atlas-shadowed"),
    ];

    let inputs = vec![
        ModResolveInput::from_manifest(build_manifest(
            "core_base",
            ModSemVer::new(1, 0, 0),
            core_files,
            &[],
        ))
        .with_priority(10),
        ModResolveInput::from_manifest(build_manifest(
            "gameplay_pack",
            ModSemVer::new(1, 1, 0),
            gameplay_files,
            &[("core_base", ModLoadOrder::LoadAfter)],
        ))
        .with_priority(20),
        ModResolveInput::from_manifest(build_manifest(
            "audio_pack",
            ModSemVer::new(1, 0, 2),
            audio_files,
            &[("core_base", ModLoadOrder::LoadAfter)],
        ))
        .with_priority(20),
        ModResolveInput::from_manifest(build_manifest(
            "expansion_endgame",
            ModSemVer::new(1, 2, 0),
            expansion_files,
            &[
                ("gameplay_pack", ModLoadOrder::LoadAfter),
                ("audio_pack", ModLoadOrder::LoadAfter),
            ],
        ))
        .with_priority(30),
        ModResolveInput::from_manifest(build_manifest(
            "ui_skin",
            ModSemVer::new(1, 0, 0),
            standalone_files,
            &[],
        ))
        .with_priority(5),
    ];

    let options = ModResolveOptions {
        engine_version: Some(ModSemVer::new(0, 1, 0)),
        ..ModResolveOptions::default()
    };
    let resolve_report = resolve_mod_plan(&inputs, &options);
    assert!(
        resolve_report.is_ok(),
        "resolve_mod_plan failed: {:?}",
        resolve_report.diagnostics
    );
    let load_plan = resolve_report.plan.expect("resolved plan");

    let mut stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert("textures/hero.png", b"base-hero".to_vec())
        .expect("insert base hero");
    base.insert("textures/ui_cursor.png", b"base-cursor".to_vec())
        .expect("insert base cursor");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    type MountSpec<'a> = (&'a str, i32, &'a [(&'a str, &'a [u8])]);
    let mount_specs: &[MountSpec<'_>] = &[
        ("mod:ui_skin", MOUNT_PRIORITY_MOD + 5, standalone_files),
        ("mod:core_base", MOUNT_PRIORITY_MOD + 10, core_files),
        ("mod:gameplay_pack", MOUNT_PRIORITY_MOD + 20, gameplay_files),
        ("mod:audio_pack", MOUNT_PRIORITY_MOD + 20, audio_files),
        (
            "mod:expansion_endgame",
            MOUNT_PRIORITY_MOD + 30,
            expansion_files,
        ),
    ];
    for (mount_id, priority, files) in mount_specs {
        let mut mount = MemoryMount::new();
        for (path, bytes) in *files {
            mount.insert(path, bytes.to_vec()).expect("insert asset");
        }
        stack
            .mount_memory(*mount_id, *priority, mount)
            .expect("mount mod");
    }

    let mut hotfix = MemoryMount::new();
    hotfix
        .insert(
            "textures/shared_atlas.png",
            b"patch-atlas-override".to_vec(),
        )
        .expect("insert patch atlas");
    stack
        .mount_memory("patch:hotfix", MOUNT_PRIORITY_PATCH, hotfix)
        .expect("mount patch");

    let overlay_snapshot = audit_virtual_mount_stack(&stack).expect("audit snapshot");
    (load_plan, overlay_snapshot)
}

#[test]
fn single_file_hot_swap_and_shadowed_filter_with_rollback_checkpoint() {
    let (load_plan, snapshot) = build_diamond_world();

    let events = vec![
        ModChangeEvent::asset_file(mod_id("ui_skin"), "textures/ui_cursor.png")
            .with_content_blake3(blake3_hex(b"standalone-cursor-v2")),
        ModChangeEvent::asset_file(mod_id("ui_skin"), "textures/new_badge.png")
            .with_content_blake3(blake3_hex(b"standalone-badge-v1")),
        ModChangeEvent::asset_file(mod_id("ui_skin"), "textures/shared_atlas.png")
            .with_content_blake3(blake3_hex(b"shadowed-write")),
    ];

    let plan = plan_mod_hot_reload(&load_plan, &snapshot, &events);

    assert_eq!(plan.schema_version, MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION);
    assert_eq!(plan.strategy, ModHotReloadStrategy::HotSwap);
    assert!(plan.is_hot_reloadable());
    assert!(!plan.requires_cold_restart());
    assert!(plan.has_invalidations());
    assert_eq!(plan.affected_mod_ids(), vec![mod_id("ui_skin")]);
    assert_eq!(
        plan.invalidation_paths(),
        vec!["textures/new_badge.png", "textures/ui_cursor.png"]
    );
    assert_eq!(plan.shadowed_events.len(), 1);
    assert_eq!(plan.shadowed_events[0].path, "textures/shared_atlas.png");
    assert_eq!(plan.shadowed_events[0].winning_mount_id, "patch:hotfix");

    assert_eq!(
        plan.rollback_checkpoint.baseline_load_plan_digest_blake3,
        load_plan.plan_digest_blake3
    );
    assert_eq!(
        plan.rollback_checkpoint.baseline_overlay_digest_blake3,
        snapshot.audit_digest_blake3
    );
    assert_eq!(
        plan.rollback_checkpoint.guarded_mods,
        vec![mod_id("ui_skin")]
    );
    assert_eq!(plan.rollback_checkpoint.asset_baselines.len(), 1);
    assert_eq!(
        plan.rollback_checkpoint.asset_baselines[0].path,
        "textures/ui_cursor.png"
    );
    assert_eq!(
        plan.rollback_checkpoint.asset_baselines[0].content_blake3,
        blake3_hex(b"standalone-cursor-v1")
    );
    assert_eq!(
        plan.rollback_checkpoint.newly_added_paths,
        vec![String::from("textures/new_badge.png")]
    );

    let mut scratch = Vec::new();
    plan.rollback_checkpoint
        .encode_canonical_bytes_into(&mut scratch);
    assert!(scratch.starts_with(MOD_HOT_RELOAD_CHECKPOINT_DIGEST_DOMAIN));
    assert_eq!(
        plan.rollback_checkpoint
            .compute_digest_blake3_into(&mut scratch),
        plan.rollback_checkpoint.checkpoint_digest_blake3
    );
}

#[test]
fn multi_mod_diamond_dependency_cascade_invalidation_closure() {
    let (load_plan, snapshot) = build_diamond_world();

    let events = vec![ModChangeEvent::asset_file(
        mod_id("core_base"),
        "data/core_rules.ron",
    )];

    let plan = plan_mod_hot_reload(&load_plan, &snapshot, &events);

    assert_eq!(plan.strategy, ModHotReloadStrategy::CascadeReload);
    assert!(plan.is_hot_reloadable());
    assert!(plan.cold_restart_reasons.is_empty());

    let affected_ids = plan.affected_mod_ids();
    assert_eq!(affected_ids.len(), 4);
    assert_eq!(affected_ids[0], mod_id("core_base"));
    assert_eq!(affected_ids[3], mod_id("expansion_endgame"));
    assert!(affected_ids.contains(&mod_id("audio_pack")));
    assert!(affected_ids.contains(&mod_id("gameplay_pack")));
    assert!(!affected_ids.contains(&mod_id("ui_skin")));

    let endgame = plan
        .affected_mods
        .iter()
        .find(|item| item.mod_id == mod_id("expansion_endgame"))
        .expect("endgame affected");
    assert_eq!(endgame.depth, 2);
    assert_eq!(endgame.impact_kind, ModImpactKind::TransitiveDependent);
    assert_eq!(
        endgame.triggered_by,
        vec![mod_id("audio_pack"), mod_id("gameplay_pack")]
    );

    assert_eq!(
        plan.invalidation_paths(),
        vec![
            "data/core_rules.ron",
            "audio/theme.ogg",
            "data/combat.ron",
            "textures/hero.png",
            "scenes/boss_arena.ron",
            "textures/boss.png",
        ]
    );
    assert_eq!(
        plan.invalidation_assets[0].reason,
        AssetInvalidationReason::DirectAssetChange
    );
    assert_eq!(plan.invalidation_assets[0].dependency_depth, 0);
    assert_eq!(
        plan.invalidation_assets[1].reason,
        AssetInvalidationReason::UpstreamModCascade
    );
    assert_eq!(plan.invalidation_assets[1].dependency_depth, 1);
    assert_eq!(
        plan.invalidation_assets[5].reason,
        AssetInvalidationReason::UpstreamModCascade
    );
    assert_eq!(plan.invalidation_assets[5].dependency_depth, 2);
}

#[test]
fn topology_change_and_unknown_mod_trigger_cold_restart_guard() {
    let (load_plan, snapshot) = build_diamond_world();

    let events = vec![
        ModChangeEvent::asset_file(mod_id("ui_skin"), "textures/ui_cursor.png"),
        ModChangeEvent::manifest_topology(
            mod_id("gameplay_pack"),
            "added hard dependency on audio_pack >=1.0.0",
        ),
        ModChangeEvent::asset_file(mod_id("brand_new_mod"), "textures/new.png"),
    ];

    let plan = plan_mod_hot_reload(&load_plan, &snapshot, &events);

    assert_eq!(plan.strategy, ModHotReloadStrategy::ColdRestartRequired);
    assert!(!plan.is_hot_reloadable());
    assert!(plan.requires_cold_restart());
    assert_eq!(plan.cold_restart_reasons.len(), 2);
    assert!(
        plan.cold_restart_reasons
            .iter()
            .any(|r| r.mod_id == mod_id("gameplay_pack")
                && r.kind == ModChangeEventKind::ManifestTopologyChanged)
    );
    assert!(
        plan.cold_restart_reasons
            .iter()
            .any(|r| r.mod_id == mod_id("brand_new_mod"))
    );

    let affected = plan.affected_mod_ids();
    assert!(affected.contains(&mod_id("gameplay_pack")));
    assert!(affected.contains(&mod_id("expansion_endgame")));
    assert!(affected.contains(&mod_id("ui_skin")));
    assert!(affected.contains(&mod_id("brand_new_mod")));
}

#[test]
fn cross_order_determinism_reused_buffers_and_ron_roundtrip() {
    let (load_plan, snapshot) = build_diamond_world();

    let ev1 = ModChangeEvent::asset_file(mod_id("core_base"), "data\\core_rules.ron");
    let ev2 = ModChangeEvent::config_patch(
        mod_id("gameplay_pack"),
        Some(String::from("data/combat.ron")),
        "combat.crit_multiplier",
    );
    let ev3 = ModChangeEvent::asset_file(mod_id("ui_skin"), "textures/ui_cursor.png");
    let ev4 = ModChangeEvent::asset_file(mod_id("ui_skin"), "textures/shared_atlas.png");

    let plan_forward = plan_mod_hot_reload_with_options(
        &load_plan,
        &snapshot,
        &[ev1.clone(), ev2.clone(), ev3.clone(), ev4.clone()],
        &ModHotReloadPlanOptions::default(),
    );
    let plan_reversed_dup = plan_mod_hot_reload_with_options(
        &load_plan,
        &snapshot,
        &[ev4, ev3.clone(), ev2, ev1, ev3],
        &ModHotReloadPlanOptions::default(),
    );

    assert_eq!(plan_forward, plan_reversed_dup);
    assert_eq!(
        plan_forward.plan_digest_blake3,
        plan_reversed_dup.plan_digest_blake3
    );
    assert_eq!(
        plan_forward.plan_digest_hex(),
        plan_reversed_dup.plan_digest_hex()
    );
    assert_eq!(plan_forward.plan_digest_hex().len(), 64);

    let mut canonical_a = vec![0xFF_u8; 37];
    let mut canonical_b = Vec::new();
    plan_forward.encode_canonical_bytes_into(&mut canonical_a);
    plan_reversed_dup.encode_canonical_bytes_into(&mut canonical_b);
    assert!(canonical_a.starts_with(MOD_HOT_RELOAD_PLAN_DIGEST_DOMAIN));
    assert_eq!(canonical_a, canonical_b);

    let fresh_compact = plan_forward.to_deterministic_json(false);
    let fresh_pretty = plan_forward.to_deterministic_json(true);
    let mut reused = String::from("dirty-prefix-payload\r\n");
    plan_reversed_dup.to_deterministic_json_into(&mut reused, false);
    assert_eq!(fresh_compact, reused);
    assert!(reused.ends_with('\n'));
    assert!(!reused.contains("\r\n"));

    plan_reversed_dup.to_deterministic_json_into(&mut reused, true);
    assert_eq!(fresh_pretty, reused);
    assert!(reused.ends_with('\n'));
    assert!(!reused.contains("\r\n"));

    let ron_text = ron::to_string(&plan_forward).expect("serialize plan to ron");
    let decoded: ModHotReloadPlan = ron::from_str(&ron_text).expect("deserialize plan from ron");
    assert_eq!(decoded, plan_forward);
}
