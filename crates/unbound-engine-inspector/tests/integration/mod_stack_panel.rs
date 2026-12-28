use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    ActiveModRecord, AssetConflictKind, CONFIG_PATCH_SCHEMA_VERSION, ConfigPatchConflictKind,
    ConfigPatchOp, ConfigPatchValue, MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount, ModCapability,
    ModConfigPatch, ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModManifest, ModMountInput,
    ModSemVer, ModStackController, ModStackFingerprint, ModValidationOptions, VirtualMountStack,
    merge_mod_config_patches_for_active_mods,
};
use unbound_engine_inspector::{
    MOD_STACK_PANEL_SCHEMA_VERSION, ModConflictSeverity, ModStackPanelFilter, ModStackPanelInput,
    ModStackPanelView, ModStackSortOrder, diff_mod_stack_panels,
};

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn build_manifest(id: &str, name: &str, version: ModSemVer, caps: &[ModCapability]) -> ModManifest {
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: name.to_owned(),
        version,
        engine_compat: String::from(">=0.1.0"),
        game_compat: None,
        dependencies: BTreeMap::new(),
        conflicts: BTreeSet::new(),
        capabilities: caps.iter().copied().collect(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

#[test]
fn multi_mod_shadowing_chain_and_config_patch_attribution_filters_deterministically() {
    let mut stack = VirtualMountStack::new();

    let mut base = MemoryMount::new();
    base.insert("config/weapons.ron", b"base-weapons".to_vec())
        .expect("base weapons");
    base.insert("textures/ui/hud.png", b"base-hud".to_vec())
        .expect("base hud");
    base.insert("audio/theme.ogg", b"base-audio".to_vec())
        .expect("base audio");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let mut dlc = MemoryMount::new();
    dlc.insert("textures/ui/hud.png", b"dlc-hud".to_vec())
        .expect("dlc hud");
    stack
        .mount_memory("dlc:expansion", MOUNT_PRIORITY_DLC, dlc)
        .expect("mount dlc");

    let manifest_alpha = build_manifest(
        "combat_alpha",
        "Combat Alpha",
        ModSemVer::new(1, 2, 0),
        &[ModCapability::AssetsOverlay, ModCapability::ConfigPatch],
    );
    let manifest_beta = build_manifest(
        "combat_beta",
        "Combat Beta",
        ModSemVer::new(2, 0, 0),
        &[
            ModCapability::AssetsOverlay,
            ModCapability::ConfigPatch,
            ModCapability::ScriptCha,
        ],
    );

    let mut mod_alpha = MemoryMount::new();
    mod_alpha
        .insert("config/weapons.ron", b"alpha-weapons".to_vec())
        .expect("alpha weapons");
    mod_alpha
        .insert("textures/ui/hud.png", b"alpha-hud".to_vec())
        .expect("alpha hud");

    let mut mod_beta = MemoryMount::new();
    mod_beta
        .insert("textures/ui/hud.png", b"beta-hud".to_vec())
        .expect("beta hud");
    mod_beta
        .insert("scripts/combat.cha", b"fn tick() {}".to_vec())
        .expect("beta script");

    let mut controller = ModStackController::new();
    let options = ModValidationOptions {
        engine_version: Some(ModSemVer::new(0, 1, 0)),
        game_id: None,
        game_version: None,
    };
    let snapshot = controller
        .mount_mods(
            &mut stack,
            vec![
                ModMountInput {
                    manifest: manifest_alpha.clone(),
                    manifest_sha256: hex64('a'),
                    backend: Box::new(mod_alpha),
                },
                ModMountInput {
                    manifest: manifest_beta.clone(),
                    manifest_sha256: hex64('b'),
                    backend: Box::new(mod_beta),
                },
            ],
            &options,
        )
        .expect("mount mods");

    let mut hotfix = MemoryMount::new();
    hotfix
        .insert("config/weapons.ron", b"patch-weapons".to_vec())
        .expect("hotfix weapons");
    stack
        .mount_memory("patch:hotfix", MOUNT_PRIORITY_PATCH, hotfix)
        .expect("mount patch");

    let mut weapons_base = BTreeMap::new();
    weapons_base.insert(String::from("sword_damage"), ConfigPatchValue::Int(15));
    weapons_base.insert(String::from("crit_rate"), ConfigPatchValue::Int(10));
    weapons_base.insert(String::from("legacy_flag"), ConfigPatchValue::Bool(true));

    let patch_alpha = ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: String::from("alpha.weapons"),
        mod_id: ModId::parse("combat_alpha").expect("id"),
        priority: 0,
        target_config: String::from("config/weapons.ron"),
        extends: BTreeSet::new(),
        ops: vec![
            ConfigPatchOp::Set {
                path: String::from("sword_damage"),
                value: ConfigPatchValue::Int(25),
            },
            ConfigPatchOp::Set {
                path: String::from("crit_rate"),
                value: ConfigPatchValue::Int(20),
            },
        ],
    };
    let patch_beta = ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: String::from("beta.weapons"),
        mod_id: ModId::parse("combat_beta").expect("id"),
        priority: 0,
        target_config: String::from("config/weapons.ron"),
        extends: BTreeSet::new(),
        ops: vec![
            ConfigPatchOp::Set {
                path: String::from("sword_damage"),
                value: ConfigPatchValue::Int(40),
            },
            ConfigPatchOp::Set {
                path: String::from("crit_rate"),
                value: ConfigPatchValue::String(String::from("high")),
            },
            ConfigPatchOp::Remove {
                path: String::from("legacy_flag"),
            },
        ],
    };

    let weapons_report = merge_mod_config_patches_for_active_mods(
        "config/weapons.ron",
        &weapons_base,
        &snapshot.active_mods,
        &[patch_alpha, patch_beta],
    )
    .expect("merge config patches");

    let view = ModStackPanelView::from_snapshot_and_stack(
        &snapshot,
        &stack,
        &[manifest_alpha, manifest_beta],
        &[weapons_report],
    );

    assert_eq!(view.schema_version, MOD_STACK_PANEL_SCHEMA_VERSION);
    assert!(!view.summary.is_vanilla);
    assert_eq!(view.summary.active_mod_count, 2);
    assert_eq!(view.summary.total_layer_count, 5);
    assert_eq!(view.summary.health_status, "error");

    let hud_chain = view
        .shadow_chain_for_path("./textures\\ui//hud.png")
        .expect("hud shadow chain");
    assert_eq!(hud_chain.kind, AssetConflictKind::ModOverridesMod);
    assert_eq!(hud_chain.severity, ModConflictSeverity::Warning);
    assert_eq!(hud_chain.winner_mount_id, "mod:combat_beta");
    let chain_mounts: Vec<&str> = hud_chain
        .chain
        .iter()
        .map(|l| l.mount_id.as_str())
        .collect();
    assert_eq!(
        chain_mounts,
        vec![
            "mod:combat_beta",
            "mod:combat_alpha",
            "dlc:expansion",
            "base"
        ]
    );

    let weapons_chain = view
        .shadow_chain_for_path("config/weapons.ron")
        .expect("weapons shadow chain");
    assert_eq!(weapons_chain.kind, AssetConflictKind::PatchOverridesLayer);
    assert_eq!(weapons_chain.severity, ModConflictSeverity::Info);
    assert_eq!(weapons_chain.winner_mount_id, "patch:hotfix");

    let beta_id = ModId::parse("combat_beta").expect("id");
    let (beta_assets, beta_patches) = view.conflicts_involving_mod(&beta_id);
    assert_eq!(beta_assets.len(), 1);
    assert_eq!(beta_patches.len(), 3);

    let crit_conflicts = view.patch_conflicts_for_path("config/weapons.ron", "crit_rate");
    assert!(
        crit_conflicts
            .iter()
            .any(|c| c.kind == ConfigPatchConflictKind::TypeReplaced
                && c.severity == ModConflictSeverity::Error)
    );

    let error_filter = ModStackPanelFilter::new()
        .with_min_severity(ModConflictSeverity::Error)
        .with_path_prefix("crit_rate");
    let filtered_errors = view.filtered(&error_filter);
    assert_eq!(filtered_errors.patch_conflicts.len(), 1);
    assert_eq!(filtered_errors.patch_conflicts[0].path, "crit_rate");
    assert_eq!(filtered_errors.asset_shadow_chains.len(), 0);

    let cap_filter = ModStackPanelFilter::new()
        .with_capability(ModCapability::ConfigPatch)
        .with_capability(ModCapability::ScriptCha)
        .with_require_all_capabilities(true)
        .with_only_mod_layers(true)
        .with_sort_order(ModStackSortOrder::ConflictCountDescending);
    let filtered_caps = view.filtered(&cap_filter);
    assert_eq!(filtered_caps.layers.len(), 1);
    assert_eq!(filtered_caps.layers[0].mod_id, Some(beta_id));
    assert_eq!(
        filtered_caps.layers[0].display_name.as_deref(),
        Some("Combat Beta")
    );

    let asc_view = view.filtered(
        &ModStackPanelFilter::new()
            .with_only_mod_layers(true)
            .with_sort_order(ModStackSortOrder::PriorityAscending),
    );
    assert_eq!(asc_view.layers.len(), 2);
    assert!(asc_view.layers[0].priority <= asc_view.layers[1].priority);

    let summary_text = view.one_click_diagnostic_summary();
    assert!(summary_text.contains("textures/ui/hud.png"));
    assert!(summary_text.contains("config/weapons.ron::crit_rate"));
    assert!(!summary_text.contains("\r\n"));
}

#[test]
fn single_mod_clean_and_fault_boundaries_handle_edge_cases_without_panic() {
    let mut stack = VirtualMountStack::new();
    let mut solo_mount = MemoryMount::new();
    solo_mount
        .insert("data/items.ron", b"items".to_vec())
        .expect("items");
    stack
        .mount_memory("mod:solo_mod", MOUNT_PRIORITY_MOD, solo_mount)
        .expect("mount solo");

    let solo_record = ActiveModRecord {
        id: ModId::parse("solo_mod").expect("id"),
        version: ModSemVer::new(0, 5, 0),
        manifest_sha256: hex64('1'),
        mount_id: String::from("mod:solo_mod"),
        priority: MOUNT_PRIORITY_MOD,
        capabilities: [ModCapability::AssetsOverlay].into_iter().collect(),
    };
    let solo_manifest = build_manifest(
        "solo_mod",
        "Solo Mod",
        ModSemVer::new(0, 5, 0),
        &[ModCapability::AssetsOverlay],
    );

    let clean_view = ModStackPanelView::from_input(&ModStackPanelInput {
        mount_stack: Some(&stack),
        active_mods: std::slice::from_ref(&solo_record),
        manifests: std::slice::from_ref(&solo_manifest),
        fingerprint: None,
        config_patch_reports: &[],
    });
    assert!(!clean_view.summary.is_vanilla);
    assert_eq!(clean_view.summary.health_status, "clean");
    assert_eq!(clean_view.summary.active_mod_count, 1);
    assert_eq!(clean_view.diagnostics.len(), 0);
    assert!(clean_view.stack_fingerprint_blake3.is_some());

    let unmounted_record = ActiveModRecord {
        id: ModId::parse("ghost_mod").expect("id"),
        version: ModSemVer::new(1, 0, 0),
        manifest_sha256: hex64('2'),
        mount_id: String::from("mod:ghost_mod"),
        priority: MOUNT_PRIORITY_MOD + 5,
        capabilities: [ModCapability::ConfigPatch].into_iter().collect(),
    };
    let mut bad_fp = ModStackFingerprint::vanilla([0xaa_u8; 32]);
    bad_fp.stack_digest_blake3[31] ^= 0x01;

    let fault_view = ModStackPanelView::from_input(&ModStackPanelInput {
        mount_stack: Some(&stack),
        active_mods: &[solo_record.clone(), solo_record, unmounted_record],
        manifests: &[solo_manifest.clone(), solo_manifest],
        fingerprint: Some(&bad_fp),
        config_patch_reports: &[],
    });

    assert_eq!(fault_view.summary.health_status, "error");
    let codes: BTreeSet<&str> = fault_view
        .diagnostics
        .iter()
        .map(|d| d.code.as_str())
        .collect();
    assert!(codes.contains("MOD_PANEL_DUPLICATE_MANIFEST"));
    assert!(codes.contains("MOD_PANEL_DUPLICATE_ACTIVE_MOD"));
    assert!(codes.contains("MOD_PANEL_FINGERPRINT_INVALID"));
    assert!(codes.contains("MOD_PANEL_VFS_HASH_MISMATCH"));
    assert!(codes.contains("MOD_PANEL_UNMOUNTED_ACTIVE_MOD"));

    let diff = diff_mod_stack_panels(&clean_view, &fault_view);
    assert!(diff.state_hash_changed);
    assert_eq!(diff.added_layers, vec![String::from("mod:ghost_mod")]);
    let diff_json = diff.to_deterministic_json().expect("diff json");
    assert!(!diff_json.contains("\r\n"));
}

#[test]
fn cross_order_inputs_and_buffer_reuse_produce_bit_identical_exports() {
    let mut base_files = MemoryMount::new();
    base_files
        .insert("config/economy.ron", b"base-eco".to_vec())
        .expect("eco");
    base_files
        .insert("config/loot.ron", b"base-loot".to_vec())
        .expect("loot");

    let mut m1_files = MemoryMount::new();
    m1_files
        .insert("config/economy.ron", b"m1-eco".to_vec())
        .expect("m1 eco");
    let mut m2_files = MemoryMount::new();
    m2_files
        .insert("config/economy.ron", b"m2-eco".to_vec())
        .expect("m2 eco");
    m2_files
        .insert("config/loot.ron", b"m2-loot".to_vec())
        .expect("m2 loot");

    let mut stack_1 = VirtualMountStack::new();
    stack_1
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_files.clone())
        .expect("base");
    stack_1
        .mount_memory("mod:mod_one", MOUNT_PRIORITY_MOD, m1_files.clone())
        .expect("m1");
    stack_1
        .mount_memory("mod:mod_two", MOUNT_PRIORITY_MOD + 2, m2_files.clone())
        .expect("m2");

    let mut stack_2 = VirtualMountStack::new();
    stack_2
        .mount_memory("mod:mod_two", MOUNT_PRIORITY_MOD + 2, m2_files)
        .expect("m2");
    stack_2
        .mount_memory("mod:mod_one", MOUNT_PRIORITY_MOD, m1_files)
        .expect("m1");
    stack_2
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_files)
        .expect("base");

    let rec_1 = ActiveModRecord {
        id: ModId::parse("mod_one").expect("id"),
        version: ModSemVer::new(1, 0, 0),
        manifest_sha256: hex64('c'),
        mount_id: String::from("mod:mod_one"),
        priority: MOUNT_PRIORITY_MOD,
        capabilities: [ModCapability::AssetsOverlay, ModCapability::ConfigPatch]
            .into_iter()
            .collect(),
    };
    let rec_2 = ActiveModRecord {
        id: ModId::parse("mod_two").expect("id"),
        version: ModSemVer::new(1, 1, 0),
        manifest_sha256: hex64('d'),
        mount_id: String::from("mod:mod_two"),
        priority: MOUNT_PRIORITY_MOD + 2,
        capabilities: [ModCapability::AssetsOverlay, ModCapability::ConfigPatch]
            .into_iter()
            .collect(),
    };

    let man_1 = build_manifest(
        "mod_one",
        "Mod One",
        ModSemVer::new(1, 0, 0),
        &[ModCapability::AssetsOverlay, ModCapability::ConfigPatch],
    );
    let man_2 = build_manifest(
        "mod_two",
        "Mod Two",
        ModSemVer::new(1, 1, 0),
        &[ModCapability::AssetsOverlay, ModCapability::ConfigPatch],
    );

    let mut eco_base = BTreeMap::new();
    eco_base.insert(String::from("gold_rate"), ConfigPatchValue::Int(100));
    let mut loot_base = BTreeMap::new();
    loot_base.insert(String::from("drop_chance"), ConfigPatchValue::Int(5));

    let eco_p1 = ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: String::from("one.eco"),
        mod_id: ModId::parse("mod_one").expect("id"),
        priority: MOUNT_PRIORITY_MOD,
        target_config: String::from("config/economy.ron"),
        extends: BTreeSet::new(),
        ops: vec![ConfigPatchOp::Set {
            path: String::from("gold_rate"),
            value: ConfigPatchValue::Int(125),
        }],
    };
    let eco_p2 = ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: String::from("two.eco"),
        mod_id: ModId::parse("mod_two").expect("id"),
        priority: MOUNT_PRIORITY_MOD + 2,
        target_config: String::from("config/economy.ron"),
        extends: BTreeSet::new(),
        ops: vec![ConfigPatchOp::Set {
            path: String::from("gold_rate"),
            value: ConfigPatchValue::Int(150),
        }],
    };
    let loot_p2 = ModConfigPatch {
        schema_version: CONFIG_PATCH_SCHEMA_VERSION,
        patch_id: String::from("two.loot"),
        mod_id: ModId::parse("mod_two").expect("id"),
        priority: MOUNT_PRIORITY_MOD + 2,
        target_config: String::from("config/loot.ron"),
        extends: BTreeSet::new(),
        ops: vec![ConfigPatchOp::Remove {
            path: String::from("drop_chance"),
        }],
    };

    let eco_report = merge_mod_config_patches_for_active_mods(
        "config/economy.ron",
        &eco_base,
        &[rec_1.clone(), rec_2.clone()],
        &[eco_p1, eco_p2],
    )
    .expect("eco merge");
    let loot_report = merge_mod_config_patches_for_active_mods(
        "config/loot.ron",
        &loot_base,
        &[rec_2.clone(), rec_1.clone()],
        &[loot_p2],
    )
    .expect("loot merge");

    let view_1 = ModStackPanelView::from_input(&ModStackPanelInput {
        mount_stack: Some(&stack_1),
        active_mods: &[rec_1.clone(), rec_2.clone()],
        manifests: &[man_1.clone(), man_2.clone()],
        fingerprint: None,
        config_patch_reports: &[eco_report.clone(), loot_report.clone()],
    });
    let view_2 = ModStackPanelView::from_input(&ModStackPanelInput {
        mount_stack: Some(&stack_2),
        active_mods: &[rec_2, rec_1],
        manifests: &[man_2, man_1],
        fingerprint: None,
        config_patch_reports: &[loot_report, eco_report],
    });

    assert_eq!(view_1.state_hash_blake3, view_2.state_hash_blake3);
    assert_eq!(view_1.compute_state_hash(), view_2.compute_state_hash());
    assert_eq!(
        view_1.one_click_diagnostic_summary(),
        view_2.one_click_diagnostic_summary()
    );

    let mut buf = vec![0xff_u8; 128];
    view_1
        .to_deterministic_json_into(&mut buf)
        .expect("export view 1");
    let snap_1 = buf.clone();
    view_2
        .to_deterministic_json_into(&mut buf)
        .expect("export view 2");
    assert_eq!(snap_1, buf);
    assert!(!snap_1.windows(2).any(|w| w == b"\r\n"));

    let mut compact_buf = vec![b'Z'; 64];
    view_1
        .to_compact_json_into(&mut compact_buf)
        .expect("compact 1");
    let compact_1 = compact_buf.clone();
    view_2
        .to_compact_json_into(&mut compact_buf)
        .expect("compact 2");
    assert_eq!(compact_1, compact_buf);
}
