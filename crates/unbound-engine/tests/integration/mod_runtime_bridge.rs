use std::collections::{BTreeMap, BTreeSet};

use unbound_engine::assets::{
    AssetInvalidationReason, BaseI18nCatalog, I18nMergeOptions, MOD_MANIFEST_SCHEMA_VERSION,
    MemoryMount, ModCapability, ModChangeEvent, ModDependency, ModHotReloadStrategy,
    ModI18nOverlay, ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder,
    ModLoadOrderConstraint, ModManifest, ModOverlaySnapshot, ModResolveInput, ModSemVer,
    MountLayerTier, VirtualMountStack, audit_mod_overlay_stack, sha256_hex,
};
use unbound_engine::core::Blake3Hasher;
use unbound_engine::persist::{
    ModFingerprintEntry as PersistModFingerprintEntry, ModSavePolicyConfig,
    ModStackFingerprint as PersistModStackFingerprint,
};
use unbound_engine::{
    ModRuntimeBootstrapSpec, ModRuntimeBridge, ModRuntimeBridgeError, ModRuntimeEntryInput,
    ModRuntimeReloadFault, ModRuntimeReloadRequest, ModRuntimeReloadStatus, ModSaveGateVerdict,
};

fn make_manifest(id: &str, version: (u32, u32, u32), deps: Vec<(&str, &str)>) -> ModManifest {
    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: format!("Mod {id}"),
        version: ModSemVer::new(version.0, version.1, version.2),
        engine_compat: ">=0.1.0".to_owned(),
        game_compat: None,
        capabilities: [ModCapability::AssetsOverlay, ModCapability::ConfigPatch]
            .into_iter()
            .collect(),
        dependencies: deps
            .into_iter()
            .map(|(dep_id, req)| {
                (
                    ModId::parse(dep_id).expect("valid dep id"),
                    ModDependency {
                        version_req: req.to_owned(),
                        optional: false,
                        order: ModLoadOrder::LoadAfter,
                    },
                )
            })
            .collect(),
        conflicts: BTreeSet::new(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

fn make_three_mod_overlay(
    core_items: &[u8],
    expansion_quests: &[u8],
    ui_theme: &[u8],
) -> (ModOverlaySnapshot, [u8; 32]) {
    let mut stack = VirtualMountStack::new();

    let mut base = MemoryMount::new();
    base.insert("data/items.ron", b"base_items".to_vec())
        .expect("insert base items");
    base.insert("ui/theme.ron", b"base_theme".to_vec())
        .expect("insert base theme");
    stack
        .mount_memory_tier("base", MountLayerTier::Base, base)
        .expect("mount base");

    let mut m_core = MemoryMount::new();
    m_core
        .insert("data/items.ron", core_items.to_vec())
        .expect("insert core items");
    stack
        .mount_memory_tier("mod:core_lib", MountLayerTier::Mod(100), m_core)
        .expect("mount core");

    let mut m_exp = MemoryMount::new();
    m_exp
        .insert("data/quests.ron", expansion_quests.to_vec())
        .expect("insert exp quests");
    stack
        .mount_memory_tier("mod:quest_pack", MountLayerTier::Mod(200), m_exp)
        .expect("mount exp");

    let mut m_ui = MemoryMount::new();
    m_ui.insert("ui/theme.ron", ui_theme.to_vec())
        .expect("insert ui theme");
    stack
        .mount_memory_tier("mod:ui_polish", MountLayerTier::Mod(300), m_ui)
        .expect("mount ui");

    let overlay = audit_mod_overlay_stack(&stack, &[]).expect("audit overlay");
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(core_items);
    hasher.write_bytes(expansion_quests);
    hasher.write_bytes(ui_theme);
    (overlay, hasher.finalize())
}

fn make_base_i18n() -> BaseI18nCatalog {
    let mut base = BaseI18nCatalog::new("en");
    base.insert_entry("en", "hud.welcome", "Welcome {player}");
    base.insert_entry("en", "hud.quest_count", "Quests: {count}");
    base.insert_entry("zh-Hans", "hud.welcome", "欢迎 {player}");
    base.add_required_key("hud.welcome");
    base
}

fn make_three_mod_entries() -> Vec<ModRuntimeEntryInput> {
    let core_manifest = make_manifest("core_lib", (1, 0, 0), vec![]);
    let quest_manifest = make_manifest("quest_pack", (1, 1, 0), vec![("core_lib", "^1.0.0")]);
    let ui_manifest = make_manifest("ui_polish", (2, 0, 0), vec![("quest_pack", "^1.1.0")]);

    let mut core_i18n = ModI18nOverlay::new(ModId::parse("core_lib").expect("id"), 100);
    core_i18n.insert_entry("en", "hud.welcome", "Core Welcome {player}");

    let mut quest_i18n = ModI18nOverlay::new(ModId::parse("quest_pack").expect("id"), 200);
    quest_i18n.insert_entry("en", "hud.quest_count", "Active Quests: {count}");

    let mut ui_i18n = ModI18nOverlay::new(ModId::parse("ui_polish").expect("id"), 300);
    ui_i18n.insert_entry("en", "hud.welcome", "Polished Welcome {player}");
    ui_i18n.insert_entry("zh-Hans", "hud.welcome", "精修欢迎 {player}");

    vec![
        ModRuntimeEntryInput::new(
            ModResolveInput::from_manifest(ui_manifest)
                .with_priority(300)
                .with_order_constraint(ModLoadOrderConstraint::soft_after(
                    ModId::parse("core_lib").expect("id"),
                )),
            sha256_hex(b"manifest:ui_polish:2.0.0"),
        )
        .with_i18n_overlay(ui_i18n),
        ModRuntimeEntryInput::new(
            ModResolveInput::from_manifest(core_manifest).with_priority(100),
            sha256_hex(b"manifest:core_lib:1.0.0"),
        )
        .with_i18n_overlay(core_i18n),
        ModRuntimeEntryInput::new(
            ModResolveInput::from_manifest(quest_manifest).with_priority(200),
            sha256_hex(b"manifest:quest_pack:1.1.0"),
        )
        .with_i18n_overlay(quest_i18n),
    ]
}

#[test]
fn mod_runtime_bridge_bootstrap_and_hot_reload_commit_with_cascade() {
    let (overlay_v1, vfs_v1) = make_three_mod_overlay(b"core_v1", b"quests_v1", b"ui_v1");
    let (overlay_v2, vfs_v2) = make_three_mod_overlay(b"core_v2", b"quests_v1", b"ui_v1");

    let mut bridge = ModRuntimeBridge::initialize(
        ModRuntimeBootstrapSpec::new(vfs_v1, overlay_v1, make_base_i18n())
            .with_mods(make_three_mod_entries()),
    )
    .expect("initialize runtime bridge");

    assert_eq!(bridge.generation(), 0);
    assert_eq!(
        bridge.active_state().active_mod_ids(),
        vec![
            ModId::parse("core_lib").expect("id"),
            ModId::parse("quest_pack").expect("id"),
            ModId::parse("ui_polish").expect("id"),
        ]
    );
    let resolved = bridge
        .active_state()
        .i18n_snapshot
        .resolve("zh-Hans", "hud.welcome")
        .expect("resolve")
        .expect("entry present");
    assert_eq!(resolved.value, "精修欢迎 {player}");

    // Update core_lib asset + ui_polish i18n overlay in a single hot reload transaction.
    let mut updated_ui_i18n = ModI18nOverlay::new(ModId::parse("ui_polish").expect("id"), 300);
    updated_ui_i18n.insert_entry("en", "hud.welcome", "Polished V2 Welcome {player}");
    updated_ui_i18n.insert_entry("zh-Hans", "hud.welcome", "精修V2欢迎 {player}");

    let mut updated_core_i18n = ModI18nOverlay::new(ModId::parse("core_lib").expect("id"), 100);
    updated_core_i18n.insert_entry("en", "hud.welcome", "Core Welcome {player}");

    let mut updated_quest_i18n = ModI18nOverlay::new(ModId::parse("quest_pack").expect("id"), 200);
    updated_quest_i18n.insert_entry("en", "hud.quest_count", "Active Quests: {count}");

    let baseline_fp = bridge.runtime_stack_fingerprint_blake3();
    let req = ModRuntimeReloadRequest::new(
        42,
        vec![ModChangeEvent::asset_file(
            ModId::parse("core_lib").expect("id"),
            "data/items.ron",
        )],
        vfs_v2,
        overlay_v2,
    )
    .with_next_i18n_overlays(vec![updated_ui_i18n, updated_core_i18n, updated_quest_i18n]);

    let outcome = bridge.apply_hot_reload(req);
    assert_eq!(outcome.status, ModRuntimeReloadStatus::Committed);
    assert!(outcome.is_committed());
    assert!(!outcome.is_rolled_back());
    assert_eq!(outcome.generation_before, 0);
    assert_eq!(outcome.generation_after, 1);
    assert_eq!(outcome.stack_fingerprint_before, baseline_fp);
    assert_eq!(
        outcome.stack_fingerprint_after,
        bridge.runtime_stack_fingerprint_blake3()
    );
    assert_ne!(baseline_fp, bridge.runtime_stack_fingerprint_blake3());
    assert_eq!(outcome.plan.strategy, ModHotReloadStrategy::CascadeReload);
    assert!(outcome.invalidation_events.iter().any(|ev| {
        ev.path == "data/items.ron" && ev.reason == AssetInvalidationReason::DirectAssetChange
    }));
    assert!(outcome.invalidation_events.iter().any(|ev| {
        ev.path == "data/quests.ron" && ev.reason == AssetInvalidationReason::UpstreamModCascade
    }));

    let resolved_v2 = bridge
        .active_state()
        .i18n_snapshot
        .resolve("zh-Hans", "hud.welcome")
        .expect("resolve v2")
        .expect("entry v2");
    assert_eq!(resolved_v2.value, "精修V2欢迎 {player}");

    let mut json_buf = String::from("preexisting_garbage");
    outcome.to_canonical_json_into(&mut json_buf, true);
    assert!(json_buf.starts_with("{\n"));
    assert!(json_buf.ends_with('\n'));
    assert!(json_buf.contains("\"status\": \"committed\""));
}

#[test]
fn mod_runtime_bridge_atomic_rollback_across_fault_stages_and_cold_restart() {
    let (overlay_v1, vfs_v1) = make_three_mod_overlay(b"core_v1", b"quests_v1", b"ui_v1");
    let (overlay_v2, vfs_v2) = make_three_mod_overlay(b"core_v2", b"quests_v2", b"ui_v2");

    let mut bridge = ModRuntimeBridge::initialize(
        ModRuntimeBootstrapSpec::new(vfs_v1, overlay_v1, make_base_i18n())
            .with_mods(make_three_mod_entries())
            .with_i18n_options(I18nMergeOptions {
                reject_placeholder_mismatch: true,
                ..I18nMergeOptions::default()
            }),
    )
    .expect("initialize runtime bridge");
    let baseline = bridge.active_state().clone();

    // 1. Cold restart required (manifest topology change) -> rejected with zero mutation.
    let cold_outcome = bridge.apply_hot_reload(ModRuntimeReloadRequest::new(
        5,
        vec![ModChangeEvent::manifest_topology(
            ModId::parse("core_lib").expect("id"),
            "added new dependency edge",
        )],
        vfs_v2,
        overlay_v2.clone(),
    ));
    assert_eq!(
        cold_outcome.status,
        ModRuntimeReloadStatus::RejectedColdRestartRequired
    );
    assert!(cold_outcome.is_rolled_back());
    assert!(cold_outcome.invalidation_events.is_empty());
    assert_eq!(bridge.active_state(), &baseline);

    // 2. Staging fault injection -> rolled back with zero mutation.
    let staging_outcome = bridge.apply_hot_reload(
        ModRuntimeReloadRequest::new(
            6,
            vec![ModChangeEvent::asset_file(
                ModId::parse("core_lib").expect("id"),
                "data/items.ron",
            )],
            vfs_v2,
            overlay_v2.clone(),
        )
        .with_fault_injection(ModRuntimeReloadFault::RejectDuringStaging {
            code: "ERR_STAGE_IO".to_owned(),
            detail: "simulated staging disk error".to_owned(),
        }),
    );
    assert_eq!(staging_outcome.status, ModRuntimeReloadStatus::RolledBack);
    assert!(staging_outcome.invalidation_events.is_empty());
    assert_eq!(bridge.active_state(), &baseline);

    // 3. Real i18n placeholder mismatch error -> rolled back with zero mutation.
    let mut bad_i18n = ModI18nOverlay::new(ModId::parse("ui_polish").expect("id"), 300);
    bad_i18n.insert_entry("en", "hud.welcome", "Broken placeholder {wrong_var}");
    let i18n_fail_outcome = bridge.apply_hot_reload(
        ModRuntimeReloadRequest::new(
            7,
            vec![ModChangeEvent::asset_file(
                ModId::parse("ui_polish").expect("id"),
                "ui/theme.ron",
            )],
            vfs_v2,
            overlay_v2.clone(),
        )
        .with_next_i18n_overlays(vec![bad_i18n]),
    );
    assert_eq!(i18n_fail_outcome.status, ModRuntimeReloadStatus::RolledBack);
    assert!(i18n_fail_outcome.invalidation_events.is_empty());
    assert!(
        i18n_fail_outcome
            .diagnostics
            .iter()
            .any(|d| d.code == "MOD_RELOAD_I18N_AUDIT_ERROR")
    );
    assert_eq!(bridge.active_state(), &baseline);

    // 4. Commit fault injection -> rolled back with zero mutation.
    let commit_outcome = bridge.apply_hot_reload(
        ModRuntimeReloadRequest::new(
            8,
            vec![ModChangeEvent::asset_file(
                ModId::parse("ui_polish").expect("id"),
                "ui/theme.ron",
            )],
            vfs_v2,
            overlay_v2,
        )
        .with_fault_injection(ModRuntimeReloadFault::RejectDuringCommit {
            code: "ERR_COMMIT_LOCK".to_owned(),
            detail: "simulated commit abort".to_owned(),
        }),
    );
    assert_eq!(commit_outcome.status, ModRuntimeReloadStatus::RolledBack);
    assert!(commit_outcome.invalidation_events.is_empty());
    assert_eq!(bridge.active_state(), &baseline);
    assert_eq!(bridge.reload_history().len(), 4);
}

#[test]
fn mod_runtime_bridge_rejects_cyclic_dependency_on_bootstrap() {
    let m_a = make_manifest("cycle_a", (1, 0, 0), vec![("cycle_b", "^1.0.0")]);
    let m_b = make_manifest("cycle_b", (1, 0, 0), vec![("cycle_a", "^1.0.0")]);
    let (overlay, vfs_hash) = make_three_mod_overlay(b"a", b"b", b"c");

    let err = ModRuntimeBridge::initialize(
        ModRuntimeBootstrapSpec::new(vfs_hash, overlay, make_base_i18n()).with_mods(vec![
            ModRuntimeEntryInput::new(
                ModResolveInput::from_manifest(m_a),
                sha256_hex(b"manifest:cycle_a:1.0.0"),
            ),
            ModRuntimeEntryInput::new(
                ModResolveInput::from_manifest(m_b),
                sha256_hex(b"manifest:cycle_b:1.0.0"),
            ),
        ]),
    )
    .expect_err("cyclic mods must fail bootstrap");

    assert!(matches!(
        err,
        ModRuntimeBridgeError::DependencyResolutionFailed { .. }
    ));
}

#[test]
fn mod_runtime_bridge_save_gate_decisions_and_order_independence() {
    let (overlay, vfs_hash) = make_three_mod_overlay(b"core_v1", b"quests_v1", b"ui_v1");

    let entries_a = make_three_mod_entries();
    let entries_b = vec![
        entries_a[2].clone(),
        entries_a[0].clone(),
        entries_a[1].clone(),
    ];

    let bridge_a = ModRuntimeBridge::initialize(
        ModRuntimeBootstrapSpec::new(vfs_hash, overlay.clone(), make_base_i18n())
            .with_mods(entries_a),
    )
    .expect("init a");
    let bridge_b = ModRuntimeBridge::initialize(
        ModRuntimeBootstrapSpec::new(vfs_hash, overlay, make_base_i18n()).with_mods(entries_b),
    )
    .expect("init b");

    // Byte-for-byte identical runtime stack snapshot JSON across different input orders.
    assert_eq!(
        bridge_a.runtime_stack_fingerprint_blake3(),
        bridge_b.runtime_stack_fingerprint_blake3()
    );
    assert_eq!(
        bridge_a.export_snapshot_json(false),
        bridge_b.export_snapshot_json(false)
    );
    assert_eq!(
        bridge_a.export_snapshot_json(true),
        bridge_b.export_snapshot_json(true)
    );

    let exact_fp = bridge_a.active_state().persist_fingerprint.clone();

    let mut missing_mod_entries = exact_fp.active_mods.clone();
    missing_mod_entries.push(
        PersistModFingerprintEntry::from_hex(
            "removed_dlc",
            "1.0.0",
            &sha256_hex(b"manifest:removed_dlc:1.0.0"),
        )
        .expect("entry"),
    );
    let missing_mod_fp =
        PersistModStackFingerprint::from_unsorted(missing_mod_entries, vfs_hash).expect("fp");

    // 1. Allow
    let allow = bridge_a
        .gate_save_slot("slot_ok", Some(&exact_fp), None)
        .expect("gate ok");
    assert_eq!(allow.verdict, ModSaveGateVerdict::Allow);

    // 2. SoftDegradeMissing -> AllowSoftDegraded
    let soft = bridge_a
        .gate_save_slot(
            "slot_missing",
            Some(&missing_mod_fp),
            Some(&ModSavePolicyConfig::soft_degrade_missing()),
        )
        .expect("gate soft");
    assert_eq!(soft.verdict, ModSaveGateVerdict::AllowSoftDegraded);

    // 3. QuarantineReadOnly -> QuarantineReadOnly
    let ro = bridge_a
        .gate_save_slot(
            "slot_missing",
            Some(&missing_mod_fp),
            Some(&ModSavePolicyConfig::quarantine_read_only()),
        )
        .expect("gate ro");
    assert_eq!(ro.verdict, ModSaveGateVerdict::QuarantineReadOnly);
    assert!(ro.is_openable());
    assert!(!ro.is_writable());
    assert!(ro.is_quarantined());

    // 4. Protected mod missing -> BlockQuarantined even under SoftDegradeMissing
    let mut protected_cfg = ModSavePolicyConfig::soft_degrade_missing();
    protected_cfg
        .protected_mod_ids
        .insert("removed_dlc".to_owned());
    let blocked = bridge_a
        .gate_save_slot("slot_missing", Some(&missing_mod_fp), Some(&protected_cfg))
        .expect("gate protected");
    assert_eq!(blocked.verdict, ModSaveGateVerdict::BlockQuarantined);
    assert!(!blocked.is_openable());

    // 5. Batch gate order independence + `_into` buffer reuse determinism.
    let batch_a = bridge_a
        .gate_save_slots(
            [
                ("slot_z", Some(&missing_mod_fp)),
                ("slot_a", Some(&exact_fp)),
            ],
            Some(&ModSavePolicyConfig::quarantine_read_only()),
        )
        .expect("batch a");
    let batch_b = bridge_b
        .gate_save_slots(
            [
                ("slot_a", Some(&exact_fp)),
                ("slot_z", Some(&missing_mod_fp)),
            ],
            Some(&ModSavePolicyConfig::quarantine_read_only()),
        )
        .expect("batch b");

    assert_eq!(batch_a.gate_digest_blake3, batch_b.gate_digest_blake3);
    assert!(batch_a.has_quarantined_slots());
    assert!(!batch_a.has_blocked_slots());

    let mut reuse_a = String::from("dirty_prefix");
    let mut reuse_b = String::new();
    batch_a.to_canonical_json_into(&mut reuse_a, true);
    batch_b.to_canonical_json_into(&mut reuse_b, true);
    assert_eq!(reuse_a, reuse_b);
    assert!(reuse_a.ends_with('\n'));
}
