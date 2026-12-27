use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetInvalidationReason, MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MemoryMount, ModCapability, ModChangeEvent, ModDependency,
    ModHotReloadStrategy, ModId, ModImpactKind, ModIntegrityAlgorithm, ModIntegrityManifest,
    ModLoadOrder, ModLoadPlan, ModManifest, ModOverlaySnapshot, ModResolveInput, ModResolveOptions,
    ModSemVer, VirtualMountStack, audit_virtual_mount_stack, plan_mod_hot_reload, resolve_mod_plan,
};
use unbound_engine_inspector::{
    MOD_HOT_RELOAD_PANEL_SCHEMA_VERSION, ModConflictSeverity, ModHotReloadPanelDiff,
    ModHotReloadPanelFilter, ModHotReloadPanelInput, ModHotReloadPanelSnapshot,
    ModHotReloadReasonCode, ModHotReloadSortOrder, ModHotReloadTransactionInput,
    ModHotReloadTransactionOutcome, diff_mod_hot_reload_panels,
};

fn build_manifest(
    id: &str,
    name: &str,
    version: ModSemVer,
    deps: &[(&str, &str, ModLoadOrder)],
) -> ModManifest {
    let mut dependencies = BTreeMap::new();
    for &(dep_id, req, order) in deps {
        dependencies.insert(
            ModId::parse(dep_id).expect("valid dependency id"),
            ModDependency {
                version_req: req.to_owned(),
                optional: false,
                order,
            },
        );
    }

    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: name.to_owned(),
        version,
        engine_compat: String::from(">=0.1.0"),
        game_compat: None,
        dependencies,
        conflicts: BTreeSet::new(),
        capabilities: [ModCapability::AssetsOverlay].into_iter().collect(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

fn build_workspace_fixture() -> (ModLoadPlan, ModOverlaySnapshot) {
    let core = build_manifest(
        "core_framework",
        "Core Framework",
        ModSemVer::new(1, 2, 0),
        &[],
    );
    let weapons = build_manifest(
        "weapons_pack",
        "Weapons Pack",
        ModSemVer::new(1, 0, 0),
        &[("core_framework", "^1.0.0", ModLoadOrder::LoadAfter)],
    );
    let hud = build_manifest(
        "hud_theme",
        "HUD Theme",
        ModSemVer::new(2, 1, 0),
        &[
            ("core_framework", ">=1.0.0", ModLoadOrder::LoadAfter),
            ("weapons_pack", "^1.0.0", ModLoadOrder::LoadAfter),
        ],
    );

    let options = ModResolveOptions {
        engine_version: Some(ModSemVer::new(0, 2, 0)),
        ..ModResolveOptions::default()
    };
    let report = resolve_mod_plan(
        &[
            ModResolveInput::from_manifest(hud).with_priority(30),
            ModResolveInput::from_manifest(core).with_priority(10),
            ModResolveInput::from_manifest(weapons).with_priority(20),
        ],
        &options,
    );
    assert!(report.is_ok(), "fixture load plan must resolve cleanly");
    let load_plan = report.plan.expect("resolved load plan");

    let mut stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert("levels/intro.ron", b"base-intro".to_vec())
        .expect("base intro");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let mut core_mount = MemoryMount::new();
    core_mount
        .insert("mods/core/balance.ron", b"core-balance-v1".to_vec())
        .expect("core balance");
    core_mount
        .insert("mods/core/shared_hud.ron", b"core-hud".to_vec())
        .expect("core hud");
    stack
        .mount_memory("mod:core_framework", MOUNT_PRIORITY_MOD + 10, core_mount)
        .expect("mount core");

    let mut weapons_mount = MemoryMount::new();
    weapons_mount
        .insert("mods/weapons/swords.ron", b"weapons-swords-v1".to_vec())
        .expect("weapons swords");
    weapons_mount
        .insert("mods/weapons/bows.ron", b"weapons-bows-v1".to_vec())
        .expect("weapons bows");
    stack
        .mount_memory("mod:weapons_pack", MOUNT_PRIORITY_MOD + 20, weapons_mount)
        .expect("mount weapons");

    let mut hud_mount = MemoryMount::new();
    hud_mount
        .insert("ui/hud/layout.ron", b"hud-layout-v1".to_vec())
        .expect("hud layout");
    stack
        .mount_memory("mod:hud_theme", MOUNT_PRIORITY_MOD + 30, hud_mount)
        .expect("mount hud");

    let mut patch_mount = MemoryMount::new();
    patch_mount
        .insert("mods/core/shared_hud.ron", b"patch-hud-override".to_vec())
        .expect("patch hud override");
    stack
        .mount_memory("patch:hotfix", MOUNT_PRIORITY_PATCH, patch_mount)
        .expect("mount patch");

    let overlay = audit_virtual_mount_stack(&stack).expect("audit virtual mount stack");
    (load_plan, overlay)
}

#[test]
fn cascade_plan_and_transaction_history_build_complete_closure_and_stats() {
    let (load_plan, overlay) = build_workspace_fixture();
    let core_id = ModId::parse("core_framework").expect("core id");
    let weapons_id = ModId::parse("weapons_pack").expect("weapons id");
    let hud_id = ModId::parse("hud_theme").expect("hud id");

    let plan = plan_mod_hot_reload(
        &load_plan,
        &overlay,
        &[
            ModChangeEvent::config_patch(
                core_id.clone(),
                Some(String::from("mods/core/balance.ron")),
                "combat.damage_multiplier",
            ),
            ModChangeEvent::asset_file(core_id.clone(), "mods/core/shared_hud.ron"),
        ],
    );
    assert_eq!(plan.strategy, ModHotReloadStrategy::CascadeReload);
    assert!(!plan.shadowed_events.is_empty());

    let tx_committed = ModHotReloadTransactionInput::from_plan(
        101,
        10,
        &plan,
        ModHotReloadTransactionOutcome::Committed,
        ModHotReloadReasonCode::None,
    );
    let tx_rolled_back = ModHotReloadTransactionInput::from_plan(
        102,
        20,
        &plan,
        ModHotReloadTransactionOutcome::RolledBack,
        ModHotReloadReasonCode::StagingDecodeFailed,
    )
    .with_reason_detail("failed to decode mods/weapons/swords.ron")
    .with_rollback_metrics(3, 1, true);
    let tx_blocked = ModHotReloadTransactionInput::new(
        103,
        30,
        ModHotReloadStrategy::ColdRestartRequired,
        ModHotReloadTransactionOutcome::Blocked,
    )
    .with_reason_code(ModHotReloadReasonCode::ColdRestartRequired)
    .with_trigger_mod(core_id.clone())
    .with_affected_mod(core_id.clone())
    .with_affected_mod(weapons_id.clone())
    .with_invalidated_path("mods/core/balance.ron");

    let snapshot = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
        active_plan: Some(&plan),
        transactions: &[tx_committed, tx_rolled_back, tx_blocked],
    });

    assert_eq!(snapshot.schema_version, MOD_HOT_RELOAD_PANEL_SCHEMA_VERSION);
    assert_eq!(
        snapshot.active_strategy,
        Some(ModHotReloadStrategy::CascadeReload)
    );
    assert!(snapshot.summary.hot_reloadable);
    assert!(!snapshot.summary.requires_cold_restart);
    assert_eq!(snapshot.summary.direct_mod_count, 1);
    assert_eq!(snapshot.summary.transitive_mod_count, 2);
    assert_eq!(snapshot.summary.total_affected_mod_count, 3);
    assert_eq!(snapshot.summary.shadowed_event_count, 1);
    assert!(snapshot.rollback_checkpoint.is_some());

    let core_entry = snapshot.affected_mod(&core_id).expect("core affected mod");
    assert_eq!(core_entry.impact_kind, ModImpactKind::Direct);
    assert_eq!(core_entry.depth, 0);
    assert_eq!(core_entry.shadowed_event_count, 1);
    assert_eq!(core_entry.transaction_count, 3);
    assert_eq!(core_entry.rollback_count, 1);
    assert_eq!(core_entry.blocked_count, 1);

    let weapons_entry = snapshot
        .affected_mod(&weapons_id)
        .expect("weapons affected mod");
    assert_eq!(
        weapons_entry.impact_kind,
        ModImpactKind::TransitiveDependent
    );
    assert_eq!(weapons_entry.depth, 1);
    assert_eq!(weapons_entry.invalidated_asset_count, 2);

    let hud_entry = snapshot.affected_mod(&hud_id).expect("hud affected mod");
    assert_eq!(hud_entry.impact_kind, ModImpactKind::TransitiveDependent);
    assert_eq!(hud_entry.depth, 2);

    let stats = &snapshot.summary.rollback_stats;
    assert_eq!(stats.total_transactions, 3);
    assert_eq!(stats.committed_transactions, 1);
    assert_eq!(stats.rolled_back_transactions, 1);
    assert_eq!(stats.blocked_transactions, 1);
    assert_eq!(stats.cold_restart_blocked_transactions, 1);
    assert_eq!(stats.checkpoint_restored_count, 1);
    assert_eq!(stats.checkpoint_restore_failed_count, 0);
    assert_eq!(stats.total_rolled_back_assets, 3);
    assert_eq!(stats.total_removed_added_paths, 1);
    assert_eq!(
        snapshot.summary.highest_severity,
        Some(ModConflictSeverity::Error)
    );
    assert_eq!(snapshot.summary.health_status, "error");

    let summary_text = snapshot.one_click_diagnostic_summary();
    assert!(summary_text.contains("Mod Hot-Reload Closure & Transaction Summary"));
    assert!(summary_text.contains("core_framework"));
    assert!(summary_text.contains("tx #102"));
    assert!(!summary_text.contains("\r\n"));
}

#[test]
fn multi_dimensional_filters_and_sort_orders_narrow_views_deterministically() {
    let (load_plan, overlay) = build_workspace_fixture();
    let core_id = ModId::parse("core_framework").expect("core id");
    let weapons_id = ModId::parse("weapons_pack").expect("weapons id");

    let plan = plan_mod_hot_reload(
        &load_plan,
        &overlay,
        &[ModChangeEvent::config_patch(
            core_id.clone(),
            Some(String::from("mods/core/balance.ron")),
            "combat.speed",
        )],
    );

    let tx_1 = ModHotReloadTransactionInput::from_plan(
        1,
        10,
        &plan,
        ModHotReloadTransactionOutcome::Committed,
        ModHotReloadReasonCode::None,
    );
    let tx_2 = ModHotReloadTransactionInput::from_plan(
        2,
        20,
        &plan,
        ModHotReloadTransactionOutcome::Blocked,
        ModHotReloadReasonCode::DeferredDuringReplay,
    );
    let tx_3 = ModHotReloadTransactionInput::from_plan(
        3,
        30,
        &plan,
        ModHotReloadTransactionOutcome::RolledBack,
        ModHotReloadReasonCode::ValidationFailed,
    )
    .with_rollback_metrics(2, 0, true);

    let snapshot = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
        active_plan: Some(&plan),
        transactions: &[tx_1, tx_2, tx_3],
    });

    let transitive_weapons = snapshot.filtered(
        &ModHotReloadPanelFilter::new()
            .with_mod_id(weapons_id.clone())
            .with_impact_kind(ModImpactKind::TransitiveDependent)
            .with_invalidation_reason(AssetInvalidationReason::UpstreamModCascade)
            .with_asset_path_prefix("\\mods\\weapons\\")
            .with_transaction_outcome(ModHotReloadTransactionOutcome::RolledBack),
    );
    assert_eq!(transitive_weapons.affected_mods.len(), 1);
    assert_eq!(transitive_weapons.affected_mods[0].mod_id, weapons_id);
    assert!(transitive_weapons.trigger_events.is_empty());
    assert_eq!(transitive_weapons.invalidation_assets.len(), 2);
    assert!(
        transitive_weapons
            .invalidation_assets
            .iter()
            .all(|a| a.path.starts_with("mods/weapons/"))
    );
    assert_eq!(transitive_weapons.transactions.len(), 1);
    assert_eq!(transitive_weapons.transactions[0].tx_id, 3);
    assert_eq!(
        transitive_weapons
            .summary
            .rollback_stats
            .rolled_back_transactions,
        1
    );
    assert_ne!(
        transitive_weapons.state_hash_blake3,
        snapshot.state_hash_blake3
    );

    let non_committed = snapshot.filtered(
        &ModHotReloadPanelFilter::new()
            .with_only_non_committed_transactions(true)
            .with_sort_order(ModHotReloadSortOrder::OutcomeSeverityDescending),
    );
    let tx_ids: Vec<u64> = non_committed.transactions.iter().map(|t| t.tx_id).collect();
    assert_eq!(tx_ids, vec![3, 2]);

    let rev_seq = snapshot.filtered(
        &ModHotReloadPanelFilter::new()
            .with_mod_id_prefix("CORE_")
            .with_sort_order(ModHotReloadSortOrder::SequenceDescending),
    );
    let rev_ids: Vec<u64> = rev_seq.transactions.iter().map(|t| t.tx_id).collect();
    assert_eq!(rev_ids, vec![3, 2, 1]);
    assert_eq!(rev_seq.affected_mods.len(), 1);
    assert_eq!(rev_seq.affected_mods[0].mod_id, core_id);
}

#[test]
fn diff_mod_hot_reload_panels_tracks_strategy_closure_and_tx_changes() {
    let (load_plan, overlay) = build_workspace_fixture();
    let core_id = ModId::parse("core_framework").expect("core id");
    let hud_id = ModId::parse("hud_theme").expect("hud id");

    let hot_swap_plan = plan_mod_hot_reload(
        &load_plan,
        &overlay,
        &[ModChangeEvent::asset_file(
            hud_id.clone(),
            "ui/hud/layout.ron",
        )],
    );
    assert_eq!(hot_swap_plan.strategy, ModHotReloadStrategy::HotSwap);

    let cold_restart_plan = plan_mod_hot_reload(
        &load_plan,
        &overlay,
        &[ModChangeEvent::manifest_topology(
            core_id.clone(),
            "added new hard dependency",
        )],
    );
    assert_eq!(
        cold_restart_plan.strategy,
        ModHotReloadStrategy::ColdRestartRequired
    );

    let tx_1_before = ModHotReloadTransactionInput::from_plan(
        1,
        10,
        &hot_swap_plan,
        ModHotReloadTransactionOutcome::Committed,
        ModHotReloadReasonCode::None,
    );
    let tx_1_after = ModHotReloadTransactionInput::from_plan(
        1,
        10,
        &hot_swap_plan,
        ModHotReloadTransactionOutcome::RolledBack,
        ModHotReloadReasonCode::ManualRollback,
    )
    .with_rollback_metrics(1, 0, true);
    let tx_2_after = ModHotReloadTransactionInput::from_plan(
        2,
        20,
        &cold_restart_plan,
        ModHotReloadTransactionOutcome::Blocked,
        ModHotReloadReasonCode::ColdRestartRequired,
    );

    let before = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
        active_plan: Some(&hot_swap_plan),
        transactions: std::slice::from_ref(&tx_1_before),
    });
    let after = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
        active_plan: Some(&cold_restart_plan),
        transactions: &[tx_1_after, tx_2_after],
    });

    assert!(diff_mod_hot_reload_panels(&before, &before).is_empty());

    let diff = diff_mod_hot_reload_panels(&before, &after);
    assert!(!diff.is_empty());
    assert!(diff.state_hash_changed);
    assert!(diff.strategy_changed);
    assert_eq!(diff.before_strategy, Some(ModHotReloadStrategy::HotSwap));
    assert_eq!(
        diff.after_strategy,
        Some(ModHotReloadStrategy::ColdRestartRequired)
    );
    assert!(diff.added_affected_mods.contains(&core_id));
    assert_eq!(diff.added_cold_restart_mods, vec![core_id]);
    assert_eq!(diff.added_transaction_ids, vec![2]);
    assert_eq!(diff.changed_transactions.len(), 1);
    assert_eq!(diff.changed_transactions[0].tx_id, 1);
    assert_eq!(
        diff.changed_transactions[0].before_outcome,
        ModHotReloadTransactionOutcome::Committed
    );
    assert_eq!(
        diff.changed_transactions[0].after_outcome,
        ModHotReloadTransactionOutcome::RolledBack
    );
    assert_eq!(diff.committed_tx_delta, -1);
    assert_eq!(diff.rolled_back_tx_delta, 1);
    assert_eq!(diff.blocked_tx_delta, 1);
    assert_eq!(diff.rolled_back_asset_delta, 1);

    let pretty = diff.to_deterministic_json().expect("diff pretty json");
    assert!(pretty.ends_with('\n'));
    assert!(!pretty.contains("\r\n"));
    assert_eq!(
        ModHotReloadPanelDiff::from_json(&pretty).expect("diff pretty roundtrip"),
        diff
    );

    let compact = diff.to_compact_json().expect("diff compact json");
    assert!(compact.ends_with('\n'));
    assert!(!compact.contains("\r\n"));
    assert_eq!(
        ModHotReloadPanelDiff::from_json(&compact).expect("diff compact roundtrip"),
        diff
    );
}

#[test]
fn permutation_invariance_and_reusable_buffer_exports_are_byte_identical() {
    let (load_plan, overlay) = build_workspace_fixture();
    let core_id = ModId::parse("core_framework").expect("core id");
    let hud_id = ModId::parse("hud_theme").expect("hud id");

    let plan_1 = plan_mod_hot_reload(
        &load_plan,
        &overlay,
        &[
            ModChangeEvent::asset_file(hud_id.clone(), "ui/hud/layout.ron"),
            ModChangeEvent::config_patch(
                core_id.clone(),
                Some(String::from("mods/core/balance.ron")),
                "combat.crit_chance",
            ),
            ModChangeEvent::asset_file(core_id.clone(), "mods/core/shared_hud.ron"),
        ],
    );
    let plan_2 = plan_mod_hot_reload(
        &load_plan,
        &overlay,
        &[
            ModChangeEvent::asset_file(core_id.clone(), "mods/core/shared_hud.ron"),
            ModChangeEvent::config_patch(
                core_id.clone(),
                Some(String::from("mods/core/balance.ron")),
                "combat.crit_chance",
            ),
            ModChangeEvent::asset_file(hud_id, "ui/hud/layout.ron"),
        ],
    );

    let tx_a = ModHotReloadTransactionInput::from_plan(
        10,
        100,
        &plan_1,
        ModHotReloadTransactionOutcome::Committed,
        ModHotReloadReasonCode::None,
    );
    let tx_b = ModHotReloadTransactionInput::from_plan(
        11,
        110,
        &plan_1,
        ModHotReloadTransactionOutcome::RolledBack,
        ModHotReloadReasonCode::CommitFailedRolledBack,
    );
    let tx_c = ModHotReloadTransactionInput::from_plan(
        12,
        120,
        &plan_1,
        ModHotReloadTransactionOutcome::Blocked,
        ModHotReloadReasonCode::SafepointRejected,
    );

    let snap_1 = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
        active_plan: Some(&plan_1),
        transactions: &[tx_a.clone(), tx_b.clone(), tx_c.clone()],
    });
    let snap_2 = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
        active_plan: Some(&plan_2),
        transactions: &[tx_c, tx_a, tx_b],
    });

    assert_eq!(snap_1, snap_2);
    assert_eq!(snap_1.state_hash_blake3, snap_2.state_hash_blake3);

    let mut hash_scratch = b"dirty-hash-buffer".to_vec();
    let hash_1 = snap_1.compute_state_hash_into(&mut hash_scratch);
    let hash_2 = snap_2.compute_state_hash_into(&mut hash_scratch);
    assert_eq!(hash_1, hash_2);

    let mut pretty_buf = b"dirty-pretty-buffer".to_vec();
    snap_1
        .to_deterministic_json_into(&mut pretty_buf)
        .expect("pretty 1");
    let pretty_1 = pretty_buf.clone();
    snap_2
        .to_deterministic_json_into(&mut pretty_buf)
        .expect("pretty 2");
    assert_eq!(pretty_1, pretty_buf);
    assert!(pretty_1.ends_with(b"\n"));
    assert!(!pretty_1.windows(2).any(|w| w == b"\r\n"));

    let mut compact_buf = b"dirty-compact-buffer".to_vec();
    snap_1
        .to_compact_json_into(&mut compact_buf)
        .expect("compact 1");
    let compact_1 = compact_buf.clone();
    snap_2
        .to_compact_json_into(&mut compact_buf)
        .expect("compact 2");
    assert_eq!(compact_1, compact_buf);
    assert!(compact_1.ends_with(b"\n"));
    assert!(!compact_1.windows(2).any(|w| w == b"\r\n"));

    let parsed =
        ModHotReloadPanelSnapshot::from_json(std::str::from_utf8(&pretty_1).expect("utf8 pretty"))
            .expect("roundtrip snapshot");
    assert_eq!(parsed, snap_1);
}
