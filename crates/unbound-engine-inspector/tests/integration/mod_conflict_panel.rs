use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetShadowKind, MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MemoryMount, ModCapability, ModDependency, ModId, ModIntegrityAlgorithm,
    ModIntegrityManifest, ModLoadOrder, ModManifest, ModResolveDiagnosticCode, ModResolveInput,
    ModResolveOptions, ModSemVer, OverlayAssetChangeKind, VirtualMountStack,
    audit_virtual_mount_stack, diff_mod_stacks, resolve_mod_plan,
};
use unbound_engine_inspector::{
    MOD_CONFLICT_PANEL_SCHEMA_VERSION, ModConflictPanelFilter, ModConflictPanelInput,
    ModConflictPanelSnapshot, ModConflictSeverity, ModTopologyDiagnosticCategory,
    ModTopologySortOrder, diff_mod_conflict_panels,
};

fn build_manifest(
    id: &str,
    name: &str,
    version: ModSemVer,
    deps: &[(&str, &str, ModLoadOrder)],
    conflicts: &[&str],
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
    let conflict_set: BTreeSet<ModId> = conflicts
        .iter()
        .map(|raw| ModId::parse(*raw).expect("valid conflict id"))
        .collect();

    ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("valid mod id"),
        name: name.to_owned(),
        version,
        engine_compat: String::from(">=0.1.0"),
        game_compat: None,
        dependencies,
        conflicts: conflict_set,
        capabilities: [ModCapability::AssetsOverlay].into_iter().collect(),
        entry_scripts: Vec::new(),
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    }
}

#[test]
fn healthy_topology_with_zero_conflicts_reports_clean_panel() {
    let core = build_manifest(
        "core_framework",
        "Core Framework",
        ModSemVer::new(1, 2, 0),
        &[],
        &[],
    );
    let weapons = build_manifest(
        "weapons_pack",
        "Weapons Pack",
        ModSemVer::new(1, 0, 0),
        &[("core_framework", "^1.0.0", ModLoadOrder::LoadAfter)],
        &[],
    );
    let ui = build_manifest(
        "ui_refresh",
        "UI Refresh",
        ModSemVer::new(2, 0, 0),
        &[
            ("core_framework", ">=1.0.0", ModLoadOrder::LoadAfter),
            ("weapons_pack", "^1.0.0", ModLoadOrder::LoadAfter),
        ],
        &[],
    );

    let options = ModResolveOptions {
        engine_version: Some(ModSemVer::new(0, 2, 0)),
        ..ModResolveOptions::default()
    };
    let resolve_report = resolve_mod_plan(
        &[
            ModResolveInput::from_manifest(ui).with_priority(30),
            ModResolveInput::from_manifest(core).with_priority(10),
            ModResolveInput::from_manifest(weapons).with_priority(20),
        ],
        &options,
    );
    assert!(resolve_report.is_ok());

    let mut stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert("levels/intro.ron", b"base-intro".to_vec())
        .expect("base intro");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let mut core_mount = MemoryMount::new();
    core_mount
        .insert("mods/core/registry.ron", b"core-reg".to_vec())
        .expect("core reg");
    stack
        .mount_memory("mod:core_framework", MOUNT_PRIORITY_MOD + 10, core_mount)
        .expect("mount core");

    let mut weapons_mount = MemoryMount::new();
    weapons_mount
        .insert("mods/weapons/swords.ron", b"swords".to_vec())
        .expect("swords");
    stack
        .mount_memory("mod:weapons_pack", MOUNT_PRIORITY_MOD + 20, weapons_mount)
        .expect("mount weapons");

    let mut ui_mount = MemoryMount::new();
    ui_mount
        .insert("mods/ui/hud_layout.ron", b"hud".to_vec())
        .expect("hud");
    stack
        .mount_memory("mod:ui_refresh", MOUNT_PRIORITY_MOD + 30, ui_mount)
        .expect("mount ui");

    let overlay = audit_virtual_mount_stack(&stack).expect("audit healthy stack");
    let snapshot = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
        resolve_report: Some(&resolve_report),
        overlay_snapshot: Some(&overlay),
        overlay_diff: None,
    });

    assert_eq!(snapshot.schema_version, MOD_CONFLICT_PANEL_SCHEMA_VERSION);
    assert!(snapshot.summary.topology_resolved);
    assert_eq!(snapshot.summary.health_status, "clean");
    assert_eq!(snapshot.summary.highest_severity, None);
    assert_eq!(snapshot.summary.total_mod_count, 3);
    assert_eq!(snapshot.summary.dependency_diagnostic_count, 0);
    assert_eq!(snapshot.summary.dependency_cycle_count, 0);
    assert_eq!(snapshot.summary.asset_contention_count, 0);
    assert_eq!(snapshot.summary.owner_flip_count, 0);

    let ordered_ids: Vec<&str> = snapshot
        .topology_nodes
        .iter()
        .map(|node| node.mod_id.as_str())
        .collect();
    assert_eq!(
        ordered_ids,
        vec!["core_framework", "weapons_pack", "ui_refresh"]
    );
    assert_eq!(
        snapshot
            .node_by_mod_id(&ModId::parse("core_framework").expect("id"))
            .expect("core node")
            .effective_asset_count,
        1
    );
}

#[test]
fn cycle_missing_dependency_version_mismatch_and_multi_mod_contention_surface_alerts() {
    let mod_a = build_manifest(
        "cycle_alpha",
        "Cycle Alpha",
        ModSemVer::new(1, 0, 0),
        &[
            ("cycle_beta", "^1.0.0", ModLoadOrder::LoadAfter),
            ("missing_core", "^1.0.0", ModLoadOrder::LoadAfter),
        ],
        &[],
    );
    let mod_b = build_manifest(
        "cycle_beta",
        "Cycle Beta",
        ModSemVer::new(1, 0, 0),
        &[("cycle_alpha", "^2.0.0", ModLoadOrder::LoadAfter)],
        &[],
    );

    let resolve_report = resolve_mod_plan(
        &[
            ModResolveInput::from_manifest(mod_a).with_priority(10),
            ModResolveInput::from_manifest(mod_b).with_priority(10),
        ],
        &ModResolveOptions::default(),
    );
    assert!(!resolve_report.is_ok());

    let mut stack_before = VirtualMountStack::new();
    let mut base_before = MemoryMount::new();
    base_before
        .insert("textures/ui/hud.png", b"base-hud".to_vec())
        .expect("base hud");
    base_before
        .insert("config/combat.ron", b"base-combat".to_vec())
        .expect("base combat");
    stack_before
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_before)
        .expect("mount base before");

    let mut alpha_before = MemoryMount::new();
    alpha_before
        .insert("textures/ui/hud.png", b"alpha-hud".to_vec())
        .expect("alpha hud");
    alpha_before
        .insert("config/combat.ron", b"alpha-combat".to_vec())
        .expect("alpha combat");
    stack_before
        .mount_memory("mod:cycle_alpha", MOUNT_PRIORITY_MOD + 10, alpha_before)
        .expect("mount alpha before");

    let mut stack_after = VirtualMountStack::new();
    let mut base_after = MemoryMount::new();
    base_after
        .insert("textures/ui/hud.png", b"base-hud".to_vec())
        .expect("base hud");
    base_after
        .insert("config/combat.ron", b"base-combat".to_vec())
        .expect("base combat");
    stack_after
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_after)
        .expect("mount base after");

    let mut alpha_after = MemoryMount::new();
    alpha_after
        .insert("textures/ui/hud.png", b"alpha-hud".to_vec())
        .expect("alpha hud");
    alpha_after
        .insert("config/combat.ron", b"alpha-combat".to_vec())
        .expect("alpha combat");
    stack_after
        .mount_memory("mod:cycle_alpha", MOUNT_PRIORITY_MOD + 10, alpha_after)
        .expect("mount alpha after");

    let mut beta_after = MemoryMount::new();
    beta_after
        .insert("textures/ui/hud.png", b"beta-hud".to_vec())
        .expect("beta hud");
    stack_after
        .mount_memory("mod:cycle_beta", MOUNT_PRIORITY_MOD + 10, beta_after)
        .expect("mount beta after");

    let mut patch_after = MemoryMount::new();
    patch_after
        .insert("config/combat.ron", b"hotfix-combat".to_vec())
        .expect("hotfix combat");
    stack_after
        .mount_memory("patch:hotfix_01", MOUNT_PRIORITY_PATCH + 1, patch_after)
        .expect("mount patch");

    let before_overlay = audit_virtual_mount_stack(&stack_before).expect("audit before");
    let after_overlay = audit_virtual_mount_stack(&stack_after).expect("audit after");
    let overlay_diff = diff_mod_stacks(&before_overlay, &after_overlay);

    let panel = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
        resolve_report: Some(&resolve_report),
        overlay_snapshot: Some(&after_overlay),
        overlay_diff: Some(&overlay_diff),
    });

    assert!(!panel.summary.topology_resolved);
    assert_eq!(panel.summary.health_status, "error");
    assert_eq!(
        panel.summary.highest_severity,
        Some(ModConflictSeverity::Error)
    );
    assert_eq!(panel.summary.missing_dependency_count, 1);
    assert_eq!(panel.summary.version_incompatible_count, 1);
    assert_eq!(panel.summary.dependency_cycle_count, 1);
    assert_eq!(panel.summary.same_priority_contention_count, 1);
    assert_eq!(panel.summary.patch_overrides_mod_count, 1);
    assert!(panel.summary.owner_flip_count >= 1);

    assert!(panel.dependency_diagnostics.iter().any(|d| {
        d.code == ModResolveDiagnosticCode::MissingDependency
            && d.category == ModTopologyDiagnosticCategory::MissingDependency
    }));
    assert!(panel.dependency_diagnostics.iter().any(|d| {
        d.code == ModResolveDiagnosticCode::DependencyVersionMismatch
            && d.category == ModTopologyDiagnosticCategory::VersionIncompatible
    }));
    assert!(panel.dependency_diagnostics.iter().any(|d| {
        d.code == ModResolveDiagnosticCode::DependencyCycle
            && d.category == ModTopologyDiagnosticCategory::DependencyCycle
            && d.cycle_path.len() >= 2
    }));

    let hud_contention = panel
        .asset_contentions
        .iter()
        .find(|entry| entry.path == "textures/ui/hud.png")
        .expect("hud contention");
    assert_eq!(
        hud_contention.kind,
        AssetShadowKind::SamePriorityModConflict
    );
    assert_eq!(hud_contention.severity, ModConflictSeverity::Error);
    assert_eq!(hud_contention.layer_depth, 3);
    assert!(!hud_contention.same_priority_contenders.is_empty());

    let combat_flip = panel
        .owner_flips
        .iter()
        .find(|flip| flip.path == "config/combat.ron")
        .expect("combat owner flip");
    assert_eq!(
        combat_flip.kind,
        OverlayAssetChangeKind::OwnerFlippedAndContentChanged
    );
    assert_eq!(combat_flip.severity, ModConflictSeverity::Error);
    assert_eq!(
        combat_flip.after_mount_id.as_deref(),
        Some("patch:hotfix_01")
    );

    let summary_text = panel.one_click_diagnostic_summary();
    assert!(!summary_text.contains("\r\n"));
    assert!(summary_text.contains("cycle:"));
    assert!(summary_text.contains("textures/ui/hud.png"));
    assert!(summary_text.contains("config/combat.ron"));
}

#[test]
fn filtering_by_severity_mod_id_and_asset_prefix_is_deterministic() {
    let base_mod = build_manifest(
        "mod_base_lib",
        "Base Lib",
        ModSemVer::new(1, 0, 0),
        &[],
        &[],
    );
    let combat_mod = build_manifest(
        "mod_combat",
        "Combat",
        ModSemVer::new(1, 0, 0),
        &[("mod_base_lib", "^1.0.0", ModLoadOrder::LoadAfter)],
        &[],
    );
    let audio_mod = build_manifest(
        "mod_audio",
        "Audio",
        ModSemVer::new(1, 0, 0),
        &[("mod_base_lib", "^1.0.0", ModLoadOrder::LoadAfter)],
        &[],
    );

    let report = resolve_mod_plan(
        &[
            ModResolveInput::from_manifest(base_mod).with_priority(10),
            ModResolveInput::from_manifest(combat_mod).with_priority(20),
            ModResolveInput::from_manifest(audio_mod).with_priority(20),
        ],
        &ModResolveOptions::default(),
    );

    let mut stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert("textures/weapons/axe.png", b"base-axe".to_vec())
        .expect("base axe");
    base.insert("audio/sfx/hit.ogg", b"base-hit".to_vec())
        .expect("base hit");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let mut m_combat = MemoryMount::new();
    m_combat
        .insert("textures/weapons/axe.png", b"combat-axe".to_vec())
        .expect("combat axe");
    m_combat
        .insert("audio/sfx/hit.ogg", b"combat-hit".to_vec())
        .expect("combat hit");
    stack
        .mount_memory("mod:mod_combat", MOUNT_PRIORITY_MOD + 20, m_combat)
        .expect("mount combat");

    let mut m_audio = MemoryMount::new();
    m_audio
        .insert("audio/sfx/hit.ogg", b"audio-hit".to_vec())
        .expect("audio hit");
    stack
        .mount_memory("mod:mod_audio", MOUNT_PRIORITY_MOD + 20, m_audio)
        .expect("mount audio");

    let overlay = audit_virtual_mount_stack(&stack).expect("audit");
    let full = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
        resolve_report: Some(&report),
        overlay_snapshot: Some(&overlay),
        overlay_diff: None,
    });

    assert_eq!(full.asset_contentions.len(), 2);

    let audio_only = full.filtered(
        &ModConflictPanelFilter::new()
            .with_min_severity(ModConflictSeverity::Error)
            .with_mod_id(ModId::parse("mod_audio").expect("id"))
            .with_asset_path_prefix("audio/sfx")
            .with_sort_order(ModTopologySortOrder::ConflictCountDescending),
    );
    assert_eq!(audio_only.topology_nodes.len(), 1);
    assert_eq!(audio_only.topology_nodes[0].mod_id.as_str(), "mod_audio");
    assert_eq!(audio_only.asset_contentions.len(), 1);
    assert_eq!(audio_only.asset_contentions[0].path, "audio/sfx/hit.ogg");
    assert_eq!(audio_only.summary.same_priority_contention_count, 1);

    let tex_only = full.filtered(
        &ModConflictPanelFilter::new()
            .with_severity(ModConflictSeverity::Info)
            .with_asset_path_prefix("textures/weapons/"),
    );
    assert_eq!(tex_only.asset_contentions.len(), 1);
    assert_eq!(
        tex_only.asset_contentions[0].path,
        "textures/weapons/axe.png"
    );
    assert_eq!(tex_only.summary.health_status, "advisory");

    assert_eq!(full.contentions_under_prefix("textures").len(), 1);
    assert_eq!(full.contentions_under_prefix("audio").len(), 1);
}

#[test]
fn input_permutation_and_reusable_buffer_exports_are_byte_identical() {
    let m1 = build_manifest("mod_one", "Mod One", ModSemVer::new(1, 0, 0), &[], &[]);
    let m2 = build_manifest(
        "mod_two",
        "Mod Two",
        ModSemVer::new(1, 0, 0),
        &[("mod_one", "^1.0.0", ModLoadOrder::LoadAfter)],
        &[],
    );
    let m3 = build_manifest(
        "mod_three",
        "Mod Three",
        ModSemVer::new(1, 0, 0),
        &[("mod_one", "^1.0.0", ModLoadOrder::LoadAfter)],
        &["mod_two"],
    );

    let report_1 = resolve_mod_plan(
        &[
            ModResolveInput::from_manifest(m1.clone()).with_priority(10),
            ModResolveInput::from_manifest(m2.clone()).with_priority(20),
            ModResolveInput::from_manifest(m3.clone()).with_priority(30),
        ],
        &ModResolveOptions::default(),
    );
    let report_2 = resolve_mod_plan(
        &[
            ModResolveInput::from_manifest(m3).with_priority(30),
            ModResolveInput::from_manifest(m1).with_priority(10),
            ModResolveInput::from_manifest(m2).with_priority(20),
        ],
        &ModResolveOptions::default(),
    );

    let build_stack = |reverse_mount: bool| -> VirtualMountStack {
        let mut stack = VirtualMountStack::new();
        let mut a = MemoryMount::new();
        a.insert("shared/item.ron", b"one".to_vec()).expect("a");
        let mut b = MemoryMount::new();
        b.insert("shared/item.ron", b"two".to_vec()).expect("b");
        if reverse_mount {
            stack
                .mount_memory("mod:mod_two", MOUNT_PRIORITY_MOD + 20, b)
                .expect("mount two");
            stack
                .mount_memory("mod:mod_one", MOUNT_PRIORITY_MOD + 10, a)
                .expect("mount one");
        } else {
            stack
                .mount_memory("mod:mod_one", MOUNT_PRIORITY_MOD + 10, a)
                .expect("mount one");
            stack
                .mount_memory("mod:mod_two", MOUNT_PRIORITY_MOD + 20, b)
                .expect("mount two");
        }
        stack
    };

    let overlay_1 = audit_virtual_mount_stack(&build_stack(false)).expect("audit 1");
    let overlay_2 = audit_virtual_mount_stack(&build_stack(true)).expect("audit 2");

    let snap_1 = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
        resolve_report: Some(&report_1),
        overlay_snapshot: Some(&overlay_1),
        overlay_diff: None,
    });
    let snap_2 = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
        resolve_report: Some(&report_2),
        overlay_snapshot: Some(&overlay_2),
        overlay_diff: None,
    });

    assert_eq!(snap_1.state_hash_blake3, snap_2.state_hash_blake3);
    assert_eq!(snap_1.compute_state_hash(), snap_2.compute_state_hash());

    let mut json_buf = b"dirty-buffer-residue".to_vec();
    snap_1
        .to_deterministic_json_into(&mut json_buf)
        .expect("export 1");
    let bytes_1 = json_buf.clone();
    snap_2
        .to_deterministic_json_into(&mut json_buf)
        .expect("export 2");
    assert_eq!(bytes_1, json_buf);
    assert!(bytes_1.ends_with(b"\n"));
    assert!(!bytes_1.windows(2).any(|w| w == b"\r\n"));

    let mut compact_buf = b"dirty-compact".to_vec();
    snap_1
        .to_compact_json_into(&mut compact_buf)
        .expect("compact 1");
    let compact_1 = compact_buf.clone();
    snap_2
        .to_compact_json_into(&mut compact_buf)
        .expect("compact 2");
    assert_eq!(compact_1, compact_buf);

    let mut hash_scratch = b"dirty-hash-scratch".to_vec();
    let h1 = snap_1.compute_state_hash_into(&mut hash_scratch);
    let h2 = snap_2.compute_state_hash_into(&mut hash_scratch);
    assert_eq!(h1, h2);

    let diff_same = diff_mod_conflict_panels(&snap_1, &snap_2);
    assert!(diff_same.is_empty());
}
