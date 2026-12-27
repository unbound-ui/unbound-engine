use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetShadowKind, MOD_MANIFEST_SCHEMA_VERSION, MOD_OVERLAY_AUDIT_SCHEMA_VERSION,
    MOD_OVERLAY_DIFF_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH,
    MemoryMount, ModCapability, ModDependency, ModFileDigest, ModId, ModIntegrityAlgorithm,
    ModIntegrityManifest, ModLayerDeltaKind, ModLoadOrder, ModManifest, ModMountInput,
    ModOverlaySnapshot, ModSemVer, ModStackController, ModValidationOptions,
    OverlayAssetChangeKind, OverlayLayerKind, VirtualMountStack, audit_mod_stack_snapshot,
    audit_virtual_mount_stack, blake3_hex, diff_mod_stacks, diff_virtual_mount_stacks, sha256_hex,
};

fn build_memory_mod(
    id: &str,
    version: ModSemVer,
    files: &[(&str, &[u8])],
    deps: &[(&str, ModLoadOrder)],
) -> ModMountInput {
    let mut mount = MemoryMount::new();
    let mut integrity_files = BTreeMap::new();
    for (path, bytes) in files {
        mount.insert(*path, bytes.to_vec()).expect("insert");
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
            ModId::parse(*dep_id).expect("dep id"),
            ModDependency {
                version_req: String::from(">=1.0.0, <2.0.0"),
                optional: false,
                order: *order,
            },
        );
    }
    let mut capabilities = BTreeSet::new();
    capabilities.insert(ModCapability::AssetsOverlay);
    let manifest = ModManifest {
        schema_version: MOD_MANIFEST_SCHEMA_VERSION,
        id: ModId::parse(id).expect("mod id"),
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
    };
    let manifest_ron = manifest.to_ron_pretty().expect("serialize manifest");
    let manifest_sha256 = sha256_hex(manifest_ron.as_bytes());
    ModMountInput {
        manifest,
        manifest_sha256,
        backend: Box::new(mount),
    }
}

#[test]
fn four_layer_shadowing_ownership_and_mod_stats() {
    let mut stack = VirtualMountStack::new();

    let mut base = MemoryMount::new();
    base.insert("audio/theme.ogg", b"base-theme".to_vec())
        .expect("base theme");
    base.insert("textures/hero.png", b"base-hero".to_vec())
        .expect("base hero");
    base.insert("textures/sky.png", b"base-sky".to_vec())
        .expect("base sky");
    base.insert("config/ui.ron", b"base-ui".to_vec())
        .expect("base ui");
    base.insert("config/combat.ron", b"base-combat".to_vec())
        .expect("base combat");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let mut mod_alpha = MemoryMount::new();
    mod_alpha
        .insert("textures/hero.png", b"alpha-hero".to_vec())
        .expect("alpha hero");
    mod_alpha
        .insert("textures/sky.png", b"alpha-sky".to_vec())
        .expect("alpha sky");
    mod_alpha
        .insert("config/ui.ron", b"alpha-ui".to_vec())
        .expect("alpha ui");
    mod_alpha
        .insert("config/combat.ron", b"alpha-combat".to_vec())
        .expect("alpha combat");
    stack
        .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, mod_alpha)
        .expect("mount alpha");

    let mut mod_beta = MemoryMount::new();
    mod_beta
        .insert("textures/sky.png", b"beta-sky".to_vec())
        .expect("beta sky");
    mod_beta
        .insert("config/combat.ron", b"beta-combat".to_vec())
        .expect("beta combat");
    mod_beta
        .insert("textures/beta_only.png", b"beta-only".to_vec())
        .expect("beta only");
    stack
        .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 5, mod_beta)
        .expect("mount beta");

    let mut patch = MemoryMount::new();
    patch
        .insert("config/ui.ron", b"patch-ui".to_vec())
        .expect("patch ui");
    patch
        .insert("config/combat.ron", b"patch-combat".to_vec())
        .expect("patch combat");
    stack
        .mount_memory("patch:hotfix", MOUNT_PRIORITY_PATCH, patch)
        .expect("mount patch");

    let audit = audit_virtual_mount_stack(&stack).expect("audit four-layer stack");
    assert_eq!(audit.schema_version, MOD_OVERLAY_AUDIT_SCHEMA_VERSION);
    assert_eq!(audit.layers.len(), 4);
    assert_eq!(audit.asset_count(), 6);
    assert_eq!(audit.mod_overrides_base_count, 1);
    assert_eq!(audit.mod_vs_mod_conflict_count, 1);
    assert_eq!(audit.same_priority_mod_conflict_count, 0);
    assert_eq!(audit.patch_overrides_mod_count, 2);
    assert_eq!(audit.conflicts.len(), 2);

    // Uncontested base asset
    let theme = audit.ownership_for("audio/theme.ogg").expect("theme");
    assert_eq!(theme.kind, AssetShadowKind::Uncontested);
    assert_eq!(theme.winner.mount_id, "base");
    assert_eq!(theme.winner.kind, OverlayLayerKind::Base);
    assert!(theme.shadowed.is_empty());

    // Expected single-Mod override of Base (not a multi-Mod conflict)
    let hero = audit.ownership_for("textures/hero.png").expect("hero");
    assert_eq!(hero.kind, AssetShadowKind::ModOverridesBase);
    assert!(hero.kind.is_expected_mod_override());
    assert!(!hero.kind.is_mod_conflict());
    assert_eq!(hero.winner.mount_id, "mod:alpha");
    assert_eq!(hero.shadowed.len(), 1);
    assert_eq!(hero.shadowed[0].mount_id, "base");
    assert!(audit.conflict_for("textures/hero.png").is_none());

    // Multi-Mod contention (Beta beats Alpha beats Base)
    let sky = audit.ownership_for("textures/sky.png").expect("sky");
    assert_eq!(sky.kind, AssetShadowKind::ModVsModConflict);
    assert!(sky.kind.is_mod_conflict());
    assert_eq!(sky.winner.mount_id, "mod:beta");
    let sky_chain: Vec<&str> = sky.shadowed.iter().map(|l| l.mount_id.as_str()).collect();
    assert_eq!(sky_chain, vec!["mod:alpha", "base"]);
    let sky_conflict = audit
        .conflict_for("textures/sky.png")
        .expect("sky conflict");
    assert!(!sky_conflict.shadowed_by_patch);
    assert_eq!(sky_conflict.contending_mods.len(), 2);

    // Patch overrides single Mod (not a multi-Mod conflict)
    let ui = audit.ownership_for("config/ui.ron").expect("ui");
    assert_eq!(ui.kind, AssetShadowKind::PatchOverridesMod);
    assert!(ui.kind.is_patch_over_mod());
    assert_eq!(ui.winner.mount_id, "patch:hotfix");
    let ui_chain: Vec<&str> = ui.shadowed.iter().map(|l| l.mount_id.as_str()).collect();
    assert_eq!(ui_chain, vec!["mod:alpha", "base"]);
    assert!(audit.conflict_for("config/ui.ron").is_none());

    // Patch overrides multi-Mod + Base (4-layer chain; multi-Mod contention still recorded)
    let combat = audit.ownership_for("config/combat.ron").expect("combat");
    assert_eq!(combat.kind, AssetShadowKind::PatchOverridesMod);
    assert_eq!(combat.winner.mount_id, "patch:hotfix");
    let combat_chain: Vec<&str> = combat
        .shadowed
        .iter()
        .map(|l| l.mount_id.as_str())
        .collect();
    assert_eq!(combat_chain, vec!["mod:beta", "mod:alpha", "base"]);
    let combat_conflict = audit
        .conflict_for("config/combat.ron")
        .expect("combat conflict");
    assert!(combat_conflict.shadowed_by_patch);
    assert_eq!(combat_conflict.contending_mods.len(), 2);

    // Per-Mod stats verification
    let alpha_stats = audit.stats_for_mount("mod:alpha").expect("alpha stats");
    assert_eq!(alpha_stats.total_asset_count, 4);
    assert_eq!(alpha_stats.effective_asset_count, 1);
    assert_eq!(alpha_stats.fully_shadowed_asset_count, 3);
    assert_eq!(alpha_stats.base_override_count, 1);
    assert_eq!(alpha_stats.conflict_hotspot_count, 2);
    assert_eq!(alpha_stats.shadowed_by_mod_count, 1);
    assert_eq!(alpha_stats.shadowed_by_patch_count, 2);

    let beta_stats = audit.stats_for_mount("mod:beta").expect("beta stats");
    assert_eq!(beta_stats.total_asset_count, 3);
    assert_eq!(beta_stats.effective_asset_count, 2);
    assert_eq!(beta_stats.fully_shadowed_asset_count, 1);
    assert_eq!(beta_stats.base_override_count, 0);
    assert_eq!(beta_stats.conflict_hotspot_count, 2);
    assert_eq!(beta_stats.shadowed_by_mod_count, 0);
    assert_eq!(beta_stats.shadowed_by_patch_count, 1);
}

#[test]
fn multi_mod_same_priority_conflict_and_mod_stack_snapshot_integration() {
    // 1. Same-priority Mod conflict detection
    let mut tied_stack = VirtualMountStack::new();
    let mut mod_a = MemoryMount::new();
    mod_a
        .insert("materials/water.ron", b"a-water".to_vec())
        .expect("a water");
    let mut mod_b = MemoryMount::new();
    mod_b
        .insert("materials/water.ron", b"b-water".to_vec())
        .expect("b water");
    tied_stack
        .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, mod_a)
        .expect("mount alpha");
    tied_stack
        .mount_memory("mod:beta", MOUNT_PRIORITY_MOD, mod_b)
        .expect("mount beta");

    let tied_audit = audit_virtual_mount_stack(&tied_stack).expect("tied audit");
    assert_eq!(tied_audit.mod_vs_mod_conflict_count, 1);
    assert_eq!(tied_audit.same_priority_mod_conflict_count, 1);
    let conflict = tied_audit
        .conflict_for("materials/water.ron")
        .expect("water conflict");
    assert_eq!(conflict.kind, AssetShadowKind::SamePriorityModConflict);
    assert_eq!(conflict.same_priority_contenders.len(), 2);
    assert!(
        conflict
            .same_priority_contenders
            .contains(&String::from("mod:alpha"))
    );
    assert!(
        conflict
            .same_priority_contenders
            .contains(&String::from("mod:beta"))
    );

    // 2. Integration with ModStackController + audit_mod_stack_snapshot
    let mut vfs_stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert("data/items.ron", b"base-items".to_vec())
        .expect("base items");
    vfs_stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let mut controller = ModStackController::new();
    let options = ModValidationOptions::default();
    let inputs = vec![
        build_memory_mod(
            "core_mod",
            ModSemVer::new(1, 0, 0),
            &[("data/items.ron", b"core-items")],
            &[],
        ),
        build_memory_mod(
            "expansion_mod",
            ModSemVer::new(1, 2, 0),
            &[("data/items.ron", b"expansion-items")],
            &[("core_mod", ModLoadOrder::LoadAfter)],
        ),
    ];
    let stack_snapshot = controller
        .mount_mods(&mut vfs_stack, inputs, &options)
        .expect("mount mods");

    let overlay_audit =
        audit_mod_stack_snapshot(&vfs_stack, &stack_snapshot).expect("audit mod stack snapshot");
    let items = overlay_audit
        .ownership_for("data/items.ron")
        .expect("items ownership");
    assert_eq!(items.kind, AssetShadowKind::ModVsModConflict);
    assert_eq!(
        items.winner.mod_id.as_ref().map(ModId::as_str),
        Some("expansion_mod")
    );
    assert_eq!(items.winner.version, Some(ModSemVer::new(1, 2, 0)));
    let exp_stats = overlay_audit
        .stats_for_mount("mod:expansion_mod")
        .expect("expansion stats");
    assert_eq!(exp_stats.version, Some(ModSemVer::new(1, 2, 0)));
    assert_eq!(exp_stats.effective_asset_count, 1);
    assert_eq!(exp_stats.conflict_hotspot_count, 1);
}

#[test]
fn load_order_reversal_and_upgrade_diff_detects_all_change_classes() {
    let mut before_stack = VirtualMountStack::new();
    let mut base_before = MemoryMount::new();
    base_before
        .insert("shared/unchanged.txt", b"constant".to_vec())
        .expect("unchanged");
    before_stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_before)
        .expect("mount base before");

    let mut alpha_before = MemoryMount::new();
    alpha_before
        .insert("textures/weapon.png", b"alpha-weapon".to_vec())
        .expect("alpha weapon");
    alpha_before
        .insert("textures/same_bytes.png", b"identical-pixels".to_vec())
        .expect("alpha same bytes");
    alpha_before
        .insert("config/alpha_only.ron", b"alpha-v1".to_vec())
        .expect("alpha only v1");
    alpha_before
        .insert("removed/legacy.ron", b"legacy".to_vec())
        .expect("legacy");
    before_stack
        .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, alpha_before)
        .expect("mount alpha before");

    let mut beta_before = MemoryMount::new();
    beta_before
        .insert("textures/weapon.png", b"beta-weapon".to_vec())
        .expect("beta weapon");
    beta_before
        .insert("textures/same_bytes.png", b"identical-pixels".to_vec())
        .expect("beta same bytes");
    before_stack
        .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 1, beta_before)
        .expect("mount beta before");

    // After: reverse alpha/beta priorities, update alpha_only content, remove legacy, add new file
    let mut after_stack = VirtualMountStack::new();
    let mut base_after = MemoryMount::new();
    base_after
        .insert("shared/unchanged.txt", b"constant".to_vec())
        .expect("unchanged");
    after_stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_after)
        .expect("mount base after");

    let mut alpha_after = MemoryMount::new();
    alpha_after
        .insert("textures/weapon.png", b"alpha-weapon".to_vec())
        .expect("alpha weapon");
    alpha_after
        .insert("textures/same_bytes.png", b"identical-pixels".to_vec())
        .expect("alpha same bytes");
    alpha_after
        .insert("config/alpha_only.ron", b"alpha-v2".to_vec())
        .expect("alpha only v2");
    alpha_after
        .insert("added/new_feature.ron", b"new-feature".to_vec())
        .expect("new feature");
    after_stack
        .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD + 1, alpha_after)
        .expect("mount alpha after");

    let mut beta_after = MemoryMount::new();
    beta_after
        .insert("textures/weapon.png", b"beta-weapon".to_vec())
        .expect("beta weapon");
    beta_after
        .insert("textures/same_bytes.png", b"identical-pixels".to_vec())
        .expect("beta same bytes");
    after_stack
        .mount_memory("mod:beta", MOUNT_PRIORITY_MOD, beta_after)
        .expect("mount beta after");

    let report = diff_virtual_mount_stacks(&before_stack, &after_stack).expect("diff");
    assert_eq!(report.schema_version, MOD_OVERLAY_DIFF_SCHEMA_VERSION);
    assert!(!report.is_empty());
    assert_eq!(report.unchanged_path_count, 1);
    assert_eq!(report.added_paths.len(), 1);
    assert_eq!(report.added_paths[0].path, "added/new_feature.ron");
    assert_eq!(report.added_paths[0].kind, OverlayAssetChangeKind::Added);

    assert_eq!(report.removed_paths.len(), 1);
    assert_eq!(report.removed_paths[0].path, "removed/legacy.ron");
    assert_eq!(
        report.removed_paths[0].kind,
        OverlayAssetChangeKind::Removed
    );

    assert_eq!(report.content_changes.len(), 1);
    assert_eq!(report.content_changes[0].path, "config/alpha_only.ron");
    assert_eq!(
        report.content_changes[0].kind,
        OverlayAssetChangeKind::ContentChanged
    );

    assert_eq!(report.owner_flips.len(), 2);
    let same_flip = &report.owner_flips[0];
    assert_eq!(same_flip.path, "textures/same_bytes.png");
    assert_eq!(same_flip.kind, OverlayAssetChangeKind::OwnerFlipped);
    assert!(same_flip.kind.is_owner_flip());
    assert!(!same_flip.kind.is_content_changed());

    let weapon_flip = &report.owner_flips[1];
    assert_eq!(weapon_flip.path, "textures/weapon.png");
    assert_eq!(
        weapon_flip.kind,
        OverlayAssetChangeKind::OwnerFlippedAndContentChanged
    );
    assert!(weapon_flip.kind.is_owner_flip());
    assert!(weapon_flip.kind.is_content_changed());
    assert_eq!(
        weapon_flip
            .before_winner
            .as_ref()
            .map(|l| l.mount_id.as_str()),
        Some("mod:beta")
    );
    assert_eq!(
        weapon_flip
            .after_winner
            .as_ref()
            .map(|l| l.mount_id.as_str()),
        Some("mod:alpha")
    );

    assert_eq!(report.total_changed_paths(), 5);
    assert_eq!(report.total_content_digest_changes(), 2);
    assert_eq!(report.layer_deltas.len(), 2);
    assert!(
        report
            .layer_deltas
            .iter()
            .all(|d| d.kind == ModLayerDeltaKind::PriorityChanged)
    );
}

#[test]
fn empty_and_identical_stacks_produce_zero_diff() {
    let empty_a = ModOverlaySnapshot::empty();
    let empty_b = audit_virtual_mount_stack(&VirtualMountStack::new()).expect("empty audit");
    let empty_diff = diff_mod_stacks(&empty_a, &empty_b);
    assert!(empty_diff.is_empty());
    assert_eq!(empty_diff.unchanged_path_count, 0);
    assert_eq!(empty_diff.total_changed_paths(), 0);
    assert_eq!(empty_a.audit_digest_blake3, empty_b.audit_digest_blake3);

    let mut stack = VirtualMountStack::new();
    let mut base = MemoryMount::new();
    base.insert("a/one.txt", b"1".to_vec()).expect("one");
    base.insert("b/two.txt", b"2".to_vec()).expect("two");
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");

    let snap = audit_virtual_mount_stack(&stack).expect("audit");
    let self_diff = diff_mod_stacks(&snap, &snap);
    assert!(self_diff.is_empty());
    assert_eq!(self_diff.unchanged_path_count, 2);
    assert_eq!(self_diff.total_changed_paths(), 0);
    assert_eq!(
        self_diff.before_audit_digest_blake3,
        self_diff.after_audit_digest_blake3
    );
}

#[test]
fn cross_order_and_reused_buffer_digest_and_json_determinism() {
    let build_stack = |reverse: bool| {
        let mut stack = VirtualMountStack::new();

        let base_files = [
            ("a/first.txt", b"base-1".as_slice()),
            ("m/mid.txt", b"base-2".as_slice()),
            ("z/last.txt", b"base-3".as_slice()),
        ];
        let mut base = MemoryMount::new();
        if reverse {
            for (path, bytes) in base_files.iter().rev() {
                base.insert(path, bytes.to_vec()).expect("insert base");
            }
        } else {
            for (path, bytes) in &base_files {
                base.insert(path, bytes.to_vec()).expect("insert base");
            }
        }

        let mut mod_a = MemoryMount::new();
        mod_a
            .insert("m/mid.txt", b"alpha-mid".to_vec())
            .expect("alpha mid");
        mod_a
            .insert("z/last.txt", b"alpha-last".to_vec())
            .expect("alpha last");

        let mut mod_b = MemoryMount::new();
        mod_b
            .insert("m/mid.txt", b"beta-mid".to_vec())
            .expect("beta mid");

        let mut patch = MemoryMount::new();
        patch
            .insert("z/last.txt", b"patch-last".to_vec())
            .expect("patch last");

        if reverse {
            stack
                .mount_memory("patch:hotfix", MOUNT_PRIORITY_PATCH, patch)
                .expect("mount patch");
            stack
                .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 2, mod_b)
                .expect("mount beta");
            stack
                .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD + 1, mod_a)
                .expect("mount alpha");
            stack
                .mount_memory("base", MOUNT_PRIORITY_BASE, base)
                .expect("mount base");
        } else {
            stack
                .mount_memory("base", MOUNT_PRIORITY_BASE, base)
                .expect("mount base");
            stack
                .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD + 1, mod_a)
                .expect("mount alpha");
            stack
                .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 2, mod_b)
                .expect("mount beta");
            stack
                .mount_memory("patch:hotfix", MOUNT_PRIORITY_PATCH, patch)
                .expect("mount patch");
        }
        stack
    };

    let stack_fwd = build_stack(false);
    let stack_rev = build_stack(true);

    let audit_fwd = audit_virtual_mount_stack(&stack_fwd).expect("audit fwd");
    let audit_rev = audit_virtual_mount_stack(&stack_rev).expect("audit rev");
    assert_eq!(audit_fwd, audit_rev);
    assert_eq!(audit_fwd.audit_digest_blake3, audit_rev.audit_digest_blake3);
    assert_eq!(audit_fwd.audit_digest_hex(), audit_rev.audit_digest_hex());

    let empty = ModOverlaySnapshot::empty();
    let diff_fwd = diff_mod_stacks(&empty, &audit_fwd);
    let diff_rev = diff_mod_stacks(&empty, &audit_rev);
    assert_eq!(diff_fwd, diff_rev);
    assert_eq!(diff_fwd.diff_digest_blake3, diff_rev.diff_digest_blake3);
    assert_eq!(diff_fwd.diff_digest_hex(), diff_rev.diff_digest_hex());

    // Reused dirty scratch buffer for canonical bytes & digest
    let mut bytes_buf = vec![0xFF; 64];
    diff_fwd.encode_canonical_bytes_into(&mut bytes_buf);
    let bytes_first = bytes_buf.clone();
    bytes_buf.extend_from_slice(b"trailing-garbage");
    let digest_reused = diff_rev.compute_digest_blake3_into(&mut bytes_buf);
    assert_eq!(bytes_buf, bytes_first);
    assert_eq!(digest_reused, diff_fwd.diff_digest_blake3);

    // Reused dirty String buffer for pretty and compact deterministic LF JSON
    for pretty in [false, true] {
        let mut json_reused = String::from("dirty-header\r\n");
        diff_fwd.to_deterministic_json_into(&mut json_reused, pretty);
        let json_fresh = diff_rev.to_deterministic_json(pretty);
        assert_eq!(json_reused, json_fresh);
        assert!(!json_reused.contains("\r\n"));
        assert!(json_reused.ends_with('\n'));
        assert!(json_reused.contains("\"diff_digest_blake3\""));
        assert!(json_reused.contains("\"added_paths\""));

        let mut audit_json_reused = String::from("dirty-audit\r\n");
        audit_fwd.to_deterministic_json_into(&mut audit_json_reused, pretty);
        let audit_json_fresh = audit_rev.to_deterministic_json(pretty);
        assert_eq!(audit_json_reused, audit_json_fresh);
        assert!(!audit_json_reused.contains("\r\n"));
        assert!(audit_json_reused.ends_with('\n'));
        assert!(audit_json_reused.contains("\"audit_digest_blake3\""));
    }
}
