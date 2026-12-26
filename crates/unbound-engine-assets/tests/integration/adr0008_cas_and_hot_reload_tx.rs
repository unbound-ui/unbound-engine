use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use unbound_engine_assets::{
    AssetDependencyGraph, AssetError, AssetKind, AssetUid, CasCookProfile, CasError,
    CasLookupOutcome, CookRecipeHash, CookedPayloadHash, DIAG_CODE_HOT_RELOAD_DEFERRED_REPLAY,
    DIAG_CODE_HOT_RELOAD_SHADOWED, DepsMerkleRoot, DiagnosticCategory, DiagnosticSeverity,
    HotReloadBatchOutcome, HotReloadStageFailure, HotReloadTxCoordinator, HotReloadTxError,
    LocalCasStore, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount,
    MountFileChange, SafepointContext, VersionedAssetStore, VirtualMountStack,
    compute_graph_deps_merkle_roots, filter_winning_layer_changes,
};

#[test]
fn cas_recipe_hash_is_path_and_mtime_independent_and_detects_dependency_merkle_changes() {
    let dir_a = tempfile::tempdir().expect("dir_a");
    let dir_b = tempfile::tempdir().expect("dir_b");

    let file_a = dir_a.path().join("alpha/textures/hero.png");
    let file_b = dir_b.path().join("beta/renamed_location/hero_copy.png");
    fs::create_dir_all(file_a.parent().expect("parent")).expect("mkdir a");
    fs::create_dir_all(file_b.parent().expect("parent")).expect("mkdir b");

    let raw_bytes = b"\x89PNG\r\n\x1a\nidentical-source-content";
    fs::write(&file_a, raw_bytes).expect("write a");
    fs::write(&file_b, raw_bytes).expect("write b");

    let bytes_a = fs::read(&file_a).expect("read a");
    let bytes_b = fs::read(&file_b).expect("read b");

    let profile = CasCookProfile::new("unbound.tex.cooker", 1, "desktop-bc7");
    let mut settings = BTreeMap::new();
    settings.insert(String::from("compression"), String::from("bc7"));
    settings.insert(String::from("srgb"), String::from("true"));

    let recipe_a = profile.build_recipe_hash(
        &bytes_a,
        1,
        AssetKind::Texture,
        &settings,
        DepsMerkleRoot::empty(),
    );
    let recipe_b = profile.build_recipe_hash(
        &bytes_b,
        1,
        AssetKind::Texture,
        &settings,
        DepsMerkleRoot::empty(),
    );
    assert_eq!(recipe_a, recipe_b);

    // Changing any import setting invalidates CookRecipeHash.
    let mut settings_changed = settings.clone();
    settings_changed.insert(String::from("srgb"), String::from("false"));
    let recipe_changed = profile.build_recipe_hash(
        &bytes_a,
        1,
        AssetKind::Texture,
        &settings_changed,
        DepsMerkleRoot::empty(),
    );
    assert_ne!(recipe_a, recipe_changed);

    // Forward dependency subtree Merkle root propagates transitive invalidation.
    let tex = AssetUid::from_path("textures/hero.png");
    let prefab = AssetUid::from_path("prefabs/hero.prefab.ron");
    let scene = AssetUid::from_path("scenes/arena.scene.ron");
    let mut graph = AssetDependencyGraph::new();
    graph.add_dependency(prefab, tex);
    graph.add_dependency(scene, prefab);

    let mut cooked_v1 = BTreeMap::new();
    cooked_v1.insert(tex, CookedPayloadHash::compute(b"tex-cooked-v1"));
    cooked_v1.insert(prefab, CookedPayloadHash::compute(b"prefab-cooked-v1"));
    cooked_v1.insert(scene, CookedPayloadHash::compute(b"scene-cooked-v1"));

    let roots_v1 = compute_graph_deps_merkle_roots(&graph, &cooked_v1).expect("roots v1");
    let prefab_recipe_v1 = profile.build_recipe_hash(
        b"prefab-src",
        1,
        AssetKind::Prefab,
        &BTreeMap::new(),
        roots_v1[&prefab],
    );

    // Updating tex cooked payload changes prefab's deps Merkle root and CookRecipeHash.
    let mut cooked_v2 = cooked_v1.clone();
    cooked_v2.insert(tex, CookedPayloadHash::compute(b"tex-cooked-v2"));
    let roots_v2 = compute_graph_deps_merkle_roots(&graph, &cooked_v2).expect("roots v2");
    let prefab_recipe_v2 = profile.build_recipe_hash(
        b"prefab-src",
        1,
        AssetKind::Prefab,
        &BTreeMap::new(),
        roots_v2[&prefab],
    );
    assert_ne!(prefab_recipe_v1, prefab_recipe_v2);

    // Cyclic graph must return CasError::DependencyCycle.
    let mut cyclic = AssetDependencyGraph::new();
    cyclic.add_dependency(tex, prefab);
    cyclic.add_dependency(prefab, tex);
    assert!(matches!(
        compute_graph_deps_merkle_roots(&cyclic, &cooked_v1),
        Err(CasError::DependencyCycle { .. })
    ));
}

#[test]
fn cas_local_store_deduplicates_blobs_detects_bitflip_and_gcs_unreachable_entries() {
    let cas_dir = tempfile::tempdir().expect("cas_dir");
    let store = LocalCasStore::new(cas_dir.path());
    let profile = CasCookProfile::new("unbound.scene.cooker", 1, "generic-v2");

    let recipe_1: CookRecipeHash = profile.build_recipe_hash(
        b"scene-src-1",
        1,
        AssetKind::Scene,
        &BTreeMap::new(),
        DepsMerkleRoot::empty(),
    );
    let recipe_2: CookRecipeHash = profile.build_recipe_hash(
        b"scene-src-2",
        1,
        AssetKind::Scene,
        &BTreeMap::new(),
        DepsMerkleRoot::empty(),
    );

    let rec_1 = store
        .put(recipe_1, b"identical-cooked-blob")
        .expect("put 1");
    let rec_2 = store
        .put(recipe_2, b"identical-cooked-blob")
        .expect("put 2");
    assert_eq!(rec_1.cooked_hash, rec_2.cooked_hash);
    assert!(store.recipe_path(recipe_1).is_file());
    assert!(store.recipe_path(recipe_2).is_file());
    assert!(store.blob_path(rec_1.cooked_hash).is_file());

    // Fan-out directory layout: <cas>/v2/recipes/<r[0..2]>/<r[2..4]>/<hex>.ron
    let hex_1 = recipe_1.to_hex();
    let expected_suffix = PathBuf::from("v2")
        .join("recipes")
        .join(&hex_1[0..2])
        .join(&hex_1[2..4])
        .join(format!("{hex_1}.ron"));
    assert!(store.recipe_path(recipe_1).ends_with(&expected_suffix));

    let hit = store.get(recipe_1).expect("get 1");
    assert!(matches!(
        hit,
        CasLookupOutcome::Hit { ref payload, .. } if payload == b"identical-cooked-blob"
    ));

    // Bitflip in stored blob is caught on lookup and full verification.
    let blob_path = store.blob_path(rec_1.cooked_hash);
    let mut tampered = fs::read(&blob_path).expect("read blob");
    tampered[0] ^= 0xFF;
    fs::write(&blob_path, &tampered).expect("write tampered");
    assert!(matches!(
        store.get(recipe_1).expect("corrupted lookup"),
        CasLookupOutcome::Corrupted { .. }
    ));
    assert!(matches!(
        store.get_blob_verified(rec_1.cooked_hash),
        Err(CasError::CorruptedBlob { .. })
    ));
    assert!(!store.verify_all().expect("verify").is_clean());

    // Restore valid blob and run deterministic GC keeping only recipe_2.
    store
        .put(recipe_2, b"identical-cooked-blob")
        .expect("restore");
    assert!(store.verify_all().expect("verify clean").is_clean());

    let mut keep_recipes = BTreeSet::new();
    keep_recipes.insert(recipe_2);
    let mut keep_blobs = BTreeSet::new();
    keep_blobs.insert(rec_2.cooked_hash);
    let gc = store
        .gc_keep_reachable(&keep_recipes, &keep_blobs)
        .expect("gc");
    assert_eq!(gc.removed_recipes, 1);
    assert_eq!(gc.kept_recipes, 1);
    assert_eq!(gc.removed_blobs, 0);
    assert_eq!(gc.kept_blobs, 1);
    assert_eq!(
        store.get(recipe_1).expect("evicted"),
        CasLookupOutcome::Miss
    );
}

#[test]
fn hot_reload_tx_phase0_shadowing_retry_backoff_replay_deferral_and_atomic_commit() {
    let tex = AssetUid::from_path("textures/hero.png");
    let prefab = AssetUid::from_path("prefabs/hero.prefab.ron");
    let scene = AssetUid::from_path("scenes/arena.scene.ron");

    let mut graph = AssetDependencyGraph::new();
    graph.add_dependency(prefab, tex);
    graph.add_dependency(scene, prefab);

    let mut store = VersionedAssetStore::new();
    let tex_init = store.insert_initial(tex, b"tex-v1".to_vec());
    let prefab_init = store.insert_initial(prefab, b"prefab-v1".to_vec());
    let scene_init = store.insert_initial(scene, b"scene-v1".to_vec());

    let mut base_mount = MemoryMount::new();
    base_mount
        .insert("textures/hero.png", b"base-tex")
        .expect("base tex");
    base_mount
        .insert("prefabs/hero.prefab.ron", b"base-prefab")
        .expect("base prefab");
    base_mount
        .insert("scenes/arena.scene.ron", b"base-scene")
        .expect("base scene");

    let mut mod_mount = MemoryMount::new();
    mod_mount
        .insert("textures/hero.png", b"mod-tex")
        .expect("mod tex");

    let mut patch_mount = MemoryMount::new();
    patch_mount
        .insert("prefabs/hero.prefab.ron", b"patch-prefab")
        .expect("patch prefab");

    let mut stack = VirtualMountStack::new();
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base_mount)
        .expect("mount base");
    stack
        .mount_memory("mod:hd_pack", MOUNT_PRIORITY_MOD, mod_mount)
        .expect("mount mod");
    stack
        .mount_memory("patch:001", MOUNT_PRIORITY_PATCH, patch_mount)
        .expect("mount patch");

    // Phase 0 standalone verification: shadowed base change is filtered with HotReloadShadowed.
    let p0 = filter_winning_layer_changes(
        &stack,
        &[
            MountFileChange::new("base", "textures/hero.png"),
            MountFileChange::new("mod:hd_pack", "textures/hero.png"),
            MountFileChange::new("base", "shaders/skybox.slang"),
        ],
    );
    assert_eq!(p0.accepted_paths, vec![String::from("textures/hero.png")]);
    assert_eq!(p0.slang_paths, vec![PathBuf::from("shaders/skybox.slang")]);
    assert_eq!(p0.shadowed.len(), 1);
    assert_eq!(p0.diagnostics[0].code, DIAG_CODE_HOT_RELOAD_SHADOWED);
    assert_eq!(p0.diagnostics[0].category, DiagnosticCategory::HotReload);
    assert_eq!(p0.diagnostics[0].severity, DiagnosticSeverity::Info);

    let mut coord = HotReloadTxCoordinator::new(150);
    coord
        .register_asset(tex, "textures/hero.png", AssetKind::Texture)
        .expect("reg tex");
    coord
        .register_asset(prefab, "prefabs/hero.prefab.ron", AssetKind::Prefab)
        .expect("reg prefab");
    coord
        .register_asset(scene, "scenes/arena.scene.ron", AssetKind::Scene)
        .expect("reg scene");

    // 1) Shadowed-only edit in `base` produces ShadowedOnly without touching live store.
    let initial_digest = store.snapshot_blake3();
    coord.enqueue_change("base", "textures/hero.png", 0);
    let shadowed_outcome = coord
        .step_at_safepoint(
            150,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |_, _, _| panic!("shadowed asset must not invoke loader"),
            |_| {},
        )
        .expect("shadowed outcome");
    assert!(matches!(
        shadowed_outcome,
        HotReloadBatchOutcome::ShadowedOnly { ref shadowed, .. } if shadowed.len() == 1
    ));
    assert_eq!(store.snapshot_blake3(), initial_digest);

    // 2) Retryable half-write failure schedules backoff [50, 100, 200] ms without partial commit.
    coord.enqueue_change("mod:hd_pack", "textures/hero.png", 200);
    let retry_1 = coord
        .step_at_safepoint(
            350,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |uid, path, _| {
                if uid == scene {
                    Err(HotReloadStageFailure::retryable(AssetError::Io {
                        path: path.to_owned(),
                        message: String::from("file locked by editor"),
                    }))
                } else {
                    Ok(b"staging-v2".to_vec())
                }
            },
            |_| {},
        )
        .expect("retry 1");
    assert!(matches!(
        retry_1,
        HotReloadBatchOutcome::RetryScheduled {
            retry_due_ms: 400,
            attempt: 1,
            ..
        }
    ));
    assert_eq!(store.snapshot_blake3(), initial_digest);

    // 3) Mid-FixedUpdate commit is rejected even when retry is ready.
    let rejected = coord
        .step_at_safepoint(
            400,
            SafepointContext::mid_fixed_update(),
            &stack,
            &graph,
            &mut store,
            |_, _, _| Ok(Vec::new()),
            |_| {},
        )
        .expect_err("mid-FixedUpdate rejected");
    assert_eq!(rejected, HotReloadTxError::NotAtFrameBoundary);

    // 4) Active replay defers the batch and emits HotReloadDeferredDuringReplay without mutating store.
    let deferred = coord
        .step_at_safepoint(
            400,
            SafepointContext::replay_active(),
            &stack,
            &graph,
            &mut store,
            |_, _, _| panic!("replay-locked batch must not stage or commit"),
            |_| {},
        )
        .expect("deferred during replay");
    match deferred {
        HotReloadBatchOutcome::DeferredDuringReplay { diagnostics, .. } => {
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.code == DIAG_CODE_HOT_RELOAD_DEFERRED_REPLAY)
            );
        }
        other => panic!("expected DeferredDuringReplay, got {other:?}"),
    }
    assert_eq!(coord.deferred_batch_count(), 1);
    assert_eq!(store.snapshot_blake3(), initial_digest);

    // 5) Once replay exits, frame-boundary safepoint flushes the deferred batch atomically,
    //    applying Early-Cutoff on unchanged prefab and preserving all handle generations.
    let mut slang_routed = Vec::new();
    coord.enqueue_change("mod:hd_pack", "shaders/water.SLANG", 400);
    let committed = coord
        .step_at_safepoint(
            550,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |uid, _, _| {
                if uid == tex {
                    Ok(b"tex-v2".to_vec())
                } else if uid == prefab {
                    Ok(b"prefab-v1".to_vec())
                } else {
                    Ok(b"scene-v2".to_vec())
                }
            },
            |paths| slang_routed.extend_from_slice(paths),
        )
        .expect("committed after replay");

    assert_eq!(slang_routed, vec![PathBuf::from("shaders/water.SLANG")]);
    assert_eq!(coord.deferred_batch_count(), 0);
    match committed {
        HotReloadBatchOutcome::Committed { receipt, .. } => {
            let committed_uids: Vec<AssetUid> = receipt.committed.iter().map(|e| e.uid).collect();
            assert_eq!(committed_uids, vec![tex, scene]);
            assert_eq!(receipt.skipped_unchanged, vec![prefab]);
        }
        other => panic!("expected Committed, got {other:?}"),
    }

    assert_eq!(store.get(tex).expect("tex").generation, tex_init.generation);
    assert_eq!(store.get(tex).expect("tex").version, 2);
    assert_eq!(
        store.get(prefab).expect("prefab").generation,
        prefab_init.generation
    );
    assert_eq!(store.get(prefab).expect("prefab").version, 1);
    assert_eq!(
        store.get(scene).expect("scene").generation,
        scene_init.generation
    );
    assert_eq!(store.get(scene).expect("scene").version, 2);
}
