use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use unbound_engine_assets::{
    AssetConflictKind, AssetDependencyGraph, AssetError, AssetKind, AssetStreamingScheduler,
    AssetUid, CasCookProfile, CasLookupOutcome, CookRecipeHash, CookRecipeInput, CookedPayloadHash,
    DepsMerkleRoot, HotReloadBatchOutcome, HotReloadStageFailure, HotReloadTxCoordinator,
    HotReloadTxError, LocalCasStore, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD,
    MOUNT_PRIORITY_PATCH, MemoryMount, MountLayerTier, SafepointContext, StreamingBudgetConfig,
    StreamingPriority, VersionedAssetStore, VirtualMountStack, compute_graph_deps_merkle_roots,
    hash_source_bytes,
};

#[test]
fn hot_reload_tx_high_frequency_fault_injection_and_consecutive_rollbacks_preserve_atomicity() {
    let tex = AssetUid::from_path("textures/hero.png");
    let mat = AssetUid::from_path("materials/hero.ron");
    let prefab = AssetUid::from_path("prefabs/hero.prefab.ron");
    let scene = AssetUid::from_path("scenes/arena.scene.ron");

    let mut graph = AssetDependencyGraph::new();
    graph.add_dependency(mat, tex);
    graph.add_dependency(prefab, mat);
    graph.add_dependency(scene, prefab);

    let mut store = VersionedAssetStore::new();
    let tex_init = store.insert_initial(tex, b"tex-v1".to_vec());
    let mat_init = store.insert_initial(mat, b"mat-v1".to_vec());
    let prefab_init = store.insert_initial(prefab, b"prefab-v1".to_vec());
    let scene_init = store.insert_initial(scene, b"scene-v1".to_vec());
    let initial_digest = store.snapshot_blake3();

    let mut dev = MemoryMount::new();
    dev.insert("textures/hero.png", b"tex-v1").expect("tex");
    dev.insert("materials/hero.ron", b"mat-v1").expect("mat");
    dev.insert("prefabs/hero.prefab.ron", b"prefab-v1")
        .expect("prefab");
    dev.insert("scenes/arena.scene.ron", b"scene-v1")
        .expect("scene");

    let mut stack = VirtualMountStack::new();
    stack
        .mount_memory("dev:workspace", MOUNT_PRIORITY_PATCH, dev)
        .expect("mount dev");

    let mut coord = HotReloadTxCoordinator::new(50);
    coord
        .register_asset(tex, "textures/hero.png", AssetKind::Texture)
        .expect("reg tex");
    coord
        .register_asset(mat, "materials/hero.ron", AssetKind::RonData)
        .expect("reg mat");
    coord
        .register_asset(prefab, "prefabs/hero.prefab.ron", AssetKind::Prefab)
        .expect("reg prefab");
    coord
        .register_asset(scene, "scenes/arena.scene.ron", AssetKind::Scene)
        .expect("reg scene");

    // Idle safepoint fast-path must return Idle without touching the store.
    for tick in 0..8_u64 {
        let idle = coord
            .step_at_safepoint(
                tick * 16,
                SafepointContext::frame_boundary(),
                &stack,
                &graph,
                &mut store,
                |_, _, _| panic!("idle frame must not invoke stage_loader"),
                |_| panic!("idle frame must not invoke slang callback"),
            )
            .expect("idle step");
        assert_eq!(idle, HotReloadBatchOutcome::Idle);
    }

    // 1) Repeated consecutive permanent failures across different closure depths.
    let mut now_ms = 1_000_u64;
    let failing_targets = [tex, mat, prefab, scene, prefab, scene];
    for (round, &fail_uid) in failing_targets.iter().enumerate() {
        coord.enqueue_change("dev:workspace", "./textures\\hero.png", now_ms);
        now_ms += 60;

        let outcome = coord
            .step_at_safepoint(
                now_ms,
                SafepointContext::frame_boundary(),
                &stack,
                &graph,
                &mut store,
                |uid, path, _| {
                    if uid == fail_uid {
                        Err(HotReloadStageFailure::permanent(AssetError::Deserialize {
                            path: path.to_owned(),
                            message: format!("injected corruption round {round}"),
                        }))
                    } else {
                        Ok(format!("candidate-round-{round}-{uid}").into_bytes())
                    }
                },
                |_| {},
            )
            .expect("rollback outcome");

        match outcome {
            HotReloadBatchOutcome::RolledBack {
                failed,
                kept_versions,
                ..
            } => {
                assert_eq!(failed.len(), 1);
                assert_eq!(failed[0].uid, fail_uid);
                assert_eq!(kept_versions.get(&tex), Some(&1));
                assert_eq!(kept_versions.get(&scene), Some(&1));
            }
            other => panic!("expected RolledBack on round {round}, got {other:?}"),
        }
        assert_eq!(store.snapshot_blake3(), initial_digest);
    }

    // 2) Mixed retryable + permanent failure in the same batch must roll back immediately
    //    without scheduling useless retries.
    coord.enqueue_change("dev:workspace", "textures/hero.png", now_ms);
    now_ms += 60;
    let mixed = coord
        .step_at_safepoint(
            now_ms,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |uid, path, _| {
                if uid == mat {
                    Err(HotReloadStageFailure::retryable(AssetError::Io {
                        path: path.to_owned(),
                        message: String::from("transient editor lock"),
                    }))
                } else if uid == scene {
                    Err(HotReloadStageFailure::permanent(AssetError::Deserialize {
                        path: path.to_owned(),
                        message: String::from("permanent syntax error"),
                    }))
                } else {
                    Ok(b"staged-ok".to_vec())
                }
            },
            |_| {},
        )
        .expect("mixed failure outcome");
    match mixed {
        HotReloadBatchOutcome::RolledBack { failed, .. } => {
            assert_eq!(failed.len(), 2);
            assert_eq!(failed[0].uid, mat);
            assert_eq!(failed[1].uid, scene);
        }
        other => panic!("expected immediate RolledBack on mixed failure, got {other:?}"),
    }
    assert_eq!(coord.pending_len(), 0);
    assert_eq!(store.snapshot_blake3(), initial_digest);

    // 3) Exhaust all retry backoff attempts [50, 100, 200] ms and verify clean rollback.
    coord.enqueue_change("dev:workspace", "textures/hero.png", now_ms);
    now_ms += 60;
    for expected_attempt in 1..=3_usize {
        let retry = coord
            .step_at_safepoint(
                now_ms,
                SafepointContext::frame_boundary(),
                &stack,
                &graph,
                &mut store,
                |uid, path, _| {
                    if uid == prefab {
                        Err(HotReloadStageFailure::retryable(AssetError::Io {
                            path: path.to_owned(),
                            message: String::from("half-written file"),
                        }))
                    } else {
                        Ok(b"staged-retry".to_vec())
                    }
                },
                |_| {},
            )
            .expect("retry scheduled");
        match retry {
            HotReloadBatchOutcome::RetryScheduled {
                retry_due_ms,
                attempt,
                ..
            } => {
                assert_eq!(attempt, expected_attempt);
                now_ms = retry_due_ms;
            }
            other => panic!("expected RetryScheduled attempt {expected_attempt}, got {other:?}"),
        }
        assert_eq!(store.snapshot_blake3(), initial_digest);
    }

    // 4th failure exhausts retry budget -> deterministic RolledBack.
    let exhausted = coord
        .step_at_safepoint(
            now_ms,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |uid, path, _| {
                if uid == prefab {
                    Err(HotReloadStageFailure::retryable(AssetError::Io {
                        path: path.to_owned(),
                        message: String::from("still locked"),
                    }))
                } else {
                    Ok(b"staged-retry".to_vec())
                }
            },
            |_| {},
        )
        .expect("exhausted rollback");
    assert!(matches!(
        exhausted,
        HotReloadBatchOutcome::RolledBack { .. }
    ));
    assert_eq!(coord.pending_len(), 0);
    assert_eq!(store.snapshot_blake3(), initial_digest);

    // 4) Subsequent healthy batch commits atomically with Early-Cutoff on unchanged `mat`.
    coord.enqueue_change("dev:workspace", "textures/hero.png", now_ms);
    now_ms += 60;
    let committed = coord
        .step_at_safepoint(
            now_ms,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |uid, _, _| {
                if uid == tex {
                    Ok(b"tex-v2".to_vec())
                } else if uid == mat {
                    Ok(b"mat-v1".to_vec())
                } else if uid == prefab {
                    Ok(b"prefab-v2".to_vec())
                } else {
                    Ok(b"scene-v2".to_vec())
                }
            },
            |_| {},
        )
        .expect("healthy commit");

    match committed {
        HotReloadBatchOutcome::Committed { receipt, .. } => {
            let committed_uids: Vec<AssetUid> = receipt.committed.iter().map(|e| e.uid).collect();
            assert_eq!(committed_uids, vec![tex, prefab, scene]);
            assert_eq!(receipt.skipped_unchanged, vec![mat]);
        }
        other => panic!("expected Committed, got {other:?}"),
    }

    assert_eq!(store.get(tex).expect("tex").generation, tex_init.generation);
    assert_eq!(store.get(tex).expect("tex").version, 2);
    assert_eq!(store.get(mat).expect("mat").generation, mat_init.generation);
    assert_eq!(store.get(mat).expect("mat").version, 1);
    assert_eq!(
        store.get(prefab).expect("prefab").generation,
        prefab_init.generation
    );
    assert_eq!(store.get(prefab).expect("prefab").version, 2);
    assert_eq!(
        store.get(scene).expect("scene").generation,
        scene_init.generation
    );
    assert_eq!(store.get(scene).expect("scene").version, 2);
}

#[test]
fn hot_reload_tx_preserves_winning_mount_origin_across_replay_deferral_and_retries() {
    let tex = AssetUid::from_path("textures/hero.png");
    let mut graph = AssetDependencyGraph::new();
    graph.register_node(tex);

    let mut store = VersionedAssetStore::new();
    store.insert_initial(tex, b"tex-v1".to_vec());

    let mut base = MemoryMount::new();
    base.insert("textures/hero.png", b"base-tex").expect("base");
    let mut mod_layer = MemoryMount::new();
    mod_layer
        .insert("textures/hero.png", b"mod-tex")
        .expect("mod");

    let mut stack = VirtualMountStack::new();
    stack
        .mount_memory("base", MOUNT_PRIORITY_BASE, base)
        .expect("mount base");
    stack
        .mount_memory("mod:hd_pack", MOUNT_PRIORITY_MOD, mod_layer)
        .expect("mount mod");

    let mut coord = HotReloadTxCoordinator::new(50);
    coord
        .register_asset(tex, "textures/hero.png", AssetKind::Texture)
        .expect("reg");

    // Enqueue winning layer change and defer during active replay.
    coord.enqueue_change("mod:hd_pack", "textures/hero.png", 0);
    let deferred = coord
        .step_at_safepoint(
            100,
            SafepointContext::replay_active(),
            &stack,
            &graph,
            &mut store,
            |_, _, _| panic!("must not stage while replay locked"),
            |_| {},
        )
        .expect("deferred");
    assert!(matches!(
        deferred,
        HotReloadBatchOutcome::DeferredDuringReplay { .. }
    ));

    // Also enqueue a shadowed lower-priority change for the SAME path before replay ends.
    coord.enqueue_change("base", "textures/hero.png", 120);

    // Replay ends, but staging hits a retryable I/O error. The winning origin (`mod:hd_pack`)
    // must NOT be overwritten by the shadowed `base` change in the same batch.
    let retry = coord
        .step_at_safepoint(
            200,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |_, path, _| {
                Err(HotReloadStageFailure::retryable(AssetError::Io {
                    path: path.to_owned(),
                    message: String::from("temporary lock"),
                }))
            },
            |_| {},
        )
        .expect("retry");
    let retry_due = match retry {
        HotReloadBatchOutcome::RetryScheduled { retry_due_ms, .. } => retry_due_ms,
        other => panic!("expected RetryScheduled, got {other:?}"),
    };

    // Retry fires -> must commit cleanly (NOT be falsely shadowed as `base`).
    let committed = coord
        .step_at_safepoint(
            retry_due,
            SafepointContext::frame_boundary(),
            &stack,
            &graph,
            &mut store,
            |_, _, _| Ok(b"tex-v2-from-mod".to_vec()),
            |_| {},
        )
        .expect("commit after retry");
    assert!(matches!(committed, HotReloadBatchOutcome::Committed { .. }));
    assert_eq!(store.get(tex).expect("tex").version, 2);
    assert_eq!(store.get(tex).expect("tex").payload, b"tex-v2-from-mod");

    // Mid-FixedUpdate guard still rejects even when idle.
    let err = coord
        .step_at_safepoint(
            retry_due + 16,
            SafepointContext::mid_fixed_update(),
            &stack,
            &graph,
            &mut store,
            |_, _, _| Ok(Vec::new()),
            |_| {},
        )
        .expect_err("mid-FixedUpdate rejected");
    assert_eq!(err, HotReloadTxError::NotAtFrameBoundary);
}

#[test]
fn virtual_mount_stack_multi_priority_override_switching_and_snapshot_determinism() {
    let mut base = MemoryMount::new();
    base.insert("config/game.ron", b"base-game").expect("base");
    base.insert("textures/ui/btn.png", b"base-btn")
        .expect("base btn");
    base.insert("audio/bgm.ogg", b"base-bgm").expect("base bgm");

    let mut dlc = MemoryMount::new();
    dlc.insert("config/game.ron", b"dlc-game").expect("dlc");
    dlc.insert("textures/ui/btn.png", b"dlc-btn")
        .expect("dlc btn");

    let mut mod_a = MemoryMount::new();
    mod_a
        .insert("config/game.ron", b"mod-a-game")
        .expect("mod a");
    mod_a
        .insert("textures/ui/btn.png", b"mod-a-btn")
        .expect("mod a btn");

    let mut mod_b = MemoryMount::new();
    mod_b
        .insert("config/game.ron", b"mod-b-game")
        .expect("mod b");

    let mut patch = MemoryMount::new();
    patch
        .insert("config/game.ron", b"patch-game")
        .expect("patch");

    // Build two stacks in opposite mount orders; resolution and snapshot digest must match.
    let mut stack_fwd = VirtualMountStack::new();
    stack_fwd
        .mount_memory_tier("base", MountLayerTier::Base, base.clone())
        .expect("base");
    stack_fwd
        .mount_memory_tier("dlc:expansion", MountLayerTier::Dlc(10), dlc.clone())
        .expect("dlc");
    stack_fwd
        .mount_memory_tier("mod:alpha", MountLayerTier::Mod(5), mod_a.clone())
        .expect("mod a");
    stack_fwd
        .mount_memory_tier("mod:beta", MountLayerTier::Mod(5), mod_b.clone())
        .expect("mod b");
    stack_fwd
        .mount_memory_tier("patch:hotfix", MountLayerTier::Patch(1), patch.clone())
        .expect("patch");

    let mut stack_rev = VirtualMountStack::new();
    stack_rev
        .mount_memory_tier("patch:hotfix", MountLayerTier::Patch(1), patch)
        .expect("patch");
    stack_rev
        .mount_memory_tier("mod:beta", MountLayerTier::Mod(5), mod_b.clone())
        .expect("mod b");
    stack_rev
        .mount_memory_tier("mod:alpha", MountLayerTier::Mod(5), mod_a)
        .expect("mod a");
    stack_rev
        .mount_memory_tier("dlc:expansion", MountLayerTier::Dlc(10), dlc)
        .expect("dlc");
    stack_rev
        .mount_memory_tier("base", MountLayerTier::Base, base)
        .expect("base");

    assert_eq!(
        stack_fwd.snapshot_blake3().expect("fwd digest"),
        stack_rev.snapshot_blake3().expect("rev digest")
    );
    assert_eq!(stack_fwd.list_all_files(), stack_rev.list_all_files());

    // Cross-platform path forms resolve identically to normalized paths.
    assert!(stack_fwd.contains("config/game.ron").expect("contains"));
    assert!(
        stack_fwd
            .contains("./config\\game.ron")
            .expect("contains unnormalized")
    );
    assert_eq!(
        stack_fwd.read_bytes("config/game.ron").expect("read norm"),
        b"patch-game"
    );
    assert_eq!(
        stack_fwd
            .read_bytes("./config\\game.ron")
            .expect("read unnorm"),
        b"patch-game"
    );

    // Dynamic override switching: unmount patch -> mod:beta wins over mod:alpha (same priority tie).
    assert!(stack_fwd.unmount("patch:hotfix").is_some());
    assert_eq!(
        stack_fwd.read_bytes("config/game.ron").expect("read mod b"),
        b"mod-b-game"
    );
    let conflicts = stack_fwd.detect_conflicts();
    assert!(conflicts.has_same_priority_conflicts());
    let game_conflict = conflicts
        .conflicts_for_path("./config\\game.ron")
        .expect("game conflict");
    assert_eq!(
        game_conflict.kind,
        AssetConflictKind::SamePriorityModConflict
    );
    assert_eq!(game_conflict.winner.mount_id, "mod:beta");

    // Unmount mod:beta -> mod:alpha wins.
    assert!(stack_fwd.unmount("mod:beta").is_some());
    assert_eq!(
        stack_fwd.read_bytes("config/game.ron").expect("read mod a"),
        b"mod-a-game"
    );

    // Remount mod:beta at lower raw priority than DLC -> DLC still loses to Mod tier if mounted
    // via raw MOUNT_PRIORITY_DLC vs MOUNT_PRIORITY_MOD; remounting at Base falls below DLC.
    stack_fwd
        .mount_memory("mod:beta", MOUNT_PRIORITY_BASE, mod_b)
        .expect("remount low");
    assert!(stack_fwd.unmount("mod:alpha").is_some());
    let resolved = stack_fwd
        .read_resolved("config/game.ron")
        .expect("dlc wins");
    assert_eq!(resolved.mount_id, "dlc:expansion");
    assert_eq!(resolved.bytes, b"dlc-game");
    const { assert!(MOUNT_PRIORITY_DLC > MOUNT_PRIORITY_BASE) };
}

#[test]
fn cas_deterministic_gc_invariants_and_corrupted_utf8_resilience() {
    let cas_dir = tempfile::tempdir().expect("cas_dir");
    let store = LocalCasStore::new(cas_dir.path());
    let profile = CasCookProfile::new("unbound.mesh.cooker", 2, "desktop-vk");

    let mut settings = BTreeMap::new();
    settings.insert(String::from("lod_bias"), String::from("0"));
    settings.insert(String::from("tangents"), String::from("mikktspace"));

    // Zero-clone build_recipe_hash must match CookRecipeHash::compute(&CookRecipeInput) bit-for-bit.
    let src_bytes = b"mesh-source-payload-v1";
    let deps_root = DepsMerkleRoot::empty();
    let fast_hash = profile.build_recipe_hash(src_bytes, 3, AssetKind::Gltf, &settings, deps_root);
    let ref_hash = CookRecipeHash::compute(&CookRecipeInput {
        source_blake3: hash_source_bytes(src_bytes),
        meta_version: 3,
        kind: AssetKind::Gltf,
        import_settings: settings.clone(),
        cooker_id: String::from("unbound.mesh.cooker"),
        cooker_schema_version: 2,
        target_profile: String::from("desktop-vk"),
        deps_merkle_blake3: deps_root.to_digest(),
    });
    assert_eq!(fast_hash, ref_hash);

    // Populate shared and unique blobs.
    let recipe_a = fast_hash;
    let recipe_b =
        profile.build_recipe_hash(b"mesh-source-v2", 3, AssetKind::Gltf, &settings, deps_root);
    let recipe_c =
        profile.build_recipe_hash(b"mesh-source-v3", 3, AssetKind::Gltf, &settings, deps_root);

    let rec_a = store.put(recipe_a, b"shared-cooked-mesh").expect("put a");
    let rec_b = store.put(recipe_b, b"shared-cooked-mesh").expect("put b");
    let rec_c = store.put(recipe_c, b"unique-cooked-mesh").expect("put c");
    assert_eq!(rec_a.cooked_hash, rec_b.cooked_hash);
    assert_ne!(rec_a.cooked_hash, rec_c.cooked_hash);

    // Corrupt recipe_c with invalid UTF-8 binary bytes -> get() must return Corrupted (not Io Err),
    // and verify_all() must record it while still validating recipe_a and recipe_b.
    let recipe_c_path = store.recipe_path(recipe_c);
    fs::write(&recipe_c_path, [0xFF_u8, 0xFE, 0x00, 0x80]).expect("corrupt recipe_c");
    assert!(matches!(
        store.get(recipe_c).expect("corrupted recipe lookup"),
        CasLookupOutcome::Corrupted { .. }
    ));
    let verify = store.verify_all().expect("verify_all with invalid utf8");
    assert!(!verify.is_clean());
    assert_eq!(verify.valid_recipes, 2);
    assert_eq!(verify.valid_blobs, 2);
    assert_eq!(verify.corrupted_entries.len(), 1);

    // Plant a misplaced recipe file in the wrong fan-out shard directory; GC must evict it even
    // if its stem matches a reachable hash.
    let wrong_shard = store.recipes_root().join("00").join("00");
    fs::create_dir_all(&wrong_shard).expect("mkdir wrong shard");
    let misplaced = wrong_shard.join(format!("{}.ron", recipe_a.to_hex()));
    if misplaced != store.recipe_path(recipe_a) {
        fs::write(&misplaced, b"misplaced").expect("write misplaced");
    }

    // Run GC keeping only recipe_a and its shared blob.
    let mut keep_recipes = BTreeSet::new();
    keep_recipes.insert(recipe_a);
    let mut keep_blobs = BTreeSet::new();
    keep_blobs.insert(rec_a.cooked_hash);

    let gc1 = store
        .gc_keep_reachable(&keep_recipes, &keep_blobs)
        .expect("gc 1");
    assert_eq!(gc1.kept_recipes, 1);
    assert_eq!(gc1.kept_blobs, 1);
    assert_eq!(gc1.removed_blobs, 1);
    assert!(gc1.removed_recipes >= 2);
    if misplaced != store.recipe_path(recipe_a) {
        assert!(!misplaced.exists());
    }
    assert!(store.verify_all().expect("verify post-gc").is_clean());

    // GC must be strictly idempotent on repeated invocations.
    let gc2 = store
        .gc_keep_reachable(&keep_recipes, &keep_blobs)
        .expect("gc 2");
    assert_eq!(gc2.kept_recipes, 1);
    assert_eq!(gc2.kept_blobs, 1);
    assert_eq!(gc2.removed_recipes, 0);
    assert_eq!(gc2.removed_blobs, 0);

    // Verify graph deps Merkle root determinism with zero-alloc iteration.
    let u1 = AssetUid::from_u128(1);
    let u2 = AssetUid::from_u128(2);
    let u3 = AssetUid::from_u128(3);
    let mut graph = AssetDependencyGraph::new();
    graph.add_dependency(u2, u1);
    graph.add_dependency(u3, u1);
    graph.add_dependency(u3, u2);

    let mut cooked = BTreeMap::new();
    cooked.insert(u1, CookedPayloadHash::compute(b"u1"));
    cooked.insert(u2, CookedPayloadHash::compute(b"u2"));
    cooked.insert(u3, CookedPayloadHash::compute(b"u3"));

    let roots = compute_graph_deps_merkle_roots(&graph, &cooked).expect("roots");
    assert_eq!(roots[&u1], DepsMerkleRoot::empty());
    let mut expected_u3 = BTreeMap::new();
    expected_u3.insert(u1, cooked[&u1]);
    expected_u3.insert(u2, cooked[&u2]);
    assert_eq!(roots[&u3], DepsMerkleRoot::compute(&expected_u3));
}

#[test]
fn dep_graph_cache_invalidation_and_streaming_scratch_reuse_invariants() {
    let a = AssetUid::from_u128(10);
    let b = AssetUid::from_u128(20);
    let c = AssetUid::from_u128(30);

    let mut g1 = AssetDependencyGraph::new();
    g1.add_dependency(b, a);
    g1.add_dependency(c, b);
    let g2 = g1.clone();

    // Populate g1's cache while leaving g2's cache cold -> PartialEq must still be true.
    assert_eq!(g1.edge_count(), 2);
    assert_eq!(g1.topological_order().expect("topo"), vec![a, b, c]);
    assert!(g1.validate_acyclic().is_ok());
    assert!(g1.detect_cycle().is_none());
    assert_eq!(g1, g2);

    // Inject cycle -> cache must invalidate immediately.
    g1.add_dependency(a, c);
    assert_eq!(g1.edge_count(), 3);
    assert!(g1.validate_acyclic().is_err());
    assert!(g1.detect_cycle().is_some());

    // Remove cycle edge -> cache must invalidate back to acyclic.
    assert!(g1.remove_dependency(a, c));
    assert_eq!(g1.edge_count(), 2);
    assert!(g1.validate_acyclic().is_ok());
    assert_eq!(
        g1.topological_order().expect("topo restored"),
        vec![a, b, c]
    );

    // Streaming scheduler scratch buffer reuse across idle + saturated frames must remain
    // bit-for-bit identical between two independent runs and clean after PIE reset.
    let cfg = StreamingBudgetConfig::new(512, 256, 2);
    let fresh_digest = AssetStreamingScheduler::new(cfg).state_digest();
    let mut s1 = AssetStreamingScheduler::new(cfg);
    let mut s2 = AssetStreamingScheduler::new(cfg);

    for scheduler in [&mut s1, &mut s2] {
        // Idle steps first.
        let idle = scheduler.step(0);
        assert!(idle.loaded.is_empty());
        assert!(idle.evicted.is_empty());

        scheduler.pin(a);
        scheduler.enqueue(a, StreamingPriority::Critical, 1, 200);
        scheduler.enqueue(b, StreamingPriority::High, 1, 200);
        scheduler.enqueue(c, StreamingPriority::Normal, 2, 200);
        let r1 = scheduler.step(2);
        assert_eq!(r1.loaded, vec![a]);
        let r2 = scheduler.step(3);
        assert_eq!(r2.loaded, vec![b]);
        let r3 = scheduler.step(4);
        assert_eq!(r3.loaded, vec![c]);
        assert_eq!(r3.evicted, vec![b]);
    }

    assert_eq!(s1, s2);
    assert_eq!(s1.state_digest(), s2.state_digest());

    s1.reset_for_pie();
    assert_eq!(s1.state_digest(), fresh_digest);
}
