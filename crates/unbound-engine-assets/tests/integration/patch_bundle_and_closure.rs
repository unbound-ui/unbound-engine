use std::collections::BTreeMap;

use unbound_engine_assets::{
    AssetDependencyGraph, AssetKind, AssetSnapshot, AssetSnapshotEntry, AssetUid,
    ClosureNodeReason, ContentDigest, CookRecipeInput, DELTA_PACK_MAGIC, DeltaBuildConfig,
    DeltaPatchBundle, DeltaPatchManifest, DeltaPatchOp, HotReloadTransaction, HotReloadTxError,
    HotReloadTxState, PatchBundleError, SafepointContext, StagedOutcome, TombstoneScope,
    VersionedAssetStore, compute_cook_recipe_hash, compute_cooked_payload_hash,
    compute_deps_merkle_root, compute_impact_plan, compute_merkle_invalidation_closure,
};

fn recipe_for(seed: &[u8], kind: AssetKind, profile: &str) -> ContentDigest {
    let mut settings = BTreeMap::new();
    settings.insert(String::from("mipmaps"), String::from("true"));
    settings.insert(String::from("srgb"), String::from("true"));
    compute_cook_recipe_hash(&CookRecipeInput {
        source_blake3: ContentDigest::from_bytes(*blake3::hash(seed).as_bytes()),
        meta_version: 1,
        kind,
        import_settings: settings,
        cooker_id: String::from("unbound.generic.cooker"),
        cooker_schema_version: 2,
        target_profile: String::from(profile),
        deps_merkle_blake3: compute_deps_merkle_root(&BTreeMap::new()),
    })
}

fn make_entry(path: &str, kind: AssetKind, payload: Vec<u8>, seed: &[u8]) -> AssetSnapshotEntry {
    AssetSnapshotEntry::new(
        path,
        kind,
        payload,
        recipe_for(seed, kind, "generic-v2"),
        BTreeMap::new(),
    )
    .expect("snapshot entry")
}

#[test]
fn patch_bundle_serialization_is_bitwise_deterministic_across_insertion_orders() {
    let entries_base = vec![
        make_entry("config/a.ron", AssetKind::RonData, b"a-v1".to_vec(), b"a1"),
        make_entry("config/b.ron", AssetKind::RonData, b"b-v1".to_vec(), b"b1"),
        make_entry(
            "scenes/old.scene.ron",
            AssetKind::Scene,
            b"old".to_vec(),
            b"old",
        ),
    ];
    let entries_target = vec![
        make_entry("config/a.ron", AssetKind::RonData, b"a-v2".to_vec(), b"a2"),
        make_entry("config/b.ron", AssetKind::RonData, b"b-v1".to_vec(), b"b1"),
        make_entry("config/c.ron", AssetKind::RonData, b"c-v1".to_vec(), b"c1"),
    ];

    let mut base_fwd = AssetSnapshot::new();
    for entry in &entries_base {
        base_fwd.insert(entry.clone()).expect("insert fwd");
    }
    let mut base_rev = AssetSnapshot::new();
    for entry in entries_base.iter().rev() {
        base_rev.insert(entry.clone()).expect("insert rev");
    }

    let mut target_fwd = AssetSnapshot::new();
    for entry in &entries_target {
        target_fwd.insert(entry.clone()).expect("insert target fwd");
    }
    let mut target_rev = AssetSnapshot::new();
    for entry in entries_target.iter().rev() {
        target_rev.insert(entry.clone()).expect("insert target rev");
    }

    assert_eq!(base_fwd.archive_blake3(), base_rev.archive_blake3());
    assert_eq!(target_fwd.archive_blake3(), target_rev.archive_blake3());

    let cfg = DeltaBuildConfig {
        patch_id: String::from("hotfix-2026-12-27-determinism"),
        patch_sequence: 1,
        engine_compat: String::from(">=0.1.0, <0.2.0"),
        tombstone_scope: TombstoneScope::OfficialBelow,
        chunk_size_bytes: 64 * 1024,
        enable_chunk_delta: true,
    };

    let bundle_fwd =
        DeltaPatchBundle::build_from_snapshots(&base_fwd, &target_fwd, &cfg).expect("build fwd");
    let bundle_rev =
        DeltaPatchBundle::build_from_snapshots(&base_rev, &target_rev, &cfg).expect("build rev");

    let bytes_fwd = bundle_fwd.encode_bytes().expect("encode fwd");
    let bytes_rev = bundle_rev.encode_bytes().expect("encode rev");
    assert_eq!(bytes_fwd, bytes_rev);
    assert_eq!(
        bundle_fwd.bundle_blake3().expect("hash fwd"),
        bundle_rev.bundle_blake3().expect("hash rev")
    );
    assert_eq!(
        bundle_fwd.manifest.to_canonical_ron().expect("ron fwd"),
        bundle_rev.manifest.to_canonical_ron().expect("ron rev")
    );
}

#[test]
fn patch_chain_applies_sequentially_and_rejects_mismatched_base_or_sequence() {
    let mut s0 = AssetSnapshot::new();
    s0.insert(make_entry(
        "config/weapons.ron",
        AssetKind::RonData,
        b"damage: 10".to_vec(),
        b"w0",
    ))
    .expect("s0 weapons");
    s0.insert(make_entry(
        "scenes/deprecated.scene.ron",
        AssetKind::Scene,
        b"deprecated".to_vec(),
        b"d0",
    ))
    .expect("s0 deprecated");

    let mut s1 = AssetSnapshot::new();
    s1.insert(make_entry(
        "config/weapons.ron",
        AssetKind::RonData,
        b"damage: 15".to_vec(),
        b"w1",
    ))
    .expect("s1 weapons");

    let mut s2 = AssetSnapshot::new();
    s2.insert(make_entry(
        "config/weapons.ron",
        AssetKind::RonData,
        b"damage: 20".to_vec(),
        b"w2",
    ))
    .expect("s2 weapons");
    s2.insert(make_entry(
        "config/armor.ron",
        AssetKind::RonData,
        b"defense: 5".to_vec(),
        b"a2",
    ))
    .expect("s2 armor");

    let p1 = DeltaPatchBundle::build_from_snapshots(
        &s0,
        &s1,
        &DeltaBuildConfig {
            patch_id: String::from("patch-1"),
            patch_sequence: 1,
            ..DeltaBuildConfig::default()
        },
    )
    .expect("p1");
    let p2 = DeltaPatchBundle::build_from_snapshots(
        &s1,
        &s2,
        &DeltaBuildConfig {
            patch_id: String::from("patch-2"),
            patch_sequence: 2,
            ..DeltaBuildConfig::default()
        },
    )
    .expect("p2");

    p1.manifest
        .verify_chain_successor(&p2.manifest)
        .expect("valid chain p1 -> p2");

    let applied_1 = p1.apply_to_snapshot(&s0).expect("apply p1");
    assert_eq!(applied_1, s1);
    let applied_2 = p2.apply_to_snapshot(&applied_1).expect("apply p2");
    assert_eq!(applied_2, s2);
    assert_eq!(applied_2.archive_blake3(), s2.archive_blake3());

    // Applying p2 directly to s0 must fail fast with BaseArchiveMismatch.
    let err_base = p2
        .apply_to_snapshot(&s0)
        .expect_err("p2 must reject s0 base");
    assert!(matches!(
        err_base,
        PatchBundleError::BaseArchiveMismatch { .. }
    ));

    // Non-monotonic sequence must fail chain verification.
    let mut bad_seq = p2.manifest.clone();
    bad_seq.patch_sequence = 1;
    assert!(matches!(
        p1.manifest.verify_chain_successor(&bad_seq),
        Err(PatchBundleError::ChainSequenceMismatch {
            prev_sequence: 1,
            next_sequence: 1,
        })
    ));

    // Broken anchor must fail chain verification.
    let mut bad_anchor = p2.manifest.clone();
    bad_anchor.base_archive_blake3 = s0.archive_blake3();
    assert!(matches!(
        p1.manifest.verify_chain_successor(&bad_anchor),
        Err(PatchBundleError::ChainAnchorMismatch { .. })
    ));
}

#[test]
fn chunk_delta_falls_back_to_put_full_above_75_percent_and_detects_corruption() {
    let chunk = 16 * 1024;
    let base_bytes: Vec<u8> = (0..(chunk * 4)).map(|i| (i % 251) as u8).collect();
    // Overwrite 100% of bytes -> must fall back to PutFull.
    let heavily_changed: Vec<u8> = base_bytes.iter().map(|b| b.wrapping_add(7)).collect();

    let mut base = AssetSnapshot::new();
    base.insert(make_entry(
        "textures/big.bin",
        AssetKind::Texture,
        base_bytes,
        b"big-v1",
    ))
    .expect("base big");

    let mut target = AssetSnapshot::new();
    target
        .insert(make_entry(
            "textures/big.bin",
            AssetKind::Texture,
            heavily_changed,
            b"big-v2",
        ))
        .expect("target big");

    let cfg = DeltaBuildConfig {
        chunk_size_bytes: chunk,
        enable_chunk_delta: true,
        ..DeltaBuildConfig::default()
    };
    let bundle = DeltaPatchBundle::build_from_snapshots(&base, &target, &cfg).expect("build");
    assert_eq!(bundle.summary().put_full_count, 1);
    assert_eq!(bundle.summary().chunk_delta_count, 0);
    assert!(matches!(
        bundle.manifest.operations.first(),
        Some(DeltaPatchOp::PutFull { .. })
    ));

    let encoded = bundle.encode_bytes().expect("encode");
    assert_eq!(&encoded[0..4], DELTA_PACK_MAGIC);

    // Corrupt magic.
    let mut bad_magic = encoded.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        DeltaPatchBundle::decode_and_verify(&bad_magic),
        Err(PatchBundleError::InvalidHeader { .. })
    ));

    // Corrupt version.
    let mut bad_ver = encoded.clone();
    bad_ver[4..8].copy_from_slice(&99_u32.to_le_bytes());
    assert!(matches!(
        DeltaPatchBundle::decode_and_verify(&bad_ver),
        Err(PatchBundleError::UnsupportedVersion {
            expected: 1,
            found: 99,
        })
    ));

    // Corrupt manifest byte -> CRC32 mismatch.
    let mut bad_manifest = encoded;
    bad_manifest[28] ^= 0x55;
    assert!(matches!(
        DeltaPatchBundle::decode_and_verify(&bad_manifest),
        Err(PatchBundleError::ManifestCrcMismatch { .. })
    ));

    // Unknown RON field rejected by #[serde(deny_unknown_fields)].
    assert!(DeltaPatchManifest::from_ron("DeltaPatchManifest(unknown_field: 1)").is_err());
}

#[test]
fn diamond_dependency_closure_merkle_cutoff_and_cycle_rejection() {
    // Diamond DAG:
    //   tex -> mat_a -> scene
    //   tex -> mat_b -> scene
    let tex = AssetUid::from_path("textures/shared.png");
    let mat_a = AssetUid::from_path("prefabs/mat_a.prefab.ron");
    let mat_b = AssetUid::from_path("prefabs/mat_b.prefab.ron");
    let scene = AssetUid::from_path("scenes/arena.scene.ron");

    let mut graph = AssetDependencyGraph::new();
    graph.add_dependency(mat_a, tex);
    graph.add_dependency(mat_b, tex);
    graph.add_dependency(scene, mat_a);
    graph.add_dependency(scene, mat_b);

    let plan = compute_impact_plan(&graph, &[tex]).expect("diamond plan");
    assert_eq!(plan.len(), 4);
    assert_eq!(plan.topological_order[0], tex);
    assert_eq!(plan.topological_order[3], scene);
    assert_eq!(plan.depth_map.get(&tex), Some(&0));
    assert_eq!(plan.depth_map.get(&mat_a), Some(&1));
    assert_eq!(plan.depth_map.get(&mat_b), Some(&1));
    assert_eq!(plan.depth_map.get(&scene), Some(&2));
    assert_eq!(
        plan.reasons.get(&scene),
        Some(&ClosureNodeReason::TransitiveDependent {
            triggered_by: {
                let mut v = vec![mat_a, mat_b];
                v.sort();
                v
            },
        })
    );

    // Merkle early-cutoff when tex cooked output does not change.
    let mut prev_hashes = BTreeMap::new();
    prev_hashes.insert(tex, compute_cooked_payload_hash(b"tex-cooked"));
    prev_hashes.insert(mat_a, compute_cooked_payload_hash(b"mata-cooked"));
    prev_hashes.insert(mat_b, compute_cooked_payload_hash(b"matb-cooked"));
    prev_hashes.insert(scene, compute_cooked_payload_hash(b"scene-cooked"));

    let cutoff = compute_merkle_invalidation_closure(&graph, &[tex], &prev_hashes, &prev_hashes)
        .expect("cutoff");
    assert!(cutoff.invalidated.is_empty());
    assert_eq!(cutoff.early_cutoff_skipped.len(), 4);

    // Introducing a cycle must return HotReloadTxError::DependencyCycle.
    graph.add_dependency(tex, scene);
    let cycle_err = compute_impact_plan(&graph, &[tex]).expect_err("must detect cycle");
    assert!(matches!(
        cycle_err,
        HotReloadTxError::DependencyCycle { .. }
    ));
}

#[test]
fn hot_reload_state_machine_replay_deferral_retry_backoff_and_explicit_abort() {
    let tex = AssetUid::from_path("textures/hero.png");
    let prefab = AssetUid::from_path("prefabs/hero.prefab.ron");
    let mut graph = AssetDependencyGraph::new();
    graph.add_dependency(prefab, tex);

    let mut store = VersionedAssetStore::new();
    store.insert_initial(tex, b"tex-v1".to_vec());
    store.insert_initial(prefab, b"prefab-v1".to_vec());
    let initial_digest = store.snapshot_blake3();

    // 1. Replay lock defers transaction; staging while deferred is rejected.
    let mut tx = HotReloadTransaction::begin(10, &graph, &[tex], SafepointContext::replay_active())
        .expect("begin deferred");
    assert_eq!(tx.state(), HotReloadTxState::DeferredDuringReplay);
    assert!(matches!(
        tx.stage_entry(tex, &store, Ok(b"tex-v2".to_vec()), false),
        Err(HotReloadTxError::InvalidStateTransition {
            current: HotReloadTxState::DeferredDuringReplay,
            ..
        })
    ));

    // Still locked -> resume fails.
    assert_eq!(
        tx.resume_after_replay(SafepointContext::replay_active()),
        Err(HotReloadTxError::DeferredDuringReplay)
    );

    // Replay ends -> resume transitions to Staging, stage both, finalize, then explicit abort.
    tx.resume_after_replay(SafepointContext::frame_boundary())
        .expect("resume");
    assert_eq!(tx.state(), HotReloadTxState::Staging);
    assert!(matches!(
        tx.stage_entry(tex, &store, Ok(b"tex-v2".to_vec()), false)
            .expect("stage tex"),
        StagedOutcome::Updated { .. }
    ));
    assert!(matches!(
        tx.stage_entry(prefab, &store, Ok(b"prefab-v2".to_vec()), false)
            .expect("stage prefab"),
        StagedOutcome::Updated { .. }
    ));
    tx.finalize_staging(&store).expect("finalize");
    assert_eq!(tx.state(), HotReloadTxState::ReadyToCommit);

    let abort_receipt = tx
        .abort_and_rollback(&store, "operator cancelled batch")
        .expect("abort");
    assert_eq!(tx.state(), HotReloadTxState::RolledBack);
    assert_eq!(abort_receipt.kept_versions.get(&tex), Some(&1));
    assert_eq!(abort_receipt.kept_versions.get(&prefab), Some(&1));
    assert_eq!(store.snapshot_blake3(), initial_digest);

    // 2. Retry backoff progression [50, 100, 200, None] across attempt indices.
    let expected_backoffs = [Some(50), Some(100), Some(200), None];
    for (attempt, expected) in expected_backoffs.iter().enumerate() {
        let mut retry_tx = HotReloadTransaction::begin(
            20 + attempt as u64,
            &graph,
            &[tex],
            SafepointContext::frame_boundary(),
        )
        .expect("begin retry")
        .with_attempt_index(attempt);
        retry_tx
            .stage_entry(tex, &store, Err(String::from("file locked")), true)
            .expect("stage err");
        retry_tx
            .stage_entry(prefab, &store, Ok(b"prefab-v2".to_vec()), false)
            .expect("stage prefab");
        let rb = retry_tx
            .finalize_staging(&store)
            .expect_err("must roll back");
        assert_eq!(rb.retry_backoff_ms, *expected);
        assert_eq!(store.snapshot_blake3(), initial_digest);
    }
}
