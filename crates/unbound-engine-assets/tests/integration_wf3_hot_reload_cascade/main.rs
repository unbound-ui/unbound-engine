use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    AssetKind, CascadeTransactionPhase, HotReloadAssetNode, HotReloadCascadeCoordinator,
    HotReloadCascadeError, HotReloadDependencyGraph, ReloadAuditEventKind, StagedAssetUpdate,
};
use unbound_engine_core::PieParticipant;

fn hash_bytes(tag: &[u8]) -> [u8; 32] {
    *blake3::hash(tag).as_bytes()
}

fn derived_digest(asset_key: &str, dep_digests: &BTreeMap<String, [u8; 32]>) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"test-derived-asset:");
    hasher.update(asset_key.as_bytes());
    for (dep_key, digest) in dep_digests {
        hasher.update(dep_key.as_bytes());
        hasher.update(digest);
    }
    *hasher.finalize().as_bytes()
}

/// Builds a multi-level diamond dependency graph:
///
///   textures/base.png  -->  materials/z_metal.ron  --+
///                      \                             +--> prefabs/hero.ron --> scenes/arena.ron
///                       +--> materials/a_cloth.ron --+
///
///   audio/ambient.wav  -->  scenes/audio_bank.ron   (independent branch for unchanged-skip test)
fn build_diamond_coordinator() -> HotReloadCascadeCoordinator {
    let mut coordinator = HotReloadCascadeCoordinator::new();
    coordinator.set_logical_tick(10);

    let nodes = [
        (
            "textures/base.png",
            AssetKind::Texture,
            b"base-v1" as &[u8],
            4096,
        ),
        (
            "materials/z_metal.ron",
            AssetKind::RonData,
            b"metal-v1",
            512,
        ),
        (
            "materials/a_cloth.ron",
            AssetKind::RonData,
            b"cloth-v1",
            512,
        ),
        ("prefabs/hero.ron", AssetKind::Prefab, b"hero-v1", 1024),
        ("scenes/arena.ron", AssetKind::Scene, b"arena-v1", 2048),
        ("audio/ambient.wav", AssetKind::Audio, b"ambient-v1", 8192),
        ("scenes/audio_bank.ron", AssetKind::RonData, b"bank-v1", 256),
    ];

    for (key, kind, seed, size) in nodes {
        coordinator
            .register_asset(HotReloadAssetNode::new(
                key,
                kind,
                hash_bytes(seed),
                size,
                10,
            ))
            .expect("register node");
    }

    let edges = [
        ("materials/z_metal.ron", "textures/base.png"),
        ("materials/a_cloth.ron", "textures/base.png"),
        ("prefabs/hero.ron", "materials/z_metal.ron"),
        ("prefabs/hero.ron", "materials/a_cloth.ron"),
        ("scenes/arena.ron", "prefabs/hero.ron"),
        ("scenes/audio_bank.ron", "audio/ambient.wav"),
    ];
    for (dependent, dependency) in edges {
        coordinator
            .add_dependency(dependent, dependency)
            .expect("add edge");
    }

    coordinator
}

#[test]
fn diamond_dependency_plan_is_topologically_ordered_and_skips_unchanged_branches() {
    let coordinator = build_diamond_coordinator();

    let updates = BTreeMap::from([
        ("textures/base.png".to_owned(), hash_bytes(b"base-v2")),
        ("audio/ambient.wav".to_owned(), hash_bytes(b"ambient-v1")), // unchanged digest
    ]);

    let plan = coordinator
        .plan_cascade(&updates)
        .expect("plan invalidation cascade");

    assert_eq!(
        plan.changed_roots,
        BTreeSet::from(["textures/base.png".to_owned()])
    );
    assert_eq!(
        plan.skipped_unchanged_roots,
        BTreeSet::from(["audio/ambient.wav".to_owned()])
    );

    // Strict topological waves with lexicographical tie-breaking inside layer 1.
    assert_eq!(plan.layer_count(), 4);
    assert_eq!(plan.batches[0].layer, 0);
    assert_eq!(plan.batches[0].asset_keys, vec!["textures/base.png"]);
    assert_eq!(plan.batches[1].layer, 1);
    assert_eq!(
        plan.batches[1].asset_keys,
        vec!["materials/a_cloth.ron", "materials/z_metal.ron"]
    );
    assert_eq!(plan.batches[2].layer, 2);
    assert_eq!(plan.batches[2].asset_keys, vec!["prefabs/hero.ron"]);
    assert_eq!(plan.batches[3].layer, 3);
    assert_eq!(plan.batches[3].asset_keys, vec!["scenes/arena.ron"]);

    // Unchanged audio branch must not appear anywhere in the cascade plan.
    assert_eq!(
        plan.ordered_keys(),
        vec![
            "textures/base.png",
            "materials/a_cloth.ron",
            "materials/z_metal.ron",
            "prefabs/hero.ron",
            "scenes/arena.ron",
        ]
    );
    assert_eq!(
        plan.steps[3].trigger_dependencies,
        BTreeSet::from([
            "materials/a_cloth.ron".to_owned(),
            "materials/z_metal.ron".to_owned(),
        ])
    );

    // Re-planning on identical state yields bit-identical BLAKE3 plan fingerprint.
    let plan_repeat = coordinator
        .plan_cascade(&updates)
        .expect("repeat plan invalidation cascade");
    assert_eq!(plan.plan_hash, plan_repeat.plan_hash);
}

#[test]
fn cycle_detection_rejects_direct_and_indirect_cycles_and_set_dependencies_is_atomic() {
    let mut graph = HotReloadDependencyGraph::new();
    for key in ["a", "b", "c", "d"] {
        graph
            .register_asset(HotReloadAssetNode::new(
                key,
                AssetKind::RonData,
                hash_bytes(key.as_bytes()),
                128,
                1,
            ))
            .expect("register");
    }

    assert!(graph.add_dependency("b", "a").expect("b -> a"));
    assert!(graph.add_dependency("c", "b").expect("c -> b"));
    assert!(graph.add_dependency("d", "c").expect("d -> c"));

    // Indirect cycle a -> d -> c -> b -> a must be rejected without altering edges.
    let err = graph
        .add_dependency("a", "d")
        .expect_err("indirect cycle rejected");
    assert!(matches!(
        err,
        HotReloadCascadeError::CycleDetected {
            ref dependent,
            ref dependency,
            ref cycle_path,
        } if dependent == "a"
            && dependency == "d"
            && cycle_path == &vec!["a".to_owned(), "d".to_owned(), "c".to_owned(), "b".to_owned(), "a".to_owned()]
    ));
    assert_eq!(graph.edge_count(), 3);

    // Atomic set_dependencies must leave existing edges untouched when one candidate introduces a cycle.
    let err = graph
        .set_dependencies("b", vec!["a".to_owned(), "d".to_owned()])
        .expect_err("cycle in set_dependencies rejected");
    assert!(matches!(err, HotReloadCascadeError::CycleDetected { .. }));
    assert_eq!(
        graph.direct_dependencies("b"),
        Some(&BTreeSet::from(["a".to_owned()]))
    );
}

#[test]
fn partial_failure_triggers_deterministic_reverse_order_atomic_rollback() {
    let mut coordinator = build_diamond_coordinator();
    let baseline_hash = coordinator.state_hash();
    let baseline_snapshot = coordinator.snapshot();

    coordinator.advance_tick(5);
    let tick_before_tx = coordinator.logical_tick();
    let pre_tx_hash = coordinator.state_hash();
    assert_ne!(pre_tx_hash, baseline_hash);

    let updates = BTreeMap::from([("textures/base.png".to_owned(), hash_bytes(b"base-v2"))]);

    // Fail validation on the 4th step (`prefabs/hero.ron`) after root + both materials succeed.
    let err = coordinator
        .execute_atomic_reload(&updates, |step, dep_digests| {
            if step.asset_key == "prefabs/hero.ron" {
                return Err("schema mismatch in hero prefab".to_owned());
            }
            let digest = step
                .target_digest
                .unwrap_or_else(|| derived_digest(&step.asset_key, dep_digests));
            Ok(StagedAssetUpdate::new(digest, 777))
        })
        .expect_err("validation failure must roll back transaction");

    match err {
        HotReloadCascadeError::ValidationFailed {
            tx_id,
            asset_key,
            reason,
            rolled_back_keys,
        } => {
            assert_eq!(tx_id, 1);
            assert_eq!(asset_key, "prefabs/hero.ron");
            assert_eq!(reason, "schema mismatch in hero prefab");
            // Strict reverse topological order of prepared steps!
            assert_eq!(
                rolled_back_keys,
                vec![
                    "prefabs/hero.ron",
                    "materials/z_metal.ron",
                    "materials/a_cloth.ron",
                    "textures/base.png",
                ]
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Zero half-updated tearing: state hash and every asset version/digest match pre-tx snapshot.
    assert!(!coordinator.has_active_transaction());
    assert_eq!(coordinator.logical_tick(), tick_before_tx);
    assert_eq!(coordinator.state_hash(), pre_tx_hash);
    for (key, node) in baseline_snapshot.graph.assets() {
        let current = coordinator
            .graph()
            .get_asset(key)
            .expect("asset still present");
        assert_eq!(current.version, node.version);
        assert_eq!(current.content_digest, node.content_digest);
        assert_eq!(current.payload_bytes, node.payload_bytes);
    }

    // Audit log must observe failure and reverse-order rollbacks.
    let rollback_audit_keys: Vec<&str> = coordinator
        .audit_log()
        .iter()
        .filter(|entry| entry.kind == ReloadAuditEventKind::StepRolledBack)
        .filter_map(|entry| entry.asset_key.as_deref())
        .collect();
    assert_eq!(
        rollback_audit_keys,
        vec![
            "prefabs/hero.ron",
            "materials/z_metal.ron",
            "materials/a_cloth.ron",
            "textures/base.png",
        ]
    );
    assert_eq!(
        coordinator.audit_log().last().map(|entry| entry.kind),
        Some(ReloadAuditEventKind::TransactionRolledBack)
    );
}

#[test]
fn two_phase_commit_enforces_order_and_commits_atomically() {
    let mut coordinator = build_diamond_coordinator();
    coordinator.advance_tick(3);

    let updates = BTreeMap::from([("textures/base.png".to_owned(), hash_bytes(b"base-v2"))]);
    let summary = coordinator
        .begin_transaction(&updates)
        .expect("begin transaction");
    assert_eq!(summary.phase, CascadeTransactionPhase::Prepared);
    assert_eq!(summary.plan.len(), 5);

    // Out-of-order prepare must be rejected.
    assert!(matches!(
        coordinator.prepare_step(
            "materials/a_cloth.ron",
            StagedAssetUpdate::new(hash_bytes(b"cloth-v2"), 512),
        ),
        Err(HotReloadCascadeError::UnexpectedStepOrder { .. })
    ));

    // Committing before all steps are validated must fail.
    assert!(matches!(
        coordinator.commit_transaction(),
        Err(HotReloadCascadeError::IncompleteTransaction { .. })
    ));

    // Prepare and validate all 5 steps in strict topological order.
    for step in &summary.plan.steps {
        let new_digest = step
            .target_digest
            .unwrap_or_else(|| hash_bytes(format!("{}-v2", step.asset_key).as_bytes()));
        coordinator
            .prepare_step(&step.asset_key, StagedAssetUpdate::new(new_digest, 999))
            .expect("prepare step");
        coordinator
            .validate_step(&step.asset_key, Ok(()))
            .expect("validate step");
    }

    assert_eq!(
        coordinator.active_transaction().map(|tx| tx.phase),
        Some(CascadeTransactionPhase::Validated)
    );

    let receipt = coordinator
        .commit_transaction()
        .expect("commit validated transaction");
    assert_eq!(receipt.committed_keys.len(), 5);
    assert_ne!(receipt.state_hash_before, receipt.state_hash_after);
    assert_eq!(coordinator.state_hash(), receipt.state_hash_after);

    for key in &receipt.committed_keys {
        let node = coordinator.graph().get_asset(key).expect("committed node");
        assert_eq!(node.version, 2);
        assert_eq!(node.payload_bytes, 999);
        assert_eq!(node.last_reload_tick, 13);
    }
    // Unchanged audio branch remained at version 1.
    assert_eq!(
        coordinator
            .graph()
            .get_asset("audio/ambient.wav")
            .expect("audio")
            .version,
        1
    );
}

#[test]
fn out_of_order_registration_produces_bit_identical_state_and_plan_hashes() {
    let nodes_forward = [
        (
            "textures/base.png",
            AssetKind::Texture,
            b"base-v1" as &[u8],
            4096,
        ),
        (
            "materials/a_cloth.ron",
            AssetKind::RonData,
            b"cloth-v1",
            512,
        ),
        (
            "materials/z_metal.ron",
            AssetKind::RonData,
            b"metal-v1",
            512,
        ),
        ("prefabs/hero.ron", AssetKind::Prefab, b"hero-v1", 1024),
        ("scenes/arena.ron", AssetKind::Scene, b"arena-v1", 2048),
    ];
    let edges_forward = [
        ("materials/a_cloth.ron", "textures/base.png"),
        ("materials/z_metal.ron", "textures/base.png"),
        ("prefabs/hero.ron", "materials/a_cloth.ron"),
        ("prefabs/hero.ron", "materials/z_metal.ron"),
        ("scenes/arena.ron", "prefabs/hero.ron"),
    ];

    let mut coord_a = HotReloadCascadeCoordinator::new();
    coord_a.set_logical_tick(42);
    for (key, kind, seed, size) in nodes_forward {
        coord_a
            .register_asset(HotReloadAssetNode::new(
                key,
                kind,
                hash_bytes(seed),
                size,
                42,
            ))
            .expect("register a");
    }
    for (dep, target) in edges_forward {
        coord_a.add_dependency(dep, target).expect("edge a");
    }

    let mut coord_b = HotReloadCascadeCoordinator::new();
    coord_b.set_logical_tick(42);
    for (key, kind, seed, size) in nodes_forward.into_iter().rev() {
        coord_b
            .register_asset(HotReloadAssetNode::new(
                key,
                kind,
                hash_bytes(seed),
                size,
                42,
            ))
            .expect("register b");
    }
    for (dep, target) in edges_forward.into_iter().rev() {
        coord_b.add_dependency(dep, target).expect("edge b");
    }

    assert_eq!(coord_a.state_hash(), coord_b.state_hash());

    let updates = BTreeMap::from([("textures/base.png".to_owned(), hash_bytes(b"base-v2"))]);
    let plan_a = coord_a.plan_cascade(&updates).expect("plan a");
    let plan_b = coord_b.plan_cascade(&updates).expect("plan b");
    assert_eq!(plan_a, plan_b);
    assert_eq!(plan_a.plan_hash, plan_b.plan_hash);

    let receipt_a = coord_a
        .execute_atomic_reload(&updates, |step, deps| {
            let d = step
                .target_digest
                .unwrap_or_else(|| derived_digest(&step.asset_key, deps));
            Ok(StagedAssetUpdate::new(d, 2048))
        })
        .expect("commit a");
    let receipt_b = coord_b
        .execute_atomic_reload(&updates, |step, deps| {
            let d = step
                .target_digest
                .unwrap_or_else(|| derived_digest(&step.asset_key, deps));
            Ok(StagedAssetUpdate::new(d, 2048))
        })
        .expect("commit b");

    assert_eq!(receipt_a.state_hash_after, receipt_b.state_hash_after);
    assert_eq!(coord_a.state_hash(), coord_b.state_hash());
}

#[test]
fn pie_reset_and_snapshot_restore_isolate_in_flight_and_committed_reloads() {
    let mut coordinator = build_diamond_coordinator();
    let baseline_hash = PieParticipant::state_hash(&coordinator);
    coordinator.capture_pie_snapshot();

    // Mutate inside PIE session: commit a reload and start an uncommitted transaction.
    coordinator.advance_tick(25);
    let updates = BTreeMap::from([("textures/base.png".to_owned(), hash_bytes(b"pie-v2"))]);
    coordinator
        .execute_atomic_reload(&updates, |step, deps| {
            let d = step
                .target_digest
                .unwrap_or_else(|| derived_digest(&step.asset_key, deps));
            Ok(StagedAssetUpdate::new(d, 1234))
        })
        .expect("pie commit");

    let updates_inflight =
        BTreeMap::from([("textures/base.png".to_owned(), hash_bytes(b"pie-v3"))]);
    coordinator
        .begin_transaction(&updates_inflight)
        .expect("start in-flight tx");
    assert!(coordinator.has_active_transaction());

    // Reset clears everything cleanly.
    coordinator.reset_pie_state();
    assert!(!coordinator.has_active_transaction());
    assert!(coordinator.graph().is_empty());
    assert_eq!(coordinator.logical_tick(), 0);
    assert!(coordinator.audit_log().is_empty());

    // Restore returns to exact pre-PIE state.
    coordinator.restore_pie_snapshot();
    assert!(!coordinator.has_active_transaction());
    assert_eq!(PieParticipant::state_hash(&coordinator), baseline_hash);
    assert_eq!(coordinator.logical_tick(), 10);
    assert_eq!(coordinator.graph().asset_count(), 7);
    assert_eq!(
        coordinator
            .graph()
            .get_asset("textures/base.png")
            .expect("base")
            .version,
        1
    );
}
