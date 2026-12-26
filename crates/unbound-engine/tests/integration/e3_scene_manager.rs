use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use unbound_engine::assembly::{
    DEFAULT_ENGINE_RNG_SEED, assemble_headless_app, compute_ecs_layer_hash,
};
use unbound_engine::core::{
    Blake3Hasher, EventBus, Parent, PieParticipant, SceneHandle, SceneLifecycleEvent,
    SceneLifecyclePhase, SceneLoadMode, SceneMembership, Transform, World, set_parent,
};
use unbound_engine::input::ReplayFile;
use unbound_engine::persist::{
    ComponentData, PersistenceScope, PersistentId, PrefabInstance, PrefabLibrary, PrefabTemplate,
    PropertyValue, SceneDocument, SceneNode, SceneScopedPersistentRegistry, SceneTransform,
};
use unbound_engine::scene_manager::{
    CleanupHookInvocation, DeterministicSceneStepper, RecordingCleanupHook, SceneLoadSource,
    SceneManager, SceneManagerError, SceneStagingPhase, SceneStepBudget,
};

fn pid(raw: u64) -> PersistentId {
    PersistentId::new(raw).expect("non-zero persistent id")
}

fn hash_world_state(world: &World) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    let entities = world.entities_sorted();
    hasher.write_u64(entities.len() as u64);
    for entity in entities {
        hasher.write_u64(entity.to_bits().get());
        if let Ok(transform) = world.get::<Transform>(entity) {
            hasher.write_bool(true);
            hasher.write_transform(&transform);
        } else {
            hasher.write_bool(false);
        }
        if let Ok(membership) = world.get::<SceneMembership>(entity) {
            hasher.write_bool(true);
            hasher.write_bytes(&membership.owner.to_le_bytes());
            hasher.write_bool(membership.persistent);
        } else {
            hasher.write_bool(false);
        }
        if let Ok(parent) = world.get::<Parent>(entity) {
            hasher.write_bool(true);
            hasher.write_u64(parent.entity().to_bits().get());
        } else {
            hasher.write_bool(false);
        }
    }
    hasher.finalize()
}

fn build_prefab_library() -> PrefabLibrary {
    let mut library = PrefabLibrary::new();

    let mut root = SceneNode::new("root", "TurretRoot");
    root.transform = SceneTransform::from_core(Transform::from_xyz(1.0, 2.0, 3.0));
    root.components.insert(
        "Health".to_string(),
        ComponentData::new().with_field("max", PropertyValue::Int(100)),
    );

    let mut barrel = SceneNode::new("barrel", "TurretBarrel");
    barrel.parent = Some("root".to_string());
    barrel.transform = SceneTransform::from_core(Transform::from_xyz(0.0, 1.0, 2.0));

    let mut template = PrefabTemplate {
        schema_version: unbound_engine::persist::PREFAB_SCHEMA_VERSION,
        id: "prefabs/turret".to_string(),
        name: "Turret".to_string(),
        root_node_id: "root".to_string(),
        nodes: std::collections::BTreeMap::new(),
        metadata: std::collections::BTreeMap::new(),
    };
    template.nodes.insert(root.id.clone(), root);
    template.nodes.insert(barrel.id.clone(), barrel);
    library.insert(template);
    library
}

fn build_scene_with_prefabs_and_ids(scene_id: &str, base_pid: u64) -> SceneDocument {
    let mut doc = SceneDocument::new(scene_id, format!("Scene {scene_id}"));

    let mut root = SceneNode::new("arena_root", "ArenaRoot");
    root.persistent_id = Some(pid(base_pid));
    root.transform = SceneTransform::from_core(Transform::from_xyz(0.0, 0.0, 0.0));
    doc.insert_node(root);

    let mut turret_a = SceneNode::new("turret_a", "TurretA");
    turret_a.parent = Some("arena_root".to_string());
    turret_a.persistent_id = Some(pid(base_pid + 1));
    turret_a.prefab = Some(PrefabInstance::new("prefabs/turret"));
    turret_a.transform = SceneTransform::from_core(Transform::from_xyz(4.0, 0.0, 0.0));
    doc.insert_node(turret_a);

    let mut turret_b = SceneNode::new("turret_b", "TurretB");
    turret_b.parent = Some("arena_root".to_string());
    turret_b.persistent_id = Some(pid(base_pid + 2));
    turret_b.prefab = Some(PrefabInstance::new("prefabs/turret"));
    turret_b.transform = SceneTransform::from_core(Transform::from_xyz(-4.0, 0.0, 0.0));
    doc.insert_node(turret_b);

    let mut beacon = SceneNode::new("beacon", "Beacon");
    beacon.parent = Some("arena_root".to_string());
    beacon.persistent_id = Some(pid(base_pid + 3));
    beacon.transform = SceneTransform::from_core(Transform::from_xyz(0.0, 5.0, 0.0));
    doc.insert_node(beacon);

    doc
}

fn build_simple_scene(scene_id: &str, pids: &[u64]) -> SceneDocument {
    let mut doc = SceneDocument::new(scene_id, format!("Scene {scene_id}"));
    for (idx, &raw_pid) in pids.iter().enumerate() {
        let mut node = SceneNode::new(format!("node_{idx}"), format!("Node{idx}"));
        node.persistent_id = Some(pid(raw_pid));
        node.transform = SceneTransform::from_core(Transform::from_xyz(idx as f32, 0.0, 0.0));
        if idx > 0 {
            node.parent = Some("node_0".to_string());
        }
        doc.insert_node(node);
    }
    doc
}

fn run_sliced_load_and_commit(
    max_nodes_per_tick: usize,
) -> (usize, usize, [u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    let prefabs = build_prefab_library();
    let doc = build_scene_with_prefabs_and_ids("levels/arena_01", 100);
    let ron = doc
        .to_canonical_ron()
        .expect("serialize scene to canonical ron")
        .text;

    let mut manager = SceneManager::new();
    let mut world = World::new();
    let mut registry = SceneScopedPersistentRegistry::new();
    let mut events = EventBus::<SceneLifecycleEvent>::new();

    let (handle, _) = manager
        .request_load(
            SceneLoadSource::in_memory_ron("levels/arena_01", ron),
            SceneLoadMode::Replace,
            false,
            1,
        )
        .expect("request replace load");

    let paused = manager.step_staging(1, SceneStepBudget::paused(), &prefabs, &registry);
    assert_eq!(paused.ops_executed, 0);
    assert_eq!(paused.nodes_expanded, 0);
    assert_eq!(manager.job_phase(handle), Some(&SceneStagingPhase::Queued));

    let mut tick = 2_u64;
    let plan_hash = loop {
        let budget = SceneStepBudget::new(usize::MAX, max_nodes_per_tick);
        let step_report = DeterministicSceneStepper::step_staging(
            &mut manager,
            tick,
            budget,
            &prefabs,
            &registry,
        );
        assert!(step_report.failed_jobs.is_empty());
        if let Some(job) = manager.job(handle)
            && job.phase == SceneStagingPhase::ReadyToCommit
        {
            break job
                .plan()
                .expect("ready job must hold staged plan")
                .state_hash();
        }
        tick += 1;
        assert!(tick < 100, "staging must converge within bounded ticks");
    };

    let commit_report = manager.commit_ready_scenes(20, &mut world, &mut registry, &mut events);
    assert_eq!(commit_report.committed_scenes, vec![handle]);

    let parented_count = world
        .entities_sorted()
        .into_iter()
        .filter(|&e| world.get::<Parent>(e).is_ok())
        .count();

    (
        world.alive_count(),
        parented_count,
        plan_hash,
        registry.state_hash(),
        manager.compute_scene_layer_hash(),
        hash_world_state(&world),
    )
}

#[test]
fn slice_granularity_invariance_is_bit_exact() {
    let run_one = run_sliced_load_and_commit(1);
    let run_three = run_sliced_load_and_commit(3);
    let run_unbounded = run_sliced_load_and_commit(usize::MAX);

    assert_eq!(run_one.0, 6);
    assert_eq!(run_one.1, 5);
    assert_eq!(run_one, run_three);
    assert_eq!(run_one, run_unbounded);
}

#[test]
fn replace_failure_rolls_back_with_zero_pollution_for_all_four_error_classes() {
    let prefabs = build_prefab_library();
    let mut manager = SceneManager::new();
    let mut world = World::new();
    let mut registry = SceneScopedPersistentRegistry::new();
    let mut events = EventBus::<SceneLifecycleEvent>::new();

    let global_entity = world.spawn((
        Transform::from_xyz(9.0, 9.0, 9.0),
        SceneMembership::persistent(SceneHandle::INVALID),
    ));
    registry
        .register(pid(999), global_entity, PersistenceScope::Global)
        .expect("register global entity");

    let initial_doc = build_simple_scene("levels/base", &[10, 11]);
    let (base_handle, _) = manager
        .request_load(
            SceneLoadSource::preparsed(initial_doc),
            SceneLoadMode::Replace,
            false,
            1,
        )
        .expect("request initial load");
    manager.step_staging(1, SceneStepBudget::unlimited(), &prefabs, &registry);
    let initial_commit = manager.commit_ready_scenes(2, &mut world, &mut registry, &mut events);
    assert_eq!(initial_commit.committed_scenes, vec![base_handle]);

    let baseline_alive = world.alive_count();
    let baseline_ecs_hash = hash_world_state(&world);
    let baseline_registry_hash = registry.state_hash();
    let baseline_stack_hash = manager.stack().state_hash();

    let (bad_ron_handle, _) = manager
        .request_load(
            SceneLoadSource::in_memory_ron("levels/bad_ron", "SceneDocument( broken_syntax"),
            SceneLoadMode::Replace,
            false,
            3,
        )
        .expect("enqueue bad ron replace");
    let step_bad_ron = manager.step_staging(3, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert_eq!(step_bad_ron.failed_jobs.len(), 1);
    assert!(matches!(
        step_bad_ron.failed_jobs[0].1,
        SceneManagerError::RonParse { .. }
    ));
    assert!(matches!(
        manager.job_phase(bad_ron_handle),
        Some(SceneStagingPhase::Failed(
            SceneManagerError::RonParse { .. }
        ))
    ));
    let commit_after_bad_ron =
        manager.commit_ready_scenes(4, &mut world, &mut registry, &mut events);
    assert!(commit_after_bad_ron.unloaded_scenes.is_empty());
    assert!(commit_after_bad_ron.committed_scenes.is_empty());
    assert_eq!(world.alive_count(), baseline_alive);
    assert_eq!(hash_world_state(&world), baseline_ecs_hash);
    assert_eq!(registry.state_hash(), baseline_registry_hash);
    assert_eq!(manager.stack().state_hash(), baseline_stack_hash);

    let mut missing_prefab_doc = SceneDocument::new("levels/missing_prefab", "MissingPrefab");
    let mut missing_node = SceneNode::new("ghost", "Ghost");
    missing_node.prefab = Some(PrefabInstance::new("prefabs/does_not_exist"));
    missing_prefab_doc.insert_node(missing_node);
    let (missing_handle, _) = manager
        .request_load(
            SceneLoadSource::preparsed(missing_prefab_doc),
            SceneLoadMode::Replace,
            false,
            5,
        )
        .expect("enqueue missing prefab replace");
    let step_missing = manager.step_staging(5, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert_eq!(step_missing.failed_jobs.len(), 1);
    assert!(matches!(
        step_missing.failed_jobs[0].1,
        SceneManagerError::PrefabExpansion { .. }
    ));
    assert!(matches!(
        manager.job_phase(missing_handle),
        Some(SceneStagingPhase::Failed(
            SceneManagerError::PrefabExpansion { .. }
        ))
    ));
    let commit_after_missing =
        manager.commit_ready_scenes(6, &mut world, &mut registry, &mut events);
    assert!(commit_after_missing.unloaded_scenes.is_empty());
    assert!(commit_after_missing.committed_scenes.is_empty());
    assert_eq!(world.alive_count(), baseline_alive);
    assert_eq!(hash_world_state(&world), baseline_ecs_hash);
    assert_eq!(registry.state_hash(), baseline_registry_hash);
    assert_eq!(manager.stack().state_hash(), baseline_stack_hash);

    let mut dup_pid_doc = SceneDocument::new("levels/dup_pid", "DupPid");
    let mut node_a = SceneNode::new("a", "A");
    node_a.persistent_id = Some(pid(77));
    let mut node_b = SceneNode::new("b", "B");
    node_b.persistent_id = Some(pid(77));
    dup_pid_doc.insert_node(node_a);
    dup_pid_doc.insert_node(node_b);
    let (dup_handle, _) = manager
        .request_load(
            SceneLoadSource::preparsed(dup_pid_doc),
            SceneLoadMode::Replace,
            false,
            7,
        )
        .expect("enqueue duplicate pid replace");
    let step_dup = manager.step_staging(7, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert_eq!(step_dup.failed_jobs.len(), 1);
    assert!(matches!(
        step_dup.failed_jobs[0].1,
        SceneManagerError::Validation { .. }
    ));
    assert!(matches!(
        manager.job_phase(dup_handle),
        Some(SceneStagingPhase::Failed(
            SceneManagerError::Validation { .. }
        ))
    ));
    let commit_after_dup = manager.commit_ready_scenes(8, &mut world, &mut registry, &mut events);
    assert!(commit_after_dup.unloaded_scenes.is_empty());
    assert!(commit_after_dup.committed_scenes.is_empty());
    assert_eq!(world.alive_count(), baseline_alive);
    assert_eq!(hash_world_state(&world), baseline_ecs_hash);
    assert_eq!(registry.state_hash(), baseline_registry_hash);
    assert_eq!(manager.stack().state_hash(), baseline_stack_hash);

    let global_conflict_doc = build_simple_scene("levels/global_conflict", &[999]);
    let (conflict_handle, _) = manager
        .request_load(
            SceneLoadSource::preparsed(global_conflict_doc),
            SceneLoadMode::Replace,
            false,
            9,
        )
        .expect("enqueue global conflict replace");
    let step_conflict = manager.step_staging(9, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert_eq!(step_conflict.failed_jobs.len(), 1);
    assert!(matches!(
        step_conflict.failed_jobs[0].1,
        SceneManagerError::Scope(_)
    ));
    assert!(matches!(
        manager.job_phase(conflict_handle),
        Some(SceneStagingPhase::Failed(SceneManagerError::Scope(_)))
    ));
    let commit_after_conflict =
        manager.commit_ready_scenes(10, &mut world, &mut registry, &mut events);
    assert!(commit_after_conflict.unloaded_scenes.is_empty());
    assert!(commit_after_conflict.committed_scenes.is_empty());
    assert_eq!(world.alive_count(), baseline_alive);
    assert_eq!(hash_world_state(&world), baseline_ecs_hash);
    assert_eq!(registry.state_hash(), baseline_registry_hash);
    assert_eq!(manager.stack().state_hash(), baseline_stack_hash);
    assert_eq!(
        manager.stack().get(base_handle).map(|entry| entry.phase),
        Some(SceneLifecyclePhase::Active)
    );
}

#[test]
fn replace_reuses_persistent_id_shields_global_and_detaches_cross_scene_child() {
    let prefabs = build_prefab_library();
    let hook_log = Arc::new(Mutex::new(Vec::<CleanupHookInvocation>::new()));

    let mut manager = SceneManager::new();
    manager.register_cleanup_hook(Box::new(RecordingCleanupHook::new(
        "ecs_cleanup",
        Arc::clone(&hook_log),
    )));

    let mut world = World::new();
    let mut registry = SceneScopedPersistentRegistry::new();
    let mut events = EventBus::<SceneLifecycleEvent>::new();

    let old_doc = build_simple_scene("levels/old_zone", &[10, 11]);
    let (old_handle, _) = manager
        .request_load(
            SceneLoadSource::preparsed(old_doc),
            SceneLoadMode::Replace,
            false,
            1,
        )
        .expect("load old scene");
    manager.step_staging(1, SceneStepBudget::unlimited(), &prefabs, &registry);
    manager.commit_ready_scenes(2, &mut world, &mut registry, &mut events);

    let old_platform = registry
        .entity_of(pid(10))
        .expect("old platform entity must exist");
    let old_prop = registry
        .entity_of(pid(11))
        .expect("old prop entity must exist");

    let global_player = world.spawn((
        Transform::from_xyz(0.0, 2.0, 0.0),
        SceneMembership::persistent(SceneHandle::INVALID),
    ));
    registry
        .register(pid(99), global_player, PersistenceScope::Global)
        .expect("register global player");
    set_parent(&mut world, global_player, old_platform, None)
        .expect("attach global player onto moving platform");
    assert_eq!(
        world.get::<Parent>(global_player).ok().map(|p| p.entity()),
        Some(old_platform)
    );

    let new_doc = build_simple_scene("levels/new_zone", &[10, 12]);
    let (new_handle, _) = manager
        .request_load(
            SceneLoadSource::preparsed(new_doc),
            SceneLoadMode::Replace,
            false,
            3,
        )
        .expect("request replace with reused persistent id 10");
    let step_report = manager.step_staging(3, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert!(step_report.failed_jobs.is_empty());
    assert_eq!(step_report.ready_handles, vec![new_handle]);

    let commit_report = manager.commit_ready_scenes(4, &mut world, &mut registry, &mut events);
    assert_eq!(commit_report.unloaded_scenes, vec![old_handle]);
    assert_eq!(commit_report.committed_scenes, vec![new_handle]);
    assert!(
        commit_report
            .detached_protected_entities
            .contains(&global_player)
    );

    assert!(!world.is_alive(old_platform));
    assert!(!world.is_alive(old_prop));
    assert!(world.is_alive(global_player));
    assert!(world.get::<Parent>(global_player).is_err());
    assert_eq!(registry.entity_of(pid(99)), Some(global_player));
    assert_eq!(
        registry.scope_of_id(pid(99)),
        Some(PersistenceScope::Global)
    );

    let new_entity_10 = registry
        .entity_of(pid(10))
        .expect("new scene entity 10 must be bound");
    assert_ne!(new_entity_10, old_platform);
    assert!(world.is_alive(new_entity_10));
    assert_eq!(
        registry.scope_of_id(pid(10)),
        Some(PersistenceScope::Scene(new_handle))
    );

    let logs = hook_log.lock().expect("hook log mutex");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].hook_id, "ecs_cleanup");
    assert_eq!(logs[0].handle, old_handle);
    assert!(logs[0].entities.contains(&old_platform));
    assert!(logs[0].entities.contains(&old_prop));
    assert!(!logs[0].entities.contains(&global_player));
}

#[test]
fn cancel_while_loading_and_reentrant_replace_preemption_prevent_ghost_commits() {
    let prefabs = build_prefab_library();
    let mut manager = SceneManager::new();
    let mut world = World::new();
    let mut registry = SceneScopedPersistentRegistry::new();
    let mut events = EventBus::<SceneLifecycleEvent>::new();

    let doc_a = build_scene_with_prefabs_and_ids("levels/cancel_a", 200);
    let (handle_a, _) = manager
        .request_load(
            SceneLoadSource::preparsed(doc_a),
            SceneLoadMode::Additive,
            false,
            1,
        )
        .expect("request additive a");

    let step_mid = manager.step_staging(2, SceneStepBudget::new(10, 1), &prefabs, &registry);
    assert_eq!(step_mid.nodes_expanded, 1);
    assert_eq!(
        manager.job_phase(handle_a),
        Some(&SceneStagingPhase::ExpandingPrefabs)
    );

    let cancel_events = manager
        .request_unload(handle_a, 3)
        .expect("cancel while expanding prefabs");
    assert_eq!(cancel_events.len(), 2);
    assert_eq!(
        manager.job_phase(handle_a),
        Some(&SceneStagingPhase::Cancelled)
    );

    manager.step_staging(4, SceneStepBudget::unlimited(), &prefabs, &registry);
    let commit_after_cancel =
        manager.commit_ready_scenes(5, &mut world, &mut registry, &mut events);
    assert!(commit_after_cancel.committed_scenes.is_empty());
    assert_eq!(world.alive_count(), 0);
    assert!(registry.is_empty());

    let (replace_a, _) = manager
        .request_load(
            SceneLoadSource::deferred_bytes(501, "levels/replace_a"),
            SceneLoadMode::Replace,
            false,
            6,
        )
        .expect("request replace a");
    manager.step_staging(6, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert_eq!(
        manager.job_phase(replace_a),
        Some(&SceneStagingPhase::WaitingBytes)
    );

    let doc_b = build_simple_scene("levels/replace_b", &[301, 302]);
    let (replace_b, _) = manager
        .request_load(
            SceneLoadSource::preparsed(doc_b),
            SceneLoadMode::Replace,
            false,
            7,
        )
        .expect("preempt replace a with replace b");
    assert_eq!(
        manager.job_phase(replace_a),
        Some(&SceneStagingPhase::Cancelled)
    );
    assert_eq!(manager.pending_replace(), Some(replace_b));

    let late_ron_a = build_simple_scene("levels/replace_a", &[299])
        .to_canonical_ron()
        .expect("serialize late a")
        .text;
    manager.latch_arrived_bytes(8, 501, late_ron_a.into_bytes());

    let step_b = manager.step_staging(8, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert_eq!(step_b.ready_handles, vec![replace_b]);
    assert!(step_b.failed_jobs.is_empty());

    let commit_b = manager.commit_ready_scenes(9, &mut world, &mut registry, &mut events);
    assert_eq!(commit_b.committed_scenes, vec![replace_b]);
    assert!(registry.entity_of(pid(299)).is_none());
    assert!(registry.entity_of(pid(301)).is_some());
    assert!(registry.entity_of(pid(302)).is_some());
}

#[test]
fn additive_stacking_commits_in_handle_order_and_unloads_with_sorted_hooks() {
    let prefabs = build_prefab_library();
    let hook_log = Arc::new(Mutex::new(Vec::<CleanupHookInvocation>::new()));

    let mut manager = SceneManager::new();
    manager.register_cleanup_hook(Box::new(RecordingCleanupHook::new(
        "z_render",
        Arc::clone(&hook_log),
    )));
    manager.register_cleanup_hook(Box::new(RecordingCleanupHook::new(
        "a_audio",
        Arc::clone(&hook_log),
    )));
    manager.register_cleanup_hook(Box::new(RecordingCleanupHook::new(
        "m_physics",
        Arc::clone(&hook_log),
    )));

    let mut world = World::new();
    let mut registry = SceneScopedPersistentRegistry::new();
    let mut events = EventBus::<SceneLifecycleEvent>::new();

    let global_entity = world.spawn((
        Transform::IDENTITY,
        SceneMembership::persistent(SceneHandle::INVALID),
    ));
    registry
        .register(pid(1), global_entity, PersistenceScope::Global)
        .expect("register global");

    let (handle_a, _) = manager
        .request_load(
            SceneLoadSource::preparsed(build_simple_scene("levels/add_a", &[401, 402])),
            SceneLoadMode::Additive,
            false,
            1,
        )
        .expect("request additive a");
    let (handle_b, _) = manager
        .request_load(
            SceneLoadSource::preparsed(build_simple_scene("levels/add_b", &[501, 502])),
            SceneLoadMode::Additive,
            false,
            1,
        )
        .expect("request additive b");
    assert!(handle_a.instance_id < handle_b.instance_id);

    manager.step_staging(2, SceneStepBudget::unlimited(), &prefabs, &registry);
    let commit_both = manager.commit_ready_scenes(3, &mut world, &mut registry, &mut events);
    assert_eq!(commit_both.committed_scenes, vec![handle_a, handle_b]);

    let a_entities: BTreeSet<_> = [401, 402]
        .into_iter()
        .map(|id| registry.entity_of(pid(id)).expect("entity a must exist"))
        .collect();
    let b_entities: Vec<_> = [501, 502]
        .into_iter()
        .map(|id| registry.entity_of(pid(id)).expect("entity b must exist"))
        .collect();

    manager
        .request_unload(handle_a, 4)
        .expect("request unload additive a");
    let unload_report = manager.commit_ready_scenes(5, &mut world, &mut registry, &mut events);
    assert_eq!(unload_report.unloaded_scenes, vec![handle_a]);

    let logs = hook_log.lock().expect("hook log mutex");
    let hook_order: Vec<&'static str> = logs.iter().map(|entry| entry.hook_id).collect();
    assert_eq!(hook_order, vec!["a_audio", "m_physics", "z_render"]);
    for entry in logs.iter() {
        assert_eq!(entry.handle, handle_a);
        let reported_set: BTreeSet<_> = entry.entities.iter().copied().collect();
        assert_eq!(reported_set, a_entities);
    }

    for entity in a_entities {
        assert!(!world.is_alive(entity));
    }
    for entity in b_entities {
        assert!(world.is_alive(entity));
    }
    assert!(world.is_alive(global_entity));
    assert_eq!(
        registry.scope_of_id(pid(501)),
        Some(PersistenceScope::Scene(handle_b))
    );
    assert_eq!(registry.scope_of_id(pid(1)), Some(PersistenceScope::Global));
}

fn run_deferred_latch_scenario(
    reverse_arrival: bool,
) -> (usize, [u8; 32], [u8; 32], Vec<SceneHandle>) {
    let prefabs = build_prefab_library();
    let ron_1 = build_simple_scene("levels/deferred_1", &[601, 602])
        .to_canonical_ron()
        .expect("serialize deferred 1")
        .text;
    let ron_2 = build_simple_scene("levels/deferred_2", &[701, 702])
        .to_canonical_ron()
        .expect("serialize deferred 2")
        .text;

    let mut manager = SceneManager::new();
    let mut world = World::new();
    let mut registry = SceneScopedPersistentRegistry::new();
    let mut events = EventBus::<SceneLifecycleEvent>::new();

    let _ = manager
        .request_load(
            SceneLoadSource::deferred_bytes(10, "levels/deferred_1"),
            SceneLoadMode::Additive,
            false,
            1,
        )
        .expect("request deferred 1");
    let _ = manager
        .request_load(
            SceneLoadSource::deferred_bytes(20, "levels/deferred_2"),
            SceneLoadMode::Additive,
            false,
            1,
        )
        .expect("request deferred 2");

    manager.step_staging(2, SceneStepBudget::unlimited(), &prefabs, &registry);

    if reverse_arrival {
        manager.latch_arrived_bytes(3, 20, ron_2.into_bytes());
        manager.latch_arrived_bytes(3, 10, ron_1.into_bytes());
    } else {
        manager.latch_arrived_bytes(3, 10, ron_1.into_bytes());
        manager.latch_arrived_bytes(3, 20, ron_2.into_bytes());
    }

    manager.step_staging(3, SceneStepBudget::unlimited(), &prefabs, &registry);
    let commit = manager.commit_ready_scenes(4, &mut world, &mut registry, &mut events);

    (
        world.alive_count(),
        registry.state_hash(),
        manager.compute_scene_layer_hash(),
        commit.committed_scenes,
    )
}

#[test]
fn deferred_bytes_latch_is_bit_exact_regardless_of_arrival_order() {
    let ordered = run_deferred_latch_scenario(false);
    let reversed = run_deferred_latch_scenario(true);

    assert_eq!(ordered.0, 4);
    assert_eq!(ordered, reversed);
}

#[test]
fn empty_scene_manager_golden_replay_zero_drift_pie_roundtrip_and_static_redlines() {
    let prefabs = build_prefab_library();
    let mut manager = SceneManager::new();
    assert!(manager.is_empty());
    assert_eq!(manager.participant_name(), "scene_manager");

    let mut world = World::new();
    let mut registry = SceneScopedPersistentRegistry::new();
    let mut events = EventBus::<SceneLifecycleEvent>::new();

    let ecs_hash_before = hash_world_state(&world);
    let reg_hash_before = registry.state_hash();

    let step_report = manager.step_staging(1, SceneStepBudget::unlimited(), &prefabs, &registry);
    assert_eq!(step_report.ops_executed, 0);
    assert_eq!(step_report.nodes_expanded, 0);
    let commit_report = manager.commit_ready_scenes(1, &mut world, &mut registry, &mut events);
    assert!(commit_report.spawned_entities.is_empty());
    assert!(commit_report.despawned_entities.is_empty());
    assert_eq!(world.alive_count(), 0);
    assert_eq!(hash_world_state(&world), ecs_hash_before);
    assert_eq!(registry.state_hash(), reg_hash_before);

    let mut app = assemble_headless_app(DEFAULT_ENGINE_RNG_SEED);
    let app_ecs_hash_before = compute_ecs_layer_hash(&app);
    assert_eq!(app.world().alive_count(), 0);
    let _ = manager.commit_ready_scenes(1, app.world_mut(), &mut registry, &mut events);
    assert_eq!(compute_ecs_layer_hash(&app), app_ecs_hash_before);

    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    for fixture_name in ["swarm_golden.replay", "diorama_golden.replay"] {
        let bytes = fs::read(fixtures_dir.join(fixture_name)).expect("read golden replay fixture");
        let replay = ReplayFile::from_bytes(&bytes).expect("decode golden replay fixture");
        assert!(replay.final_tick > 0);
    }

    let before_pie_hash = manager.state_hash();
    manager.capture_pie_snapshot();
    let (h, _) = manager
        .request_load(
            SceneLoadSource::preparsed(build_simple_scene("levels/pie_tmp", &[801])),
            SceneLoadMode::Replace,
            false,
            10,
        )
        .expect("load pie tmp scene");
    manager.step_staging(10, SceneStepBudget::unlimited(), &prefabs, &registry);
    manager.commit_ready_scenes(11, &mut world, &mut registry, &mut events);
    assert_eq!(
        manager.stack().get(h).map(|e| e.phase),
        Some(SceneLifecyclePhase::Active)
    );
    assert_ne!(manager.state_hash(), before_pie_hash);

    manager.reset_pie_state();
    manager.restore_pie_snapshot();
    assert_eq!(manager.state_hash(), before_pie_hash);
    assert!(manager.is_empty());

    let src_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("scene_manager.rs");
    let src = fs::read_to_string(src_path).expect("read scene_manager.rs");
    for forbidden in [
        "HashMap",
        "HashSet",
        "std::time",
        "std::fs",
        "std::thread",
        "Instant::now",
        "SystemTime::now",
    ] {
        assert!(
            !src.contains(forbidden),
            "forbidden symbol `{forbidden}` found in scene_manager.rs"
        );
    }
}
