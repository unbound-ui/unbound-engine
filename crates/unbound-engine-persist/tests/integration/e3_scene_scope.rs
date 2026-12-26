use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use unbound_engine_core::{
    Entity, Parent, PieParticipant, SceneHandle, World, remove_parent, set_parent,
};
use unbound_engine_persist::{
    PersistenceScope, PersistentId, ProtectedDetachEntry, SceneScopeError,
    SceneScopedPersistentRegistry,
};

fn pid(raw: u64) -> PersistentId {
    PersistentId::new(raw).expect("non-zero persistent id")
}

#[test]
fn global_shield_ownership_transfers_batch_atomicity_and_precheck_enforce_invariants() {
    let mut world = World::new();
    let e_player = world.spawn((1_u32,));
    let e_s1_prop = world.spawn((2_u32,));
    let e_s1_mount = world.spawn((3_u32,));
    let e_s2_hud = world.spawn((4_u32,));
    let e_incoming = world.spawn((5_u32,));
    let e_extra = world.spawn((6_u32,));

    let s1 = SceneHandle::new(1, 1);
    let s2 = SceneHandle::new(2, 1);
    let s3 = SceneHandle::new(3, 1);

    let mut reg = SceneScopedPersistentRegistry::new();
    reg.register(pid(1), e_player, PersistenceScope::Global)
        .expect("register player global");
    reg.register(pid(10), e_s1_prop, PersistenceScope::Scene(s1))
        .expect("register s1 prop");
    reg.register(pid(11), e_s1_mount, PersistenceScope::Scene(s1))
        .expect("register s1 mount");
    reg.register(pid(20), e_s2_hud, PersistenceScope::Scene(s2))
        .expect("register s2 hud");

    assert_eq!(
        reg.unregister_scene_entity(s1, e_player),
        Err(SceneScopeError::GlobalEntityUnloadForbidden {
            id: pid(1),
            entity: e_player,
        })
    );
    assert_eq!(
        reg.scope_of_entity(e_player),
        Some(PersistenceScope::Global)
    );

    assert_eq!(reg.promote_to_global(e_player), Ok(pid(1)));
    assert_eq!(reg.promote_to_global(e_s1_mount), Ok(pid(11)));
    assert_eq!(
        reg.scope_of_entity(e_s1_mount),
        Some(PersistenceScope::Global)
    );
    assert_eq!(reg.entity_of(pid(11)), Some(e_s1_mount));
    assert_eq!(reg.persistent_of(e_s1_mount), Some(pid(11)));

    assert_eq!(reg.transfer_scene(e_s1_mount, s3), Ok(pid(11)));
    assert_eq!(
        reg.scope_of_entity(e_s1_mount),
        Some(PersistenceScope::Scene(s3))
    );
    assert_eq!(reg.entity_of(pid(11)), Some(e_s1_mount));

    let hash_before_failed_batch = reg.state_hash();
    let len_before = reg.len();
    let batch_err = reg.register_batch(&[
        (pid(99), e_incoming, PersistenceScope::Scene(s3)),
        (pid(1), e_extra, PersistenceScope::Scene(s3)),
    ]);
    assert_eq!(
        batch_err,
        Err(SceneScopeError::DuplicatePersistentId {
            id: pid(1),
            existing_entity: e_player,
            existing_scope: PersistenceScope::Global,
        })
    );
    assert_eq!(reg.len(), len_before);
    assert_eq!(reg.state_hash(), hash_before_failed_batch);
    assert!(reg.entity_of(pid(99)).is_none());

    assert_eq!(
        reg.validate_batch_available(&[pid(10), pid(100)], &[s1]),
        Ok(())
    );
    assert_eq!(
        reg.validate_batch_available(&[pid(10), pid(1)], &[s1]),
        Err(SceneScopeError::DuplicatePersistentId {
            id: pid(1),
            existing_entity: e_player,
            existing_scope: PersistenceScope::Global,
        })
    );
    assert_eq!(
        reg.validate_batch_available(&[pid(10), pid(20)], &[s1]),
        Err(SceneScopeError::DuplicatePersistentId {
            id: pid(20),
            existing_entity: e_s2_hud,
            existing_scope: PersistenceScope::Scene(s2),
        })
    );

    let removed = reg.commit_scene_unload(s1);
    assert_eq!(removed, vec![(pid(10), e_s1_prop)]);
    assert!(reg.scene_ids(s1).is_none());
    assert_eq!(reg.scene_bucket_count(), 2);
    assert_eq!(reg.entity_of(pid(1)), Some(e_player));
    assert_eq!(reg.entity_of(pid(11)), Some(e_s1_mount));
    assert_eq!(reg.entity_of(pid(20)), Some(e_s2_hud));
}

#[test]
fn cross_scene_hierarchy_shield_detaches_skip_generation_protected_children_and_handles_cycles() {
    let mut world = World::new();
    let scene_root = world.spawn((1_u32,));
    let moving_platform = world.spawn((2_u32,));
    let player = world.spawn((3_u32,));
    let companion = world.spawn((4_u32,));
    let unrelated_s2_root = world.spawn((5_u32,));

    set_parent(&mut world, moving_platform, scene_root, None).expect("platform under root");
    set_parent(&mut world, player, moving_platform, None).expect("player under platform");
    set_parent(&mut world, companion, moving_platform, None).expect("companion under platform");

    let s1 = SceneHandle::new(1, 1);
    let s2 = SceneHandle::new(2, 1);

    let mut reg = SceneScopedPersistentRegistry::new();
    reg.register_batch(&[
        (pid(100), scene_root, PersistenceScope::Scene(s1)),
        (pid(101), moving_platform, PersistenceScope::Scene(s1)),
        (pid(200), player, PersistenceScope::Global),
        (pid(150), companion, PersistenceScope::Scene(s2)),
        (pid(250), unrelated_s2_root, PersistenceScope::Scene(s2)),
    ])
    .expect("register hierarchy");

    let plan = reg.plan_scene_unload(s1, |entity| world.get::<Parent>(entity).ok().map(|p| p.0));
    assert_eq!(plan.scene, s1);
    assert_eq!(
        plan.entities_to_despawn,
        vec![(pid(100), scene_root), (pid(101), moving_platform)]
    );
    assert_eq!(
        plan.protected_children_to_detach,
        vec![
            ProtectedDetachEntry {
                child_id: pid(150),
                child_entity: companion,
                child_scope: PersistenceScope::Scene(s2),
                former_parent_entity: moving_platform,
            },
            ProtectedDetachEntry {
                child_id: pid(200),
                child_entity: player,
                child_scope: PersistenceScope::Global,
                former_parent_entity: moving_platform,
            },
        ]
    );
    assert!(
        !plan
            .entities_to_despawn
            .iter()
            .any(|(_, entity)| *entity == player || *entity == companion)
    );

    for detach in &plan.protected_children_to_detach {
        remove_parent(&mut world, detach.child_entity, None).expect("detach protected child");
    }
    for &(_, entity) in &plan.entities_to_despawn {
        world.despawn(entity).expect("flat despawn scene entity");
    }
    let committed = reg.commit_scene_unload(s1);
    assert_eq!(committed, plan.entities_to_despawn);
    assert!(world.is_alive(player));
    assert!(world.is_alive(companion));
    assert!(world.is_alive(unrelated_s2_root));
    assert!(!world.is_alive(scene_root));
    assert!(!world.is_alive(moving_platform));
    assert!(reg.scene_ids(s1).is_none());

    let mut cyclic_parents: BTreeMap<Entity, Entity> = BTreeMap::new();
    cyclic_parents.insert(player, companion);
    cyclic_parents.insert(companion, player);
    let cyclic_plan = reg.plan_scene_unload(s2, |e| cyclic_parents.get(&e).copied());
    assert!(
        cyclic_plan
            .protected_children_to_detach
            .iter()
            .any(|entry| entry.child_entity == player)
    );
}

#[test]
fn scene_scope_pie_participant_rollback_and_entity_slot_independent_canonical_hash() {
    let s1 = SceneHandle::new(1, 1);
    let s2 = SceneHandle::new(2, 1);

    let mut world_a = World::new();
    let a_global = world_a.spawn((1_u32,));
    let a_s1 = world_a.spawn((2_u32,));

    let mut world_b = World::new();
    for _ in 0..7 {
        let _ = world_b.spawn((0_u32,));
    }
    let b_s1 = world_b.spawn((2_u32,));
    let b_global = world_b.spawn((1_u32,));
    assert_ne!(a_global, b_global);
    assert_ne!(a_s1, b_s1);

    let mut reg_a = SceneScopedPersistentRegistry::new();
    reg_a
        .register(pid(1), a_global, PersistenceScope::Global)
        .expect("reg_a global");
    reg_a
        .register(pid(10), a_s1, PersistenceScope::Scene(s1))
        .expect("reg_a s1");

    let mut reg_b = SceneScopedPersistentRegistry::new();
    reg_b
        .register(pid(10), b_s1, PersistenceScope::Scene(s1))
        .expect("reg_b s1");
    reg_b
        .register(pid(1), b_global, PersistenceScope::Global)
        .expect("reg_b global");

    assert_eq!(reg_a.participant_name(), "persist_scene_scope");
    assert_eq!(reg_a.state_hash(), reg_b.state_hash());

    let baseline = reg_a.state_hash();
    reg_a.capture_pie_snapshot();

    let transient = world_a.spawn((99_u32,));
    reg_a
        .register(pid(500), transient, PersistenceScope::Scene(s2))
        .expect("register transient in pie");
    assert_ne!(reg_a.state_hash(), baseline);

    reg_a.reset_pie_state();
    assert!(reg_a.is_empty());
    reg_a.restore_pie_snapshot();
    assert_eq!(reg_a.state_hash(), baseline);
    assert_eq!(reg_a.len(), 2);
    assert_eq!(reg_a.entity_of(pid(1)), Some(a_global));
    assert_eq!(reg_a.entity_of(pid(10)), Some(a_s1));
    assert!(reg_a.entity_of(pid(500)).is_none());
}

#[test]
fn scene_scope_source_has_zero_hashmap_or_wallclock_dependencies() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src")
        .join("scene_scope.rs");
    let content = fs::read_to_string(&path).expect("scene_scope.rs readable");
    for forbidden in [
        "std::collections::HashMap",
        "std::collections::HashSet",
        "RandomState",
        "std::time::Instant",
        "std::time::SystemTime",
    ] {
        assert!(
            !content.contains(forbidden),
            "scene_scope.rs must not contain `{forbidden}`"
        );
    }
}
