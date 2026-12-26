use unbound_engine_core::{
    EventBus, HashLayer, PieParticipant, SceneHandle, SceneLifecycleEvent, SceneLifecyclePhase,
    SceneLoadMode, SceneMembership, SceneStack, SceneStackError, World, collect_entities_for_scene,
};

#[test]
fn scene_handle_is_monotonic_anti_aba_and_invalidated_by_unload_and_pie_reset() {
    assert!(!SceneHandle::INVALID.is_valid());
    assert_eq!(SceneHandle::INVALID.to_le_bytes(), [0_u8; 12]);

    let mut stack = SceneStack::new();
    let (h1, ev1) = stack
        .begin_load("zone_a", SceneLoadMode::Replace, false, 10)
        .expect("begin_load zone_a");
    assert!(h1.is_valid());
    assert_eq!(h1.instance_id, 1);
    assert_eq!(h1.generation, 1);
    assert_eq!(ev1.len(), 1);
    assert_eq!(ev1[0].seq, 1);

    stack.mark_active(h1, 12).expect("mark_active h1");
    stack.begin_unload(h1, 15).expect("begin_unload h1");
    let fin = stack.finalize_unload(h1, 16).expect("finalize_unload h1");
    assert_eq!(fin.from_phase, Some(SceneLifecyclePhase::Unloading));
    assert_eq!(fin.to_phase, None);
    assert!(stack.is_empty());

    assert_eq!(
        stack.mark_active(h1, 17),
        Err(SceneStackError::InvalidHandle { handle: h1 })
    );
    assert_eq!(
        stack.begin_unload(h1, 17),
        Err(SceneStackError::InvalidHandle { handle: h1 })
    );
    assert_eq!(
        stack.finalize_unload(h1, 17),
        Err(SceneStackError::InvalidHandle { handle: h1 })
    );
    assert_eq!(
        stack.mark_active(SceneHandle::INVALID, 17),
        Err(SceneStackError::InvalidHandle {
            handle: SceneHandle::INVALID,
        })
    );

    let (h2, _) = stack
        .begin_load("zone_a", SceneLoadMode::Replace, false, 20)
        .expect("reload zone_a");
    assert_eq!(h2.instance_id, 2);
    assert_eq!(h2.generation, 1);
    assert_ne!(h1, h2);

    stack.reset_pie_state();
    assert_eq!(stack.current_generation(), 2);
    assert!(stack.is_empty());
    assert_eq!(
        stack.mark_active(h2, 21),
        Err(SceneStackError::InvalidHandle { handle: h2 })
    );
    assert_eq!(
        stack.begin_unload(h2, 21),
        Err(SceneStackError::InvalidHandle { handle: h2 })
    );
    assert_eq!(
        stack.finalize_unload(h2, 21),
        Err(SceneStackError::InvalidHandle { handle: h2 })
    );

    let (h3, _) = stack
        .begin_load("zone_b", SceneLoadMode::Replace, false, 22)
        .expect("begin_load after pie reset");
    assert_eq!(h3.instance_id, 3);
    assert_eq!(h3.generation, 2);
    assert_eq!(&h3.to_le_bytes()[..8], &3_u64.to_le_bytes());
    assert_eq!(&h3.to_le_bytes()[8..], &2_u32.to_le_bytes());
}

#[test]
fn replace_preserves_persistent_and_unloads_non_persistent_in_lifo_order() {
    let mut stack = SceneStack::new();
    let mut bus = EventBus::<SceneLifecycleEvent>::new();

    let (global_h, ev) = stack
        .begin_load("global_hud", SceneLoadMode::Additive, true, 1)
        .expect("load global");
    bus.extend(ev);
    bus.push(stack.mark_active(global_h, 2).expect("active global"));

    let (a_h, ev) = stack
        .begin_load("scene_a", SceneLoadMode::Replace, false, 3)
        .expect("load A");
    bus.extend(ev);
    bus.push(stack.mark_active(a_h, 4).expect("active A"));

    let (sub1_h, ev) = stack
        .begin_load("sub_1", SceneLoadMode::Additive, false, 5)
        .expect("load sub1");
    bus.extend(ev);
    bus.push(stack.mark_active(sub1_h, 6).expect("active sub1"));

    let (sub2_h, ev) = stack
        .begin_load("sub_2", SceneLoadMode::Additive, false, 7)
        .expect("load sub2");
    bus.extend(ev);

    let (b_h, replace_events) = stack
        .begin_load("scene_b", SceneLoadMode::Replace, false, 10)
        .expect("replace with B");
    assert_eq!(replace_events.len(), 4);

    assert_eq!(replace_events[0].handle, sub2_h);
    assert_eq!(
        replace_events[0].from_phase,
        Some(SceneLifecyclePhase::Loading)
    );
    assert_eq!(
        replace_events[0].to_phase,
        Some(SceneLifecyclePhase::Unloading)
    );

    assert_eq!(replace_events[1].handle, sub1_h);
    assert_eq!(
        replace_events[1].from_phase,
        Some(SceneLifecyclePhase::Active)
    );
    assert_eq!(
        replace_events[1].to_phase,
        Some(SceneLifecyclePhase::Unloading)
    );

    assert_eq!(replace_events[2].handle, a_h);
    assert_eq!(
        replace_events[2].from_phase,
        Some(SceneLifecyclePhase::Active)
    );
    assert_eq!(
        replace_events[2].to_phase,
        Some(SceneLifecyclePhase::Unloading)
    );

    assert_eq!(replace_events[3].handle, b_h);
    assert_eq!(replace_events[3].scene_id, "scene_b");
    assert_eq!(replace_events[3].mode, SceneLoadMode::Replace);
    assert_eq!(replace_events[3].from_phase, None);
    assert_eq!(
        replace_events[3].to_phase,
        Some(SceneLifecyclePhase::Loading)
    );

    for pair in replace_events.windows(2) {
        assert_eq!(pair[1].seq, pair[0].seq + 1);
        assert_eq!(pair[0].tick, 10);
        assert_eq!(pair[1].tick, 10);
    }

    bus.extend(replace_events);
    let all_seqs: Vec<u64> = bus.read().map(|e| e.seq).collect();
    assert_eq!(all_seqs, (1..=11).collect::<Vec<u64>>());

    let global_entry = stack.get(global_h).expect("global preserved");
    assert_eq!(global_entry.phase, SceneLifecyclePhase::Active);
    assert!(global_entry.persistent);
    assert_eq!(stack.persistent_scenes().len(), 1);
    assert_eq!(stack.unloading_scenes().len(), 3);
}

#[test]
fn duplicate_additive_policy_blocks_with_zero_side_effects_or_allows_ordered_multi_instance() {
    let mut strict = SceneStack::new();
    assert!(!strict.allow_duplicate_additive());
    assert_eq!(
        strict.begin_load("   ", SceneLoadMode::Additive, false, 1),
        Err(SceneStackError::EmptySceneId)
    );

    let (chunk_a, _) = strict
        .begin_load("chunk_01", SceneLoadMode::Additive, false, 1)
        .expect("first additive");
    let hash_before = strict.state_hash();
    let seq_before = strict.next_event_seq();

    let err = strict.begin_load("chunk_01", SceneLoadMode::Additive, false, 2);
    assert_eq!(
        err,
        Err(SceneStackError::DuplicateAdditiveScene {
            scene_id: String::from("chunk_01"),
            existing: chunk_a,
        })
    );
    assert_eq!(strict.state_hash(), hash_before);
    assert_eq!(strict.next_event_seq(), seq_before);
    assert_eq!(strict.len(), 1);

    let mut multi = SceneStack::with_policy(true);
    assert!(multi.allow_duplicate_additive());
    let (inst1, _) = multi
        .begin_load("dungeon_room", SceneLoadMode::Additive, false, 10)
        .expect("first instance");
    let (inst2, _) = multi
        .begin_load("dungeon_room", SceneLoadMode::Additive, false, 11)
        .expect("second instance");
    assert_ne!(inst1, inst2);

    let found = multi.find_by_scene_id("dungeon_room");
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].handle, inst1);
    assert_eq!(found[1].handle, inst2);
    assert!(found[0].load_order < found[1].load_order);
}

#[test]
fn lifecycle_phase_dag_rejects_all_invalid_transitions_including_late_active_after_cancel() {
    let mut stack = SceneStack::new();
    let (h_cancel, _) = stack
        .begin_load("async_level", SceneLoadMode::Additive, false, 1)
        .expect("begin_load");

    assert_eq!(
        stack.finalize_unload(h_cancel, 2),
        Err(SceneStackError::InvalidTransition {
            handle: h_cancel,
            from: SceneLifecyclePhase::Loading,
            attempted: SceneLifecyclePhase::Unloading,
        })
    );

    let cancel_ev = stack.begin_unload(h_cancel, 3).expect("cancel loading");
    assert_eq!(cancel_ev.from_phase, Some(SceneLifecyclePhase::Loading));
    assert_eq!(cancel_ev.to_phase, Some(SceneLifecyclePhase::Unloading));

    assert_eq!(
        stack.mark_active(h_cancel, 4),
        Err(SceneStackError::InvalidTransition {
            handle: h_cancel,
            from: SceneLifecyclePhase::Unloading,
            attempted: SceneLifecyclePhase::Active,
        })
    );
    assert_eq!(
        stack.begin_unload(h_cancel, 4),
        Err(SceneStackError::AlreadyUnloading { handle: h_cancel })
    );
    stack
        .finalize_unload(h_cancel, 5)
        .expect("finalize canceled scene");

    let (h_active, _) = stack
        .begin_load("main_level", SceneLoadMode::Replace, false, 6)
        .expect("begin_load main");
    stack.mark_active(h_active, 7).expect("mark_active");

    assert_eq!(
        stack.mark_active(h_active, 8),
        Err(SceneStackError::InvalidTransition {
            handle: h_active,
            from: SceneLifecyclePhase::Active,
            attempted: SceneLifecyclePhase::Active,
        })
    );
    assert_eq!(
        stack.finalize_unload(h_active, 8),
        Err(SceneStackError::InvalidTransition {
            handle: h_active,
            from: SceneLifecyclePhase::Active,
            attempted: SceneLifecyclePhase::Unloading,
        })
    );
}

#[test]
fn scene_stack_pie_participant_roundtrip_and_entity_membership_collection_are_deterministic() {
    let mut stack = SceneStack::new();
    assert_eq!(stack.participant_name(), "scene_stack");

    let (s1, _) = stack
        .begin_load("hub", SceneLoadMode::Replace, false, 1)
        .expect("load hub");
    stack.mark_active(s1, 2).expect("active hub");
    let (s2, _) = stack
        .begin_load("fx_overlay", SceneLoadMode::Additive, true, 3)
        .expect("load fx");
    stack.mark_active(s2, 4).expect("active fx");

    let baseline_hash = stack.state_hash();
    stack.capture_pie_snapshot();

    let (s3, _) = stack
        .begin_load("combat_arena", SceneLoadMode::Replace, false, 10)
        .expect("replace in pie");
    stack.mark_active(s3, 12).expect("active arena");
    assert_ne!(stack.state_hash(), baseline_hash);

    stack.reset_pie_state();
    assert!(stack.is_empty());
    stack.restore_pie_snapshot();
    assert_eq!(stack.state_hash(), baseline_hash);
    assert_eq!(stack.len(), 2);
    assert_eq!(
        stack.get(s1).map(|entry| entry.phase),
        Some(SceneLifecyclePhase::Active)
    );
    assert_eq!(stack.get(s2).map(|entry| entry.persistent), Some(true));

    let mut world = World::new();
    let e_s1_a = world.spawn((SceneMembership::owned(s1),));
    let _e_s1_persistent = world.spawn((SceneMembership::persistent(s1),));
    let _e_bare = world.spawn((42_u32,));
    let _e_s2 = world.spawn((SceneMembership::owned(s2),));
    let e_s1_b = world.spawn((SceneMembership::owned(s1),));

    let collected = collect_entities_for_scene(&world, s1);
    let mut expected = vec![e_s1_a, e_s1_b];
    expected.sort_unstable_by_key(|e| e.to_bits().get());
    assert_eq!(collected, expected);

    assert_eq!(HashLayer::ALL.len(), 6);
}
