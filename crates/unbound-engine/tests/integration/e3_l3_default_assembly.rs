use std::collections::BTreeSet;

use unbound_engine::animation::{AnimEventPayload, AnimNotifyPhase, EntityAnimationEvent};
use unbound_engine::assets::ComponentRegistry;
use unbound_engine::core::{
    DirtyDomain, EngineApp, FieldValue, Inspectable, PieParticipant, SceneLoadMode, Transform, Vec3,
};
use unbound_engine::input::{
    ActiveInputDevice, GamepadButton, GamepadFamily, GamepadId, GamepadInfo, HapticCommand,
    HapticTarget, InputRuntime, PromptGlyphStyle, RawInputEvent,
};
use unbound_engine::nav::{NavAgentConfig, NavRuntime};
use unbound_engine::persist::{
    PersistenceScope, PersistentId, PrefabLibrary, SceneDocument, SceneNode,
    SceneScopedPersistentRegistry, SceneTransform,
};
use unbound_engine::physics::{Collider, PhysicsWorld, RigidBody};
use unbound_engine::ui::{UiInputSourceKind, UiRuntime};
use unbound_engine::{
    AnimEventBridgeState, AnimEventBridgeTable, BridgeAction, BridgeActivePromptGlyphState,
    DEFAULT_ENGINE_RNG_SEED, EnginePieParticipants, FIXED_UPDATE_CORE_ORDER_CONTRACT,
    GameplayPrimitivesPieParticipant, NAV_SCENE_CLEANUP_HOOK_ID, NavEntityAgentRegistry,
    PHYSICS_SCENE_CLEANUP_HOOK_ID, PieParticipantBundle, SceneLoadSource, SceneManager,
    SceneStepBudget, assemble_headless_app, commit_ready_scenes_in_app, compute_ecs_layer_hash,
    compute_layered_world_hash, step_scene_staging_in_app, verify_fixed_update_order_contract,
};
use unbound_engine_inspector::{EntityName, InspectorComponentRegistry, PieSession, PieState};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct L3PieMarker {
    value: f32,
}

fn pid(raw: u64) -> PersistentId {
    PersistentId::new(raw).expect("non-zero persistent id")
}

fn make_scene(scene_id: &str, ids: &[u64]) -> SceneDocument {
    let mut doc = SceneDocument::new(scene_id, scene_id);
    for (idx, &raw_id) in ids.iter().enumerate() {
        let mut node = SceneNode::new(format!("node_{raw_id}"), format!("Entity{raw_id}"));
        node.persistent_id = Some(pid(raw_id));
        node.transform = SceneTransform {
            translation: [idx as f32 * 2.0, 1.0, 0.0],
            rotation: [0.0, 0.0, 0.0, 1.0],
            scale: [1.0, 1.0, 1.0],
        };
        node.tags = BTreeSet::from(["l3_scene".to_string()]);
        doc.nodes.insert(node.id.clone(), node);
    }
    doc
}

#[test]
fn l3_default_assembly_registers_scene_manager_cleanup_hooks_and_fixed_order_contract() {
    let app = assemble_headless_app(DEFAULT_ENGINE_RNG_SEED);
    assert!(verify_fixed_update_order_contract(&app));
    assert_eq!(FIXED_UPDATE_CORE_ORDER_CONTRACT.len(), 3);

    let manager = app
        .resources()
        .get::<SceneManager>()
        .expect("StandardEnginePlugins must register SceneManager");
    assert!(manager.is_empty());
    assert!(manager.has_cleanup_hook(PHYSICS_SCENE_CLEANUP_HOOK_ID));
    assert!(manager.has_cleanup_hook(NAV_SCENE_CLEANUP_HOOK_ID));
    assert_eq!(
        manager.cleanup_hook_ids(),
        vec![NAV_SCENE_CLEANUP_HOOK_ID, PHYSICS_SCENE_CLEANUP_HOOK_ID]
    );

    let registry = app
        .resources()
        .get::<SceneScopedPersistentRegistry>()
        .expect("StandardEnginePlugins must register SceneScopedPersistentRegistry");
    assert!(registry.is_empty());

    let nav_bindings = app
        .resources()
        .get::<NavEntityAgentRegistry>()
        .expect("StandardEnginePlugins must register NavEntityAgentRegistry");
    assert!(nav_bindings.is_empty());

    assert!(app.resources().contains::<AnimEventBridgeTable>());
    assert!(app.resources().contains::<AnimEventBridgeState>());
    assert!(app.resources().contains::<BridgeActivePromptGlyphState>());

    let mut bare_app = assemble_headless_app(DEFAULT_ENGINE_RNG_SEED);
    let hash_with_empty_scene_manager = compute_ecs_layer_hash(&bare_app);
    let _ = bare_app.resources_mut().remove::<SceneManager>();
    let _ = bare_app
        .resources_mut()
        .remove::<SceneScopedPersistentRegistry>();
    let hash_without_scene_manager = compute_ecs_layer_hash(&bare_app);
    assert_eq!(
        hash_with_empty_scene_manager, hash_without_scene_manager,
        "empty SceneManager must cause zero ECS layer hash drift"
    );
}

#[test]
fn l3_default_assembly_scene_replace_cleans_physics_and_nav_subsystems() {
    let mut app = assemble_headless_app(0xE300_0001);
    let prefabs = PrefabLibrary::new();

    let (scene_a, _) = app
        .resources_mut()
        .get_mut::<SceneManager>()
        .expect("SceneManager present")
        .request_load(
            SceneLoadSource::preparsed(make_scene("levels/zone_a", &[101, 102])),
            SceneLoadMode::Replace,
            false,
            1,
        )
        .expect("request scene A");
    let step_a = step_scene_staging_in_app(&mut app, 1, SceneStepBudget::unlimited(), &prefabs)
        .expect("step scene A");
    assert_eq!(step_a.ready_handles, vec![scene_a]);
    let commit_a = commit_ready_scenes_in_app(&mut app, 2).expect("commit scene A");
    assert_eq!(commit_a.committed_scenes, vec![scene_a]);
    assert_eq!(commit_a.spawned_entities.len(), 2);

    let ent_physics = app
        .resources()
        .get::<SceneScopedPersistentRegistry>()
        .expect("registry")
        .entity_of(pid(101))
        .expect("entity 101");
    let ent_nav = app
        .resources()
        .get::<SceneScopedPersistentRegistry>()
        .expect("registry")
        .entity_of(pid(102))
        .expect("entity 102");

    app.world_mut()
        .insert(ent_physics, (RigidBody::dynamic(), Collider::ball(0.5)))
        .expect("attach physics components");
    app.dirty_mut().mark(DirtyDomain::Physics, ent_physics);
    app.step_fixed_ticks(1);

    assert_eq!(
        app.resources()
            .get::<PhysicsWorld>()
            .expect("PhysicsWorld")
            .body_count(),
        1
    );

    let agent_id = app
        .resources_mut()
        .get_mut::<NavRuntime>()
        .expect("NavRuntime")
        .add_agent(Vec3::new(2.0, 0.0, 0.0), NavAgentConfig::default());
    app.resources_mut()
        .get_mut::<NavEntityAgentRegistry>()
        .expect("NavEntityAgentRegistry")
        .bind(ent_nav, agent_id);
    assert_eq!(
        app.resources()
            .get::<NavRuntime>()
            .expect("NavRuntime")
            .agent_count(),
        1
    );

    let hash_zone_a = compute_layered_world_hash(&app);
    assert!(hash_zone_a.verify_world_hash());

    let (scene_b, _) = app
        .resources_mut()
        .get_mut::<SceneManager>()
        .expect("SceneManager present")
        .request_load(
            SceneLoadSource::preparsed(make_scene("levels/zone_b", &[201])),
            SceneLoadMode::Replace,
            false,
            10,
        )
        .expect("request scene B");
    let step_b = step_scene_staging_in_app(&mut app, 10, SceneStepBudget::unlimited(), &prefabs)
        .expect("step scene B");
    assert_eq!(step_b.ready_handles, vec![scene_b]);
    let commit_b = commit_ready_scenes_in_app(&mut app, 11).expect("commit scene B");
    assert_eq!(commit_b.unloaded_scenes, vec![scene_a]);
    assert_eq!(commit_b.committed_scenes, vec![scene_b]);

    assert_eq!(
        app.resources()
            .get::<PhysicsWorld>()
            .expect("PhysicsWorld")
            .body_count(),
        0,
        "PhysicsSceneCleanupHook must remove despawned scene bodies without ghost state"
    );
    assert_eq!(
        app.resources()
            .get::<NavRuntime>()
            .expect("NavRuntime")
            .agent_count(),
        0,
        "NavSceneCleanupHook must remove despawned scene nav agents without ghost state"
    );
    assert!(
        app.resources()
            .get::<NavEntityAgentRegistry>()
            .expect("NavEntityAgentRegistry")
            .is_empty()
    );
    assert!(
        app.resources()
            .get::<SceneScopedPersistentRegistry>()
            .expect("registry")
            .entity_of(pid(101))
            .is_none()
    );
    assert!(
        app.resources()
            .get::<SceneScopedPersistentRegistry>()
            .expect("registry")
            .entity_of(pid(201))
            .is_some()
    );
}

#[test]
fn l3_default_assembly_animation_bridge_physics_same_tick_and_prompt_glyph_sync() {
    let mut app = assemble_headless_app(0xE300_0002);
    assert!(verify_fixed_update_order_contract(&app));

    let actor = app.world_mut().spawn((
        Transform::from_xyz(0.0, 2.0, 0.0),
        RigidBody::dynamic(),
        Collider::ball(0.5),
    ));
    app.dirty_mut().mark(DirtyDomain::Physics, actor);
    app.step_fixed_ticks(1);

    app.resources_mut()
        .get_mut::<AnimEventBridgeTable>()
        .expect("AnimEventBridgeTable")
        .register(
            "dash_kick",
            BridgeAction::ApplyImpulse {
                impulse: Vec3::new(12.0, 0.0, 0.0),
                use_entity_forward: false,
            },
        )
        .register(
            "dash_kick",
            BridgeAction::TriggerHaptic {
                command: HapticCommand::new(HapticTarget::ActiveGamepad, 0.5, 0.3, 4),
            },
        )
        .register("dash_kick", BridgeAction::RecordTelemetry);

    app.events_mut().send(EntityAnimationEvent {
        entity: actor,
        sim_tick: 2,
        layer_index: 0,
        clip_index: 0,
        event_id: "dash_kick".to_string(),
        payload: AnimEventPayload::None,
        phase: AnimNotifyPhase::Instant,
    });

    {
        let input = app
            .resources_mut()
            .get_mut::<InputRuntime>()
            .expect("InputRuntime");
        input
            .device_tracker
            .register_gamepad_info(GamepadInfo::with_family(
                GamepadId(1),
                "DualSense",
                GamepadFamily::PlayStation,
            ));
        input.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(1) });
        input.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(1),
            button: GamepadButton::South,
            pressed: true,
        });
    }

    app.step_fixed_ticks(1);

    let bridge_state = app
        .resources()
        .get::<AnimEventBridgeState>()
        .expect("AnimEventBridgeState");
    assert_eq!(bridge_state.events_consumed, 1);
    assert_eq!(bridge_state.events_matched, 1);
    assert_eq!(bridge_state.impulses_applied, 1);
    assert_eq!(bridge_state.haptics_submitted, 1);
    assert_eq!(bridge_state.telemetry_count_for("dash_kick"), 1);

    let vel = app
        .resources()
        .get::<PhysicsWorld>()
        .expect("PhysicsWorld")
        .body_linear_velocity(actor)
        .expect("actor velocity");
    assert!(
        vel.x > 1.0,
        "bridge impulse before physics_fixed_step must accelerate actor in the same tick, got {vel:?}"
    );

    let glyph_state = *app
        .resources()
        .get::<BridgeActivePromptGlyphState>()
        .expect("BridgeActivePromptGlyphState");
    assert_eq!(glyph_state.input_source, UiInputSourceKind::Gamepad);
    assert_eq!(
        glyph_state.style,
        PromptGlyphStyle::Gamepad(GamepadFamily::PlayStation)
    );
    assert_eq!(glyph_state.family_tag, "PlayStation");

    let ui = app.resources().get::<UiRuntime>().expect("UiRuntime");
    assert_eq!(
        ui.prompt_glyphs.active_source(),
        UiInputSourceKind::PlayStation
    );
}

#[test]
fn l3_pie_participants_cover_scene_manager_registry_bridge_and_nav_bindings_zero_leak() {
    let mut inspector_reg = InspectorComponentRegistry::new();
    inspector_reg.register::<L3PieMarker>();
    let mut asset_reg = ComponentRegistry::new();
    asset_reg.register::<L3PieMarker>();

    let mut editing_app = EngineApp::new();
    let entity = editing_app
        .world_mut()
        .spawn((EntityName::new("PieHost"), L3PieMarker { value: 1.0 }));
    let _ = FieldValue::F32(1.0);

    let mut engine = EnginePieParticipants::new_headless(0xE300_0003);
    let mut gameplay = GameplayPrimitivesPieParticipant::new();
    let mut nav_bindings = NavEntityAgentRegistry::new();

    let pre_full_hash = engine.full_pie_state_hash(&editing_app);
    let pre_hashes = engine.participant_state_hashes();
    assert_eq!(pre_hashes.len(), 13);
    assert!(pre_hashes.contains_key("scene_manager"));
    assert!(pre_hashes.contains_key("persist_scene_scope"));
    assert!(pre_hashes.contains_key("anim_event_bridge"));
    assert!(pre_hashes.contains_key("bridge_prompt_glyph"));
    let pre_nav_binding_hash = nav_bindings.state_hash();

    let mut session = PieSession::new();
    let play_app = {
        let mut bundle = PieParticipantBundle::from_engine(&mut engine)
            .with_gameplay_primitives(&mut gameplay)
            .with_participant(&mut nav_bindings);
        assert_eq!(bundle.len(), 15);
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("enter PIE with 15 participants")
    };
    assert_eq!(session.state(), &PieState::Playing);

    let _ = engine
        .scene_manager
        .request_load(
            SceneLoadSource::preparsed(make_scene("levels/pie_temp", &[777])),
            SceneLoadMode::Additive,
            false,
            5,
        )
        .expect("dirty scene manager in PIE");
    engine
        .scene_registry
        .register(pid(888), entity, PersistenceScope::Global)
        .expect("dirty scene registry in PIE");
    engine.anim_event_bridge.events_consumed = 7;
    engine.anim_event_bridge.events_matched = 3;
    engine
        .anim_event_bridge
        .telemetry_by_event
        .insert("pie_event".to_string(), 3);
    engine
        .prompt_glyph_state
        .set_device(ActiveInputDevice::Gamepad {
            id: GamepadId(2),
            family: GamepadFamily::Xbox,
        });
    nav_bindings.bind(entity, 42);

    assert_ne!(engine.full_pie_state_hash(&editing_app), pre_full_hash);
    assert_ne!(nav_bindings.state_hash(), pre_nav_binding_hash);

    let report = {
        let mut bundle = PieParticipantBundle::from_engine(&mut engine)
            .with_gameplay_primitives(&mut gameplay)
            .with_participant(&mut nav_bindings);
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("exit PIE with 15 participants")
    };

    assert!(report.is_zero_leak(), "PIE exit leaked: {report:?}");
    assert_eq!(report.participant_count, 15);
    assert!(report.leaked_participants.is_empty());
    assert_eq!(engine.full_pie_state_hash(&editing_app), pre_full_hash);
    assert_eq!(engine.participant_state_hashes(), pre_hashes);
    assert_eq!(nav_bindings.state_hash(), pre_nav_binding_hash);
    assert!(engine.scene_manager.is_empty());
    assert!(engine.scene_registry.is_empty());
    assert!(engine.anim_event_bridge.is_pie_clean());
    assert_eq!(
        engine.prompt_glyph_state,
        BridgeActivePromptGlyphState::default()
    );
    assert!(nav_bindings.is_empty());
}
