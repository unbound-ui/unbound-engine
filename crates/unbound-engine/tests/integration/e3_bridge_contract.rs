use std::collections::BTreeMap;
use std::f32::consts::FRAC_PI_2;

use unbound_engine::animation::{
    AnimatedSkeleton, AnimationClip, AnimationEventMarker, AnimationNotifyState, AnimationPlayer,
    Joint, JointTransform, PlaybackMode, Skeleton,
};
use unbound_engine::audio::{AudioBus, AudioRouting, AudioService};
use unbound_engine::bridge::{
    ActivePromptGlyphState, AnimEventBridgeState, AnimEventBridgeTable, AnimEventPhaseFilter,
    BridgeAction,
};
use unbound_engine::core::{EngineApp, Mat4, Transform, Vec3};
use unbound_engine::input::{
    GamepadButton, GamepadFamily, GamepadId, GamepadInfo, HapticCommand, HapticTarget,
    InputRuntime, KeyCode, PromptGlyphStyle, RawInputEvent,
};
use unbound_engine::physics::{Collider, PhysicsWorld, RigidBody};
use unbound_engine::ui::{UiInputSourceKind, UiRuntime};
use unbound_engine::{
    StandardEngineConfig, assemble_headless_app, assemble_standard_app, compute_layered_world_hash,
};

fn build_animated_skeleton_with_events() -> AnimatedSkeleton {
    let root = Joint::new("root", None, JointTransform::IDENTITY, Mat4::IDENTITY);
    let skeleton = Skeleton::new(vec![root]).expect("single-joint skeleton must be valid");
    let mut clip =
        AnimationClip::new("bridge_clip", 0.5, BTreeMap::new()).expect("clip must be valid");
    clip.add_event(AnimationEventMarker::new(0.05, "footstep"));
    clip.add_notify_state(AnimationNotifyState::new(101, 0.08, 0.20, "charge_window"));
    clip.add_notify_state(AnimationNotifyState::new(102, 0.08, 0.20, "release_window"));

    let mut player = AnimationPlayer::new(vec![clip]);
    player
        .play(0, 0, PlaybackMode::OnceClamp, 1.0)
        .expect("playing clip 0 on layer 0 must succeed");
    AnimatedSkeleton::new(skeleton, player)
}

fn configure_bridge_routes(app: &mut EngineApp) {
    let table = app
        .resources_mut()
        .get_mut::<AnimEventBridgeTable>()
        .expect("standard app must register AnimEventBridgeTable");
    table.register_many(
        "footstep",
        [
            BridgeAction::PlayAudio {
                cue_id: "sfx/footstep.wav".to_string(),
                bus: AudioBus::WorldSfx,
                spatial_from_entity: true,
                volume_scale: 0.8,
                pitch: 1.05,
            },
            BridgeAction::TriggerHaptic {
                command: HapticCommand::new(HapticTarget::ActiveGamepad, 0.45, 0.25, 8),
            },
            BridgeAction::ApplyImpulse {
                impulse: Vec3::new(0.0, 0.0, 6.0),
                use_entity_forward: true,
            },
            BridgeAction::RecordTelemetry,
        ],
    );
    table.register_many(
        "charge_window",
        [
            BridgeAction::PlayAudio {
                cue_id: "sfx/charge_begin.wav".to_string(),
                bus: AudioBus::PlayerCritical,
                spatial_from_entity: false,
                volume_scale: 0.9,
                pitch: 1.0,
            },
            BridgeAction::RecordTelemetry,
        ],
    );
    table
        .set_phase_filter("release_window", AnimEventPhaseFilter::EndOnly)
        .register("release_window", BridgeAction::RecordTelemetry);
}

#[test]
fn animation_event_bridge_dispatches_audio_haptic_impulse_and_telemetry() {
    let mut app = assemble_headless_app(0xE3_241_001);
    configure_bridge_routes(&mut app);

    {
        let input = app
            .resources_mut()
            .get_mut::<InputRuntime>()
            .expect("InputRuntime must exist");
        input
            .device_tracker
            .register_gamepad_info(GamepadInfo::with_family(
                GamepadId(1),
                "DualSense Wireless Controller",
                GamepadFamily::PlayStation,
            ));
        input.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(1) });
    }

    let entity = app.world_mut().spawn((
        Transform::from_xyz(3.0, 1.0, -2.0).with_yaw(FRAC_PI_2),
        RigidBody::dynamic(),
        Collider::ball(0.5),
        build_animated_skeleton_with_events(),
    ));

    app.step_fixed_ticks(4);

    let audio = app
        .resources()
        .get::<AudioService>()
        .expect("AudioService must exist");
    let footstep_records: Vec<_> = audio
        .played_records()
        .iter()
        .filter(|rec| rec.cue_id == "sfx/footstep.wav")
        .collect();
    assert_eq!(footstep_records.len(), 1);
    assert_eq!(footstep_records[0].bus, AudioBus::WorldSfx);
    assert_eq!(footstep_records[0].routing, AudioRouting::StaticSound);

    let input = app
        .resources()
        .get::<InputRuntime>()
        .expect("InputRuntime must exist");
    assert!(input.haptics.active_effect_count() >= 1);

    let physics = app
        .resources()
        .get::<PhysicsWorld>()
        .expect("PhysicsWorld must exist");
    let vel = physics
        .body_linear_velocity(entity)
        .expect("dynamic body velocity must be readable");
    assert!(
        vel.x > 1.0,
        "rotated entity forward impulse should accelerate along +X, got {vel:?}"
    );
    assert!(
        vel.z.abs() < 0.25,
        "rotated entity forward impulse should not push along Z, got {vel:?}"
    );

    app.step_fixed_ticks(12);

    let audio = app
        .resources()
        .get::<AudioService>()
        .expect("AudioService must exist");
    let charge_records: Vec<_> = audio
        .played_records()
        .iter()
        .filter(|rec| rec.cue_id == "sfx/charge_begin.wav")
        .collect();
    assert_eq!(
        charge_records.len(),
        1,
        "InstantOrBegin filter must fire charge_window audio only once on Begin"
    );

    let state = app
        .resources()
        .get::<AnimEventBridgeState>()
        .expect("AnimEventBridgeState must exist");
    assert_eq!(state.telemetry_count_for("footstep"), 1);
    assert_eq!(state.telemetry_count_for("charge_window"), 1);
    assert_eq!(state.telemetry_count_for("release_window"), 1);
    assert_eq!(state.audio_commands_emitted, 2);
    assert_eq!(state.next_audio_event_seq, 2);
    assert_eq!(state.haptics_submitted, 1);
    assert_eq!(state.impulses_applied, 1);
}

#[test]
fn input_device_switch_syncs_ui_navigation_and_prompt_glyph_state() {
    let mut app = assemble_headless_app(0xE3_241_002);

    {
        let glyph_state = app
            .resources()
            .get::<ActivePromptGlyphState>()
            .expect("ActivePromptGlyphState must exist");
        assert_eq!(glyph_state.input_source, UiInputSourceKind::KeyboardMouse);
        assert_eq!(glyph_state.style, PromptGlyphStyle::KeyboardMouse);
        assert_eq!(glyph_state.family_tag, "KeyboardMouse");
    }

    {
        let input = app
            .resources_mut()
            .get_mut::<InputRuntime>()
            .expect("InputRuntime must exist");
        input
            .device_tracker
            .register_gamepad_info(GamepadInfo::with_family(
                GamepadId(7),
                "Sony DualSense",
                GamepadFamily::PlayStation,
            ));
        input.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(7) });
        input.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(7),
            button: GamepadButton::South,
            pressed: true,
        });
    }

    app.step_fixed_ticks(1);

    {
        let ui = app
            .resources()
            .get::<UiRuntime>()
            .expect("UiRuntime must exist when include_ui is true");
        assert_eq!(ui.stack.input_source(), UiInputSourceKind::Gamepad);
        assert_eq!(
            ui.prompt_glyphs.active_source(),
            UiInputSourceKind::PlayStation
        );

        let glyph_state = app
            .resources()
            .get::<ActivePromptGlyphState>()
            .expect("ActivePromptGlyphState must exist");
        assert_eq!(glyph_state.input_source, UiInputSourceKind::Gamepad);
        assert_eq!(
            glyph_state.style,
            PromptGlyphStyle::Gamepad(GamepadFamily::PlayStation)
        );
        assert_eq!(glyph_state.family_tag, "PlayStation");
    }

    {
        let input = app
            .resources_mut()
            .get_mut::<InputRuntime>()
            .expect("InputRuntime must exist");
        input
            .device_tracker
            .register_gamepad_info(GamepadInfo::with_family(
                GamepadId(8),
                "Xbox Wireless Controller",
                GamepadFamily::Xbox,
            ));
        input.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(8) });
    }
    app.step_fixed_ticks(1);
    {
        let ui = app
            .resources()
            .get::<UiRuntime>()
            .expect("UiRuntime must exist");
        assert_eq!(ui.stack.input_source(), UiInputSourceKind::Gamepad);
        assert_eq!(ui.prompt_glyphs.active_source(), UiInputSourceKind::Xbox);
        let glyph_state = app
            .resources()
            .get::<ActivePromptGlyphState>()
            .expect("ActivePromptGlyphState must exist");
        assert_eq!(
            glyph_state.style,
            PromptGlyphStyle::Gamepad(GamepadFamily::Xbox)
        );
        assert_eq!(glyph_state.family_tag, "Xbox");
    }

    app.step_fixed_ticks(20);
    {
        let input = app
            .resources_mut()
            .get_mut::<InputRuntime>()
            .expect("InputRuntime must exist");
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
    }
    app.step_fixed_ticks(1);

    let ui = app
        .resources()
        .get::<UiRuntime>()
        .expect("UiRuntime must exist");
    assert_eq!(ui.stack.input_source(), UiInputSourceKind::KeyboardMouse);
    assert_eq!(
        ui.prompt_glyphs.active_source(),
        UiInputSourceKind::KeyboardMouse
    );
    let glyph_state = app
        .resources()
        .get::<ActivePromptGlyphState>()
        .expect("ActivePromptGlyphState must exist");
    assert_eq!(glyph_state.input_source, UiInputSourceKind::KeyboardMouse);
    assert_eq!(glyph_state.style, PromptGlyphStyle::KeyboardMouse);
    assert_eq!(glyph_state.family_tag, "KeyboardMouse");
}

fn run_bridge_determinism_scenario(include_ui: bool) -> unbound_engine::core::LayeredWorldHash {
    let mut cfg = StandardEngineConfig::headless(0xE3_241_999);
    cfg.include_ui = include_ui;
    let mut app = assemble_standard_app(cfg);
    configure_bridge_routes(&mut app);

    if !include_ui {
        assert!(app.resources().get::<UiRuntime>().is_none());
    }

    {
        let input = app
            .resources_mut()
            .get_mut::<InputRuntime>()
            .expect("InputRuntime must exist");
        input
            .device_tracker
            .register_gamepad_info(GamepadInfo::with_family(
                GamepadId(3),
                "DualSense",
                GamepadFamily::PlayStation,
            ));
        input.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(3) });
    }

    app.world_mut().spawn((
        Transform::from_xyz(1.0, 2.0, 3.0).with_yaw(0.5),
        RigidBody::dynamic(),
        Collider::ball(0.4),
        build_animated_skeleton_with_events(),
    ));

    app.step_fixed_ticks(16);

    if !include_ui {
        assert!(app.resources().get::<UiRuntime>().is_none());
        let glyph_state = app
            .resources()
            .get::<ActivePromptGlyphState>()
            .expect("ActivePromptGlyphState must exist");
        assert_eq!(glyph_state, &ActivePromptGlyphState::default());
    }

    compute_layered_world_hash(&app)
}

#[test]
fn headless_without_ui_degrades_safely_and_layered_world_hash_is_bit_exact() {
    let headless_a = run_bridge_determinism_scenario(false);
    let headless_b = run_bridge_determinism_scenario(false);
    assert_eq!(headless_a.ecs_hash, headless_b.ecs_hash);
    assert_eq!(headless_a.physics_hash, headless_b.physics_hash);
    assert_eq!(headless_a.nav_hash, headless_b.nav_hash);
    assert_eq!(headless_a.input_hash, headless_b.input_hash);
    assert_eq!(headless_a.rng_clock_hash, headless_b.rng_clock_hash);
    assert_eq!(headless_a.animation_hash, headless_b.animation_hash);
    assert_eq!(headless_a.world_hash, headless_b.world_hash);
    assert_eq!(headless_a, headless_b);

    let with_ui_a = run_bridge_determinism_scenario(true);
    let with_ui_b = run_bridge_determinism_scenario(true);
    assert_eq!(with_ui_a, with_ui_b);
}
