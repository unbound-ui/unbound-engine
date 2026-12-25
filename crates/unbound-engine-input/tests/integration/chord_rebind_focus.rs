//! Integration tests covering window focus-loss release synthesis, integer `sim_tick`
//! chord/combo buffering, modal `swallowed_until_released` interaction, context-scoped
//! action rebinding with RON roundtrips, and PIE zero-leak rollback.

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::{PieParticipant, Vec2};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionKind, ActionMap, ActionRebindProfile, BindingConflict,
    BindingPatch, BindingSource, ChordComboRecognizer, ChordDefinition, ChordMatch, ComboId,
    ComboMatch, ComboRule, DeadzoneConfig, DigitalBinding, GamepadAxis, GamepadButton, GamepadId,
    InputContext, InputContextId, InputContextStack, InputError, InputRuntime, KeyCode,
    MouseButton, PhysicalInput, RawInputEvent,
};

#[test]
fn window_focus_loss_synthesizes_releases_and_prevents_sticky_inputs() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let fire_id = ActionId::from_name("fire");
    let throttle_id = ActionId::from_name("throttle");

    let gameplay_id = InputContextId(1);
    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::composite_axis_2d(
            move_id,
            DigitalBinding::Key(KeyCode::KeyW),
            DigitalBinding::Key(KeyCode::KeyS),
            DigitalBinding::Key(KeyCode::KeyA),
            DigitalBinding::Key(KeyCode::KeyD),
        ))
        .add_binding(ActionBinding::key(jump_id, KeyCode::Space))
        .add_binding(ActionBinding::gamepad_button(jump_id, GamepadButton::South))
        .add_binding(ActionBinding::mouse(fire_id, MouseButton::Left))
        .add_binding(ActionBinding::gamepad_axis(
            throttle_id,
            GamepadAxis::RightTrigger,
            false,
            DeadzoneConfig::new(0.1, 0.95),
        ));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    let mut stack = InputContextStack::new();
    stack.push(gameplay_id);

    let mut runtime = InputRuntime::new(map, stack);

    // Tick 0: hold W, D, Space, Left mouse button, Gamepad South, and RightTrigger axis.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyW,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyD,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::GamepadButton {
        id: GamepadId(0),
        button: GamepadButton::South,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::RightTrigger,
        value: 0.8,
    });
    runtime.push_raw(RawInputEvent::MouseDelta {
        delta: Vec2::new(12.0, -4.0),
    });

    let snap0 = runtime.step_fixed_tick(0, true);
    assert!(snap0.is_pressed(jump_id) && snap0.just_pressed(jump_id));
    assert!(snap0.is_pressed(fire_id) && snap0.just_pressed(fire_id));
    assert!(snap0.axis_2d(move_id).length() > 0.99);
    assert!(snap0.axis_1d(throttle_id) > 0.5);

    // Swallow Left mouse button before focus loss to verify focus loss clears swallow cleanly
    // without emitting a spurious just_released for a swallowed button.
    runtime
        .context_stack
        .swallow_until_released(DigitalBinding::Mouse(MouseButton::Left));

    // Tick 1: host window loses focus -> synthesize releases for all held inputs & zero axes.
    runtime.on_focus_lost();
    let snap1 = runtime.step_fixed_tick(1, true);
    assert!(!snap1.is_pressed(jump_id));
    assert!(snap1.just_released(jump_id));
    assert!(!snap1.is_pressed(fire_id));
    assert!(!snap1.just_released(fire_id));
    assert_eq!(snap1.axis_2d(move_id), Vec2::ZERO);
    assert_eq!(snap1.axis_1d(throttle_id), 0.0);
    assert_eq!(runtime.queue.mouse_delta(), Vec2::ZERO);
    assert!(
        !runtime
            .context_stack
            .is_swallowed(DigitalBinding::Mouse(MouseButton::Left))
    );

    // Tick 2: no sticky keys or lingering release edges remain.
    let snap2 = runtime.step_fixed_tick(2, true);
    assert!(!snap2.is_pressed(jump_id));
    assert!(!snap2.just_pressed(jump_id));
    assert!(!snap2.just_released(jump_id));
    assert_eq!(snap2.axis_2d(move_id), Vec2::ZERO);

    // Tick 3: focus regained and fresh press works normally.
    runtime.on_focus_gained();
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let snap3 = runtime.step_fixed_tick(3, true);
    assert!(snap3.is_pressed(jump_id) && snap3.just_pressed(jump_id));
}

#[test]
fn chord_combo_priority_consumption_holdback_and_anti_duplicate() {
    let a = ActionId::from_name("btn_a");
    let b = ActionId::from_name("btn_b");
    let c = ActionId::from_name("btn_c");
    let d = ActionId::from_name("btn_d");

    let chord_abc = ComboId::from_name("ultimate_chord");
    let chord_ab = ComboId::from_name("heavy_chord");
    let combo_acd = ComboId::from_name("triple_sequence");

    let mut rec = ChordComboRecognizer::with_buffer_window(8);
    rec.register_chord(ChordDefinition::new(chord_abc, vec![a, b, c], 2, 200));
    rec.register_chord(ChordDefinition::new(chord_ab, vec![a, b], 2, 100));
    rec.register_combo(ComboRule::new(combo_acd, vec![a, c, d], 5, 50).with_max_total_ticks(8));

    // 1. Higher-priority 3-key chord beats 2-key chord on same tick and suppresses single keys.
    rec.push_action(a, 10);
    rec.push_action(b, 10);
    rec.push_action(c, 10);
    let r10 = rec.resolve_tick(10);
    assert_eq!(
        r10.chords,
        vec![ChordMatch {
            chord_id: chord_abc,
            first_tick: 10,
            triggered_tick: 10,
            action_count: 3,
            priority: 200,
        }]
    );
    assert!(r10.combos.is_empty());
    assert!(r10.single_actions.is_empty());
    assert!(!rec.consume_buffered_action(a, 10, 8));
    assert!(!rec.consume_buffered_action(b, 10, 8));
    assert!(!rec.consume_buffered_action(c, 10, 8));

    // Re-resolving the same tick or advancing without new inputs must NEVER re-trigger.
    assert!(rec.resolve_tick(10).chords.is_empty());
    assert!(rec.resolve_tick(11).chords.is_empty());

    // 2. Staggered 2-key chord within window_ticks (tick 20 + tick 21 <= 2):
    //    `a` is held back at tick 20 so it never misfires as a single key before `b` arrives.
    rec.push_action(a, 20);
    let r20 = rec.resolve_tick(20);
    assert!(r20.chords.is_empty());
    assert!(r20.single_actions.is_empty());
    assert!(!rec.is_action_buffered(a, 20, 8));

    rec.push_action(b, 21);
    let r21 = rec.resolve_tick(21);
    assert_eq!(
        r21.chords,
        vec![ChordMatch {
            chord_id: chord_ab,
            first_tick: 20,
            triggered_tick: 21,
            action_count: 2,
            priority: 100,
        }]
    );
    assert!(r21.single_actions.is_empty());

    // 3. Single press with no chord partner is released once after grace window expires.
    rec.push_action(a, 40);
    assert!(rec.resolve_tick(40).single_actions.is_empty());
    assert!(rec.resolve_tick(41).single_actions.is_empty());
    let r42 = rec.resolve_tick(42);
    assert_eq!(r42.single_actions, vec![a]);
    // Strict anti-duplicate single dispatch on tick 43.
    assert!(rec.resolve_tick(43).single_actions.is_empty());
    // Explicit buffer consumption succeeds exactly once.
    assert!(rec.consume_buffered_action(a, 43, 8));
    assert!(!rec.consume_buffered_action(a, 43, 8));

    // 4. Combo sequence [a, c, d] completes within max_gap_ticks (5) and max_total_ticks (8),
    //    consumes its presses, and rejects duplicate firing.
    rec.push_action(a, 100);
    let _ = rec.resolve_tick(100);
    rec.push_action(c, 104);
    let _ = rec.resolve_tick(104);
    rec.push_action(d, 108);
    let r108 = rec.resolve_tick(108);
    assert_eq!(
        r108.combos,
        vec![ComboMatch {
            combo_id: combo_acd,
            start_tick: 100,
            triggered_tick: 108,
            step_count: 3,
        }]
    );
    assert!(r108.single_actions.is_empty());
    assert!(rec.resolve_tick(108).combos.is_empty());
    assert!(rec.resolve_tick(109).combos.is_empty());

    // Exceeding max_total_ticks (gap 5 + gap 4 = 9 > 8) fails to trigger combo.
    rec.push_action(a, 200);
    let _ = rec.resolve_tick(200);
    rec.push_action(c, 205);
    let _ = rec.resolve_tick(205);
    rec.push_action(d, 209);
    assert!(rec.resolve_tick(209).combos.is_empty());
}

#[test]
fn modal_ui_swallowed_until_released_blocks_combo_and_chord_leakage() {
    let ui_confirm = ActionId::from_name("ui_confirm");
    let attack = ActionId::from_name("attack");
    let guard = ActionId::from_name("guard");
    let parry_chord = ComboId::from_name("parry_chord");

    let gameplay_id = InputContextId(1);
    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::key(attack, KeyCode::Space))
        .add_binding(ActionBinding::key(guard, KeyCode::KeyJ));

    let modal_id = InputContextId(2);
    let mut modal = InputContext::new(modal_id, "modal_dialog", 100, true);
    modal.add_binding(ActionBinding::key(ui_confirm, KeyCode::Space));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    map.insert_context(modal);

    let mut stack = InputContextStack::new();
    stack.push(gameplay_id);
    stack.push(modal_id);

    let mut runtime = InputRuntime::new(map, stack);
    runtime.chord_combo.register_chord(ChordDefinition::new(
        parry_chord,
        vec![attack, guard],
        2,
        100,
    ));

    // Tick 0: modal active; Space confirms dialog and is NOT seen by gameplay or chord buffer.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let d0 = runtime.step_fixed_tick_with_dispatch(0, true);
    assert!(runtime.current_snapshot.just_pressed(ui_confirm));
    assert!(!runtime.current_snapshot.is_pressed(attack));
    assert!(d0.chords.is_empty());
    assert!(!runtime.buffer.is_buffered(attack, 0, 8));

    // Modal closes on Space and marks Space swallowed until physically released.
    runtime.context_stack.pop();
    runtime
        .context_stack
        .swallow_until_released(DigitalBinding::Key(KeyCode::Space));

    // Tick 1: Space is still held while player presses J (`guard`).
    // Swallowed Space must NOT leak into `attack` or complete `parry_chord`.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyJ,
        pressed: true,
    });
    let d1 = runtime.step_fixed_tick_with_dispatch(1, true);
    assert!(!runtime.current_snapshot.is_pressed(attack));
    assert!(runtime.current_snapshot.just_pressed(guard));
    assert!(d1.chords.is_empty());
    assert!(!runtime.buffer.is_buffered(attack, 1, 8));

    // Tick 2: player releases Space and J -> swallow lock is cleared.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyJ,
        pressed: false,
    });
    let _ = runtime.step_fixed_tick_with_dispatch(2, true);
    assert!(
        !runtime
            .context_stack
            .is_swallowed(DigitalBinding::Key(KeyCode::Space))
    );

    // Tick 3: `guard` pressed at tick 1 clears its 2-tick chord grace window and dispatches once
    // as a single action (never completing `parry_chord` because `Space` was swallowed).
    let d3 = runtime.step_fixed_tick_with_dispatch(3, true);
    assert!(d3.chords.is_empty());
    assert_eq!(d3.single_actions, vec![guard]);

    // Tick 5: fresh Space + J press triggers `parry_chord` cleanly with zero single-key misfire.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyJ,
        pressed: true,
    });
    let d5 = runtime.step_fixed_tick_with_dispatch(5, true);
    assert_eq!(d5.chords.len(), 1);
    assert_eq!(d5.chords[0].chord_id, parry_chord);
    assert!(d5.single_actions.is_empty());
}

#[test]
fn runtime_action_rebind_context_scoped_conflicts_restore_defaults_and_ron_roundtrip() {
    let move_id = ActionId::from_name("move");
    let lean_id = ActionId::from_name("lean");
    let throttle_id = ActionId::from_name("throttle");
    let jump_id = ActionId::from_name("jump");
    let attack_id = ActionId::from_name("attack");
    let confirm_id = ActionId::from_name("menu_confirm");

    let gameplay_id = InputContextId(1);
    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::composite_axis_2d(
            move_id,
            DigitalBinding::Key(KeyCode::KeyW),
            DigitalBinding::Key(KeyCode::KeyS),
            DigitalBinding::Key(KeyCode::KeyA),
            DigitalBinding::Key(KeyCode::KeyD),
        ))
        .add_binding(ActionBinding::gamepad_stick_2d(
            move_id,
            GamepadAxis::LeftStickX,
            GamepadAxis::LeftStickY,
            false,
            true,
            DeadzoneConfig::new(0.15, 0.95),
        ))
        .add_binding(ActionBinding::composite_axis_1d(
            lean_id,
            DigitalBinding::Key(KeyCode::KeyQ),
            DigitalBinding::Key(KeyCode::KeyE),
        ))
        .add_binding(ActionBinding::gamepad_axis(
            throttle_id,
            GamepadAxis::RightTrigger,
            false,
            DeadzoneConfig::new(0.1, 0.9),
        ))
        .add_binding(ActionBinding::key(jump_id, KeyCode::Space))
        .add_binding(ActionBinding::mouse(attack_id, MouseButton::Left));

    let menu_id = InputContextId(2);
    let mut menu = InputContext::new(menu_id, "menu \"overlay\"", 100, true);
    menu.add_binding(ActionBinding::key(confirm_id, KeyCode::Enter));

    let mut defaults = ActionMap::new();
    defaults.insert_context(gameplay);
    defaults.insert_context(menu);

    let mut profile = ActionRebindProfile::new(defaults.clone());

    // 1. Scoped conflict inside `gameplay`: rebinding `jump` to `KeyW` collides with `move`'s
    //    CompositeAxis2D and MUST return a structured conflict without mutating `active`.
    let before_conflict = profile.active().clone();
    let err = profile.rebind(
        gameplay_id,
        jump_id,
        ActionKind::Digital,
        0,
        BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyW)),
    );
    assert_eq!(
        err,
        Err(InputError::BindingConflict {
            conflicts: vec![BindingConflict {
                context_id: gameplay_id,
                existing_action: move_id,
                existing_slot: 0,
                existing_source: BindingSource::CompositeAxis2D {
                    up: DigitalBinding::Key(KeyCode::KeyW),
                    down: DigitalBinding::Key(KeyCode::KeyS),
                    left: DigitalBinding::Key(KeyCode::KeyA),
                    right: DigitalBinding::Key(KeyCode::KeyD),
                },
                conflicting_input: PhysicalInput::Digital(DigitalBinding::Key(KeyCode::KeyW)),
            }],
        })
    );
    assert_eq!(profile.active(), &before_conflict);

    // 2. Different InputContext scope (`menu`): binding `menu_confirm` to `KeyW` has ZERO conflict.
    assert_eq!(
        profile.rebind(
            menu_id,
            confirm_id,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyW)),
        ),
        Ok(())
    );

    // 3. Conflict-free rebind in `gameplay` + unbinding `attack` slot 0.
    assert_eq!(
        profile.rebind(
            gameplay_id,
            jump_id,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyK)),
        ),
        Ok(())
    );
    assert_eq!(profile.unbind(gameplay_id, attack_id, 0), Ok(true));

    // 4. Deterministic RON roundtrip for full ActionMap and differential BindingPatch.
    let map_ron = profile.to_ron();
    let parsed_map =
        ActionMap::from_ron(&map_ron).unwrap_or_else(|e| panic!("ActionMap::from_ron failed: {e}"));
    assert_eq!(&parsed_map, profile.active());
    assert_eq!(parsed_map.to_ron(), map_ron);

    let patch_ron = profile.to_ron_patch();
    let parsed_patch = BindingPatch::from_ron(&patch_ron)
        .unwrap_or_else(|e| panic!("BindingPatch::from_ron failed: {e}"));
    assert_eq!(parsed_patch, profile.diff_patch());
    assert_eq!(parsed_patch.to_ron(), patch_ron);

    let rebuilt_profile = ActionRebindProfile::from_ron_patch(defaults.clone(), &patch_ron)
        .unwrap_or_else(|e| panic!("ActionRebindProfile::from_ron_patch failed: {e}"));
    assert_eq!(rebuilt_profile.active(), profile.active());

    // Malformed RON must return structured InvalidRonConfig error.
    assert!(matches!(
        ActionMap::from_ron("ActionMap(contexts: [Broken()])"),
        Err(InputError::InvalidRonConfig { .. })
    ));

    // 5. Per-context restore and one-click full restore back to exact defaults.
    assert!(profile.restore_context_defaults(gameplay_id));
    assert_eq!(
        profile.active().context(gameplay_id),
        defaults.context(gameplay_id)
    );
    assert_ne!(profile.active().context(menu_id), defaults.context(menu_id));

    profile.restore_defaults();
    assert_eq!(profile.active(), &defaults);
    assert!(profile.diff_patch().overrides.is_empty());
}

#[test]
fn pie_exit_zero_leak_for_chord_combo_and_input_runtime_with_rebind_and_panic() {
    let attack = ActionId::from_name("attack");
    let guard = ActionId::from_name("guard");
    let special = ActionId::from_name("special");
    let chord_id = ComboId::from_name("parry_chord");
    let temp_chord_id = ComboId::from_name("pie_temp_chord");

    // 1. Standalone ChordComboRecognizer PieParticipant zero-leak check.
    let mut standalone = ChordComboRecognizer::with_buffer_window(6);
    standalone.register_chord(ChordDefinition::new(chord_id, vec![attack, guard], 2, 100));
    let standalone_pre_hash = standalone.state_hash();

    {
        let participant: &mut dyn PieParticipant = &mut standalone;
        assert_eq!(participant.participant_name(), "input_chord_combo");
        participant.capture_pie_snapshot();
    }

    standalone.register_chord(ChordDefinition::new(
        temp_chord_id,
        vec![attack, special],
        3,
        150,
    ));
    standalone.push_action(attack, 10);
    let _ = standalone.resolve_tick(10);
    assert_ne!(standalone.state_hash(), standalone_pre_hash);
    assert_eq!(standalone.buffered_event_count(), 1);

    {
        let participant: &mut dyn PieParticipant = &mut standalone;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    assert_eq!(standalone.buffered_event_count(), 0);
    assert_eq!(standalone.chord_count(), 1);
    assert_eq!(standalone.state_hash(), standalone_pre_hash);

    // 2. Full InputRuntime PieParticipant zero-leak check across normal exit and panic rollback.
    let gameplay_id = InputContextId(1);
    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::key(attack, KeyCode::Space))
        .add_binding(ActionBinding::key(guard, KeyCode::KeyJ));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    let mut stack = InputContextStack::new();
    stack.push(gameplay_id);

    let mut runtime = InputRuntime::new(map, stack);
    runtime
        .chord_combo
        .register_chord(ChordDefinition::new(chord_id, vec![attack, guard], 2, 100));

    let pre_enter_hash = runtime.state_hash();

    let mutate_in_pie = |rt: &mut InputRuntime| {
        assert_eq!(
            rt.action_map.rebind_action(
                gameplay_id,
                attack,
                ActionKind::Digital,
                0,
                BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyF)),
            ),
            Ok(())
        );
        rt.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyF,
            pressed: true,
        });
        let _ = rt.step_fixed_tick_with_dispatch(5, true);
        rt.chord_combo.register_chord(ChordDefinition::new(
            temp_chord_id,
            vec![attack, special],
            2,
            120,
        ));
    };

    // Normal PIE session exit.
    runtime.capture_pie_snapshot();
    mutate_in_pie(&mut runtime);
    assert_ne!(runtime.state_hash(), pre_enter_hash);
    assert_eq!(runtime.chord_combo.buffered_event_count(), 1);

    <InputRuntime as PieParticipant>::reset_pie_state(&mut runtime);
    runtime.restore_pie_snapshot();
    assert_eq!(runtime.chord_combo.buffered_event_count(), 0);
    assert_eq!(runtime.chord_combo.chord_count(), 1);
    assert_eq!(runtime.state_hash(), pre_enter_hash);

    // Panicked PIE session caught by catch_unwind still rolls back cleanly.
    runtime.capture_pie_snapshot();
    let caught = catch_unwind(AssertUnwindSafe(|| {
        mutate_in_pie(&mut runtime);
        panic!("simulated panic mid-PIE with active chord buffer");
    }));
    assert!(caught.is_err());

    <InputRuntime as PieParticipant>::reset_pie_state(&mut runtime);
    runtime.restore_pie_snapshot();
    assert_eq!(runtime.chord_combo.buffered_event_count(), 0);
    assert_eq!(runtime.chord_combo.chord_count(), 1);
    assert_eq!(runtime.state_hash(), pre_enter_hash);

    // Ensure no stale `attack` press leaked from PIE: pressing `guard` alone must not fire chord.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyJ,
        pressed: true,
    });
    let post_pie = runtime.step_fixed_tick_with_dispatch(6, true);
    assert!(post_pie.chords.is_empty());
}
