use unbound_engine_input::{
    ActionBinding, ActionId, ActionKind, ActionMap, BindingSource, ComboId, ComboMatcherRule,
    ComboSequenceMatcher, ComboStep, DigitalBinding, GamepadButton, GamepadId, InputBuffer,
    InputContext, InputContextId, InputContextStack, InputError, InputRuntime, InputSourceKind,
    KeyCode, MouseButton, RawInputEvent, RemapProfile,
};

fn build_combat_defaults() -> (
    ActionMap,
    InputContextId,
    ActionId,
    ActionId,
    ActionId,
    ActionId,
) {
    let ctx_id = InputContextId(10);
    let light = ActionId::from_name("combat_light");
    let heavy = ActionId::from_name("combat_heavy");
    let special = ActionId::from_name("combat_special");
    let dodge = ActionId::from_name("combat_dodge");

    let mut ctx = InputContext::new(ctx_id, "combat", 10, false);
    ctx.add_binding(ActionBinding::mouse(light, MouseButton::Left))
        .add_binding(ActionBinding::gamepad_button(light, GamepadButton::West))
        .add_binding(ActionBinding::mouse(heavy, MouseButton::Right))
        .add_binding(ActionBinding::gamepad_button(heavy, GamepadButton::North))
        .add_binding(ActionBinding::key(special, KeyCode::KeyE))
        .add_binding(ActionBinding::gamepad_button(
            special,
            GamepadButton::RightBumper,
        ))
        .add_binding(ActionBinding::key(dodge, KeyCode::Space))
        .add_binding(ActionBinding::gamepad_button(dodge, GamepadButton::East));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    (map, ctx_id, light, heavy, special, dodge)
}

#[test]
fn multi_device_rebind_conflict_resolution_ron_roundtrip_and_fallback() {
    let (defaults, ctx_id, light, heavy, special, dodge) = build_combat_defaults();
    let mut profile = RemapProfile::new("pro_combat", defaults.clone())
        .unwrap_or_else(|err| panic!("RemapProfile::new failed: {err}"));

    let kb_slot = profile
        .rebind_for_device(
            ctx_id,
            special,
            ActionKind::Digital,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyQ)),
        )
        .unwrap_or_else(|err| panic!("rebind_for_device kb failed: {err}"));
    assert_eq!(kb_slot, 0);

    let pad_slot = profile
        .rebind_for_device(
            ctx_id,
            dodge,
            ActionKind::Digital,
            BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::South)),
        )
        .unwrap_or_else(|err| panic!("rebind_for_device pad failed: {err}"));
    assert_eq!(pad_slot, 1);

    let swap_conflict = profile
        .rebind_swap(
            ctx_id,
            light,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Mouse(MouseButton::Right)),
        )
        .unwrap_or_else(|err| panic!("rebind_swap failed: {err}"));
    assert!(swap_conflict.is_some());
    assert!(profile.detect_all_same_context_conflicts().is_empty());
    assert_eq!(
        profile.bindings_for_action_on_device(ctx_id, light, InputSourceKind::KeyboardMouse)[0]
            .1
            .source,
        BindingSource::Digital(DigitalBinding::Mouse(MouseButton::Right))
    );
    assert_eq!(
        profile.bindings_for_action_on_device(ctx_id, heavy, InputSourceKind::KeyboardMouse)[0]
            .1
            .source,
        BindingSource::Digital(DigitalBinding::Mouse(MouseButton::Left))
    );

    let cleared = profile
        .rebind_clear_conflicts(
            ctx_id,
            special,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
        )
        .unwrap_or_else(|err| panic!("rebind_clear_conflicts failed: {err}"));
    assert_eq!(cleared.len(), 1);
    assert_eq!(cleared[0].existing_action, dodge);
    assert!(
        profile
            .bindings_for_action_on_device(ctx_id, dodge, InputSourceKind::KeyboardMouse)
            .is_empty()
    );
    assert_eq!(
        profile
            .bindings_for_action_on_device(ctx_id, dodge, InputSourceKind::Gamepad)
            .len(),
        1
    );

    let ron = profile.to_ron();
    let (reloaded, err) =
        RemapProfile::from_ron_checked_or_default(defaults.clone(), "fallback", &ron)
            .unwrap_or_else(|e| panic!("from_ron_checked_or_default failed: {e}"));
    assert!(err.is_none());
    assert_eq!(reloaded, profile);
    assert_eq!(reloaded.state_hash_blake3(), profile.state_hash_blake3());

    let bad_version = r#"RemapProfile(
        schema_version: 42,
        profile_name: "bad",
        overrides: [],
    )"#;
    let (fallback, fallback_err) =
        RemapProfile::from_ron_checked_or_default(defaults.clone(), "default_combat", bad_version)
            .unwrap_or_else(|e| panic!("fallback failed: {e}"));
    assert!(matches!(
        fallback_err,
        Some(InputError::UnsupportedRemapProfileVersion {
            found: 42,
            expected: 1
        })
    ));
    assert_eq!(fallback.active(), &defaults);
    assert!(!fallback.is_customized());

    assert!(profile.restore_device_defaults(ctx_id, InputSourceKind::KeyboardMouse));
    assert_eq!(
        profile
            .bindings_for_action_on_device(ctx_id, dodge, InputSourceKind::KeyboardMouse)
            .len(),
        1
    );
    assert_eq!(
        profile.bindings_for_action_on_device(ctx_id, dodge, InputSourceKind::Gamepad)[0]
            .1
            .source,
        BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::South))
    );
}

#[test]
fn end_to_end_rebind_input_buffer_combo_matcher_dual_run_determinism() {
    let run_simulation = || {
        let (defaults, ctx_id, light, heavy, special, dodge) = build_combat_defaults();
        let mut profile = RemapProfile::new("fighter_profile", defaults.clone())
            .unwrap_or_else(|err| panic!("RemapProfile::new failed: {err}"));
        let _ = profile
            .rebind_for_device(
                ctx_id,
                special,
                ActionKind::Digital,
                BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyF)),
            )
            .unwrap_or_else(|err| panic!("rebind_for_device failed: {err}"));

        let ron = profile.to_ron();
        let loaded = RemapProfile::from_ron_checked(defaults, &ron)
            .unwrap_or_else(|err| panic!("from_ron_checked failed: {err}"));

        let mut stack = InputContextStack::new();
        stack.push(ctx_id);
        let mut runtime = InputRuntime::new(loaded.active().clone(), stack);

        let mut buffer = InputBuffer::with_window(6);
        buffer.set_action_window(dodge, 4);

        let mut matcher = ComboSequenceMatcher::new();
        let triple_id = ComboId::from_name("light_heavy_special");
        matcher.register_rule(
            ComboMatcherRule::new(
                triple_id,
                vec![
                    ComboStep::new(light, 0),
                    ComboStep::new(heavy, 5),
                    ComboStep::new(special, 6),
                ],
                150,
            )
            .with_max_total_ticks(10)
            .with_max_intervening_actions(1)
            .with_cooldown_ticks(8),
        );

        let mut combo_events = Vec::new();
        let mut buffer_hits = Vec::new();

        for tick in 0..=30_u64 {
            match tick {
                2 => runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                }),
                3 => runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                }),
                4 => runtime.push_raw(RawInputEvent::GamepadButton {
                    id: GamepadId(0),
                    button: GamepadButton::East,
                    pressed: true,
                }),
                5 => runtime.push_raw(RawInputEvent::GamepadButton {
                    id: GamepadId(0),
                    button: GamepadButton::East,
                    pressed: false,
                }),
                6 => runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: true,
                }),
                7 => runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: false,
                }),
                10 => runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyF,
                    pressed: true,
                }),
                11 => runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyF,
                    pressed: false,
                }),
                20 => runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                }),
                21 => runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                }),
                _ => {}
            }

            let snap = runtime.step_fixed_tick(tick, true).clone();
            let _ = buffer.record_snapshot(&snap);
            combo_events.extend(matcher.feed_snapshot(&snap));

            if tick == 8 {
                buffer_hits.push((tick, buffer.consume(dodge, tick)));
            }
            if tick == 25 {
                buffer_hits.push((tick, buffer.consume(dodge, tick)));
            }
        }

        assert_eq!(combo_events.len(), 1);
        assert_eq!(combo_events[0].combo_id, triple_id);
        assert_eq!(combo_events[0].start_tick, 2);
        assert_eq!(combo_events[0].triggered_tick, 10);
        assert_eq!(combo_events[0].intervening_count, 1);

        assert!(buffer_hits[0].1.is_some());
        assert!(buffer_hits[1].1.is_none());

        (
            combo_events,
            buffer_hits,
            loaded.state_hash_blake3(),
            runtime.runtime_hash(),
            runtime.input_layer_hash(),
            buffer.state_hash_blake3(),
            matcher.state_hash_blake3(),
        )
    };

    assert_eq!(run_simulation(), run_simulation());
}
