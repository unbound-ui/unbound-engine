use unbound_engine_core::{
    DeterministicRng, HashLayer, TimeMachineError, TimeMachineParticipant, Vec2,
    capture_keyframe_from_participants, restore_keyframe_to_participants,
};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionKind, ActionMap, AnalogDeadzoneConfig, BindingSource,
    ChordDefinition, ComboId, ComboMatcherRule, ComboRule, ComboSequenceMatcher, ComboStep,
    DeadzoneConfig, DeadzonePreset, DeadzoneShape, DeviceSwitchConfig, DigitalBinding, GamepadAxis,
    GamepadButton, GamepadFamily, GamepadId, GamepadInfo, GamepadLifecycleEvent, HapticCommand,
    HapticTarget, HoldToToggleRule, InputBuffer, InputContext, InputContextId, InputContextStack,
    InputError, InputRuntime, InputSourceKind, KeyCode, MouseButton, PromptGlyphStyle,
    RawInputEvent, RemapProfile, ResponseCurve, RumbleEnvelope, StickResponseConfig,
    ToggleFocusPolicy, apply_axis1d_deadzone, apply_radial_deadzone_and_normalize, canonical_f32,
    sanitize_raw_input_event,
};

struct CombatActions {
    gameplay_ctx: InputContextId,
    modal_ctx: InputContextId,
    move_action: ActionId,
    throttle_action: ActionId,
    jump_action: ActionId,
    dash_action: ActionId,
    light_action: ActionId,
    heavy_action: ActionId,
    special_action: ActionId,
    confirm_action: ActionId,
}

fn build_rich_combat_map() -> (ActionMap, CombatActions) {
    let ids = CombatActions {
        gameplay_ctx: InputContextId(1),
        modal_ctx: InputContextId(2),
        move_action: ActionId::from_name("stress_move"),
        throttle_action: ActionId::from_name("stress_throttle"),
        jump_action: ActionId::from_name("stress_jump"),
        dash_action: ActionId::from_name("stress_dash"),
        light_action: ActionId::from_name("stress_light"),
        heavy_action: ActionId::from_name("stress_heavy"),
        special_action: ActionId::from_name("stress_special"),
        confirm_action: ActionId::from_name("stress_confirm"),
    };

    let mut gameplay = InputContext::new(ids.gameplay_ctx, "gameplay", 0, false);
    gameplay
        .add_binding(ActionBinding::composite_axis_2d(
            ids.move_action,
            DigitalBinding::Key(KeyCode::KeyW),
            DigitalBinding::Key(KeyCode::KeyS),
            DigitalBinding::Key(KeyCode::KeyA),
            DigitalBinding::Key(KeyCode::KeyD),
        ))
        .add_binding(ActionBinding::gamepad_stick_2d(
            ids.move_action,
            GamepadAxis::LeftStickX,
            GamepadAxis::LeftStickY,
            false,
            false,
            DeadzoneConfig::new(0.15, 0.95),
        ))
        .add_binding(ActionBinding::gamepad_axis(
            ids.throttle_action,
            GamepadAxis::RightTrigger,
            false,
            DeadzoneConfig::new(0.10, 0.95),
        ))
        .add_binding(ActionBinding::key(ids.jump_action, KeyCode::Space))
        .add_binding(ActionBinding::gamepad_button(
            ids.jump_action,
            GamepadButton::South,
        ))
        .add_binding(ActionBinding::key(ids.dash_action, KeyCode::ShiftLeft))
        .add_binding(ActionBinding::gamepad_button(
            ids.dash_action,
            GamepadButton::East,
        ))
        .add_binding(ActionBinding::mouse(ids.light_action, MouseButton::Left))
        .add_binding(ActionBinding::gamepad_button(
            ids.light_action,
            GamepadButton::West,
        ))
        .add_binding(ActionBinding::mouse(ids.heavy_action, MouseButton::Right))
        .add_binding(ActionBinding::gamepad_button(
            ids.heavy_action,
            GamepadButton::North,
        ))
        .add_binding(ActionBinding::key(ids.special_action, KeyCode::KeyE))
        .add_binding(ActionBinding::gamepad_button(
            ids.special_action,
            GamepadButton::RightBumper,
        ));

    let mut modal = InputContext::new(ids.modal_ctx, "modal_ui", 100, true);
    modal
        .add_binding(ActionBinding::key(ids.confirm_action, KeyCode::Space))
        .add_binding(ActionBinding::gamepad_button(
            ids.confirm_action,
            GamepadButton::South,
        ));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    map.insert_context(modal);
    (map, ids)
}

#[test]
fn multi_device_hot_switch_cooldown_disconnect_fallback_and_remap_recovery() {
    let (defaults, ids) = build_rich_combat_map();

    let mut profile = RemapProfile::new("multi_device_stress", defaults.clone())
        .unwrap_or_else(|err| panic!("RemapProfile::new failed: {err}"));

    let kb_slot = profile
        .rebind_for_device(
            ids.gameplay_ctx,
            ids.special_action,
            ActionKind::Digital,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyQ)),
        )
        .unwrap_or_else(|err| panic!("rebind_for_device kb failed: {err}"));
    assert_eq!(kb_slot, 0);

    let pad_slot = profile
        .rebind_for_device(
            ids.gameplay_ctx,
            ids.special_action,
            ActionKind::Digital,
            BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::LeftBumper)),
        )
        .unwrap_or_else(|err| panic!("rebind_for_device pad failed: {err}"));
    assert_eq!(pad_slot, 1);

    let swapped = profile
        .rebind_swap(
            ids.gameplay_ctx,
            ids.dash_action,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
        )
        .unwrap_or_else(|err| panic!("rebind_swap failed: {err}"));
    assert!(swapped.is_some());
    assert!(profile.detect_all_same_context_conflicts().is_empty());

    let ron = profile.to_ron();
    let (reloaded, fallback_err) =
        RemapProfile::from_ron_checked_or_default(defaults.clone(), "safe_fallback", &ron)
            .unwrap_or_else(|err| panic!("from_ron_checked_or_default failed: {err}"));
    assert!(fallback_err.is_none());
    assert_eq!(reloaded, profile);
    assert_eq!(reloaded.state_hash_blake3(), profile.state_hash_blake3());

    let (fb_ver, err_ver) = RemapProfile::from_ron_checked_or_default(
        defaults.clone(),
        "safe_default",
        "RemapProfile(schema_version: 99, profile_name: \"v99\", overrides: [])",
    )
    .unwrap_or_else(|err| panic!("fallback version recovery failed: {err}"));
    assert!(matches!(
        err_ver,
        Some(InputError::UnsupportedRemapProfileVersion {
            found: 99,
            expected: 1
        })
    ));
    assert_eq!(fb_ver.active(), &defaults);
    assert!(!fb_ver.is_customized());

    for bad_ron in [
        "RemapProfile(schema_version: 1, profile_name: \"   \", overrides: [])",
        "not_valid_ron_at_all",
    ] {
        let (fallback, err_opt) =
            RemapProfile::from_ron_checked_or_default(defaults.clone(), "safe_default", bad_ron)
                .unwrap_or_else(|err| panic!("fallback recovery failed: {err}"));
        assert!(matches!(err_opt, Some(InputError::InvalidRonConfig { .. })));
        assert_eq!(fallback.active(), &defaults);
        assert!(!fallback.is_customized());
    }

    assert!(profile.restore_device_defaults(ids.gameplay_ctx, InputSourceKind::Gamepad));
    assert_eq!(
        profile.bindings_for_action_on_device(
            ids.gameplay_ctx,
            ids.special_action,
            InputSourceKind::KeyboardMouse
        )[0]
        .1
        .source,
        BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyQ))
    );
    assert_eq!(
        profile.bindings_for_action_on_device(
            ids.gameplay_ctx,
            ids.special_action,
            InputSourceKind::Gamepad
        )[0]
        .1
        .source,
        BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::RightBumper))
    );

    let mut stack = InputContextStack::new();
    stack.push(ids.gameplay_ctx);
    let mut runtime = InputRuntime::new(defaults, stack);
    profile.apply_to_runtime(&mut runtime);

    runtime
        .device_tracker
        .set_config(DeviceSwitchConfig::new(0.30, 6.0, 5));
    runtime
        .device_tracker
        .register_gamepad_info(GamepadInfo::new(
            GamepadId(1),
            "Xbox Wireless Controller",
            Some(GamepadFamily::VENDOR_MICROSOFT),
            Some(0x0B13),
        ));
    runtime
        .device_tracker
        .register_gamepad_info(GamepadInfo::new(
            GamepadId(2),
            "DualSense Wireless Controller",
            Some(GamepadFamily::VENDOR_SONY),
            Some(0x0CE6),
        ));
    runtime
        .device_tracker
        .register_gamepad_info(GamepadInfo::new(
            GamepadId(3),
            "Nintendo Switch Pro Controller",
            Some(GamepadFamily::VENDOR_NINTENDO),
            Some(0x2009),
        ));

    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(1) });
    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(2) });
    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(3) });
    let _ = runtime.step_fixed_tick(10, true);

    assert_eq!(runtime.device_tracker.connected_gamepad_count(), 3);
    assert_eq!(runtime.active_device().gamepad_id(), Some(GamepadId(3)));
    assert_eq!(
        runtime.prompt_glyph_style(),
        PromptGlyphStyle::Gamepad(GamepadFamily::Nintendo)
    );
    assert_eq!(runtime.device_tracker.lifecycle_events().len(), 3);

    // Below-threshold axis and mouse delta noise must not switch active device.
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(1),
        axis: GamepadAxis::LeftStickX,
        value: 0.29,
    });
    runtime.push_raw(RawInputEvent::MouseDelta {
        delta: Vec2::new(3.0, 3.0),
    });
    let _ = runtime.step_fixed_tick(11, true);
    assert_eq!(runtime.active_device().gamepad_id(), Some(GamepadId(3)));

    // Discrete keyboard press within 5-tick cooldown (12 - 10 = 2 < 5) must be gated.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyQ,
        pressed: true,
    });
    let snap12 = runtime.step_fixed_tick(12, true);
    assert!(snap12.just_pressed(ids.special_action));
    assert_eq!(runtime.active_device().gamepad_id(), Some(GamepadId(3)));

    // After cooldown expires (15 - 10 = 5 >= 5), keyboard press switches active device.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyQ,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyQ,
        pressed: true,
    });
    let _ = runtime.step_fixed_tick(15, true);
    assert!(runtime.active_device().is_keyboard_mouse());
    assert_eq!(
        runtime.prompt_glyph_style(),
        PromptGlyphStyle::KeyboardMouse
    );

    // Switch back to Gamepad 3 after cooldown and hold South on both Pad 3 and Pad 2.
    runtime.push_raw(RawInputEvent::GamepadButton {
        id: GamepadId(3),
        button: GamepadButton::South,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::GamepadButton {
        id: GamepadId(2),
        button: GamepadButton::South,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(3),
        axis: GamepadAxis::LeftStickX,
        value: 0.85,
    });
    runtime.submit_haptic(
        20,
        HapticCommand::new(HapticTarget::Gamepad(GamepadId(3)), 0.9, 0.4, 20),
    );
    let snap20 = runtime.step_fixed_tick(20, true);
    assert!(snap20.just_pressed(ids.jump_action));
    assert_eq!(runtime.active_device().gamepad_id(), Some(GamepadId(3)));
    assert!(runtime.haptics.level_for(GamepadId(3)).strong > 0.0);

    // Disconnect Pad 3 immediately (21 - 20 = 1 < 5): bypasses cooldown, falls back to Pad 1,
    // cancels Pad 3 haptics, and keeps jump held because Pad 2 still holds South.
    runtime.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(3) });
    let snap21 = runtime.step_fixed_tick(21, true);
    assert!(snap21.is_pressed(ids.jump_action));
    assert!(!snap21.just_released(ids.jump_action));
    assert_eq!(runtime.active_device().gamepad_id(), Some(GamepadId(1)));
    assert_eq!(
        runtime.prompt_glyph_style(),
        PromptGlyphStyle::Gamepad(GamepadFamily::Xbox)
    );
    assert_eq!(
        runtime.haptics.level_for(GamepadId(3)).strong.to_bits(),
        0.0_f32.to_bits()
    );
    assert!(matches!(
        runtime.device_tracker.lifecycle_events(),
        [GamepadLifecycleEvent::Disconnected {
            tick: 21,
            id: GamepadId(3),
            family: GamepadFamily::Nintendo,
            cleared_buttons: 1,
            cleared_axes: 1,
        }]
    ));

    // Disconnect Pad 2: last holder of South is gone -> jump must release cleanly.
    runtime.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(2) });
    let snap22 = runtime.step_fixed_tick(22, true);
    assert!(!snap22.is_pressed(ids.jump_action));
    assert!(snap22.just_released(ids.jump_action));
    assert_eq!(runtime.active_device().gamepad_id(), Some(GamepadId(1)));

    // Disconnect Pad 1: no gamepads remain -> active device falls back to KeyboardMouse.
    runtime.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(1) });
    let _ = runtime.step_fixed_tick(23, true);
    assert!(runtime.active_device().is_keyboard_mouse());
    assert_eq!(runtime.device_tracker.connected_gamepad_count(), 0);

    // Reconnect Pad 3: emits Reconnected and restores Nintendo glyph style.
    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(3) });
    let _ = runtime.step_fixed_tick(24, true);
    assert_eq!(runtime.active_device().gamepad_id(), Some(GamepadId(3)));
    assert_eq!(
        runtime.prompt_glyph_style(),
        PromptGlyphStyle::Gamepad(GamepadFamily::Nintendo)
    );
    assert!(matches!(
        runtime.device_tracker.lifecycle_events(),
        [GamepadLifecycleEvent::Reconnected {
            tick: 24,
            id: GamepadId(3),
            family: GamepadFamily::Nintendo,
        }]
    ));
}

#[test]
fn extreme_deadzone_and_non_finite_axis_input_guard() {
    let neg_zero_bits = (-0.0_f32).to_bits();
    let pos_zero_bits = 0.0_f32.to_bits();

    // Pathological DeadzoneConfig bounds must always sanitize to 0.0 <= inner < outer <= 1.0.
    let bad_dz_pairs = [
        (f32::NAN, f32::NAN),
        (f32::INFINITY, f32::NEG_INFINITY),
        (f32::NEG_INFINITY, f32::INFINITY),
        (-10.0, -5.0),
        (0.999, 0.1),
        (0.99, 0.99),
        (0.0, 0.0),
        (1.5, 2.5),
    ];
    for (raw_inner, raw_outer) in bad_dz_pairs {
        let cfg = DeadzoneConfig::new(raw_inner, raw_outer);
        assert!(cfg.inner.is_finite() && cfg.outer.is_finite());
        assert!(cfg.inner >= 0.0 && cfg.inner <= 0.99);
        assert!(cfg.outer > cfg.inner && cfg.outer <= 1.0);
    }

    let extreme_scalars = [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -0.0_f32,
        0.0_f32,
        f32::MIN_POSITIVE,
        -f32::MIN_POSITIVE,
        f32::EPSILON,
        -f32::EPSILON,
        0.15,
        -0.15,
        0.95,
        -0.95,
        1.0,
        -1.0,
        f32::MAX,
        f32::MIN,
    ];
    for &raw in &extreme_scalars {
        let out = apply_axis1d_deadzone(raw, DeadzoneConfig::new(0.15, 0.95));
        assert!(out.is_finite(), "axis1d non-finite for {raw:?}");
        assert!((-1.0..=1.0).contains(&out));
        assert_ne!(out.to_bits(), neg_zero_bits);
    }

    let extreme_vecs = [
        Vec2::new(f32::NAN, 0.5),
        Vec2::new(0.5, f32::NAN),
        Vec2::new(f32::NAN, f32::NAN),
        Vec2::new(f32::INFINITY, 0.0),
        Vec2::new(0.0, f32::NEG_INFINITY),
        Vec2::new(f32::INFINITY, f32::NEG_INFINITY),
        Vec2::new(-0.0, -0.0),
        Vec2::new(f32::MIN_POSITIVE, -f32::MIN_POSITIVE),
        Vec2::new(f32::MAX, f32::MAX),
        Vec2::new(f32::MIN, f32::MAX),
        Vec2::new(1e20, -1e20),
        Vec2::new(0.15, 0.0),
        Vec2::new(0.95, 0.0),
        Vec2::new(1.0, 1.0),
    ];

    let analog_configs = [
        AnalogDeadzoneConfig::new(f32::NAN, f32::INFINITY, f32::NAN),
        AnalogDeadzoneConfig::new(0.99, 0.99, 0.0),
        AnalogDeadzoneConfig::new(-2.0, 0.0, -5.0),
        AnalogDeadzoneConfig::new(0.2, 0.85, 100.0),
        AnalogDeadzoneConfig::new(0.0, 1.0, 0.001),
    ];
    for cfg in &analog_configs {
        for &v in &extreme_vecs {
            let out = cfg.remap_stick(v);
            assert!(out.x.is_finite() && out.y.is_finite());
            assert_ne!(out.x.to_bits(), neg_zero_bits);
            assert_ne!(out.y.to_bits(), neg_zero_bits);
            assert!(out.length() <= 1.0 + 1e-5);
        }
    }

    for &v in &extreme_vecs {
        let out = apply_radial_deadzone_and_normalize(v, DeadzoneConfig::new(0.2, 0.9));
        assert!(out.x.is_finite() && out.y.is_finite());
        assert_ne!(out.x.to_bits(), neg_zero_bits);
        assert_ne!(out.y.to_bits(), neg_zero_bits);
        assert!(out.length() <= 1.0 + 1e-5);
    }

    let presets = [
        DeadzonePreset::None,
        DeadzonePreset::Precise,
        DeadzonePreset::Standard,
        DeadzonePreset::Relaxed,
        DeadzonePreset::AxialStandard,
        DeadzonePreset::AxialRelaxed,
        DeadzonePreset::Custom {
            shape: DeadzoneShape::Radial,
            inner: f32::NAN,
            outer: f32::NEG_INFINITY,
        },
        DeadzonePreset::Custom {
            shape: DeadzoneShape::Axial,
            inner: 0.99,
            outer: 0.99,
        },
    ];
    let curves = [
        ResponseCurve::Linear,
        ResponseCurve::Quadratic,
        ResponseCurve::Cubic,
        ResponseCurve::SCurve,
    ];
    for preset in presets {
        for curve in curves {
            for sens in [f32::NAN, -1.0, 0.0, 0.5, 1.0, 100.0, f32::INFINITY] {
                let stick = StickResponseConfig::new(preset, curve)
                    .with_sensitivity(sens)
                    .with_invert(true, false);
                for &v in &extreme_vecs {
                    let out = stick.remap_stick_2d(v);
                    assert!(out.x.is_finite() && out.y.is_finite());
                    assert_ne!(out.x.to_bits(), neg_zero_bits);
                    assert_ne!(out.y.to_bits(), neg_zero_bits);
                    assert!(out.length() <= 1.0 + 1e-5);
                }
                for &raw in &extreme_scalars {
                    let out1d = stick.remap_axis_1d(raw);
                    assert!(out1d.is_finite());
                    assert!((-1.0..=1.0).contains(&out1d));
                    assert_ne!(out1d.to_bits(), neg_zero_bits);
                }
            }
        }
    }

    // Verify sanitize_raw_input_event cleans non-finite & -0.0 values.
    let cleaned_axis = sanitize_raw_input_event(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: f32::NAN,
    });
    assert!(matches!(
        cleaned_axis,
        RawInputEvent::GamepadAxis { value, .. } if value.to_bits() == pos_zero_bits
    ));
    let cleaned_mouse = sanitize_raw_input_event(RawInputEvent::MouseDelta {
        delta: Vec2::new(f32::INFINITY, -0.0),
    });
    assert!(matches!(
        cleaned_mouse,
        RawInputEvent::MouseDelta { delta }
            if delta.x.to_bits() == pos_zero_bits && delta.y.to_bits() == pos_zero_bits
    ));
    assert_eq!(canonical_f32(-0.0).to_bits(), pos_zero_bits);

    // End-to-end runtime guard: inject NaN/Inf/MAX into InputRuntime with accessibility curves.
    let (defaults, ids) = build_rich_combat_map();
    let mut stack = InputContextStack::new();
    stack.push(ids.gameplay_ctx);
    let mut runtime = InputRuntime::new(defaults, stack);
    runtime.accessibility.set_axis_2d_curve(
        ids.move_action,
        StickResponseConfig::new(DeadzonePreset::AxialRelaxed, ResponseCurve::SCurve)
            .with_sensitivity(2.5),
    );
    runtime.accessibility.set_axis_1d_curve(
        ids.throttle_action,
        StickResponseConfig::new(DeadzonePreset::Precise, ResponseCurve::Cubic)
            .with_sensitivity(f32::NAN),
    );

    // Snapshot encoding must remain valid even when pending queue holds raw NaN/Inf events.
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: f32::NAN,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickY,
        value: f32::INFINITY,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::RightTrigger,
        value: f32::NEG_INFINITY,
    });
    runtime.push_raw(RawInputEvent::MouseDelta {
        delta: Vec2::new(f32::NAN, f32::NEG_INFINITY),
    });
    let blob_with_pending = runtime.encode_snapshot_blob();
    let mut decoded_runtime = InputRuntime::default();
    assert!(
        decoded_runtime
            .decode_snapshot_blob(&blob_with_pending)
            .is_ok()
    );

    let snap0 = runtime.step_fixed_tick(0, true);
    assert_eq!(snap0.axis_2d(ids.move_action), Vec2::ZERO);
    assert_eq!(snap0.axis_1d(ids.throttle_action).to_bits(), pos_zero_bits);
    assert!(runtime.active_device().is_keyboard_mouse());

    // Inject extreme finite f32::MAX stick values: output stays finite and unit-bounded.
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: f32::MAX,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickY,
        value: f32::MIN,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::RightTrigger,
        value: f32::MAX,
    });
    let snap1 = runtime.step_fixed_tick(1, true);
    let mv1 = snap1.axis_2d(ids.move_action);
    assert!(mv1.x.is_finite() && mv1.y.is_finite());
    assert!(mv1.length() <= 1.0 + 1e-5);
    let trig1 = snap1.axis_1d(ids.throttle_action);
    assert!(trig1.is_finite() && (0.0..=1.0).contains(&trig1));
}

#[test]
fn high_frequency_noise_combo_competition_arbitration_and_buffer_stress() {
    let run_arbitration = || {
        let light = ActionId::from_name("arb_light");
        let heavy = ActionId::from_name("arb_heavy");
        let kick = ActionId::from_name("arb_kick");
        let special = ActionId::from_name("arb_special");
        let noise_a = ActionId::from_name("arb_noise_a");
        let noise_b = ActionId::from_name("arb_noise_b");

        let ultra_4 = ComboId(10);
        let mid_3 = ComboId(20);
        let tie_low_id = ComboId(30);
        let tie_high_id = ComboId(31);
        let fallback_2 = ComboId(40);

        let mut matcher = ComboSequenceMatcher::with_history_capacity(32);
        // Priority 300, 4 steps, allows up to 2 intervening noise actions, cooldown 12 ticks.
        matcher.register_rule(
            ComboMatcherRule::new(
                ultra_4,
                vec![
                    ComboStep::new(light, 0),
                    ComboStep::new(heavy, 6),
                    ComboStep::new(kick, 6),
                    ComboStep::new(special, 6),
                ],
                300,
            )
            .with_max_total_ticks(18)
            .with_max_intervening_actions(2)
            .with_cooldown_ticks(12),
        );
        // Same priority 300, 3 steps suffix: must lose to ultra_4 when both match.
        matcher.register_rule(
            ComboMatcherRule::from_actions(mid_3, vec![heavy, kick, special], 6, 300)
                .with_max_intervening_actions(1),
        );
        // Equal priority (150) and equal length (2): smaller ComboId (tie_low_id) must win.
        matcher.register_rule(
            ComboMatcherRule::from_actions(tie_high_id, vec![kick, special], 5, 150)
                .with_max_intervening_actions(1),
        );
        matcher.register_rule(
            ComboMatcherRule::from_actions(tie_low_id, vec![kick, special], 5, 150)
                .with_max_intervening_actions(1),
        );
        // Lower priority non-consuming observer.
        matcher.register_rule(
            ComboMatcherRule::from_actions(fallback_2, vec![light, heavy], 5, 50)
                .with_consume_inputs(false),
        );

        // 1) ultra_4 with 2 intervening noise inputs wins over mid_3 and consumes inputs.
        assert!(matcher.feed_action(light, 10).is_empty());
        assert!(matcher.feed_action(noise_a, 11).is_empty());
        let m_heavy = matcher.feed_action(heavy, 13);
        assert!(m_heavy.is_empty());
        assert!(matcher.feed_action(noise_b, 15).is_empty());
        assert!(matcher.feed_action(kick, 17).is_empty());
        let m_ultra = matcher.feed_action(special, 20);
        assert_eq!(m_ultra.len(), 1);
        assert_eq!(m_ultra[0].combo_id, ultra_4);
        assert_eq!(m_ultra[0].start_tick, 10);
        assert_eq!(m_ultra[0].triggered_tick, 20);
        assert_eq!(m_ultra[0].intervening_count, 2);

        // 2) Immediately during ultra_4 cooldown (tick 26 < 20 + 12 = 32), mid_3 wins instead!
        assert!(matcher.feed_action(light, 22).is_empty());
        let m_fb = matcher.feed_action(heavy, 23);
        assert_eq!(m_fb.len(), 1);
        assert_eq!(m_fb[0].combo_id, fallback_2);
        assert!(matcher.feed_action(kick, 25).is_empty());
        let m_cd = matcher.feed_action(special, 26);
        assert_eq!(m_cd.len(), 1);
        assert_eq!(m_cd[0].combo_id, mid_3);

        // 3) 3 intervening noise actions exceed max_intervening_actions(2) -> no match.
        assert!(matcher.feed_action(light, 40).is_empty());
        assert!(matcher.feed_action(noise_a, 41).is_empty());
        assert!(matcher.feed_action(noise_b, 42).is_empty());
        assert!(matcher.feed_action(noise_a, 43).is_empty());
        assert!(matcher.feed_action(heavy, 44).is_empty());
        assert!(matcher.feed_action(kick, 45).is_empty());
        let m_too_noisy = matcher.feed_action(special, 46);
        assert_eq!(m_too_noisy.len(), 1);
        assert_eq!(m_too_noisy[0].combo_id, mid_3);

        // 4) Tie-breaker between tie_low_id (30) and tie_high_id (31) on [kick, special].
        assert!(matcher.feed_action(kick, 60).is_empty());
        let m_tie = matcher.feed_action(special, 62);
        assert_eq!(m_tie.len(), 1);
        assert_eq!(m_tie[0].combo_id, tie_low_id);

        // 5) High-frequency deterministic noise storm over 400 ticks.
        let mut rng = DeterministicRng::new(0x5EED_C0DE_0228);
        let alphabet = [light, heavy, kick, special, noise_a, noise_b];
        let mut storm_matches = Vec::new();
        for tick in 100..500_u64 {
            let idx = (rng.next_u64() as usize) % alphabet.len();
            let hits = matcher.feed_action(alphabet[idx], tick);
            storm_matches.extend(hits);
            if tick % 40 == 0 {
                matcher.prune_expired(tick, 24);
            }
            assert!(matcher.history_len() <= 32);
        }

        (
            storm_matches,
            matcher.state_hash_u64(),
            matcher.state_hash_blake3(),
        )
    };

    let (matches_a, hash_u64_a, hash_b3_a) = run_arbitration();
    let (matches_b, hash_u64_b, hash_b3_b) = run_arbitration();
    assert_eq!(matches_a, matches_b);
    assert_eq!(hash_u64_a, hash_u64_b);
    assert_eq!(hash_b3_a, hash_b3_b);
    assert!(
        !matches_a.is_empty(),
        "expected deterministic noise storm to trigger at least one combo"
    );

    // Chord holdback & 3-action vs 2-action chord priority arbitration inside InputRuntime.
    let (defaults, ids) = build_rich_combat_map();
    let mut stack = InputContextStack::new();
    stack.push(ids.gameplay_ctx);
    let mut runtime = InputRuntime::new(defaults, stack);

    let chord_3 = ComboId::from_name("chord_jump_dash_special");
    let chord_2 = ComboId::from_name("chord_jump_dash");
    runtime.chord_combo.register_chord(ChordDefinition::new(
        chord_3,
        vec![ids.jump_action, ids.dash_action, ids.special_action],
        3,
        100,
    ));
    runtime.chord_combo.register_chord(ChordDefinition::new(
        chord_2,
        vec![ids.jump_action, ids.dash_action],
        3,
        100,
    ));

    // Tick 0: press jump -> held back by chord holdback (window 3).
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let d0 = runtime.step_fixed_tick_with_dispatch(0, true);
    assert!(d0.chords.is_empty() && d0.single_actions.is_empty());

    // Tick 1: press dash + special -> 3-action chord beats 2-action chord at equal priority.
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyE,
        pressed: true,
    });
    let d1 = runtime.step_fixed_tick_with_dispatch(1, true);
    assert_eq!(d1.chords.len(), 1);
    assert_eq!(d1.chords[0].chord_id, chord_3);
    assert!(d1.single_actions.is_empty());

    // Release all, press jump at tick 10 -> single action fires at age == 3 (tick 13).
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyE,
        pressed: false,
    });
    let _ = runtime.step_fixed_tick_with_dispatch(5, true);

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let d10 = runtime.step_fixed_tick_with_dispatch(10, true);
    assert!(d10.single_actions.is_empty());
    let d12 = runtime.step_fixed_tick_with_dispatch(12, true);
    assert!(d12.single_actions.is_empty());
    let d13 = runtime.step_fixed_tick_with_dispatch(13, true);
    assert_eq!(d13.single_actions, vec![ids.jump_action]);

    // InputBuffer capacity eviction, per-action window, and u64::MAX tick saturation guard.
    let mut buffer = InputBuffer::with_config(6, 4);
    buffer.set_action_window(ids.dash_action, 2);
    for i in 0..8_u64 {
        let act = if i % 2 == 0 {
            ids.jump_action
        } else {
            ids.dash_action
        };
        let _ = buffer.record(act, 100 + i);
    }
    assert_eq!(buffer.len(), 4);
    assert_eq!(buffer.entries()[0].pressed_tick, 104);
    assert!(!buffer.is_buffered(ids.dash_action, 110));
    assert!(buffer.is_buffered(ids.jump_action, 110));
    let hit = buffer.consume_any(&[ids.dash_action, ids.jump_action], 110);
    assert_eq!(hit.map(|e| e.action), Some(ids.jump_action));
    assert_eq!(buffer.prune_expired(120), 4);
    assert!(buffer.is_empty());

    let sat = buffer.record(ids.jump_action, u64::MAX - 1);
    assert_eq!(sat.expires_at_tick, u64::MAX);
    assert!(buffer.is_buffered(ids.jump_action, u64::MAX));
}

#[test]
fn mid_run_repeated_time_machine_rewinds_bit_exact_replay() {
    let (defaults, ids) = build_rich_combat_map();

    let build_runtime = || {
        let mut stack = InputContextStack::new();
        stack.push(ids.gameplay_ctx);
        let mut runtime = InputRuntime::new(defaults.clone(), stack);

        runtime.chord_combo.register_chord(ChordDefinition::new(
            ComboId::from_name("tm_jump_dash"),
            vec![ids.jump_action, ids.dash_action],
            3,
            100,
        ));
        runtime.chord_combo.register_combo(ComboRule::new(
            ComboId::from_name("tm_light_heavy"),
            vec![ids.light_action, ids.heavy_action],
            8,
            80,
        ));
        runtime.accessibility.set_hold_to_toggle(
            ids.dash_action,
            HoldToToggleRule::with_focus_policy(ToggleFocusPolicy::PreserveOnFocusLoss),
        );
        runtime.accessibility.set_hold_to_toggle(
            ids.special_action,
            HoldToToggleRule::with_focus_policy(ToggleFocusPolicy::ReleaseOnFocusLoss),
        );
        runtime.accessibility.set_axis_2d_curve(
            ids.move_action,
            StickResponseConfig::new(DeadzonePreset::Standard, ResponseCurve::Quadratic)
                .with_sensitivity(1.15),
        );
        runtime
            .device_tracker
            .set_config(DeviceSwitchConfig::new(0.25, 4.0, 3));
        runtime
            .device_tracker
            .register_gamepad_info(GamepadInfo::with_family(
                GamepadId(1),
                "Xbox Pad",
                GamepadFamily::Xbox,
            ));
        runtime
            .device_tracker
            .register_gamepad_info(GamepadInfo::with_family(
                GamepadId(2),
                "DualSense Pad",
                GamepadFamily::PlayStation,
            ));
        runtime
    };

    let apply_tick_stimulus = |tick: u64, runtime: &mut InputRuntime| -> bool {
        match tick {
            2 => {
                runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(1) });
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::ShiftLeft,
                    pressed: true,
                });
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyE,
                    pressed: true,
                });
            }
            10 => {
                runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(2) });
                runtime.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(2),
                    axis: GamepadAxis::LeftStickX,
                    value: 0.72,
                });
                runtime.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(2),
                    axis: GamepadAxis::LeftStickY,
                    value: -0.45,
                });
                runtime.submit_haptic(
                    tick,
                    HapticCommand::new(HapticTarget::Gamepad(GamepadId(2)), 0.8, 0.4, 25)
                        .with_envelope(RumbleEnvelope::Pulse {
                            on_ticks: 3,
                            off_ticks: 2,
                        })
                        .with_tag(7),
                );
            }
            24 => {
                runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                });
            }
            27 => {
                runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                });
                runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: true,
                });
            }
            40 => {
                runtime.context_stack.push(ids.modal_ctx);
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            45 => {
                runtime.context_stack.pop();
                runtime
                    .context_stack
                    .swallow_until_released(DigitalBinding::Key(KeyCode::Space));
            }
            50 => {
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
            }
            65 => {
                runtime.on_focus_lost();
            }
            68 => {
                runtime.on_focus_gained();
                runtime.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(1),
                    axis: GamepadAxis::LeftStickX,
                    value: f32::NAN,
                });
                runtime.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(1),
                    axis: GamepadAxis::LeftStickY,
                    value: f32::INFINITY,
                });
            }
            82 => {
                runtime.push_raw(RawInputEvent::GamepadButton {
                    id: GamepadId(1),
                    button: GamepadButton::South,
                    pressed: true,
                });
                runtime.push_raw(RawInputEvent::GamepadButton {
                    id: GamepadId(1),
                    button: GamepadButton::East,
                    pressed: true,
                });
                runtime.submit_haptic(
                    tick,
                    HapticCommand::new(HapticTarget::AllConnected, 0.65, 0.35, 30)
                        .with_envelope(RumbleEnvelope::LinearDecay)
                        .with_tag(11),
                );
            }
            100 => {
                runtime.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(2) });
            }
            120 => {
                runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(2) });
                runtime.push_raw(RawInputEvent::MouseDelta {
                    delta: Vec2::new(12.0, -8.0),
                });
            }
            145 => {
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                });
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            150 => {
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                });
            }
            _ => {}
        }
        // Simulate periodic multi-fixed-step sub-ticks (is_first_fixed_tick_in_frame = false).
        tick % 7 != 6
    };

    let total_ticks: u64 = 180;
    let checkpoint_ticks: [u64; 5] = [25, 60, 95, 130, 155];

    let mut reference_runtime = build_runtime();
    assert_eq!(reference_runtime.hash_layer(), HashLayer::Input);

    let mut reference_trace = Vec::with_capacity(total_ticks as usize);
    let mut keyframes = Vec::new();
    let mut keyframe_blobs = Vec::new();

    for tick in 0..total_ticks {
        let is_first = apply_tick_stimulus(tick, &mut reference_runtime);
        let dispatch = reference_runtime.step_fixed_tick_with_dispatch(tick, is_first);
        let snap = reference_runtime.current_snapshot.clone();
        reference_trace.push((
            dispatch,
            snap.canonical_hash(),
            reference_runtime.runtime_hash(),
            reference_runtime.input_layer_hash(),
            reference_runtime.active_device(),
            reference_runtime.haptics.level_for(GamepadId(1)),
            reference_runtime.haptics.level_for(GamepadId(2)),
        ));
        if checkpoint_ticks.contains(&tick) {
            let kf = capture_keyframe_from_participants(tick, &mut [&mut reference_runtime])
                .unwrap_or_else(|err| panic!("capture keyframe at tick {tick} failed: {err}"));
            let blob = reference_runtime.encode_snapshot_blob();
            keyframes.push((tick, kf));
            keyframe_blobs.push((tick, blob));
        }
    }

    // Repeated non-monotonic rewind schedule: (checkpoint_index, replay_until_tick_exclusive).
    let rewind_plan: [(usize, u64); 6] = [
        (3, 180), // rewind to 130 -> run to 179
        (1, 140), // rewind to 60  -> run to 139
        (2, 180), // rewind to 95  -> run to 179
        (0, 180), // rewind to 25  -> run to 179
        (4, 180), // rewind to 155 -> run to 179
        (1, 180), // rewind to 60  -> run to 179
    ];

    for (cp_idx, end_tick) in rewind_plan {
        let (cp_tick, ref keyframe) = keyframes[cp_idx];
        let restored_world =
            restore_keyframe_to_participants(keyframe, &mut [&mut reference_runtime])
                .unwrap_or_else(|err| panic!("restore keyframe at tick {cp_tick} failed: {err}"));
        assert_eq!(restored_world, keyframe.world_hash);
        assert_eq!(
            reference_runtime.encode_snapshot_blob(),
            keyframe_blobs[cp_idx].1
        );
        assert_eq!(
            reference_runtime.input_layer_hash(),
            reference_trace[cp_tick as usize].3
        );

        for tick in (cp_tick + 1)..end_tick {
            let is_first = apply_tick_stimulus(tick, &mut reference_runtime);
            let dispatch = reference_runtime.step_fixed_tick_with_dispatch(tick, is_first);
            let observed = (
                dispatch,
                reference_runtime.current_snapshot.canonical_hash(),
                reference_runtime.runtime_hash(),
                reference_runtime.input_layer_hash(),
                reference_runtime.active_device(),
                reference_runtime.haptics.level_for(GamepadId(1)),
                reference_runtime.haptics.level_for(GamepadId(2)),
            );
            assert_eq!(
                observed, reference_trace[tick as usize],
                "bit-exact mismatch after rewind to {cp_tick} at tick {tick}"
            );
        }
    }

    // Divergent branch at tick 60 diverges; re-rewinding to tick 60 restores bit-exact state.
    let (cp60_tick, ref kf60) = keyframes[1];
    assert_eq!(cp60_tick, 60);
    let _ = restore_keyframe_to_participants(kf60, &mut [&mut reference_runtime])
        .unwrap_or_else(|err| panic!("restore tick 60 failed: {err}"));
    for tick in 61..80 {
        reference_runtime.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyE,
            pressed: tick % 2 == 1,
        });
        let _ = reference_runtime.step_fixed_tick_with_dispatch(tick, true);
    }
    assert_ne!(reference_runtime.input_layer_hash(), reference_trace[79].3);

    let _ = restore_keyframe_to_participants(kf60, &mut [&mut reference_runtime])
        .unwrap_or_else(|err| panic!("re-restore tick 60 failed: {err}"));
    for tick in 61..total_ticks {
        let is_first = apply_tick_stimulus(tick, &mut reference_runtime);
        let dispatch = reference_runtime.step_fixed_tick_with_dispatch(tick, is_first);
        let observed = (
            dispatch,
            reference_runtime.current_snapshot.canonical_hash(),
            reference_runtime.runtime_hash(),
            reference_runtime.input_layer_hash(),
            reference_runtime.active_device(),
            reference_runtime.haptics.level_for(GamepadId(1)),
            reference_runtime.haptics.level_for(GamepadId(2)),
        );
        assert_eq!(observed, reference_trace[tick as usize]);
    }
}

#[test]
fn time_machine_codec_corrupt_blobs_never_mutate_live_runtime() {
    let (defaults, ids) = build_rich_combat_map();
    let mut stack = InputContextStack::new();
    stack.push(ids.gameplay_ctx);
    let mut runtime = InputRuntime::new(defaults, stack);

    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(1) });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let _ = runtime.step_fixed_tick_with_dispatch(1, true);
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyW,
        pressed: true,
    });

    let valid_blob = runtime.encode_snapshot_blob();
    let before_hash = runtime.input_layer_hash();

    let mut bad_version = valid_blob.clone();
    bad_version[4] = 99;
    bad_version[5] = 0;

    let mut with_trailing = valid_blob.clone();
    with_trailing.push(0xFF);

    let mut bad_magic = valid_blob.clone();
    bad_magic[0] ^= 0xFF;

    let mut cases: Vec<Vec<u8>> = vec![Vec::new(), bad_magic, bad_version, with_trailing];
    for cut in [1, 4, 6, 12, valid_blob.len() / 2, valid_blob.len() - 1] {
        if cut < valid_blob.len() {
            cases.push(valid_blob[..cut].to_vec());
        }
    }

    for corrupt in &cases {
        let res = runtime.decode_snapshot_blob(corrupt);
        assert!(matches!(
            res,
            Err(TimeMachineError::ParticipantDecodeFailed {
                ref participant_name,
                ..
            }) if participant_name == "input"
        ));
        assert_eq!(runtime.input_layer_hash(), before_hash);
        assert_eq!(runtime.encode_snapshot_blob(), valid_blob);
    }
}
