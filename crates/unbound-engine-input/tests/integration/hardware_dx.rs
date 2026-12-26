use unbound_engine_core::{PieParticipant, Vec2};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionMap, ActiveDeviceChangedEvent, ActiveInputDevice,
    DeadzoneConfig, DeviceSwitchConfig, DigitalBinding, GamepadAxis, GamepadBackend, GamepadButton,
    GamepadFamily, GamepadId, GamepadInfo, GamepadLifecycleEvent, HapticCommand, HapticController,
    HapticTarget, HapticTrace, HapticTraceEvent, InputContext, InputContextId, InputContextStack,
    InputError, InputRuntime, KeyCode, MouseButton, NullGamepadBackend, PromptGlyphStyle,
    RawInputEvent, RumbleEnvelope, RumbleMotorLevel,
};

fn build_gamepad_runtime() -> (InputRuntime, ActionId, ActionId) {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
    ctx.add_binding(ActionBinding::key(jump_id, KeyCode::Space));
    ctx.add_binding(ActionBinding::gamepad_button(jump_id, GamepadButton::South));
    ctx.add_binding(ActionBinding::gamepad_stick_2d(
        move_id,
        GamepadAxis::LeftStickX,
        GamepadAxis::LeftStickY,
        false,
        false,
        DeadzoneConfig::new(0.15, 0.95),
    ));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);
    (InputRuntime::new(map, stack), move_id, jump_id)
}

#[test]
fn gamepad_hotplug_disconnect_clears_ghost_inputs_preserves_bindings_and_reconnects() {
    let (mut runtime, move_id, jump_id) = build_gamepad_runtime();
    let mut backend = NullGamepadBackend::new();
    let pad0 = GamepadId(0);

    backend.connect_gamepad(GamepadInfo::new(
        pad0,
        "Xbox Wireless Controller",
        Some(GamepadFamily::VENDOR_MICROSOFT),
        Some(0x02FD),
    ));
    assert_eq!(runtime.poll_gamepad_backend(&mut backend), 1);
    let _ = runtime.step_fixed_tick(1, true);
    assert_eq!(
        runtime.active_device(),
        ActiveInputDevice::Gamepad {
            id: pad0,
            family: GamepadFamily::Xbox,
        }
    );
    assert_eq!(
        runtime.device_tracker.lifecycle_events(),
        &[GamepadLifecycleEvent::Connected {
            tick: 1,
            id: pad0,
            family: GamepadFamily::Xbox,
        }]
    );

    backend.inject_event(RawInputEvent::GamepadButton {
        id: pad0,
        button: GamepadButton::South,
        pressed: true,
    });
    backend.inject_event(RawInputEvent::GamepadAxis {
        id: pad0,
        axis: GamepadAxis::LeftStickX,
        value: 0.9,
    });
    backend.inject_event(RawInputEvent::GamepadAxis {
        id: pad0,
        axis: GamepadAxis::LeftStickY,
        value: -0.4,
    });
    runtime.poll_gamepad_backend(&mut backend);
    let snap2 = runtime.step_fixed_tick(2, true).clone();
    assert!(snap2.is_pressed(jump_id));
    assert!(snap2.just_pressed(jump_id));
    assert!(snap2.axis_2d(move_id).length() > 0.5);

    backend.disconnect_gamepad(pad0);
    runtime.poll_gamepad_backend(&mut backend);
    let snap3 = runtime.step_fixed_tick(3, true).clone();
    assert!(!snap3.is_pressed(jump_id));
    assert!(snap3.just_released(jump_id));
    assert_eq!(snap3.axis_2d(move_id), Vec2::ZERO);
    assert_eq!(runtime.active_device(), ActiveInputDevice::KeyboardMouse);
    assert_eq!(
        runtime.device_tracker.lifecycle_events(),
        &[GamepadLifecycleEvent::Disconnected {
            tick: 3,
            id: pad0,
            family: GamepadFamily::Xbox,
            cleared_buttons: 1,
            cleared_axes: 2,
        }]
    );
    assert!(!runtime.device_tracker.is_gamepad_connected(pad0));

    runtime.push_raw(RawInputEvent::GamepadDisconnected { id: pad0 });
    runtime.push_raw(RawInputEvent::GamepadDisconnected { id: GamepadId(99) });
    let snap4 = runtime.step_fixed_tick(4, true).clone();
    assert!(!snap4.is_pressed(jump_id));
    assert!(!snap4.just_released(jump_id));
    assert_eq!(runtime.device_tracker.lifecycle_events().len(), 2);

    backend.connect_gamepad(GamepadInfo::new(
        pad0,
        "Xbox Wireless Controller",
        Some(GamepadFamily::VENDOR_MICROSOFT),
        Some(0x02FD),
    ));
    backend.inject_event(RawInputEvent::GamepadButton {
        id: pad0,
        button: GamepadButton::South,
        pressed: true,
    });
    runtime.poll_gamepad_backend(&mut backend);
    let snap5 = runtime.step_fixed_tick(5, true).clone();
    assert!(snap5.just_pressed(jump_id));
    assert!(snap5.is_pressed(jump_id));
    assert_eq!(
        runtime.device_tracker.lifecycle_events(),
        &[GamepadLifecycleEvent::Reconnected {
            tick: 5,
            id: pad0,
            family: GamepadFamily::Xbox,
        }]
    );
}

#[test]
fn multi_gamepad_disconnect_preserves_other_pad_held_button_and_fallback_device() {
    let (mut runtime, _, jump_id) = build_gamepad_runtime();
    let mut backend = NullGamepadBackend::new();
    let pad0 = GamepadId(0);
    let pad1 = GamepadId(1);

    backend.connect_gamepad(GamepadInfo::with_family(
        pad0,
        "DualSense",
        GamepadFamily::PlayStation,
    ));
    backend.connect_gamepad(GamepadInfo::with_family(
        pad1,
        "Switch Pro Controller",
        GamepadFamily::Nintendo,
    ));
    runtime.poll_gamepad_backend(&mut backend);
    let _ = runtime.step_fixed_tick(1, true);
    assert_eq!(
        runtime.active_device(),
        ActiveInputDevice::Gamepad {
            id: pad1,
            family: GamepadFamily::Nintendo,
        }
    );

    runtime.push_raw(RawInputEvent::GamepadButton {
        id: pad0,
        button: GamepadButton::South,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::GamepadButton {
        id: pad1,
        button: GamepadButton::South,
        pressed: true,
    });
    let snap2 = runtime.step_fixed_tick(2, true).clone();
    assert!(snap2.is_pressed(jump_id));

    backend.disconnect_gamepad(pad1);
    runtime.poll_gamepad_backend(&mut backend);
    let snap3 = runtime.step_fixed_tick(3, true).clone();
    assert!(snap3.is_pressed(jump_id));
    assert!(!snap3.just_released(jump_id));
    assert_eq!(
        runtime.active_device(),
        ActiveInputDevice::Gamepad {
            id: pad0,
            family: GamepadFamily::PlayStation,
        }
    );
    assert_eq!(
        runtime.prompt_glyph_style(),
        PromptGlyphStyle::Gamepad(GamepadFamily::PlayStation)
    );
}

#[test]
fn active_device_family_detection_prompt_glyphs_and_anti_jitter_hysteresis() {
    assert_eq!(
        GamepadFamily::detect(Some(0x045E), Some(0x02EA), "Controller"),
        GamepadFamily::Xbox
    );
    assert_eq!(
        GamepadFamily::detect(Some(0x054C), Some(0x0CE6), "Wireless Controller"),
        GamepadFamily::PlayStation
    );
    assert_eq!(
        GamepadFamily::detect(Some(0x057E), Some(0x2009), "Pro Controller"),
        GamepadFamily::Nintendo
    );
    assert_eq!(
        GamepadFamily::detect(None, None, "Sony DualSense Edge"),
        GamepadFamily::PlayStation
    );
    assert_eq!(
        GamepadFamily::detect(None, None, "Nintendo Switch Joy-Con (L/R)"),
        GamepadFamily::Nintendo
    );
    assert_eq!(
        GamepadFamily::detect(None, None, "XInput Compatible Pad"),
        GamepadFamily::Xbox
    );
    assert_eq!(
        GamepadFamily::detect(Some(0x1234), Some(0x5678), "Mystery USB Pad"),
        GamepadFamily::Generic
    );

    assert_eq!(
        GamepadFamily::Xbox.button_prompt_label(GamepadButton::South),
        "A"
    );
    assert_eq!(
        GamepadFamily::PlayStation.button_prompt_label(GamepadButton::South),
        "Cross"
    );
    assert_eq!(
        GamepadFamily::Nintendo.button_prompt_label(GamepadButton::South),
        "B"
    );
    assert_eq!(
        GamepadFamily::Generic.button_prompt_label(GamepadButton::South),
        "South"
    );
    assert_eq!(PromptGlyphStyle::key_prompt_label(KeyCode::Space), "Space");
    assert_eq!(
        PromptGlyphStyle::mouse_prompt_label(MouseButton::Left),
        "LMB"
    );

    let (mut runtime, _, _) = build_gamepad_runtime();
    runtime
        .device_tracker
        .set_config(DeviceSwitchConfig::new(0.30, 5.0, 2));
    runtime
        .device_tracker
        .register_gamepad_info(GamepadInfo::with_family(
            GamepadId(0),
            "DualSense",
            GamepadFamily::PlayStation,
        ));

    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: 0.18,
    });
    let _ = runtime.step_fixed_tick(10, true);
    assert_eq!(runtime.active_device(), ActiveInputDevice::KeyboardMouse);
    assert!(runtime.device_tracker.device_change_events().is_empty());

    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: 0.60,
    });
    let _ = runtime.step_fixed_tick(11, true);
    assert_eq!(
        runtime.active_device(),
        ActiveInputDevice::Gamepad {
            id: GamepadId(0),
            family: GamepadFamily::PlayStation,
        }
    );
    assert_eq!(
        runtime.device_tracker.device_change_events(),
        &[ActiveDeviceChangedEvent {
            tick: 11,
            previous: ActiveInputDevice::KeyboardMouse,
            current: ActiveInputDevice::Gamepad {
                id: GamepadId(0),
                family: GamepadFamily::PlayStation,
            },
        }]
    );

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyW,
        pressed: true,
    });
    let _ = runtime.step_fixed_tick(12, true);
    assert!(runtime.active_device().is_gamepad());

    runtime.push_raw(RawInputEvent::MouseDelta {
        delta: Vec2::new(3.0, 0.0),
    });
    let _ = runtime.step_fixed_tick(15, true);
    assert!(runtime.active_device().is_gamepad());

    runtime.push_raw(RawInputEvent::MouseDelta {
        delta: Vec2::new(6.0, 8.0),
    });
    let _ = runtime.step_fixed_tick(16, true);
    assert_eq!(runtime.active_device(), ActiveInputDevice::KeyboardMouse);
    assert_eq!(
        runtime.prompt_glyph_style(),
        PromptGlyphStyle::KeyboardMouse
    );
}

#[test]
fn haptics_envelopes_queue_convergence_disconnect_cancel_and_replay_trace_determinism() {
    assert_eq!(RumbleEnvelope::Constant.evaluate(0, 4), 1.0);
    assert_eq!(RumbleEnvelope::Constant.evaluate(3, 4), 1.0);
    assert_eq!(RumbleEnvelope::Constant.evaluate(4, 4), 0.0);
    assert!((RumbleEnvelope::LinearDecay.evaluate(2, 4) - 0.5).abs() < 1e-6);
    assert!((RumbleEnvelope::EaseOutQuad.evaluate(2, 4) - 0.25).abs() < 1e-6);
    let pulse = RumbleEnvelope::Pulse {
        on_ticks: 2,
        off_ticks: 1,
    };
    assert_eq!(pulse.evaluate(0, 6), 1.0);
    assert_eq!(pulse.evaluate(1, 6), 1.0);
    assert_eq!(pulse.evaluate(2, 6), 0.0);
    assert_eq!(pulse.evaluate(3, 6), 1.0);

    let run_scenario = || -> (HapticTrace, u64, usize) {
        let (mut runtime, _, _) = build_gamepad_runtime();
        runtime.haptics = HapticController::new().with_max_active_effects(2);
        let mut backend = NullGamepadBackend::new();
        let pad0 = GamepadId(0);

        backend.connect_gamepad(GamepadInfo::with_family(
            pad0,
            "Xbox Pad",
            GamepadFamily::Xbox,
        ));
        runtime.poll_gamepad_backend(&mut backend);
        let _ = runtime.step_fixed_tick(0, true);

        runtime.submit_haptic(
            1,
            HapticCommand::new(HapticTarget::ActiveGamepad, 0.4, 0.2, 4)
                .with_envelope(RumbleEnvelope::LinearDecay)
                .with_priority(100)
                .with_tag_name("hit"),
        );
        runtime.submit_haptic(
            1,
            HapticCommand::new(HapticTarget::ActiveGamepad, 0.8, 0.4, 4)
                .with_envelope(RumbleEnvelope::LinearDecay)
                .with_priority(120)
                .with_tag_name("hit"),
        );
        assert_eq!(runtime.haptics.active_effect_count(), 1);

        runtime.submit_haptic(
            1,
            HapticCommand::new(HapticTarget::Gamepad(pad0), 0.1, 0.1, 6).with_priority(50),
        );
        runtime.submit_haptic(
            1,
            HapticCommand::new(HapticTarget::Gamepad(pad0), 0.2, 0.9, 2).with_priority(200),
        );
        assert_eq!(runtime.haptics.active_effect_count(), 2);

        for tick in 1..=6 {
            if tick == 4 {
                backend.disconnect_gamepad(pad0);
                runtime.poll_gamepad_backend(&mut backend);
            }
            let _ = runtime.step_fixed_tick(tick, true);
            runtime.flush_haptics_to_backend(&mut backend, 17);
        }

        assert_eq!(backend.active_rumble_count(), 0);
        assert_eq!(runtime.haptics.level_for(pad0), RumbleMotorLevel::ZERO);
        (
            runtime.haptics.trace().clone(),
            runtime.haptics.state_hash_u64(),
            backend.rumble_history().len(),
        )
    };

    let (trace_a, hash_a, hist_a) = run_scenario();
    let (trace_b, hash_b, hist_b) = run_scenario();
    assert_eq!(trace_a, trace_b);
    assert_eq!(hash_a, hash_b);
    assert_eq!(hist_a, hist_b);
    assert!(!trace_a.motor_frames.is_empty());
    assert!(
        trace_a
            .events
            .iter()
            .any(|ev| matches!(ev, HapticTraceEvent::Coalesced { .. }))
    );
    assert!(
        trace_a
            .events
            .iter()
            .any(|ev| matches!(ev, HapticTraceEvent::Evicted { .. }))
    );

    let frame_t1 = trace_a
        .motor_frames
        .iter()
        .find(|f| f.tick == 1)
        .unwrap_or_else(|| panic!("expected motor frame at tick 1"));
    assert!((frame_t1.level.strong - 0.8).abs() < 1e-6);
    assert!((frame_t1.level.weak - 0.9).abs() < 1e-6);

    let encoded = trace_a.to_bytes();
    let decoded = HapticTrace::from_bytes(&encoded)
        .unwrap_or_else(|err| panic!("HapticTrace::from_bytes failed: {err}"));
    assert_eq!(decoded.motor_frames, trace_a.motor_frames);

    let mut corrupted = encoded.clone();
    corrupted[10] ^= 0x5A;
    assert!(matches!(
        HapticTrace::from_bytes(&corrupted),
        Err(InputError::ChecksumMismatch { .. })
    ));
}

#[test]
fn haptics_accessibility_scaling_keyboard_silence_and_pie_zero_leak() {
    let (mut runtime, _, _) = build_gamepad_runtime();
    let pre_pie_hash = runtime.state_hash();

    runtime.capture_pie_snapshot();

    runtime.submit_haptic(
        1,
        HapticCommand::from_millis(HapticTarget::ActiveGamepad, 1.0, 1.0, 100, 60),
    );
    let _ = runtime.step_fixed_tick(1, true);
    assert!(runtime.haptics.current_levels().is_empty());

    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(0) });
    runtime.haptics.set_intensity_scale(0.5);
    let _ = runtime.step_fixed_tick(2, true);
    let lvl = runtime.haptics.level_for(GamepadId(0));
    assert!((lvl.strong - 0.5).abs() < 1e-6);
    assert!((lvl.weak - 0.5).abs() < 1e-6);

    runtime.haptics.set_enabled(false);
    let _ = runtime.step_fixed_tick(3, true);
    assert_eq!(
        runtime.haptics.level_for(GamepadId(0)),
        RumbleMotorLevel::ZERO
    );

    runtime.reset_pie_state();
    runtime.restore_pie_snapshot();
    assert_eq!(runtime.state_hash(), pre_pie_hash);
    assert!(runtime.haptics.is_pristine());
    assert!(runtime.device_tracker.is_pristine());
}

#[test]
fn disconnect_releases_swallow_lock_and_rejects_backend_rumble_cleanly() {
    let (mut runtime, _, jump_id) = build_gamepad_runtime();
    let mut backend = NullGamepadBackend::new();
    let pad0 = GamepadId(0);

    backend.connect_gamepad(GamepadInfo::with_family(
        pad0,
        "Xbox Controller",
        GamepadFamily::Xbox,
    ));
    backend.inject_event(RawInputEvent::GamepadButton {
        id: pad0,
        button: GamepadButton::South,
        pressed: true,
    });
    runtime.poll_gamepad_backend(&mut backend);
    let _ = runtime.step_fixed_tick(1, true);

    runtime
        .context_stack
        .swallow_until_released(DigitalBinding::GamepadButton(GamepadButton::South));
    assert!(
        runtime
            .context_stack
            .is_swallowed(DigitalBinding::GamepadButton(GamepadButton::South))
    );

    backend.disconnect_gamepad(pad0);
    runtime.poll_gamepad_backend(&mut backend);
    let _ = runtime.step_fixed_tick(2, true);
    assert!(
        !runtime
            .context_stack
            .is_swallowed(DigitalBinding::GamepadButton(GamepadButton::South))
    );

    let rumble_res = backend.play_rumble(pad0, RumbleMotorLevel::new(0.5, 0.5).to_rumble_spec(100));
    assert!(matches!(rumble_res, Err(InputError::RumbleFailed(_))));

    backend.connect_gamepad(GamepadInfo::with_family(
        pad0,
        "Xbox Controller",
        GamepadFamily::Xbox,
    ));
    backend.inject_event(RawInputEvent::GamepadButton {
        id: pad0,
        button: GamepadButton::South,
        pressed: true,
    });
    runtime.poll_gamepad_backend(&mut backend);
    let snap3 = runtime.step_fixed_tick(3, true).clone();
    assert!(snap3.just_pressed(jump_id));
}
