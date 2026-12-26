use unbound_engine_core::{
    HashLayer, TimeMachineError, TimeMachineParticipant, Vec2, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionKind, ActionMap, ActionSnapshot, ActionValue, BindingSource,
    ChordDefinition, ComboId, ComboRule, DeadzoneConfig, DeadzonePreset, DigitalBinding,
    DigitalState, GamepadAxis, GamepadButton, GamepadFamily, GamepadId, GamepadInfo, HapticCommand,
    HapticTarget, HoldToToggleRule, InputContext, InputContextId, InputContextStack, InputError,
    InputFrameInjector, InputMacroStep, InputRuntime, InputScriptPlayer, InputSnapshotTimeline,
    InputSource, KeyCode, LiveInputSource, MouseButton, PhysicalInput,
    REMAP_PROFILE_SCHEMA_VERSION, RawInputEvent, RemapProfile, ReplayHeader, ReplayRecorder,
    ResponseCurve, RumbleEnvelope, StickResponseConfig, SyntheticInputFrame, ToggleFocusPolicy,
};

fn build_multi_context_defaults() -> (
    ActionMap,
    InputContextId,
    InputContextId,
    ActionId,
    ActionId,
    ActionId,
    ActionId,
) {
    let gameplay_id = InputContextId(1);
    let menu_id = InputContextId(2);
    let move_action = ActionId::from_name("move");
    let jump_action = ActionId::from_name("jump");
    let dash_action = ActionId::from_name("dash");
    let confirm_action = ActionId::from_name("ui_confirm");

    let mut gameplay = InputContext::new(gameplay_id, "gameplay", 0, false);
    gameplay.add_binding(ActionBinding::composite_axis_2d(
        move_action,
        DigitalBinding::Key(KeyCode::KeyW),
        DigitalBinding::Key(KeyCode::KeyS),
        DigitalBinding::Key(KeyCode::KeyA),
        DigitalBinding::Key(KeyCode::KeyD),
    ));
    gameplay.add_binding(ActionBinding::gamepad_stick_2d(
        move_action,
        GamepadAxis::LeftStickX,
        GamepadAxis::LeftStickY,
        false,
        false,
        DeadzoneConfig::new(0.15, 0.95),
    ));
    gameplay.add_binding(ActionBinding::key(jump_action, KeyCode::Space));
    gameplay.add_binding(ActionBinding::gamepad_button(
        jump_action,
        GamepadButton::South,
    ));
    gameplay.add_binding(ActionBinding::key(dash_action, KeyCode::ShiftLeft));
    gameplay.add_binding(ActionBinding::gamepad_button(
        dash_action,
        GamepadButton::East,
    ));

    let mut menu = InputContext::new(menu_id, "menu", 100, true);
    menu.add_binding(ActionBinding::key(confirm_action, KeyCode::Space));
    menu.add_binding(ActionBinding::gamepad_button(
        confirm_action,
        GamepadButton::South,
    ));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    map.insert_context(menu);
    (
        map,
        gameplay_id,
        menu_id,
        move_action,
        jump_action,
        dash_action,
        confirm_action,
    )
}

#[test]
fn remap_profile_ron_roundtrip_overlay_runtime_and_restore_defaults() {
    let (defaults, gameplay_id, menu_id, _move_id, jump_id, dash_id, confirm_id) =
        build_multi_context_defaults();
    let mut profile = RemapProfile::new("competitive_kb_pad", defaults.clone())
        .unwrap_or_else(|err| panic!("failed to create RemapProfile: {err}"));

    assert_eq!(profile.schema_version(), REMAP_PROFILE_SCHEMA_VERSION);
    assert_eq!(profile.profile_name(), "competitive_kb_pad");
    assert!(!profile.is_customized());
    assert_eq!(profile.override_count(), 0);

    assert!(
        profile
            .rebind(
                gameplay_id,
                jump_id,
                ActionKind::Digital,
                0,
                BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyK)),
            )
            .is_ok()
    );
    assert!(
        profile
            .rebind(
                gameplay_id,
                dash_id,
                ActionKind::Digital,
                1,
                BindingSource::Digital(DigitalBinding::GamepadButton(GamepadButton::RightBumper)),
            )
            .is_ok()
    );
    assert!(
        profile
            .rebind(
                menu_id,
                confirm_id,
                ActionKind::Digital,
                0,
                BindingSource::Digital(DigitalBinding::Key(KeyCode::Enter)),
            )
            .is_ok()
    );
    assert_eq!(profile.override_count(), 3);
    assert!(profile.is_customized());

    let ron = profile.to_ron();
    let restored = RemapProfile::from_ron_checked(defaults.clone(), &ron)
        .unwrap_or_else(|err| panic!("from_ron_checked failed: {err}"));
    assert_eq!(restored, profile);
    assert_eq!(restored.to_ron(), ron);
    assert_eq!(restored.state_hash_u64(), profile.state_hash_u64());
    assert_eq!(restored.state_hash_blake3(), profile.state_hash_blake3());

    let mut stack = InputContextStack::new();
    stack.push(gameplay_id);
    let mut runtime = InputRuntime::new(defaults.clone(), stack);
    restored.apply_to_runtime(&mut runtime);

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    let snap0 = runtime.step_fixed_tick(0, true);
    assert!(!snap0.is_pressed(jump_id));

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyK,
        pressed: true,
    });
    let snap1 = runtime.step_fixed_tick(1, true);
    assert!(snap1.just_pressed(jump_id));

    assert_eq!(
        profile.restore_action_defaults(gameplay_id, jump_id),
        Ok(true)
    );
    assert_eq!(profile.override_count(), 2);

    assert!(profile.restore_context_defaults(menu_id));
    assert_eq!(profile.override_count(), 1);

    profile.restore_defaults();
    assert!(!profile.is_customized());
    assert_eq!(profile.override_count(), 0);
    assert_eq!(profile.active(), &defaults);
}

#[test]
fn remap_profile_conflict_detection_and_bad_ron_diagnostics() {
    let (defaults, gameplay_id, menu_id, move_id, jump_id, dash_id, _confirm_id) =
        build_multi_context_defaults();
    let mut profile = RemapProfile::new("conflict_audit", defaults.clone())
        .unwrap_or_else(|err| panic!("failed to create RemapProfile: {err}"));

    assert!(profile.detect_all_same_context_conflicts().is_empty());

    let composite_conflicts = profile.detect_conflicts(
        gameplay_id,
        dash_id,
        0,
        BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyW)),
    );
    assert_eq!(composite_conflicts.len(), 1);
    assert_eq!(composite_conflicts[0].existing_action, move_id);
    assert_eq!(
        composite_conflicts[0].conflicting_input,
        PhysicalInput::Digital(DigitalBinding::Key(KeyCode::KeyW))
    );

    let rebind_err = profile.rebind(
        gameplay_id,
        dash_id,
        ActionKind::Digital,
        0,
        BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
    );
    assert!(matches!(
        rebind_err,
        Err(InputError::BindingConflict { ref conflicts })
            if conflicts.len() == 1 && conflicts[0].existing_action == jump_id
    ));
    assert!(!profile.is_customized());

    let forced_conflicts = profile
        .rebind_force(
            gameplay_id,
            dash_id,
            ActionKind::Digital,
            0,
            BindingSource::Digital(DigitalBinding::Key(KeyCode::Space)),
        )
        .unwrap_or_else(|err| panic!("rebind_force failed: {err}"));
    assert_eq!(forced_conflicts.len(), 1);
    assert_eq!(profile.detect_same_context_conflicts(gameplay_id).len(), 2);
    assert!(profile.detect_same_context_conflicts(menu_id).is_empty());

    let conflicting_ron = profile.to_ron();
    assert!(matches!(
        RemapProfile::from_ron_checked(defaults.clone(), &conflicting_ron),
        Err(InputError::BindingConflict { ref conflicts }) if conflicts.len() == 2
    ));
    let unchecked = RemapProfile::from_ron(defaults.clone(), &conflicting_ron)
        .unwrap_or_else(|err| panic!("from_ron should allow forced conflicts: {err}"));
    assert_eq!(unchecked.detect_all_same_context_conflicts().len(), 2);

    assert!(matches!(
        RemapProfile::new("   ", defaults.clone()),
        Err(InputError::InvalidRonConfig { line: 1, .. })
    ));

    let future_version_ron = r#"RemapProfile(
        schema_version: 7,
        profile_name: "future",
        overrides: [],
    )"#;
    assert!(matches!(
        RemapProfile::from_ron(defaults.clone(), future_version_ron),
        Err(InputError::UnsupportedRemapProfileVersion {
            found: 7,
            expected: 1
        })
    ));

    let dup_field_ron = r#"RemapProfile(
        schema_version: 1,
        schema_version: 1,
        profile_name: "dup",
        overrides: [],
    )"#;
    assert!(matches!(
        RemapProfile::from_ron(defaults.clone(), dup_field_ron),
        Err(InputError::InvalidRonConfig { line: 3, .. })
    ));

    let unknown_field_ron = r#"RemapProfile(
        schema_version: 1,
        profile_name: "bad",
        extra_flag: true,
        overrides: [],
    )"#;
    assert!(matches!(
        RemapProfile::from_ron(defaults.clone(), unknown_field_ron),
        Err(InputError::InvalidRonConfig { line: 4, .. })
    ));

    let missing_ctx_ron = format!(
        "RemapProfile(\n    schema_version: 1,\n    profile_name: \"ghost_ctx\",\n    overrides: [\n        BindingOverride(\n            context_id: InputContextId(999),\n            action: ActionId({}),\n            kind: Digital,\n            slot: 0,\n            new_source: Some(Digital(Key(KeyJ))),\n        ),\n    ],\n)\n",
        jump_id.0
    );
    assert!(matches!(
        RemapProfile::from_ron_checked(defaults.clone(), &missing_ctx_ron),
        Err(InputError::ContextNotFound(InputContextId(999)))
    ));

    let trailing_tokens_ron = r#"RemapProfile(
        schema_version: 1,
        profile_name: "trailing",
        overrides: [],
    ) garbage"#;
    assert!(matches!(
        RemapProfile::from_ron(defaults, trailing_tokens_ron),
        Err(InputError::InvalidRonConfig { line: 5, .. })
    ));
}

#[test]
fn frame_injector_multi_tick_rollback_branching_and_replay_bit_exact() {
    let (defaults, gameplay_id, _menu_id, move_id, jump_id, dash_id, _confirm_id) =
        build_multi_context_defaults();
    let mut stack = InputContextStack::new();
    stack.push(gameplay_id);
    let mut runtime = InputRuntime::new(defaults.clone(), stack.clone());

    let mut injector = InputFrameInjector::new();
    injector
        .schedule_frame(
            SyntheticInputFrame::new(0)
                .with_key(KeyCode::KeyW, true)
                .with_mouse_delta(Vec2::new(f32::NAN, -0.0)),
        )
        .schedule_frame(
            SyntheticInputFrame::new(3)
                .with_key(KeyCode::Space, true)
                .with_mouse_button(MouseButton::Left, true),
        )
        .schedule_frame(
            SyntheticInputFrame::new(4)
                .with_key(KeyCode::Space, false)
                .with_gamepad_axis(GamepadId(0), GamepadAxis::LeftStickX, 0.75),
        )
        .schedule_frame(SyntheticInputFrame::new(7).with_action_override(
            dash_id,
            ActionValue::Digital(DigitalState {
                pressed: true,
                just_pressed: true,
                just_released: false,
            }),
        ))
        .schedule_frame(SyntheticInputFrame::new(10).with_focus(false));

    let mut timeline = InputSnapshotTimeline::with_capacity_limit(16);
    let mut reference_hashes = Vec::new();
    let mut reference_snapshots = Vec::new();

    for tick in 0..=12 {
        if tick == 4 {
            runtime.submit_haptic(
                tick,
                HapticCommand::new(HapticTarget::ActiveGamepad, 0.6, 0.3, 4),
            );
        }
        let snap = injector
            .step_tick(tick, &mut runtime)
            .unwrap_or_else(|err| panic!("step_tick({tick}) failed: {err}"))
            .clone();
        reference_snapshots.push(snap);
        reference_hashes.push((runtime.runtime_hash(), runtime.export_state_hash()));
        if tick % 3 == 0 {
            let _ = timeline.capture(tick, &runtime, Some(&injector));
        }
    }

    assert!(reference_snapshots[3].just_pressed(jump_id));
    assert!(reference_snapshots[7].just_pressed(dash_id));
    assert!(!reference_snapshots[10].is_pressed(move_id));

    let restored_tick = timeline
        .rollback_to_nearest(5, &mut runtime, Some(&mut injector))
        .unwrap_or_else(|err| panic!("rollback_to_nearest(5) failed: {err}"));
    assert_eq!(restored_tick, 3);
    assert_eq!(
        (runtime.runtime_hash(), runtime.export_state_hash()),
        reference_hashes[3]
    );

    for tick in 4..=12 {
        if tick == 4 {
            runtime.submit_haptic(
                tick,
                HapticCommand::new(HapticTarget::ActiveGamepad, 0.6, 0.3, 4),
            );
        }
        let snap = injector
            .step_tick(tick, &mut runtime)
            .unwrap_or_else(|err| panic!("replay step_tick({tick}) failed: {err}"))
            .clone();
        assert_eq!(snap, reference_snapshots[tick as usize]);
        assert_eq!(
            (runtime.runtime_hash(), runtime.export_state_hash()),
            reference_hashes[tick as usize]
        );
    }

    assert!(
        timeline
            .rollback_exact(6, &mut runtime, Some(&mut injector))
            .is_ok()
    );
    assert_eq!(timeline.truncate_after(6), 2);
    assert_eq!(timeline.latest_tick(), Some(6));
    let _ = injector.remove_frame(7);
    let branched_snap = injector
        .step_tick(7, &mut runtime)
        .unwrap_or_else(|err| panic!("branched step_tick(7) failed: {err}"));
    assert!(!branched_snap.is_pressed(dash_id));
    assert_ne!(runtime.export_state_hash(), reference_hashes[7].1);

    assert!(matches!(
        timeline.rollback_exact(99, &mut runtime, None),
        Err(InputError::SnapshotTickNotFound { target_tick: 99 })
    ));
    assert!(matches!(
        injector.step_range(10, 5, &mut runtime),
        Err(InputError::InvalidTickRange {
            start_tick: 10,
            end_tick: 5
        })
    ));

    let codec_bytes = injector
        .to_replay_codec_bytes()
        .unwrap_or_else(|err| panic!("to_replay_codec_bytes failed: {err}"));
    let decoded_injector = InputFrameInjector::from_replay_codec_bytes(&codec_bytes)
        .unwrap_or_else(|err| panic!("from_replay_codec_bytes failed: {err}"));
    assert_eq!(decoded_injector.to_tick_events(), injector.to_tick_events());

    let mut script_player = InputScriptPlayer::with_start_tick(10);
    script_player.push_step(InputMacroStep::key(0, KeyCode::KeyW, true));
    script_player.push_step(InputMacroStep::key(5, KeyCode::KeyW, false));
    let from_script = InputFrameInjector::from_script_player(&script_player);
    assert_eq!(from_script.frame_count(), 2);

    let mut live = LiveInputSource::new(defaults.clone(), stack.clone());
    let mut recorder = ReplayRecorder::new(ReplayHeader::new(
        0x1234,
        "0.1.0",
        "replay_injector_arena",
        60,
        0x9999,
        10,
    ));
    let mut expected_replay_snaps = Vec::new();
    for tick in 0..=20 {
        live.begin_frame();
        if tick == 2 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            });
        } else if tick == 3 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: false,
            });
        }
        let snap = live.sample_tick(tick);
        assert!(recorder.record_tick(&snap).is_ok());
        expected_replay_snaps.push(snap);
    }
    let replay = recorder.finish(20, 0xAAAA);
    let mut replay_injector = InputFrameInjector::from_replay_file(&replay);
    let mut headless_runtime = InputRuntime::new(defaults, stack);
    let replayed: Vec<ActionSnapshot> = replay_injector
        .step_range(0, 20, &mut headless_runtime)
        .unwrap_or_else(|err| panic!("step_range failed: {err}"));
    assert_eq!(replayed.len(), 21);
    for tick in 0..=20 {
        assert_eq!(
            replayed[tick].digital(jump_id),
            expected_replay_snaps[tick].digital(jump_id)
        );
    }
}

#[test]
fn input_runtime_time_machine_participant_binary_roundtrip_and_rollback() {
    let (defaults, gameplay_id, _menu_id, move_id, jump_id, dash_id, _confirm_id) =
        build_multi_context_defaults();
    let mut stack = InputContextStack::new();
    stack.push(gameplay_id);
    let mut runtime = InputRuntime::new(defaults, stack);

    assert_eq!(runtime.hash_layer(), HashLayer::Input);

    runtime.chord_combo.register_chord(ChordDefinition::new(
        ComboId::from_name("jump_dash"),
        vec![jump_id, dash_id],
        4,
        10,
    ));
    runtime.chord_combo.register_combo(ComboRule::new(
        ComboId::from_name("double_jump"),
        vec![jump_id, jump_id],
        6,
        5,
    ));
    runtime.accessibility.set_hold_to_toggle(
        dash_id,
        HoldToToggleRule::with_focus_policy(ToggleFocusPolicy::PreserveOnFocusLoss),
    );
    runtime.accessibility.set_axis_2d_curve(
        move_id,
        StickResponseConfig::new(DeadzonePreset::Precise, ResponseCurve::Quadratic)
            .with_sensitivity(1.2),
    );
    runtime
        .device_tracker
        .register_gamepad_info(GamepadInfo::with_family(
            GamepadId(1),
            "DualSense",
            GamepadFamily::PlayStation,
        ));

    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(1) });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyW,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: true,
    });
    let _ = runtime.step_fixed_tick_with_dispatch(1, true);

    runtime.submit_haptic(
        2,
        HapticCommand::new(HapticTarget::Gamepad(GamepadId(1)), 0.75, 0.35, 8)
            .with_envelope(RumbleEnvelope::Pulse {
                on_ticks: 2,
                off_ticks: 1,
            })
            .with_tag(42),
    );
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(1),
        axis: GamepadAxis::LeftStickX,
        value: 0.65,
    });
    let _ = runtime.step_fixed_tick_with_dispatch(2, true);

    let keyframe = capture_keyframe_from_participants(2, &mut [&mut runtime])
        .unwrap_or_else(|err| panic!("capture_keyframe_from_participants failed: {err}"));
    let expected_runtime_hash = runtime.runtime_hash();
    let expected_layer_hash = runtime.input_layer_hash();
    let expected_blob = runtime.encode_snapshot_blob();
    assert!(expected_blob.starts_with(b"UINP"));
    assert!(expected_blob.len() > 64);

    let mut expected_future = Vec::new();
    for tick in 3..=6 {
        if tick == 4 {
            runtime.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: false,
            });
        }
        let dispatch = runtime.step_fixed_tick_with_dispatch(tick, true);
        expected_future.push((
            dispatch,
            runtime.runtime_hash(),
            runtime.input_layer_hash(),
            runtime.haptics.level_for(GamepadId(1)),
        ));
    }

    assert_ne!(runtime.input_layer_hash(), expected_layer_hash);

    let restored_world_hash = restore_keyframe_to_participants(&keyframe, &mut [&mut runtime])
        .unwrap_or_else(|err| panic!("restore_keyframe_to_participants failed: {err}"));
    assert_eq!(restored_world_hash, keyframe.world_hash);
    assert_eq!(runtime.runtime_hash(), expected_runtime_hash);
    assert_eq!(runtime.input_layer_hash(), expected_layer_hash);
    assert_eq!(runtime.encode_snapshot_blob(), expected_blob);
    assert!(runtime.accessibility.is_toggled(dash_id));

    for (idx, tick) in (3..=6).enumerate() {
        if tick == 4 {
            runtime.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: false,
            });
        }
        let dispatch = runtime.step_fixed_tick_with_dispatch(tick, true);
        assert_eq!(
            (
                dispatch,
                runtime.runtime_hash(),
                runtime.input_layer_hash(),
                runtime.haptics.level_for(GamepadId(1)),
            ),
            expected_future[idx]
        );
    }

    let hash_before_corrupt = runtime.input_layer_hash();
    assert!(matches!(
        runtime.decode_snapshot_blob(b"BAD!"),
        Err(TimeMachineError::ParticipantDecodeFailed {
            ref participant_name,
            ..
        }) if participant_name == "input"
    ));
    let mut truncated = expected_blob.clone();
    truncated.truncate(12);
    assert!(matches!(
        runtime.decode_snapshot_blob(&truncated),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));
    let mut trailing = expected_blob;
    trailing.push(0xAA);
    assert!(matches!(
        runtime.decode_snapshot_blob(&trailing),
        Err(TimeMachineError::ParticipantDecodeFailed { .. })
    ));
    assert_eq!(runtime.input_layer_hash(), hash_before_corrupt);
}
