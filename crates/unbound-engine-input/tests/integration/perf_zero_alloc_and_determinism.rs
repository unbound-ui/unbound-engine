use unbound_engine_core::{TimeMachineParticipant, Vec2};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionMap, ActionSnapshot, ActionValue, ChordDefinition, ComboId,
    ComboMatcherRule, ComboRule, ComboSequenceMatcher, ComboStep, DeadzoneConfig, DigitalBinding,
    DigitalState, GamepadAxis, GamepadButton, GamepadFamily, GamepadId, GamepadInfo, HapticCommand,
    HapticTarget, HapticTrace, HoldToToggleRule, InputBuffer, InputContext, InputContextId,
    InputContextStack, InputDispatchResult, InputMacroStep, InputReplayCodec, InputRuntime,
    InputScriptPlayer, InputSourceKind, KeyCode, LiveInputSource, MouseButton, NullGamepadBackend,
    RawInputEvent, ReplayFile, ReplayHeader, ReplayPlayer, ReplayRecorder, ScriptedInputSource,
    StickResponseConfig, TickInputEvent, ToggleFocusPolicy,
};

use crate::perf_08_zero_alloc::measure_allocs;

struct HardeningActions {
    move_id: ActionId,
    aim_x_id: ActionId,
    jump_id: ActionId,
    light_id: ActionId,
    heavy_id: ActionId,
    special_id: ActionId,
    crouch_id: ActionId,
    confirm_id: ActionId,
}

fn build_hardening_runtime() -> (InputRuntime, HardeningActions) {
    let actions = HardeningActions {
        move_id: ActionId::from_name("move"),
        aim_x_id: ActionId::from_name("aim_x"),
        jump_id: ActionId::from_name("jump"),
        light_id: ActionId::from_name("light"),
        heavy_id: ActionId::from_name("heavy"),
        special_id: ActionId::from_name("special"),
        crouch_id: ActionId::from_name("crouch"),
        confirm_id: ActionId::from_name("confirm"),
    };

    let base_ctx_id = InputContextId(1);
    let mut base_ctx = InputContext::new(base_ctx_id, "gameplay_base", 0, false);
    base_ctx.add_binding(ActionBinding::composite_axis_2d(
        actions.move_id,
        DigitalBinding::Key(KeyCode::KeyW),
        DigitalBinding::Key(KeyCode::KeyS),
        DigitalBinding::Key(KeyCode::KeyA),
        DigitalBinding::Key(KeyCode::KeyD),
    ));
    base_ctx.add_binding(ActionBinding::gamepad_stick_2d(
        actions.move_id,
        GamepadAxis::LeftStickX,
        GamepadAxis::LeftStickY,
        false,
        false,
        DeadzoneConfig::new(0.15, 0.95),
    ));
    base_ctx.add_binding(ActionBinding::gamepad_axis(
        actions.aim_x_id,
        GamepadAxis::RightStickX,
        false,
        DeadzoneConfig::new(0.12, 0.98),
    ));
    base_ctx.add_binding(ActionBinding::key(actions.jump_id, KeyCode::Space));
    base_ctx.add_binding(ActionBinding::gamepad_button(
        actions.jump_id,
        GamepadButton::South,
    ));
    base_ctx.add_binding(ActionBinding::mouse(actions.light_id, MouseButton::Left));
    base_ctx.add_binding(ActionBinding::gamepad_button(
        actions.light_id,
        GamepadButton::West,
    ));
    base_ctx.add_binding(ActionBinding::mouse(actions.heavy_id, MouseButton::Right));
    base_ctx.add_binding(ActionBinding::gamepad_button(
        actions.heavy_id,
        GamepadButton::North,
    ));
    base_ctx.add_binding(ActionBinding::key(actions.crouch_id, KeyCode::ControlLeft));

    let combat_ctx_id = InputContextId(2);
    let mut combat_ctx = InputContext::new(combat_ctx_id, "combat_overlay", 10, false);
    combat_ctx.add_binding(ActionBinding::key(actions.special_id, KeyCode::KeyE));
    combat_ctx.add_binding(ActionBinding::gamepad_button(
        actions.special_id,
        GamepadButton::RightBumper,
    ));

    let modal_ctx_id = InputContextId(3);
    let mut modal_ctx = InputContext::new(modal_ctx_id, "pause_modal", 50, true);
    modal_ctx.add_binding(ActionBinding::key(actions.confirm_id, KeyCode::Enter));
    modal_ctx.add_binding(ActionBinding::gamepad_button(
        actions.confirm_id,
        GamepadButton::South,
    ));

    let mut map = ActionMap::new();
    map.insert_context(base_ctx);
    map.insert_context(combat_ctx);
    map.insert_context(modal_ctx);

    let mut stack = InputContextStack::new();
    stack.push(base_ctx_id);
    stack.push(combat_ctx_id);

    let mut runtime = InputRuntime::new(map, stack);
    runtime.accessibility.set_hold_to_toggle(
        actions.crouch_id,
        HoldToToggleRule {
            enabled: true,
            focus_policy: ToggleFocusPolicy::ReleaseOnFocusLoss,
        },
    );
    runtime
        .accessibility
        .set_axis_2d_curve(actions.move_id, StickResponseConfig::default());
    runtime
        .accessibility
        .set_axis_1d_curve(actions.aim_x_id, StickResponseConfig::default());

    (runtime, actions)
}

#[test]
fn multi_device_poll_dispatch_buffer_script_and_progress_steady_state_zero_alloc() {
    let (mut runtime, actions) = build_hardening_runtime();

    let mut pad = NullGamepadBackend::new();
    pad.connect_gamepad(GamepadInfo::with_family(
        GamepadId(0),
        "DualSense Controller",
        GamepadFamily::PlayStation,
    ));
    pad.connect_gamepad(GamepadInfo::with_family(
        GamepadId(1),
        "Xbox Wireless Controller",
        GamepadFamily::Xbox,
    ));

    runtime.chord_combo.register_chord(ChordDefinition::new(
        ComboId::from_name("heavy_parry"),
        vec![actions.light_id, actions.heavy_id],
        2,
        20,
    ));
    runtime.chord_combo.register_combo(ComboRule::new(
        ComboId::from_name("launcher_combo"),
        vec![actions.jump_id, actions.special_id],
        5,
        10,
    ));

    let mut matcher = ComboSequenceMatcher::with_history_capacity(32);
    let seq_id = ComboId::from_name("three_hit_chain");
    matcher.register_rule(
        ComboMatcherRule::new(
            seq_id,
            vec![
                ComboStep::new(actions.light_id, 6),
                ComboStep::new(actions.heavy_id, 6),
                ComboStep::new(actions.special_id, 6),
            ],
            15,
        )
        .with_max_intervening_actions(1),
    );

    let mut input_buf = InputBuffer::with_config(6, 32);
    let mut script = InputScriptPlayer::with_start_tick(0);
    for tick in 0..96_u64 {
        match tick % 4 {
            0 => {
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::Key {
                        code: KeyCode::Space,
                        pressed: true,
                    },
                ));
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: true,
                    },
                ));
            }
            1 => {
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::Key {
                        code: KeyCode::Space,
                        pressed: false,
                    },
                ));
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: false,
                    },
                ));
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::Key {
                        code: KeyCode::KeyE,
                        pressed: true,
                    },
                ));
            }
            2 => {
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::Key {
                        code: KeyCode::KeyE,
                        pressed: false,
                    },
                ));
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::MouseButton {
                        button: MouseButton::Right,
                        pressed: true,
                    },
                ));
            }
            _ => {
                script.push_step(InputMacroStep::new(
                    tick,
                    RawInputEvent::MouseButton {
                        button: MouseButton::Right,
                        pressed: false,
                    },
                ));
            }
        }
    }

    runtime.submit_haptic(
        0,
        HapticCommand::new(HapticTarget::AllConnected, 0.4, 0.2, 500),
    );

    let mut dispatch = InputDispatchResult::default();
    let mut seq_matches = Vec::with_capacity(4);

    // Warm up all internal queues, BTreeMaps, scratch buffers, and haptic handles.
    for tick in 0..24_u64 {
        let _ = script.inject_into_runtime(tick, &mut runtime);
        pad.inject_event(RawInputEvent::GamepadAxis {
            id: GamepadId(0),
            axis: GamepadAxis::LeftStickX,
            value: if tick % 2 == 0 { 0.6 } else { -0.5 },
        });
        pad.inject_event(RawInputEvent::GamepadAxis {
            id: GamepadId(1),
            axis: GamepadAxis::RightStickX,
            value: 0.45,
        });
        let _ = runtime.poll_gamepad_backend(&mut pad);
        runtime.step_fixed_tick_with_dispatch_into(tick, true, &mut dispatch);
        let _ = input_buf.record_snapshot(&runtime.current_snapshot);
        let _ = input_buf.consume(actions.jump_id, tick);
        let _ = input_buf.prune_expired(tick);
        let _ = runtime.buffer.consume(actions.jump_id, tick, 6);
        runtime.buffer.prune_older_than(tick, 6);
        runtime.chord_combo.prune_expired(tick, 12);
        matcher.feed_snapshot_into(&runtime.current_snapshot, &mut seq_matches);
        let _ = matcher.progress(seq_id, tick);
        matcher.prune_expired(tick, 12);
        runtime.flush_haptics_to_backend(&mut pad, 16);
    }

    let mut progress_hits = 0usize;
    let mut seq_hits = 0usize;
    let mut hash_xor = 0_u64;

    let (alloc_count, alloc_bytes) = measure_allocs(|| {
        for tick in 24..88_u64 {
            let _ = script.inject_into_runtime(tick, &mut runtime);
            pad.inject_event(RawInputEvent::GamepadAxis {
                id: GamepadId(0),
                axis: GamepadAxis::LeftStickX,
                value: if tick % 2 == 0 { 0.7 } else { -0.6 },
            });
            pad.inject_event(RawInputEvent::GamepadAxis {
                id: GamepadId(1),
                axis: GamepadAxis::RightStickX,
                value: if tick % 3 == 0 { 0.35 } else { -0.35 },
            });
            let polled = runtime.poll_gamepad_backend(&mut pad);
            assert_eq!(polled, 2);

            runtime.step_fixed_tick_with_dispatch_into(tick, true, &mut dispatch);
            let _ = input_buf.record_snapshot(&runtime.current_snapshot);
            let _ = input_buf.consume(actions.jump_id, tick);
            let _ = input_buf.prune_expired(tick);
            let _ = runtime.buffer.consume(actions.jump_id, tick, 6);
            runtime.buffer.prune_older_than(tick, 6);
            runtime.chord_combo.prune_expired(tick, 12);

            matcher.feed_snapshot_into(&runtime.current_snapshot, &mut seq_matches);
            seq_hits += seq_matches.len();
            if matcher.progress(seq_id, tick).is_some() {
                progress_hits += 1;
            }
            matcher.prune_expired(tick, 12);

            runtime.flush_haptics_to_backend(&mut pad, 16);
            hash_xor ^= runtime.runtime_hash();
        }
    });

    assert!(
        progress_hits > 0,
        "expected ComboSequenceMatcher::progress hits"
    );
    let _ = seq_hits;
    assert_ne!(hash_xor, 0);
    assert_eq!(
        alloc_count, 0,
        "steady-state multi-device poll/dispatch/buffer/script/progress must not heap-allocate (allocated {alloc_bytes} bytes)"
    );
    assert_eq!(alloc_bytes, 0);
}

#[test]
fn replay_codec_snapshot_haptic_trace_and_scripted_source_into_zero_alloc() {
    let (mut runtime, actions) = build_hardening_runtime();
    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(0) });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyW,
        pressed: true,
    });
    let _ = runtime.step_fixed_tick(0, true);

    let events = vec![
        TickInputEvent::new(
            0,
            RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            },
        ),
        TickInputEvent::new(
            1,
            RawInputEvent::MouseDelta {
                delta: Vec2::new(2.5, -1.25),
            },
        ),
        TickInputEvent::new(
            2,
            RawInputEvent::GamepadAxis {
                id: GamepadId(0),
                axis: GamepadAxis::LeftStickX,
                value: 0.75,
            },
        ),
        TickInputEvent::new(
            3,
            RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            },
        ),
    ];

    let mut codec_bytes = Vec::with_capacity(256);
    let mut decoded_events = Vec::with_capacity(16);
    InputReplayCodec::encode_into(&events, &mut codec_bytes)
        .unwrap_or_else(|err| panic!("warm encode_into failed: {err}"));
    let warm_header = InputReplayCodec::decode_with_header_into(&codec_bytes, &mut decoded_events)
        .unwrap_or_else(|err| panic!("warm decode_with_header_into failed: {err}"));
    assert_eq!(warm_header.event_count, 4);

    let mut snap_blob = Vec::with_capacity(4096);
    runtime.encode_snapshot_blob_into(&mut snap_blob);

    let mut replay_bytes = Vec::with_capacity(1024);
    let mut recorder = ReplayRecorder::new(ReplayHeader::new(
        0x1122_3344,
        "0.1.0",
        "zero_alloc_replay",
        60,
        0,
        60,
    ));
    assert!(recorder.record_tick(&runtime.current_snapshot).is_ok());
    let replay_file = recorder.finish(0, 0);
    replay_file.to_bytes_into(&mut replay_bytes);

    let mut haptic_trace = HapticTrace::default();
    haptic_trace
        .motor_frames
        .push(unbound_engine_input::HapticTraceEntry {
            tick: 1,
            gamepad: GamepadId(0),
            level: unbound_engine_input::RumbleMotorLevel::new(0.5, 0.25),
        });
    let mut haptic_bytes = Vec::with_capacity(128);
    haptic_trace.to_bytes_into(&mut haptic_bytes);

    let mut scripted = ScriptedInputSource::new();
    let mut s0 = ActionSnapshot::new(0, InputSourceKind::KeyboardMouse);
    s0.set(
        actions.jump_id,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    scripted.insert_snapshot(s0);
    let mut scripted_out = ActionSnapshot::default();
    scripted.sample_tick_into(0, &mut scripted_out);
    scripted.sample_tick_into(1, &mut scripted_out);

    let (alloc_count, alloc_bytes) = measure_allocs(|| {
        for tick in 2..42_u64 {
            InputReplayCodec::encode_into(&events, &mut codec_bytes)
                .unwrap_or_else(|err| panic!("encode_into failed: {err}"));
            let hdr = InputReplayCodec::peek_header(&codec_bytes)
                .unwrap_or_else(|err| panic!("peek_header failed: {err}"));
            assert_eq!(hdr.event_count, 4);
            let hdr2 = InputReplayCodec::decode_with_header_into(&codec_bytes, &mut decoded_events)
                .unwrap_or_else(|err| panic!("decode_with_header_into failed: {err}"));
            assert_eq!(hdr, hdr2);
            assert_eq!(decoded_events.len(), 4);

            runtime.encode_snapshot_blob_into(&mut snap_blob);
            assert!(!snap_blob.is_empty());

            replay_file.to_bytes_into(&mut replay_bytes);
            assert!(!replay_bytes.is_empty());

            haptic_trace.to_bytes_into(&mut haptic_bytes);
            assert!(!haptic_bytes.is_empty());

            scripted.sample_tick_into(tick, &mut scripted_out);
            assert!(scripted_out.is_pressed(actions.jump_id));
            assert!(!scripted_out.just_pressed(actions.jump_id));
        }
    });

    assert_eq!(
        alloc_count, 0,
        "steady-state codec/snapshot/replay/haptic/scripted _into paths must not heap-allocate (allocated {alloc_bytes} bytes)"
    );
    assert_eq!(alloc_bytes, 0);
}

#[test]
fn combo_chord_boundary_priority_and_progress_determinism() {
    type DeterministicRunSample = (
        Vec<u64>,
        Vec<(u64, usize, usize, usize)>,
        Vec<Option<usize>>,
    );
    let run_once = || -> DeterministicRunSample {
        let (mut rt, actions) = build_hardening_runtime();
        let chord_id = ComboId::from_name("parry_chord");
        let hi_combo_id = ComboId::from_name("hi_priority_combo");
        let lo_combo_id = ComboId::from_name("lo_priority_combo");

        rt.chord_combo.register_chord(ChordDefinition::new(
            chord_id,
            vec![actions.light_id, actions.heavy_id],
            2,
            100,
        ));
        rt.chord_combo.register_combo(ComboRule::new(
            hi_combo_id,
            vec![actions.jump_id, actions.light_id, actions.special_id],
            3,
            50,
        ));
        rt.chord_combo.register_combo(ComboRule::new(
            lo_combo_id,
            vec![actions.light_id, actions.special_id],
            3,
            10,
        ));

        let mut matcher = ComboSequenceMatcher::with_history_capacity(32);
        let seq_id = ComboId::from_name("intervening_chain");
        matcher.register_rule(
            ComboMatcherRule::new(
                seq_id,
                vec![
                    ComboStep::new(actions.jump_id, 4),
                    ComboStep::new(actions.light_id, 4),
                    ComboStep::new(actions.special_id, 4),
                ],
                25,
            )
            .with_max_intervening_actions(1)
            .with_max_total_ticks(8)
            .with_cooldown_ticks(4),
        );

        let mut dispatch = InputDispatchResult::default();
        let mut seq_out = Vec::with_capacity(4);
        let mut hashes = Vec::new();
        let mut counts = Vec::new();
        let mut progress_steps = Vec::new();

        for tick in 0..40_u64 {
            match tick {
                // Exact chord boundary: light @ 0, heavy @ 2 (delta == window_ticks == 2 -> match).
                0 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                }),
                1 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                }),
                2 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: true,
                }),
                3 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: false,
                }),
                // Missed chord boundary: light @ 6, heavy @ 9 (delta == 3 > 2 -> no chord).
                6 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                }),
                7 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                }),
                9 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: true,
                }),
                10 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: false,
                }),
                // High-priority 3-step combo with exact gap 3: jump @ 14, light @ 17, special @ 20.
                14 => rt.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                }),
                15 => rt.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                }),
                17 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                }),
                18 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                }),
                20 => rt.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyE,
                    pressed: true,
                }),
                21 => rt.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyE,
                    pressed: false,
                }),
                // Intervening action chain for ComboSequenceMatcher: jump @ 26, heavy @ 27 (intervening), light @ 28, special @ 31.
                26 => rt.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                }),
                27 => {
                    rt.push_raw(RawInputEvent::Key {
                        code: KeyCode::Space,
                        pressed: false,
                    });
                    rt.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Right,
                        pressed: true,
                    });
                }
                28 => {
                    rt.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Right,
                        pressed: false,
                    });
                    rt.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: true,
                    });
                }
                29 => rt.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                }),
                31 => rt.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyE,
                    pressed: true,
                }),
                32 => rt.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyE,
                    pressed: false,
                }),
                _ => {}
            }

            rt.step_fixed_tick_with_dispatch_into(tick, true, &mut dispatch);
            matcher.feed_snapshot_into(&rt.current_snapshot, &mut seq_out);

            if tick == 2 {
                assert_eq!(dispatch.chords.len(), 1);
                assert_eq!(dispatch.chords[0].chord_id, chord_id);
            }
            if tick == 9 {
                assert!(dispatch.chords.is_empty(), "delta=3 must exceed window=2");
            }
            if tick == 20 {
                assert_eq!(dispatch.combos.len(), 1);
                assert_eq!(
                    dispatch.combos[0].combo_id, hi_combo_id,
                    "higher-priority 3-step combo must consume inputs before lower-priority 2-step suffix"
                );
            }
            if tick == 31 {
                assert_eq!(seq_out.len(), 1);
                assert_eq!(seq_out[0].combo_id, seq_id);
                assert_eq!(seq_out[0].intervening_count, 1);
            }

            progress_steps.push(matcher.progress(seq_id, tick).map(|p| p.matched_steps));
            counts.push((
                tick,
                dispatch.chords.len(),
                dispatch.combos.len(),
                seq_out.len(),
            ));
            hashes.push(rt.runtime_hash() ^ matcher.state_hash_u64());
        }

        (hashes, counts, progress_steps)
    };

    let run_a = run_once();
    let run_b = run_once();
    assert_eq!(run_a, run_b);
    assert!(
        run_a.2.contains(&Some(2)),
        "expected intermediate 2-step progress before finisher"
    );
}

#[test]
fn context_priority_swallow_replay_and_time_machine_bit_exact_determinism() {
    let run_full_pipeline = || -> (Vec<u64>, Vec<[u8; 32]>, Vec<u8>, Vec<u8>) {
        let (mut rt, actions) = build_hardening_runtime();
        let modal_ctx_id = InputContextId(3);

        let mut recorder = ReplayRecorder::new(ReplayHeader::new(
            0x2026_0228,
            "0.1.0",
            "context_replay_determinism",
            60,
            0,
            30,
        ));
        let mut raw_stream = Vec::new();
        let mut runtime_hashes = Vec::with_capacity(60);
        let mut layer_hashes = Vec::with_capacity(60);
        let mut snapshot_blob = Vec::new();

        for tick in 0..60_u64 {
            let tick_events: &[RawInputEvent] = match tick {
                0 => &[
                    RawInputEvent::GamepadConnected { id: GamepadId(0) },
                    RawInputEvent::Key {
                        code: KeyCode::KeyW,
                        pressed: true,
                    },
                    RawInputEvent::Key {
                        code: KeyCode::ControlLeft,
                        pressed: true,
                    },
                ],
                5 => &[
                    RawInputEvent::Key {
                        code: KeyCode::ControlLeft,
                        pressed: false,
                    },
                    RawInputEvent::Key {
                        code: KeyCode::KeyE,
                        pressed: true,
                    },
                ],
                10 => &[
                    RawInputEvent::Key {
                        code: KeyCode::KeyE,
                        pressed: false,
                    },
                    RawInputEvent::Key {
                        code: KeyCode::Enter,
                        pressed: true,
                    },
                ],
                15 => &[RawInputEvent::Key {
                    code: KeyCode::Enter,
                    pressed: false,
                }],
                20 => &[RawInputEvent::WindowFocusChanged { focused: false }],
                22 => &[
                    RawInputEvent::WindowFocusChanged { focused: true },
                    RawInputEvent::GamepadAxis {
                        id: GamepadId(0),
                        axis: GamepadAxis::LeftStickX,
                        value: 0.75,
                    },
                    RawInputEvent::GamepadAxis {
                        id: GamepadId(0),
                        axis: GamepadAxis::LeftStickY,
                        value: -0.5,
                    },
                ],
                35 => &[RawInputEvent::GamepadButton {
                    id: GamepadId(0),
                    button: GamepadButton::South,
                    pressed: true,
                }],
                36 => &[RawInputEvent::GamepadButton {
                    id: GamepadId(0),
                    button: GamepadButton::South,
                    pressed: false,
                }],
                _ => &[],
            };

            if tick == 10 {
                // Push modal blocking context and swallow KeyW until released.
                rt.context_stack.push(modal_ctx_id);
                rt.context_stack
                    .swallow_until_released(DigitalBinding::Key(KeyCode::KeyW));
            } else if tick == 16 {
                // Pop modal context back to gameplay + combat overlay.
                let _ = rt.context_stack.pop();
            }

            for &ev in tick_events {
                rt.push_raw(ev);
                raw_stream.push(TickInputEvent::new(tick, ev));
            }

            let snap = rt.step_fixed_tick(tick, true);
            if tick == 10 {
                assert!(snap.just_pressed(actions.confirm_id));
                assert!(
                    !snap.is_pressed(actions.jump_id),
                    "blocking modal context must mask lower contexts"
                );
            }
            if tick == 20 {
                assert!(
                    !snap.is_pressed(actions.crouch_id),
                    "hold-to-toggle must release on focus loss"
                );
            }

            assert!(recorder.record_tick(snap).is_ok());
            runtime_hashes.push(rt.runtime_hash());
            layer_hashes.push(rt.input_layer_hash());

            if tick == 25 {
                rt.encode_snapshot_blob_into(&mut snapshot_blob);
            }
        }

        // Verify mid-run TimeMachine restore matches tick 25 and re-simulates to tick 59 identically.
        let mut restored = build_hardening_runtime().0;
        restored
            .decode_snapshot_blob(&snapshot_blob)
            .unwrap_or_else(|err| panic!("decode_snapshot_blob failed: {err}"));
        assert_eq!(restored.runtime_hash(), runtime_hashes[25]);
        assert_eq!(restored.input_layer_hash(), layer_hashes[25]);

        for tick in 26..60_u64 {
            for ev in raw_stream.iter().filter(|e| e.tick == tick) {
                restored.push_raw(ev.event);
            }
            let _ = restored.step_fixed_tick(tick, true);
            assert_eq!(
                restored.runtime_hash(),
                runtime_hashes[tick as usize],
                "restored runtime diverged at tick {tick}"
            );
            assert_eq!(
                restored.input_layer_hash(),
                layer_hashes[tick as usize],
                "restored input layer hash diverged at tick {tick}"
            );
        }

        // Verify ReplayFile binary round-trip + ReplayPlayer::sample_tick_into reproduces every tick.
        let replay = recorder.finish(59, runtime_hashes[59]);
        let mut replay_bytes = Vec::new();
        replay.to_bytes_into(&mut replay_bytes);
        let decoded_replay = ReplayFile::from_bytes(&replay_bytes)
            .unwrap_or_else(|err| panic!("ReplayFile::from_bytes failed: {err}"));
        assert_eq!(decoded_replay, replay);

        let mut player = ReplayPlayer::new(decoded_replay);
        let mut replay_snap = ActionSnapshot::default();
        let live_check = LiveInputSource::new(
            build_hardening_runtime().0.action_map,
            build_hardening_runtime().0.context_stack,
        );
        let _ = live_check.queue.pending_queue_len();
        for tick in 0..60_u64 {
            player.sample_tick_into(tick, &mut replay_snap);
            assert_eq!(replay_snap.tick, tick);
        }

        // Verify InputReplayCodec binary round-trip.
        let mut codec_bytes = Vec::new();
        InputReplayCodec::encode_into(&raw_stream, &mut codec_bytes)
            .unwrap_or_else(|err| panic!("InputReplayCodec::encode_into failed: {err}"));
        let mut decoded_stream = Vec::new();
        let header = InputReplayCodec::decode_with_header_into(&codec_bytes, &mut decoded_stream)
            .unwrap_or_else(|err| {
                panic!("InputReplayCodec::decode_with_header_into failed: {err}")
            });
        assert_eq!(header.event_count as usize, raw_stream.len());
        assert_eq!(decoded_stream.len(), raw_stream.len());
        for (orig, dec) in raw_stream.iter().zip(decoded_stream.iter()) {
            assert!(orig.bit_eq(dec));
        }

        (runtime_hashes, layer_hashes, replay_bytes, codec_bytes)
    };

    let (rh_a, lh_a, rb_a, cb_a) = run_full_pipeline();
    let (rh_b, lh_b, rb_b, cb_b) = run_full_pipeline();
    assert_eq!(rh_a, rh_b);
    assert_eq!(lh_a, lh_b);
    assert_eq!(rb_a, rb_b);
    assert_eq!(cb_a, cb_b);
}
