use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use unbound_engine_core::TimeMachineParticipant;
use unbound_engine_input::{
    ActionBinding, ActionId, ActionMap, ActionSnapshot, ChordDefinition, ComboId, ComboMatcherRule,
    ComboRecognizer, ComboRule, ComboSequence, ComboSequenceMatcher, DeadzoneConfig,
    DigitalBinding, GamepadAxis, GamepadButton, GamepadId, HapticCommand, HapticTarget,
    HoldToToggleRule, InputBuffer, InputContext, InputContextId, InputContextStack,
    InputDispatchResult, InputRuntime, KeyCode, LiveInputSource, MouseButton, NullGamepadBackend,
    RawInputEvent, ReplayHeader, ReplayPlayer, ReplayRecorder, StickResponseConfig,
};

struct CountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static ALLOC_COUNT: Cell<usize> = const { Cell::new(0) };
    static ALLOC_BYTES: Cell<usize> = const { Cell::new(0) };
}

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

// SAFETY: Delegates directly to `std::alloc::System` and only updates thread-local counters.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
                let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + layout.size()));
            }
        });
        // SAFETY: Forwarded directly to the system allocator with the same layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Forwarded directly to the system allocator with the same pointer and layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = ALLOC_COUNT.try_with(|c| c.set(c.get() + 1));
                let _ = ALLOC_BYTES.try_with(|b| b.set(b.get() + new_size));
            }
        });
        // SAFETY: Forwarded directly to the system allocator with identical invariants.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn measure_allocs<F: FnOnce()>(f: F) -> (usize, usize) {
    ALLOC_COUNT.with(|c| c.set(0));
    ALLOC_BYTES.with(|b| b.set(0));
    COUNTING_ENABLED.with(|e| e.set(true));
    f();
    COUNTING_ENABLED.with(|e| e.set(false));
    (ALLOC_COUNT.with(Cell::get), ALLOC_BYTES.with(Cell::get))
}

struct TestActions {
    move_id: ActionId,
    jump_id: ActionId,
    attack_id: ActionId,
    guard_id: ActionId,
    crouch_id: ActionId,
    dash_id: ActionId,
}

fn build_test_runtime() -> (InputRuntime, TestActions) {
    let actions = TestActions {
        move_id: ActionId::from_name("move"),
        jump_id: ActionId::from_name("jump"),
        attack_id: ActionId::from_name("attack"),
        guard_id: ActionId::from_name("guard"),
        crouch_id: ActionId::from_name("crouch"),
        dash_id: ActionId::from_name("dash"),
    };

    let gameplay_ctx_id = InputContextId(1);
    let mut gameplay = InputContext::new(gameplay_ctx_id, "gameplay", 0, false);
    gameplay.add_binding(ActionBinding::composite_axis_2d(
        actions.move_id,
        DigitalBinding::Key(KeyCode::KeyW),
        DigitalBinding::Key(KeyCode::KeyS),
        DigitalBinding::Key(KeyCode::KeyA),
        DigitalBinding::Key(KeyCode::KeyD),
    ));
    gameplay.add_binding(ActionBinding::gamepad_stick_2d(
        actions.move_id,
        GamepadAxis::LeftStickX,
        GamepadAxis::LeftStickY,
        false,
        false,
        DeadzoneConfig::new(0.15, 0.95),
    ));
    gameplay.add_binding(ActionBinding::key(actions.jump_id, KeyCode::Space));
    gameplay.add_binding(ActionBinding::mouse(
        actions.attack_id,
        MouseButton::Left,
    ));
    gameplay.add_binding(ActionBinding::gamepad_button(
        actions.guard_id,
        GamepadButton::RightBumper,
    ));
    gameplay.add_binding(ActionBinding::key(actions.crouch_id, KeyCode::ControlLeft));

    let overlay_ctx_id = InputContextId(2);
    let mut overlay = InputContext::new(overlay_ctx_id, "combat_overlay", 10, false);
    overlay.add_binding(ActionBinding::key(actions.dash_id, KeyCode::ShiftLeft));

    let mut map = ActionMap::new();
    map.insert_context(gameplay);
    map.insert_context(overlay);

    let mut stack = InputContextStack::new();
    stack.push(gameplay_ctx_id);
    stack.push(overlay_ctx_id);

    let mut runtime = InputRuntime::new(map, stack);
    runtime
        .accessibility
        .set_hold_to_toggle(actions.crouch_id, HoldToToggleRule::default());
    runtime
        .accessibility
        .set_axis_2d_curve(actions.move_id, StickResponseConfig::default());

    (runtime, actions)
}

#[test]
fn input_runtime_step_fixed_tick_steady_state_zero_alloc() {
    let (mut runtime, actions) = build_test_runtime();
    let mut pad = NullGamepadBackend::new();

    runtime.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(0) });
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
        button: GamepadButton::RightBumper,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickX,
        value: 0.65,
    });
    runtime.push_raw(RawInputEvent::GamepadAxis {
        id: GamepadId(0),
        axis: GamepadAxis::LeftStickY,
        value: -0.35,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ControlLeft,
        pressed: true,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: true,
    });
    runtime.submit_haptic(
        0,
        HapticCommand::new(HapticTarget::Gamepad(GamepadId(0)), 0.5, 0.25, 1_000),
    );

    // Warm up internal scratch buffers, BTreeMap keys, and haptic handles.
    let _ = runtime.step_fixed_tick(0, true);
    runtime.flush_haptics_to_backend(&mut pad, 16);

    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::Space,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ControlLeft,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::MouseButton {
        button: MouseButton::Left,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::GamepadButton {
        id: GamepadId(0),
        button: GamepadButton::RightBumper,
        pressed: false,
    });
    runtime.push_raw(RawInputEvent::Key {
        code: KeyCode::ShiftLeft,
        pressed: false,
    });
    let _ = runtime.step_fixed_tick(1, true);
    runtime.flush_haptics_to_backend(&mut pad, 16);
    let _ = runtime.step_fixed_tick(2, false);
    let _ = runtime.runtime_hash();
    let _ = runtime.input_layer_hash();

    let mut hash_xor = 0_u64;
    let mut layer_xor = 0_u8;
    let (alloc_count, alloc_bytes) = measure_allocs(|| {
        for tick in 3..63_u64 {
            let pressed = tick % 2 == 1;
            runtime.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed,
            });
            runtime.push_raw(RawInputEvent::MouseButton {
                button: MouseButton::Left,
                pressed,
            });
            runtime.push_raw(RawInputEvent::GamepadButton {
                id: GamepadId(0),
                button: GamepadButton::RightBumper,
                pressed,
            });
            runtime.push_raw(RawInputEvent::GamepadAxis {
                id: GamepadId(0),
                axis: GamepadAxis::LeftStickX,
                value: if pressed { 0.8 } else { -0.4 },
            });
            runtime.push_raw(RawInputEvent::Key {
                code: KeyCode::ControlLeft,
                pressed,
            });

            let snap = runtime.step_fixed_tick(tick, true);
            assert!(
                snap.is_pressed(actions.move_id) || snap.axis_2d(actions.move_id).length() > 0.0
            );
            runtime.buffer.prune_older_than(tick, 6);
            runtime.flush_haptics_to_backend(&mut pad, 16);
            hash_xor ^= runtime.runtime_hash();
            layer_xor ^= runtime.input_layer_hash()[0];
        }
    });

    assert_ne!(hash_xor, 0);
    let _ = layer_xor;
    assert_eq!(
        alloc_count, 0,
        "steady-state InputRuntime::step_fixed_tick must not heap-allocate (allocated {alloc_bytes} bytes)"
    );
    assert_eq!(alloc_bytes, 0);
}

#[test]
fn input_runtime_dispatch_into_steady_state_zero_alloc() {
    let (mut runtime, actions) = build_test_runtime();

    let chord_id = ComboId::from_name("parry_burst");
    let combo_id = ComboId::from_name("dash_slash");
    runtime.chord_combo.register_chord(ChordDefinition::new(
        chord_id,
        vec![actions.jump_id, actions.attack_id],
        3,
        10,
    ));
    runtime.chord_combo.register_combo(ComboRule::new(
        combo_id,
        vec![actions.dash_id, actions.attack_id],
        6,
        5,
    ));

    let mut dispatch = InputDispatchResult::default();
    let mut matched_chords = 0usize;
    let mut matched_combos = 0usize;

    // Warm up chord/combo scratch buffers and fired_rules capacity.
    for tick in 0..16_u64 {
        match tick % 4 {
            0 => {
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
                runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                });
            }
            1 => {
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
                runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                });
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::ShiftLeft,
                    pressed: true,
                });
            }
            2 => {
                runtime.push_raw(RawInputEvent::Key {
                    code: KeyCode::ShiftLeft,
                    pressed: false,
                });
                runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                });
            }
            _ => {
                runtime.push_raw(RawInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                });
            }
        }
        runtime.step_fixed_tick_with_dispatch_into(tick, true, &mut dispatch);
        runtime.chord_combo.prune_expired(tick, 12);
    }

    let mut hash_xor = 0_u64;
    let (alloc_count, alloc_bytes) = measure_allocs(|| {
        for tick in 16..76_u64 {
            match tick % 4 {
                0 => {
                    runtime.push_raw(RawInputEvent::Key {
                        code: KeyCode::Space,
                        pressed: true,
                    });
                    runtime.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: true,
                    });
                }
                1 => {
                    runtime.push_raw(RawInputEvent::Key {
                        code: KeyCode::Space,
                        pressed: false,
                    });
                    runtime.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: false,
                    });
                    runtime.push_raw(RawInputEvent::Key {
                        code: KeyCode::ShiftLeft,
                        pressed: true,
                    });
                }
                2 => {
                    runtime.push_raw(RawInputEvent::Key {
                        code: KeyCode::ShiftLeft,
                        pressed: false,
                    });
                    runtime.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: true,
                    });
                }
                _ => {
                    runtime.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: false,
                    });
                }
            }
            runtime.step_fixed_tick_with_dispatch_into(tick, true, &mut dispatch);
            matched_chords += dispatch.chords.len();
            matched_combos += dispatch.combos.len();
            runtime.chord_combo.prune_expired(tick, 12);
            hash_xor ^= runtime.chord_combo.state_hash_u64();
        }
    });

    assert!(matched_chords > 0, "expected chord matches in steady state");
    assert!(matched_combos > 0, "expected combo matches in steady state");
    assert_ne!(hash_xor, 0);
    assert_eq!(
        alloc_count, 0,
        "steady-state step_fixed_tick_with_dispatch_into must not heap-allocate (allocated {alloc_bytes} bytes)"
    );
    assert_eq!(alloc_bytes, 0);
}

#[test]
fn input_buffer_and_combo_matchers_steady_state_zero_alloc() {
    let a = ActionId::from_name("light");
    let b = ActionId::from_name("heavy");
    let c = ActionId::from_name("finisher");

    let mut buffer = InputBuffer::with_config(6, 16);
    for tick in 0..8_u64 {
        let _ = buffer.record(a, tick);
        let _ = buffer.consume(a, tick);
        let _ = buffer.prune_expired(tick);
    }

    let mut matcher = ComboSequenceMatcher::with_history_capacity(32);
    matcher.register_rule(ComboMatcherRule::from_actions(
        ComboId::from_name("three_hit"),
        vec![a, b, c],
        5,
        10,
    ));
    let mut seq_out = Vec::with_capacity(4);
    for cycle in 0..4_u64 {
        let base = cycle * 4;
        matcher.feed_action_into(a, base, &mut seq_out);
        matcher.feed_action_into(b, base + 1, &mut seq_out);
        matcher.feed_action_into(c, base + 2, &mut seq_out);
        matcher.prune_expired(base + 3, 10);
    }

    let mut recognizer = ComboRecognizer::new();
    recognizer.register_combo(ComboSequence::new(
        ComboId::from_name("simple_combo"),
        vec![a, b],
        5,
    ));
    let mut rec_out = Vec::with_capacity(4);
    for cycle in 0..4_u64 {
        let base = cycle * 4;
        recognizer.feed_action_into(a, base, &mut rec_out);
        recognizer.feed_action_into(b, base + 1, &mut rec_out);
    }

    let mut total_seq_matches = 0usize;
    let mut total_rec_matches = 0usize;
    let mut hash_xor = 0_u64;
    let (alloc_count, alloc_bytes) = measure_allocs(|| {
        for cycle in 4..44_u64 {
            let base = cycle * 4;
            let _ = buffer.record(a, base);
            let _ = buffer.record(b, base + 1);
            assert!(buffer.consume(a, base + 1).is_some());
            let _ = buffer.prune_expired(base + 3);
            hash_xor ^= buffer.state_hash_u64();
            let _ = buffer.state_hash_blake3();

            matcher.feed_action_into(a, base, &mut seq_out);
            matcher.feed_action_into(b, base + 1, &mut seq_out);
            matcher.feed_action_into(c, base + 2, &mut seq_out);
            total_seq_matches += seq_out.len();
            matcher.prune_expired(base + 3, 10);
            hash_xor ^= matcher.state_hash_u64();

            recognizer.feed_action_into(a, base, &mut rec_out);
            recognizer.feed_action_into(b, base + 1, &mut rec_out);
            total_rec_matches += rec_out.len();
            hash_xor ^= recognizer.state_hash();
        }
    });

    assert_eq!(total_seq_matches, 40);
    assert_eq!(total_rec_matches, 40);
    assert_ne!(hash_xor, 0);
    assert_eq!(
        alloc_count, 0,
        "steady-state InputBuffer/ComboSequenceMatcher/ComboRecognizer must not heap-allocate (allocated {alloc_bytes} bytes)"
    );
    assert_eq!(alloc_bytes, 0);
}

#[test]
fn replay_recorder_and_player_into_steady_state_zero_alloc() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");

    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
    ctx.add_binding(ActionBinding::key(move_id, KeyCode::KeyW));
    ctx.add_binding(ActionBinding::key(jump_id, KeyCode::Space));
    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);

    let mut live = LiveInputSource::new(map, stack);
    let mut recorder = ReplayRecorder::new(ReplayHeader::new(
        0x1234_5678,
        "0.1.0",
        "perf_08_replay",
        60,
        0,
        60,
    ));

    let mut snap = ActionSnapshot::default();
    live.begin_frame();
    live.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyW,
        pressed: true,
    });
    live.sample_tick_into(0, &mut snap);
    assert!(recorder.record_tick(&snap).is_ok());

    live.begin_frame();
    live.sample_tick_into(1, &mut snap);
    assert!(recorder.record_tick(&snap).is_ok());

    // Measure steady-state unchanged ticks on LiveInputSource::sample_tick_into + ReplayRecorder::record_tick.
    let (rec_allocs, rec_bytes) = measure_allocs(|| {
        for tick in 2..62_u64 {
            live.begin_frame();
            live.sample_tick_into(tick, &mut snap);
            assert!(recorder.record_tick(&snap).is_ok());
        }
    });
    assert_eq!(
        rec_allocs, 0,
        "steady-state ReplayRecorder::record_tick must not heap-allocate (allocated {rec_bytes} bytes)"
    );
    assert_eq!(rec_bytes, 0);

    let replay = recorder.finish(61, 0);
    let mut player = ReplayPlayer::new(replay);
    let mut replay_snap = ActionSnapshot::default();
    player.sample_tick_into(0, &mut replay_snap);
    player.sample_tick_into(1, &mut replay_snap);

    let (play_allocs, play_bytes) = measure_allocs(|| {
        for tick in 2..62_u64 {
            player.sample_tick_into(tick, &mut replay_snap);
            assert!(replay_snap.is_pressed(move_id));
        }
    });
    assert_eq!(
        play_allocs, 0,
        "steady-state ReplayPlayer::sample_tick_into must not heap-allocate (allocated {play_bytes} bytes)"
    );
    assert_eq!(play_bytes, 0);
}

#[test]
fn perf_08_dual_run_and_time_machine_bit_exact_determinism() {
    let run_scenario = || -> (Vec<u64>, Vec<[u8; 32]>, Vec<u8>) {
        let (mut rt, actions) = build_test_runtime();
        rt.chord_combo.register_chord(ChordDefinition::new(
            ComboId::from_name("parry"),
            vec![actions.jump_id, actions.attack_id],
            3,
            10,
        ));
        rt.chord_combo.register_combo(ComboRule::new(
            ComboId::from_name("dash_slash"),
            vec![actions.dash_id, actions.attack_id],
            6,
            5,
        ));
        rt.push_raw(RawInputEvent::GamepadConnected { id: GamepadId(0) });
        rt.submit_haptic(
            0,
            HapticCommand::new(HapticTarget::ActiveGamepad, 0.7, 0.4, 20),
        );

        let mut runtime_hashes = Vec::with_capacity(64);
        let mut layer_hashes = Vec::with_capacity(64);
        let mut dispatch = InputDispatchResult::default();
        let mut snapshot_bytes = Vec::new();

        for tick in 0..64_u64 {
            match tick {
                0 => {
                    rt.push_raw(RawInputEvent::Key {
                        code: KeyCode::KeyW,
                        pressed: true,
                    });
                    rt.push_raw(RawInputEvent::Key {
                        code: KeyCode::Space,
                        pressed: true,
                    });
                    rt.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: true,
                    });
                }
                5 => {
                    rt.context_stack
                        .swallow_until_released(DigitalBinding::Key(KeyCode::KeyW));
                    rt.push_raw(RawInputEvent::Key {
                        code: KeyCode::Space,
                        pressed: false,
                    });
                    rt.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: false,
                    });
                }
                10 => {
                    rt.push_raw(RawInputEvent::Key {
                        code: KeyCode::KeyW,
                        pressed: false,
                    });
                    rt.push_raw(RawInputEvent::Key {
                        code: KeyCode::ControlLeft,
                        pressed: true,
                    });
                }
                20 => {
                    rt.on_focus_lost();
                }
                25 => {
                    rt.on_focus_gained();
                    rt.push_raw(RawInputEvent::Key {
                        code: KeyCode::ShiftLeft,
                        pressed: true,
                    });
                }
                27 => {
                    rt.push_raw(RawInputEvent::MouseButton {
                        button: MouseButton::Left,
                        pressed: true,
                    });
                }
                _ => {}
            }

            rt.step_fixed_tick_with_dispatch_into(tick, true, &mut dispatch);
            rt.buffer.prune_older_than(tick, 8);
            rt.chord_combo.prune_expired(tick, 12);
            runtime_hashes.push(rt.runtime_hash());
            layer_hashes.push(rt.input_layer_hash());

            if tick == 30 {
                snapshot_bytes = rt.encode_snapshot_blob();
            }
        }

        // Verify TimeMachine restore reproduces exact hash at tick 30.
        let mut restored = build_test_runtime().0;
        restored
            .decode_snapshot_blob(&snapshot_bytes)
            .unwrap_or_else(|err| panic!("decode_snapshot_blob failed: {err}"));
        assert_eq!(restored.runtime_hash(), runtime_hashes[30]);
        assert_eq!(restored.input_layer_hash(), layer_hashes[30]);

        (runtime_hashes, layer_hashes, snapshot_bytes)
    };

    let (hashes_a, layers_a, bytes_a) = run_scenario();
    let (hashes_b, layers_b, bytes_b) = run_scenario();
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(layers_a, layers_b);
    assert_eq!(bytes_a, bytes_b);
}
