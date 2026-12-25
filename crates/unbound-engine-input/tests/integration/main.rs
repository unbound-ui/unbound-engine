//! Consolidated headless integration tests for `unbound-engine-input`.

mod accessibility_replay_codec;
mod chord_rebind_focus;
mod macro_and_conflict_matrix;

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::{
    Blake3Hasher, DeterministicHasher, DeterministicRng, EngineApp, FixedTimestepClock, HashLayer,
    LayeredWorldHash, PieParticipant, Vec2,
};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionMap, ActionSnapshot, ActionValue, AnalogDeadzoneConfig,
    BindingSource, ComboId, ComboMatch, ComboRecognizer, ComboSequence, DeadzoneConfig,
    DigitalBinding, DigitalState, GamepadAxis, GamepadButton, GamepadId, InputContext,
    InputContextId, InputContextStack, InputError, InputPlugin, InputRuntime, InputSource,
    InputSourceKind, KeyCode, LiveInputSource, NullGamepadBackend, REPLAY_FORMAT_VERSION_V1,
    REPLAY_FORMAT_VERSION_V2, RawInputEvent, ReplayCheckpoint, ReplayDivergenceTracker, ReplayFile,
    ReplayHeader, ReplayInputWindowEntry, ReplayPlayer, ReplayRecorder, ReplayStats,
    bisect_divergent_tick,
};

#[derive(Debug, Clone)]
struct HeadlessSimState {
    pos: Vec2,
    vel: Vec2,
    jumps: u32,
    rng: DeterministicRng,
}

impl HeadlessSimState {
    fn new(seed: u64) -> Self {
        Self {
            pos: Vec2::ZERO,
            vel: Vec2::ZERO,
            jumps: 0,
            rng: DeterministicRng::new(seed),
        }
    }

    fn step(&mut self, dt: f32, snap: &ActionSnapshot, move_id: ActionId, jump_id: ActionId) {
        let move_dir = snap.axis_2d(move_id);
        let speed = 5.0;
        self.vel = move_dir * speed;
        if snap.just_pressed(jump_id) {
            self.jumps = self.jumps.saturating_add(1);
            // Deterministic perturbation driven by seeded RNG to verify seed + input lockstep.
            let jitter = (self.rng.next_u64() % 100) as f32 * 0.001;
            self.vel.y += 1.0 + jitter;
        }
        self.pos += self.vel * dt;
    }

    fn world_hash(&self) -> u64 {
        let mut h = DeterministicHasher::new();
        h.write_vec2(self.pos);
        h.write_vec2(self.vel);
        h.write_u32(self.jumps);
        h.write_u64(self.rng.state());
        h.finish()
    }
}

fn build_standard_map(move_id: ActionId, jump_id: ActionId) -> (ActionMap, InputContextStack) {
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
    ctx.add_binding(ActionBinding::composite_axis_2d(
        move_id,
        DigitalBinding::Key(KeyCode::KeyW),
        DigitalBinding::Key(KeyCode::KeyS),
        DigitalBinding::Key(KeyCode::KeyA),
        DigitalBinding::Key(KeyCode::KeyD),
    ));
    ctx.add_binding(ActionBinding::gamepad_stick_2d(
        move_id,
        GamepadAxis::LeftStickX,
        GamepadAxis::LeftStickY,
        false,
        false,
        DeadzoneConfig::new(0.15, 0.95),
    ));
    ctx.add_binding(ActionBinding::key(jump_id, KeyCode::Space));
    ctx.add_binding(ActionBinding::gamepad_button(jump_id, GamepadButton::South));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);
    (map, stack)
}

#[test]
fn sparse_replay_roundtrip_and_dual_headless_run_bit_exact() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let seed = 0xCAFE_BABE_0000_0061;
    let total_ticks: u64 = 240;
    let checkpoint_interval: u64 = 60;
    let dt = 1.0_f32 / 60.0_f32;

    let (map, stack) = build_standard_map(move_id, jump_id);
    let mut live = LiveInputSource::new(map, stack);
    let mut sim_record = HeadlessSimState::new(seed);
    let initial_hash = sim_record.world_hash();

    let header = ReplayHeader::new(
        seed,
        "0.1.0",
        "arena_headless_01",
        60,
        initial_hash,
        checkpoint_interval,
    );
    let mut recorder = ReplayRecorder::new(header);

    // Record 240 ticks with sparse input changes (most ticks have no changes).
    for tick in 0..total_ticks {
        live.begin_frame();
        match tick {
            5 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                });
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyD,
                    pressed: true,
                });
            }
            20 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            21 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
            }
            80 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                });
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyD,
                    pressed: false,
                });
                live.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(0),
                    axis: GamepadAxis::LeftStickX,
                    value: -0.75,
                });
                live.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(0),
                    axis: GamepadAxis::LeftStickY,
                    value: 0.5,
                });
            }
            150 => {
                live.push_raw(RawInputEvent::GamepadButton {
                    id: GamepadId(0),
                    button: GamepadButton::South,
                    pressed: true,
                });
            }
            151 => {
                live.push_raw(RawInputEvent::GamepadButton {
                    id: GamepadId(0),
                    button: GamepadButton::South,
                    pressed: false,
                });
            }
            200 => {
                live.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(0),
                    axis: GamepadAxis::LeftStickX,
                    value: 0.0,
                });
                live.push_raw(RawInputEvent::GamepadAxis {
                    id: GamepadId(0),
                    axis: GamepadAxis::LeftStickY,
                    value: 0.0,
                });
            }
            _ => {}
        }

        let snap = live.sample_tick(tick);
        assert!(recorder.record_tick(&snap).is_ok());
        sim_record.step(dt, &snap, move_id, jump_id);

        if (tick + 1) % checkpoint_interval == 0 {
            assert!(
                recorder
                    .record_checkpoint(tick, sim_record.world_hash())
                    .is_ok()
            );
        }
    }

    let final_recorded_hash = sim_record.world_hash();
    let replay = recorder.finish(total_ticks - 1, final_recorded_hash);

    // Verify sparsity: far fewer delta frames than total_ticks (240).
    assert!(
        replay.frames.len() < 20,
        "expected sparse replay frames, got {}",
        replay.frames.len()
    );
    assert_eq!(replay.checkpoints.len(), 4);

    // Binary serialize & deserialize roundtrip.
    let bytes = replay.to_bytes();
    let decoded = ReplayFile::from_bytes(&bytes);
    assert_eq!(decoded, Ok(replay.clone()));

    // Tampering with a single byte must trigger ChecksumMismatch.
    let mut corrupted = bytes.clone();
    corrupted[12] ^= 0xFF;
    assert!(matches!(
        ReplayFile::from_bytes(&corrupted),
        Err(InputError::ChecksumMismatch { .. })
    ));

    // Drive TWO independent headless simulations from the deserialized `.replay` file.
    let run_replay = |file: ReplayFile| -> (Vec<u64>, u64) {
        let mut player = ReplayPlayer::new(file);
        let mut sim = HeadlessSimState::new(player.header().seed);
        assert_eq!(sim.world_hash(), player.header().initial_world_hash);
        let mut cp_hashes = Vec::new();
        for tick in 0..total_ticks {
            let snap = player.sample_tick(tick);
            sim.step(dt, &snap, move_id, jump_id);
            if (tick + 1) % checkpoint_interval == 0 {
                let h = sim.world_hash();
                assert_eq!(player.verify_checkpoint(tick, h), Ok(Some(())));
                cp_hashes.push(h);
            }
        }
        let final_h = sim.world_hash();
        assert_eq!(player.verify_final(final_h), Ok(()));
        (cp_hashes, final_h)
    };

    let (cps_a, final_a) = run_replay(replay.clone());
    let (cps_b, final_b) = run_replay(replay);

    assert_eq!(cps_a, cps_b);
    assert_eq!(final_a, final_b);
    assert_eq!(final_a, final_recorded_hash);
}

#[test]
fn engine_app_plugin_multi_fixed_step_and_pie_reset() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let (map, stack) = build_standard_map(move_id, jump_id);
    let runtime = InputRuntime::new(map, stack);

    let mut app = EngineApp::with_clock(FixedTimestepClock::new(1.0 / 60.0, 0.1));
    app.add_plugin(InputPlugin::with_runtime(runtime));

    // Feed a single jump press + diagonal WASD via NullGamepadBackend + keyboard before a slow frame
    // that triggers 3 FixedUpdate catch-up ticks (50ms / 16.67ms = 3 ticks).
    let mut pad = NullGamepadBackend::new();
    pad.inject_event(RawInputEvent::GamepadButton {
        id: GamepadId(0),
        button: GamepadButton::South,
        pressed: true,
    });

    if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
        assert_eq!(input.poll_gamepad_backend(&mut pad), 1);
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyW,
            pressed: true,
        });
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyD,
            pressed: true,
        });
        assert_eq!(input.pending_queue_len(), 3);
    }

    let report = app.step_frame(0.051);
    assert_eq!(report.fixed_steps, 3);

    if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
        assert_eq!(input.pending_queue_len(), 0);
        // On tick 2 (3rd catch-up tick), jump is still held, but just_pressed was ONLY on tick 0.
        assert!(input.current_snapshot.is_pressed(jump_id));
        assert!(!input.current_snapshot.just_pressed(jump_id));
        // ActionBuffer captured tick 0's jump press and can consume it within a 5-tick window.
        assert!(input.buffer.consume(jump_id, 2, 5));
        // Diagonal W+D movement is normalized to unit length.
        let mv = input.current_snapshot.axis_2d(move_id);
        assert!((mv.length() - 1.0).abs() < 1e-5);

        // PIE reset clears queue, buffer, and swallowed state deterministically.
        input.reset_pie_state();
        assert_eq!(input.pending_queue_len(), 0);
        assert!(input.buffer.is_empty());
        assert_eq!(input.runtime_hash(), InputRuntime::default().runtime_hash());
    } else {
        panic!("InputRuntime resource missing");
    }
}

fn make_layered_hash_for_tick(
    tick: u64,
    sim: &HeadlessSimState,
    input_snap: &ActionSnapshot,
    physics_perturb: f32,
    nav_perturb: u64,
    anim_perturb: u64,
) -> LayeredWorldHash {
    let mut ecs = Blake3Hasher::new();
    ecs.write_u64(tick);
    ecs.write_u32(sim.jumps);

    let mut physics = Blake3Hasher::new();
    physics.write_vec2(sim.pos + Vec2::new(physics_perturb, 0.0));
    physics.write_vec2(sim.vel);

    let mut nav = Blake3Hasher::new();
    nav.write_u64(tick.wrapping_mul(31).wrapping_add(nav_perturb));

    let mut input = Blake3Hasher::new();
    input_snap.write_blake3(&mut input);

    let mut rng_clock = Blake3Hasher::new();
    rng_clock.write_u64(sim.rng.state());
    rng_clock.write_u64(tick);

    let mut animation = Blake3Hasher::new();
    animation.write_u64(tick.wrapping_mul(17).wrapping_add(anim_perturb));

    LayeredWorldHash::from_layers(
        ecs.finalize(),
        physics.finalize(),
        nav.finalize(),
        input.finalize(),
        rng_clock.finalize(),
        animation.finalize(),
    )
}

#[test]
fn layered_replay_checkpoint_roundtrip_and_v1_backward_compat() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let seed = 0xDEAD_BEEF_0000_0009;
    let total_ticks: u64 = 240;
    let checkpoint_interval: u64 = 60;
    let dt = 1.0_f32 / 60.0_f32;

    let (map, stack) = build_standard_map(move_id, jump_id);
    let mut live = LiveInputSource::new(map, stack);
    let mut sim = HeadlessSimState::new(seed);
    let initial_snap = ActionSnapshot::default();
    let initial_layered = make_layered_hash_for_tick(0, &sim, &initial_snap, 0.0, 0, 0);

    let header = ReplayHeader::new_layered(
        seed,
        "0.1.0",
        "diorama_layered_01",
        60,
        initial_layered,
        checkpoint_interval,
    );
    let mut recorder = ReplayRecorder::new(header);

    let mut last_layered = initial_layered;
    for tick in 0..total_ticks {
        live.begin_frame();
        if tick == 10 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            });
        } else if tick == 40 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            });
        } else if tick == 41 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: false,
            });
        }

        let snap = live.sample_tick(tick);
        assert!(recorder.record_tick(&snap).is_ok());
        sim.step(dt, &snap, move_id, jump_id);

        let layered = make_layered_hash_for_tick(tick, &sim, &snap, 0.0, 0, 0);
        last_layered = layered;
        if (tick + 1) % checkpoint_interval == 0 {
            assert!(recorder.record_layered_checkpoint(tick, layered).is_ok());
        }
    }

    // Tampered world_hash inside LayeredWorldHash must be rejected by recorder.
    let mut tampered = last_layered;
    tampered.world_hash[0] ^= 0x01;
    assert!(matches!(
        recorder.record_layered_checkpoint(total_ticks, tampered),
        Err(InputError::InvalidLayeredWorldHash { tick: Some(240) })
    ));

    let replay = recorder
        .finish_layered(total_ticks - 1, last_layered)
        .unwrap_or_else(|err| panic!("finish_layered failed: {err}"));
    assert_eq!(replay.header.format_version, REPLAY_FORMAT_VERSION_V2);
    assert_eq!(replay.header.initial_layered_hash, Some(initial_layered));
    assert_eq!(replay.final_layered_hash, Some(last_layered));
    assert_eq!(replay.checkpoints.len(), 4);

    // Binary v2 roundtrip must preserve all 6-layer hashes bit-for-bit.
    let bytes = replay.to_bytes();
    let decoded = ReplayFile::from_bytes(&bytes);
    assert_eq!(decoded, Ok(replay.clone()));

    // Verify replaying reproduces every layered checkpoint and final hash.
    let mut player = ReplayPlayer::new(replay);
    let mut sim_replay = HeadlessSimState::new(player.header().seed);
    let mut final_actual = initial_layered;
    for tick in 0..total_ticks {
        let snap = player.sample_tick(tick);
        sim_replay.step(dt, &snap, move_id, jump_id);
        let layered = make_layered_hash_for_tick(tick, &sim_replay, &snap, 0.0, 0, 0);
        final_actual = layered;
        if (tick + 1) % checkpoint_interval == 0 {
            assert_eq!(
                player.verify_layered_checkpoint(tick, &layered),
                Ok(Some(()))
            );
        }
    }
    assert_eq!(player.verify_final_layered(&final_actual), Ok(()));

    // Verify legacy v1 binary format remains decodable and roundtrips cleanly.
    let mut legacy_header = ReplayHeader::new(seed, "0.1.0", "legacy_map", 60, 0x1234, 60);
    legacy_header.format_version = REPLAY_FORMAT_VERSION_V1;
    let mut legacy_rec = ReplayRecorder::new(legacy_header);
    assert!(legacy_rec.record_checkpoint(59, 0xABCD).is_ok());
    let legacy_file = legacy_rec.finish(59, 0xABCD);
    let legacy_bytes = legacy_file.to_bytes();
    let legacy_decoded = ReplayFile::from_bytes(&legacy_bytes);
    assert_eq!(legacy_decoded, Ok(legacy_file));
}

#[test]
fn single_layer_perturbation_locates_exact_divergence_bracket_and_tick() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let seed = 0x5151_1234_5678_9ABC;
    let total_ticks: u64 = 240;
    let checkpoint_interval: u64 = 60;
    let dt = 1.0_f32 / 60.0_f32;
    let inject_tick: u64 = 143;

    let (map, stack) = build_standard_map(move_id, jump_id);
    let mut live = LiveInputSource::new(map, stack);
    let mut sim_ref = HeadlessSimState::new(seed);
    let initial_layered =
        make_layered_hash_for_tick(0, &sim_ref, &ActionSnapshot::default(), 0.0, 0, 0);

    let header = ReplayHeader::new_layered(
        seed,
        "0.1.0",
        "bisect_arena",
        60,
        initial_layered,
        checkpoint_interval,
    );
    let mut recorder = ReplayRecorder::new(header);

    let mut ref_hashes_by_tick = Vec::with_capacity(total_ticks as usize);
    for tick in 0..total_ticks {
        live.begin_frame();
        if tick == 15 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: true,
            });
        } else if tick == 100 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            });
        } else if tick == 101 {
            live.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: false,
            });
        }
        let snap = live.sample_tick(tick);
        assert!(recorder.record_tick(&snap).is_ok());
        sim_ref.step(dt, &snap, move_id, jump_id);
        let layered = make_layered_hash_for_tick(tick, &sim_ref, &snap, 0.0, 0, 0);
        ref_hashes_by_tick.push(layered);
        if (tick + 1) % checkpoint_interval == 0 {
            assert!(recorder.record_layered_checkpoint(tick, layered).is_ok());
        }
    }
    let replay = recorder
        .finish_layered(
            total_ticks - 1,
            ref_hashes_by_tick[total_ticks as usize - 1],
        )
        .unwrap_or_else(|err| panic!("finish_layered failed: {err}"));

    // Run a second simulation injecting a 1e-4 Physics-only perturbation starting at tick 143.
    let mut player = ReplayPlayer::new(replay.clone());
    let mut tracker = ReplayDivergenceTracker::from_replay(&replay)
        .unwrap_or_else(|err| panic!("tracker init failed: {err}"));
    let mut sim_act = HeadlessSimState::new(seed);
    let mut actual_hashes_by_tick = Vec::with_capacity(total_ticks as usize);
    let mut actual_checkpoints = Vec::new();

    for tick in 0..total_ticks {
        let snap = player.sample_tick(tick);
        sim_act.step(dt, &snap, move_id, jump_id);
        let perturb = if tick >= inject_tick {
            1e-4_f32
        } else {
            0.0_f32
        };
        let layered = make_layered_hash_for_tick(tick, &sim_act, &snap, perturb, 0, 0);
        actual_hashes_by_tick.push(layered);

        if (tick + 1) % checkpoint_interval == 0 {
            actual_checkpoints.push(ReplayCheckpoint::layered(tick, layered));
            let observed = tracker
                .observe_layered(tick, layered)
                .unwrap_or_else(|err| panic!("observe_layered failed: {err}"));
            if tick < inject_tick {
                assert!(observed.is_none());
                assert_eq!(
                    player.verify_layered_checkpoint(tick, &layered),
                    Ok(Some(()))
                );
            } else {
                let bracket = observed.unwrap_or_else(|| panic!("expected divergence bracket"));
                assert_eq!(bracket.bracket(), (119, 179));
                assert_eq!(bracket.divergent_layers, vec![HashLayer::Physics]);
                assert_eq!(bracket.first_divergent_layer(), Some(HashLayer::Physics));
                if tick == 179 {
                    let verify_err = player.verify_layered_checkpoint(tick, &layered);
                    assert!(matches!(
                        verify_err,
                        Err(InputError::LayeredCheckpointMismatch {
                            tick: 179,
                            ref divergent_layers,
                            ..
                        }) if divergent_layers == &[HashLayer::Physics]
                    ));
                }
            }
        }
    }

    // Sequence-level localization primitive returns the exact same [119, 179] Physics bracket.
    let seq_bracket = replay
        .locate_divergence_against(&actual_checkpoints)
        .unwrap_or_else(|err| panic!("locate_divergence_against failed: {err}"))
        .unwrap_or_else(|| panic!("expected sequence divergence bracket"));
    assert_eq!(seq_bracket.lo_tick, 119);
    assert_eq!(seq_bracket.hi_tick, 179);
    assert_eq!(seq_bracket.checkpoint_index, 2);
    assert_eq!(seq_bracket.tick_span(), 60);
    assert_eq!(seq_bracket.divergent_layers, vec![HashLayer::Physics]);
    assert_eq!(seq_bracket.layer_diffs.len(), 1);
    assert_eq!(seq_bracket.layer_diffs[0].layer, HashLayer::Physics);

    // Binary search inside [lo_tick, hi_tick] pinpoints exact tick 143 in O(log N) probes.
    let mut probe_count = 0usize;
    let exact = bisect_divergent_tick(seq_bracket.lo_tick, seq_bracket.hi_tick, |t| {
        probe_count += 1;
        (
            ref_hashes_by_tick[t as usize],
            actual_hashes_by_tick[t as usize],
        )
    })
    .unwrap_or_else(|| panic!("bisect_divergent_tick should find tick 143"));
    assert_eq!(exact.tick, inject_tick);
    assert_eq!(exact.divergent_layers, vec![HashLayer::Physics]);
    assert_eq!(exact.first_divergent_layer(), Some(HashLayer::Physics));
    assert!(
        probe_count <= 7,
        "binary search over 60 ticks should take <= 7 probes, took {probe_count}"
    );

    // Multi-layer perturbation before the first checkpoint reports lo_tick == 0 and canonical order.
    let mut early_cps = replay.checkpoints.clone();
    let perturbed_early =
        make_layered_hash_for_tick(59, &sim_ref, &ActionSnapshot::default(), 0.0, 77, 99);
    let mut base_cp0 = early_cps[0]
        .layered_hash
        .unwrap_or_else(|| panic!("missing layered hash"));
    base_cp0 = LayeredWorldHash::from_layers(
        base_cp0.ecs_hash,
        base_cp0.physics_hash,
        perturbed_early.nav_hash,
        base_cp0.input_hash,
        base_cp0.rng_clock_hash,
        perturbed_early.animation_hash,
    );
    early_cps[0] = ReplayCheckpoint::layered(59, base_cp0);
    let early_bracket = replay
        .locate_divergence_against(&early_cps)
        .unwrap_or_else(|err| panic!("early locate failed: {err}"))
        .unwrap_or_else(|| panic!("expected early bracket"));
    assert_eq!(early_bracket.bracket(), (0, 59));
    assert_eq!(
        early_bracket.divergent_layers,
        vec![HashLayer::Nav, HashLayer::Animation]
    );
    assert_eq!(early_bracket.first_divergent_layer(), Some(HashLayer::Nav));
}

#[test]
fn pie_participant_zero_leak_normal_and_panic_rollback() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let ui_confirm = ActionId::from_name("ui_confirm");

    let editor_ctx_id = InputContextId(1);
    let pie_modal_id = InputContextId(2);

    let (mut map, stack) = build_standard_map(move_id, jump_id);
    let mut modal_ctx = InputContext::new(pie_modal_id, "pie_modal", 100, true);
    modal_ctx.add_binding(ActionBinding::key(ui_confirm, KeyCode::Escape));
    map.insert_context(modal_ctx);

    let mut runtime = InputRuntime::new(map, stack);
    assert_eq!(runtime.participant_name(), "input");

    let pre_enter_hash = runtime.state_hash();
    let run_pie_mutations = |rt: &mut InputRuntime| {
        rt.context_stack.push(pie_modal_id);
        rt.context_stack
            .swallow_until_released(DigitalBinding::Key(KeyCode::Space));
        rt.push_raw(RawInputEvent::GamepadButton {
            id: GamepadId(0),
            button: GamepadButton::South,
            pressed: true,
        });
        rt.push_raw(RawInputEvent::Key {
            code: KeyCode::Escape,
            pressed: true,
        });
        let _ = rt.step_fixed_tick(10, true);
        // Leave trailing unconsumed events in PendingInputQueue and buffered presses in ActionBuffer.
        rt.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyW,
            pressed: true,
        });
        rt.buffer.record_press(jump_id, 10);
        if let Some(ctx) = rt.action_map.context_mut(editor_ctx_id) {
            ctx.bindings[0].source = BindingSource::Digital(DigitalBinding::Key(KeyCode::KeyK));
        }
    };

    // Case 1: Normal PIE enter -> mutate -> exit via dyn PieParticipant trait object.
    {
        let participant: &mut dyn PieParticipant = &mut runtime;
        participant.capture_pie_snapshot();
    }
    run_pie_mutations(&mut runtime);
    assert_ne!(runtime.state_hash(), pre_enter_hash);
    assert!(runtime.pending_queue_len() > 0);
    assert!(!runtime.buffer.is_empty());
    assert!(runtime.context_stack.is_active(pie_modal_id));
    assert!(
        runtime
            .context_stack
            .is_swallowed(DigitalBinding::Key(KeyCode::Space))
    );

    {
        let participant: &mut dyn PieParticipant = &mut runtime;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    assert_eq!(runtime.pending_queue_len(), 0);
    assert!(runtime.buffer.is_empty());
    assert_eq!(runtime.context_stack.active_ids(), &[editor_ctx_id]);
    assert!(
        !runtime
            .context_stack
            .is_swallowed(DigitalBinding::Key(KeyCode::Space))
    );
    assert_eq!(runtime.current_snapshot, ActionSnapshot::default());
    assert_eq!(runtime.state_hash(), pre_enter_hash);

    // Case 2: Panic mid-PIE caught by catch_unwind still rolls back to exact pre-enter hash.
    runtime.capture_pie_snapshot();
    let panic_result = catch_unwind(AssertUnwindSafe(|| {
        run_pie_mutations(&mut runtime);
        panic!("simulated gameplay panic during PIE");
    }));
    assert!(panic_result.is_err());

    <InputRuntime as PieParticipant>::reset_pie_state(&mut runtime);
    runtime.restore_pie_snapshot();

    assert_eq!(runtime.pending_queue_len(), 0);
    assert!(runtime.buffer.is_empty());
    assert_eq!(runtime.context_stack.active_ids(), &[editor_ctx_id]);
    assert_eq!(runtime.current_snapshot, ActionSnapshot::default());
    assert_eq!(runtime.state_hash(), pre_enter_hash);
}

#[test]
fn replay_repro_window_slicing_roundtrip_boundaries_and_input_window() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let seed = 0xA301_0000_0000_0360;
    let total_ticks: u64 = 360;
    let checkpoint_interval: u64 = 60;
    let dt = 1.0_f32 / 60.0_f32;

    let (map, stack) = build_standard_map(move_id, jump_id);
    let mut live = LiveInputSource::new(map, stack);
    let mut sim = HeadlessSimState::new(seed);
    let initial_layered =
        make_layered_hash_for_tick(0, &sim, &ActionSnapshot::default(), 0.0, 0, 0);

    let header = ReplayHeader::new_layered(
        seed,
        "0.1.0",
        "repro_window_arena",
        60,
        initial_layered,
        checkpoint_interval,
    );
    let mut recorder = ReplayRecorder::new(header);

    let mut last_layered = initial_layered;
    for tick in 0..total_ticks {
        live.begin_frame();
        match tick {
            10 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                });
            }
            40 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            41 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
            }
            125 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyD,
                    pressed: true,
                });
            }
            175 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            176 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
            }
            178 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyD,
                    pressed: false,
                });
            }
            180 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            181 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
            }
            250 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                });
            }
            _ => {}
        }

        let snap = live.sample_tick(tick);
        assert!(recorder.record_tick(&snap).is_ok());
        sim.step(dt, &snap, move_id, jump_id);

        let layered = make_layered_hash_for_tick(tick, &sim, &snap, 0.0, 0, 0);
        last_layered = layered;
        if (tick + 1) % checkpoint_interval == 0 {
            assert!(recorder.record_layered_checkpoint(tick, layered).is_ok());
        }
    }

    let replay = recorder
        .finish_layered(total_ticks - 1, last_layered)
        .unwrap_or_else(|err| panic!("finish_layered failed: {err}"));
    assert_eq!(replay.final_tick, 359);
    assert_eq!(replay.checkpoints.len(), 6);

    // 1. Slice [120, 190] around T* = 180 and verify byte-exact v2 roundtrip & completeness.
    let sliced = replay
        .slice_repro_window(180, 60, 10)
        .unwrap_or_else(|err| panic!("slice_repro_window(180, 60, 10) failed: {err}"));
    assert_eq!(replay.slice_default_repro_window(180), Ok(sliced.clone()));
    assert_eq!(sliced.header.format_version, REPLAY_FORMAT_VERSION_V2);
    assert_eq!(sliced.final_tick, 190);
    // Baseline checkpoint at tick 119 is preserved as the window initial hash.
    assert_eq!(
        sliced.header.initial_world_hash,
        replay.checkpoints[1].world_hash
    );
    assert_eq!(
        sliced.header.initial_layered_hash,
        replay.checkpoints[1].layered_hash
    );
    // Checkpoints inside [120, 190] contain tick 179.
    assert_eq!(sliced.checkpoints.len(), 1);
    assert_eq!(sliced.checkpoints[0], replay.checkpoints[2]);
    assert_eq!(sliced.checkpoints[0].tick, 179);
    // Frames contain the carried baseline at tick 120 plus every delta frame in [120, 190].
    let frame_ticks: Vec<u64> = sliced.frames.iter().map(|f| f.tick).collect();
    assert_eq!(frame_ticks, vec![120, 125, 175, 176, 178, 180, 181]);

    let sliced_bytes = sliced.to_bytes();
    let decoded = ReplayFile::from_bytes(&sliced_bytes)
        .unwrap_or_else(|err| panic!("from_bytes on sliced replay failed: {err}"));
    assert_eq!(decoded, sliced);
    assert_eq!(decoded.to_bytes(), sliced_bytes);

    // Replaying the sliced window yields identical ActionSnapshots to the full recording.
    let mut full_player = ReplayPlayer::new(replay.clone());
    let mut sliced_player = ReplayPlayer::new(decoded);
    for tick in 0..=190 {
        let full_snap = full_player.sample_tick(tick);
        if tick >= 120 {
            let sliced_snap = sliced_player.sample_tick(tick);
            assert_eq!(sliced_snap, full_snap, "snapshot mismatch at tick {tick}");
        }
    }

    // 2. Boundary clamping: T* < 60 clamps start to 0.
    let head_slice = replay
        .slice_repro_window(25, 60, 10)
        .unwrap_or_else(|err| panic!("head clamp slice failed: {err}"));
    assert_eq!(head_slice.final_tick, 35);
    assert_eq!(
        head_slice.header.initial_world_hash,
        replay.header.initial_world_hash
    );
    assert_eq!(
        head_slice.header.initial_layered_hash,
        replay.header.initial_layered_hash
    );
    let head_ticks: Vec<u64> = head_slice.frames.iter().map(|f| f.tick).collect();
    assert_eq!(head_ticks, vec![0, 10]);
    let head_bytes = head_slice.to_bytes();
    assert_eq!(ReplayFile::from_bytes(&head_bytes), Ok(head_slice));

    // Boundary clamping: T* + 10 > final_tick clamps end to final_tick (359).
    let tail_slice = replay
        .slice_repro_window(355, 60, 10)
        .unwrap_or_else(|err| panic!("tail clamp slice failed: {err}"));
    assert_eq!(tail_slice.final_tick, replay.final_tick);
    assert_eq!(tail_slice.final_world_hash, replay.final_world_hash);
    assert_eq!(tail_slice.final_layered_hash, replay.final_layered_hash);
    let tail_cp_ticks: Vec<u64> = tail_slice.checkpoints.iter().map(|c| c.tick).collect();
    assert_eq!(tail_cp_ticks, vec![299, 359]);
    let tail_bytes = tail_slice.to_bytes();
    assert_eq!(ReplayFile::from_bytes(&tail_bytes), Ok(tail_slice));

    // Out-of-bounds divergent_tick > final_tick returns structured InputError.
    let oob_err = replay.slice_repro_window(total_ticks, 60, 10);
    assert!(matches!(oob_err, Err(InputError::InvalidReplayHeader(_))));

    // 3. Deterministic input window extraction on [175, 180].
    let window_a = replay.extract_input_window(175, 180);
    let window_b = replay.extract_input_window(175, 180);
    let window_default = replay.extract_divergence_input_window(180);
    assert_eq!(window_a, window_b);
    assert_eq!(window_a, window_default);
    assert_eq!(window_a.len(), 4);

    // Verify stable ascending (tick, action_id) order and exact edge values.
    for pair in window_a.windows(2) {
        assert!(
            (pair[0].tick, pair[0].action_id) <= (pair[1].tick, pair[1].action_id),
            "entries not sorted in ascending (tick, action_id) order"
        );
    }

    let expected_entries = vec![
        ReplayInputWindowEntry {
            tick: 175,
            active_source: InputSourceKind::KeyboardMouse,
            action_id: jump_id,
            value: ActionValue::Digital(DigitalState {
                pressed: true,
                just_pressed: true,
                just_released: false,
            }),
        },
        ReplayInputWindowEntry {
            tick: 176,
            active_source: InputSourceKind::KeyboardMouse,
            action_id: jump_id,
            value: ActionValue::Digital(DigitalState {
                pressed: false,
                just_pressed: false,
                just_released: true,
            }),
        },
        ReplayInputWindowEntry {
            tick: 178,
            active_source: InputSourceKind::KeyboardMouse,
            action_id: move_id,
            value: ActionValue::Axis2D(Vec2::new(0.0, 1.0)),
        },
        ReplayInputWindowEntry {
            tick: 180,
            active_source: InputSourceKind::KeyboardMouse,
            action_id: jump_id,
            value: ActionValue::Digital(DigitalState {
                pressed: true,
                just_pressed: true,
                just_released: false,
            }),
        },
    ];
    assert_eq!(window_a, expected_entries);
    assert!(replay.extract_input_window(185, 180).is_empty());
}

#[test]
fn combo_recognizer_three_key_window_timeout_and_pie_reset() {
    let light = ActionId::from_name("attack_light");
    let heavy = ActionId::from_name("attack_heavy");
    let finisher = ActionId::from_name("attack_finisher");

    let triple_id = ComboId::from_name("triple_slash");
    let double_id = ComboId::from_name("double_tap");

    let mut recognizer = ComboRecognizer::new();
    recognizer.register_combo(ComboSequence::new(
        triple_id,
        vec![light, heavy, finisher],
        8,
    ));
    recognizer.register_combo(ComboSequence::new(double_id, vec![light, heavy], 8));
    assert_eq!(recognizer.combo_count(), 2);

    // 1. 3-key combo within 8-tick max_gap_ticks hits on exact final tick.
    assert!(recognizer.feed_action(light, 10).is_empty());
    let mid_matches = recognizer.feed_action(heavy, 16);
    assert_eq!(
        mid_matches,
        vec![ComboMatch {
            combo_id: double_id,
            start_tick: 10,
            triggered_tick: 16,
            step_count: 2,
        }]
    );
    let final_matches = recognizer.feed_action(finisher, 24);
    assert_eq!(
        final_matches,
        vec![ComboMatch {
            combo_id: triple_id,
            start_tick: 10,
            triggered_tick: 24,
            step_count: 3,
        }]
    );

    // 2. Exceeding max_gap_ticks (gap = 9 > 8) fails to trigger both 2-key and 3-key combos.
    recognizer.reset_for_pie();
    assert_eq!(recognizer.buffered_event_count(), 0);
    assert!(recognizer.feed_action(light, 100).is_empty());
    assert!(recognizer.feed_action(heavy, 109).is_empty());
    assert!(recognizer.feed_action(finisher, 112).is_empty());

    // 3. PIE reset clears partial combo buffer so subsequent inputs cannot complete stale chains.
    recognizer.reset_for_pie();
    assert!(recognizer.feed_action(light, 200).is_empty());
    assert_eq!(recognizer.feed_action(heavy, 204).len(), 1);
    assert_eq!(recognizer.buffered_event_count(), 2);

    recognizer.reset_for_pie();
    assert_eq!(recognizer.buffered_event_count(), 0);
    assert_eq!(recognizer.combo_count(), 2);
    assert!(recognizer.feed_action(finisher, 206).is_empty());

    // 4. Snapshot-driven feeding triggers identically at exact tick.
    let mut snap0 = ActionSnapshot::new(300, InputSourceKind::Gamepad);
    snap0.set(
        light,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    assert!(recognizer.feed_snapshot(&snap0).is_empty());

    let mut snap1 = ActionSnapshot::new(305, InputSourceKind::Gamepad);
    snap1.set(
        heavy,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    assert_eq!(recognizer.feed_snapshot(&snap1).len(), 1);

    let mut snap2 = ActionSnapshot::new(310, InputSourceKind::Gamepad);
    snap2.set(
        finisher,
        ActionValue::Digital(DigitalState {
            pressed: true,
            just_pressed: true,
            just_released: false,
        }),
    );
    assert_eq!(
        recognizer.feed_snapshot(&snap2),
        vec![ComboMatch {
            combo_id: triple_id,
            start_tick: 300,
            triggered_tick: 310,
            step_count: 3,
        }]
    );
}

#[test]
fn analog_deadzone_curve_zero_saturation_diagonal_monotonic_and_nan_immune() {
    let cfg = AnalogDeadzoneConfig::new(0.2, 0.9, 2.0);

    // 1. Zero vector and magnitudes inside inner deadzone snap to exact Vec2::ZERO.
    assert_eq!(cfg.remap_stick(Vec2::ZERO), Vec2::ZERO);
    assert_eq!(cfg.remap_stick(Vec2::new(0.1, 0.1)), Vec2::ZERO);
    assert_eq!(cfg.remap_stick(Vec2::new(-0.2, 0.0)), Vec2::ZERO);

    // 2. Outer deadzone and over-unit diagonal vectors saturate strictly onto the unit circle.
    let outer_x = cfg.remap_stick(Vec2::new(0.95, 0.0));
    assert!((outer_x.x - 1.0).abs() < 1e-6);
    assert_eq!(outer_x.y, 0.0);

    let full_diag = cfg.remap_stick(Vec2::new(1.0, 1.0));
    assert!(full_diag.length() <= 1.0 + 1e-6);
    assert!((full_diag.length() - 1.0).abs() < 1e-5);
    assert!((full_diag.x - full_diag.y).abs() < 1e-6);

    // 3. Mid-range power response curve (exponent 2.0): linear 0.5 -> curved 0.25.
    let mid_x = cfg.remap_stick(Vec2::new(0.55, 0.0));
    assert!((mid_x.x - 0.25).abs() < 1e-5);
    assert_eq!(mid_x.y, 0.0);

    // 4. Diagonal sweep across (inner, outer) is strictly monotonic, finite, and unit-clamped.
    let mut prev_len = 0.0_f32;
    for step in 1..=8 {
        let mag = 0.2 + (step as f32) * (0.7 / 8.0);
        let c = mag * std::f32::consts::FRAC_1_SQRT_2;
        let remapped = cfg.remap_stick(Vec2::new(c, c));
        assert!(remapped.x.is_finite() && remapped.y.is_finite());
        let len = remapped.length();
        assert!(len > prev_len, "expected monotonic increase at step {step}");
        assert!(len <= 1.0 + 1e-6);
        prev_len = len;
    }

    // 5. 100% immune to NaN, infinity, and non-finite config parameters.
    assert_eq!(cfg.remap_stick(Vec2::new(f32::NAN, 0.5)), Vec2::ZERO);
    assert_eq!(
        cfg.remap_stick(Vec2::new(f32::INFINITY, f32::NEG_INFINITY)),
        Vec2::ZERO
    );
    let broken_cfg = AnalogDeadzoneConfig {
        inner_deadzone: f32::NAN,
        outer_deadzone: f32::INFINITY,
        response_exponent: f32::NAN,
    };
    let recovered = broken_cfg.remap_stick(Vec2::new(0.5, 0.0));
    assert!(recovered.x.is_finite() && recovered.y.is_finite());
    assert!((recovered.x - 0.5).abs() < 1e-5);
}

#[test]
fn replay_file_compute_stats_matches_v2_recording_deterministically() {
    let move_id = ActionId::from_name("move");
    let jump_id = ActionId::from_name("jump");
    let seed = 0x57A7_0000_0000_0120;
    let total_ticks: u64 = 120;
    let checkpoint_interval: u64 = 60;
    let dt = 1.0_f32 / 60.0_f32;

    let (map, stack) = build_standard_map(move_id, jump_id);
    let mut live = LiveInputSource::new(map, stack);
    let mut sim = HeadlessSimState::new(seed);
    let initial_layered =
        make_layered_hash_for_tick(0, &sim, &ActionSnapshot::default(), 0.0, 0, 0);

    let header = ReplayHeader::new_layered(
        seed,
        "0.1.0",
        "stats_audit_arena",
        60,
        initial_layered,
        checkpoint_interval,
    );
    let mut recorder = ReplayRecorder::new(header);

    let mut last_layered = initial_layered;
    for tick in 0..total_ticks {
        live.begin_frame();
        match tick {
            10 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                });
            }
            20 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            21 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
            }
            50 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                });
            }
            80 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                });
            }
            81 => {
                live.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                });
            }
            _ => {}
        }

        let snap = live.sample_tick(tick);
        assert!(recorder.record_tick(&snap).is_ok());
        sim.step(dt, &snap, move_id, jump_id);

        let layered = make_layered_hash_for_tick(tick, &sim, &snap, 0.0, 0, 0);
        last_layered = layered;
        if (tick + 1) % checkpoint_interval == 0 {
            assert!(recorder.record_layered_checkpoint(tick, layered).is_ok());
        }
    }

    let replay = recorder
        .finish_layered(total_ticks - 1, last_layered)
        .unwrap_or_else(|err| panic!("finish_layered failed: {err}"));
    let decoded = ReplayFile::from_bytes(&replay.to_bytes())
        .unwrap_or_else(|err| panic!("from_bytes failed: {err}"));

    let stats = replay.compute_stats();
    assert_eq!(stats, decoded.compute_stats());

    // Expected:
    // - total_ticks = 120 (ticks 0..=119)
    // - sparse_frame_count = 7 (ticks 0, 10, 20, 21, 50, 80, 81)
    // - checkpoint_count = 2 (ticks 59, 119)
    // - non-zero edge changes = 5 (move @10, jump press @20, jump release @21, jump press @80,
    //   jump release @81; tick 0 zero init and tick 50 move->zero are zero-valued)
    // - action_trigger_counts: move = 1, jump = 2 (deterministic BTreeMap order)
    let mut expected_triggers = BTreeMap::new();
    expected_triggers.insert(move_id, 1);
    expected_triggers.insert(jump_id, 2);

    assert_eq!(
        stats,
        ReplayStats {
            total_ticks: 120,
            sparse_frame_count: 7,
            checkpoint_count: 2,
            total_nonzero_edge_changes: 5,
            action_trigger_counts: expected_triggers,
        }
    );
    assert_eq!(stats.trigger_count(move_id), 1);
    assert_eq!(stats.trigger_count(jump_id), 2);
    assert_eq!(stats.trigger_count(ActionId::from_name("untriggered")), 0);
}
