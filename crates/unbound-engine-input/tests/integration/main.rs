//! Consolidated headless integration tests for `unbound-engine-input`.

use unbound_engine_core::{
    DeterministicHasher, DeterministicRng, EngineApp, FixedTimestepClock, Vec2,
};
use unbound_engine_input::{
    ActionBinding, ActionId, ActionMap, ActionSnapshot, DeadzoneConfig, DigitalBinding,
    GamepadAxis, GamepadButton, GamepadId, InputContext, InputContextId, InputContextStack,
    InputError, InputPlugin, InputRuntime, InputSource, KeyCode, LiveInputSource,
    NullGamepadBackend, RawInputEvent, ReplayFile, ReplayHeader, ReplayPlayer, ReplayRecorder,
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
