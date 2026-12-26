use unbound_engine_core::{Blake3Hasher, LayeredWorldHash, Vec2};
use unbound_engine_input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, InputError, InputSource, InputSourceKind,
    ReplayFile, ReplayHeader, ReplayPlayer, ReplayTailWindow,
};

fn make_layered_hash(tick: u64) -> LayeredWorldHash {
    let mut ecs = Blake3Hasher::new();
    ecs.write_u64(tick.wrapping_mul(11).wrapping_add(1));
    let mut physics = Blake3Hasher::new();
    physics.write_u64(tick.wrapping_mul(13).wrapping_add(2));
    let mut nav = Blake3Hasher::new();
    nav.write_u64(tick.wrapping_mul(17).wrapping_add(3));
    let mut input = Blake3Hasher::new();
    input.write_u64(tick.wrapping_mul(19).wrapping_add(4));
    let mut rng_clock = Blake3Hasher::new();
    rng_clock.write_u64(tick.wrapping_mul(23).wrapping_add(5));
    let mut animation = Blake3Hasher::new();
    animation.write_u64(tick.wrapping_mul(29).wrapping_add(6));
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
fn replay_tail_window_rejects_zero_limits() {
    let header = ReplayHeader::new_layered(42, "0.1.0", "arena", 60, make_layered_hash(0), 10);
    assert!(matches!(
        ReplayTailWindow::new(header.clone(), 0, 4096),
        Err(InputError::InvalidReplayHeader(_))
    ));
    assert!(matches!(
        ReplayTailWindow::new(header, 60, 0),
        Err(InputError::InvalidReplayHeader(_))
    ));
}

#[test]
fn replay_tail_window_enforces_max_tail_ticks_advances_anchor_and_replays_independently() {
    let move_action = ActionId::from_name("move");
    let jump_action = ActionId::from_name("jump");
    let initial_hash = make_layered_hash(0);
    let header = ReplayHeader::new_layered(
        0xE502_0001,
        "0.1.0",
        "tail_tick_arena",
        60,
        initial_hash,
        20,
    );

    let mut window = ReplayTailWindow::new(header, 40, 64 * 1024).expect("valid tail window");
    let mut expected_snapshots = Vec::new();

    for tick in 1..=120_u64 {
        let mut snap = ActionSnapshot::new(tick, InputSourceKind::KeyboardMouse);
        let moving = tick >= 10;
        let move_vec = if moving {
            Vec2::new((tick % 5) as f32 * 0.2, 1.0)
        } else {
            Vec2::ZERO
        };
        snap.set(move_action, ActionValue::Axis2D(move_vec));
        snap.set(
            jump_action,
            ActionValue::Digital(DigitalState {
                pressed: tick % 10 == 0,
                just_pressed: tick % 10 == 0,
                just_released: tick % 10 == 1 && tick > 1,
            }),
        );
        window.record_tick(&snap).expect("record tick");
        if tick % 20 == 0 {
            window
                .record_layered_checkpoint(tick, make_layered_hash(tick))
                .expect("record checkpoint");
        }
        expected_snapshots.push(snap);
    }

    assert!(window.dropped_frames() > 0);
    assert!(window.dropped_before_tick() >= 81);
    let anchor = window
        .anchor_checkpoint()
        .expect("anchor checkpoint must be present");
    assert!(
        anchor.tick >= 60 && anchor.tick <= 81,
        "expected anchor checkpoint advanced near window start, got {}",
        anchor.tick
    );

    let final_hash = make_layered_hash(120);
    let exported = window
        .export_tail_replay(
            120,
            unbound_engine_input::fold_blake3_to_u64(&final_hash.world_hash),
            Some(final_hash),
        )
        .expect("export tail replay");
    assert_eq!(exported.anchor_tick, anchor.tick);
    assert_eq!(exported.dropped_frames, window.dropped_frames());
    assert_eq!(exported.last_tick, 120);
    assert!(!exported.replay.checkpoints.is_empty());
    assert_eq!(exported.replay.checkpoints[0], anchor);

    let bytes = exported.replay.to_bytes();
    let decoded = ReplayFile::from_bytes(&bytes).expect("decode tail.replay");
    assert_eq!(decoded, exported.replay);

    let mut player = ReplayPlayer::new(decoded);
    for tick in exported.first_tick..=120 {
        let replayed = player.sample_tick(tick);
        let expected = &expected_snapshots[(tick - 1) as usize];
        assert_eq!(
            replayed, *expected,
            "replayed ActionSnapshot mismatch at tick {tick}"
        );
    }
    assert_eq!(
        player.verify_layered_checkpoint(anchor.tick, &make_layered_hash(anchor.tick)),
        Ok(Some(()))
    );
    assert_eq!(player.verify_final_layered(&final_hash), Ok(()));
}

#[test]
fn replay_tail_window_enforces_max_bytes_limit_without_silent_truncation() {
    let initial_hash = make_layered_hash(0);
    let header = ReplayHeader::new_layered(
        0xE502_0002,
        "0.1.0",
        "tail_bytes_arena",
        60,
        initial_hash,
        25,
    );
    let max_bytes = 1800;
    let mut window = ReplayTailWindow::new(header, 500, max_bytes).expect("valid tail window");

    for tick in 1..=150_u64 {
        let mut snap = ActionSnapshot::new(tick, InputSourceKind::Gamepad);
        for slot in 0..8_u32 {
            let action = ActionId(100 + slot);
            snap.set(
                action,
                ActionValue::Axis2D(Vec2::new(((tick + u64::from(slot)) % 7) as f32 * 0.1, 0.5)),
            );
        }
        window.record_tick(&snap).expect("record tick");
        if tick % 25 == 0 {
            window
                .record_layered_checkpoint(tick, make_layered_hash(tick))
                .expect("record checkpoint");
        }
    }

    assert!(window.dropped_frames() > 0);
    assert!(window.dropped_before_tick() > 0);

    let final_hash = make_layered_hash(150);
    let exported = window
        .export_tail_replay(
            150,
            unbound_engine_input::fold_blake3_to_u64(&final_hash.world_hash),
            Some(final_hash),
        )
        .expect("export byte-bounded tail replay");
    let bytes = exported.replay.to_bytes();
    assert!(
        bytes.len() <= max_bytes,
        "expected exported tail.replay <= {max_bytes} bytes, got {}",
        bytes.len()
    );
    let decoded = ReplayFile::from_bytes(&bytes).expect("decode byte-bounded tail.replay");
    assert_eq!(decoded, exported.replay);
    assert!(!decoded.checkpoints.is_empty());
    let mut player = ReplayPlayer::new(decoded);
    let last_snap = player.sample_tick(150);
    assert_eq!(last_snap.tick, 150);
    assert_eq!(last_snap.active_source, InputSourceKind::Gamepad);
}
