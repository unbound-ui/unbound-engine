use std::fs;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::{Blake3Hasher, LayeredWorldHash, Vec2, blake3_hash, hash_to_hex};
use unbound_engine::crash_blackbox::{
    BacktraceFrame, CRASH_DIAGNOSTIC_FILE_NAME, CRASH_DIAGNOSTIC_SCHEMA_VERSION,
    CrashBlackboxConfig, CrashBlackboxError, CrashBlackboxRecorder, CrashDiagnosticDocument,
    TAIL_REPLAY_FILE_NAME, attach_blackbox_to_crash_runtime, summarize_input_devices,
};
use unbound_engine::input::{
    ActionId, ActionSnapshot, ActionValue, DigitalState, GamepadFamily, GamepadId, GamepadInfo,
    InputDeviceTracker, InputSource, InputSourceKind, ReplayFile, ReplayHeader, ReplayPlayer,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "unbound-engine-e5-blackbox-{label}-{}-{seq}",
        std::process::id()
    ))
}

fn make_layered_hash(tick: u64) -> LayeredWorldHash {
    let mut ecs = Blake3Hasher::new();
    ecs.write_u64(tick.wrapping_mul(31).wrapping_add(1));
    let mut physics = Blake3Hasher::new();
    physics.write_u64(tick.wrapping_mul(37).wrapping_add(2));
    let mut nav = Blake3Hasher::new();
    nav.write_u64(tick.wrapping_mul(41).wrapping_add(3));
    let mut input = Blake3Hasher::new();
    input.write_u64(tick.wrapping_mul(43).wrapping_add(4));
    let mut rng_clock = Blake3Hasher::new();
    rng_clock.write_u64(tick.wrapping_mul(47).wrapping_add(5));
    let mut animation = Blake3Hasher::new();
    animation.write_u64(tick.wrapping_mul(53).wrapping_add(6));
    LayeredWorldHash::from_layers(
        ecs.finalize(),
        physics.finalize(),
        nav.finalize(),
        input.finalize(),
        rng_clock.finalize(),
        animation.finalize(),
    )
}

fn sample_binary_blake3() -> String {
    hash_to_hex(&blake3_hash(b"unbound-engine-test-binary-v1"))
}

#[test]
fn crash_blackbox_catch_unwind_atomic_dump_no_tmp_and_replay_verification() {
    let out_dir = unique_temp_dir("catch-unwind");
    assert!(!out_dir.exists());

    let cfg = CrashBlackboxConfig {
        enabled: true,
        output_dir: out_dir.clone(),
        max_tail_ticks: 24,
        max_bytes: 32 * 1024,
        build_id: "build-e5-2-20261226".to_owned(),
        target_triple: "x86_64-unknown-linux-gnu".to_owned(),
    };
    let initial_hash = make_layered_hash(0);
    let header = ReplayHeader::new_layered(
        0xC4A5_0001,
        "0.1.0",
        "blackbox_scene_alpha",
        60,
        initial_hash,
        10,
    );
    let binary_digest = sample_binary_blake3();
    let recorder =
        CrashBlackboxRecorder::new_with_binary_blake3(cfg, header, binary_digest.clone())
            .expect("create recorder");

    assert!(
        !out_dir.exists(),
        "recorder construction must not implicitly create output_dir"
    );

    let mut tracker = InputDeviceTracker::new();
    tracker.register_gamepad_info(GamepadInfo::with_family(
        GamepadId(1),
        "DualSense Wireless",
        GamepadFamily::PlayStation,
    ));
    tracker.on_gamepad_connected(1, GamepadId(1));

    let move_action = ActionId::from_name("move");
    let fire_action = ActionId::from_name("fire");
    let mut last_hash = initial_hash;

    for tick in 1..=60_u64 {
        let mut snap = ActionSnapshot::new(tick, InputSourceKind::Gamepad);
        snap.set(
            move_action,
            ActionValue::Axis2D(Vec2::new((tick % 4) as f32 * 0.25, 0.5)),
        );
        snap.set(
            fire_action,
            ActionValue::Digital(DigitalState {
                pressed: tick % 5 == 0,
                just_pressed: tick % 5 == 0,
                just_released: tick % 5 == 1 && tick > 1,
            }),
        );
        let layered = make_layered_hash(tick);
        last_hash = layered;
        let devices = summarize_input_devices(&tracker);
        recorder
            .record_tick_boundary(
                tick,
                layered,
                "blackbox_scene_alpha",
                &snap,
                devices,
                tick % 10 == 0,
            )
            .expect("record tick boundary");
    }

    let outcome = recorder
        .run_guarded(AssertUnwindSafe(|| -> () {
            panic!("simulated gameplay panic at tick 60");
        }))
        .expect_err("panic must be caught and dumped");

    assert!(
        outcome
            .panic_summary
            .contains("simulated gameplay panic at tick 60")
    );
    let bundle = outcome
        .capture_result
        .expect("crash bundle capture must succeed");

    assert!(bundle.bundle_dir.is_dir());
    assert_eq!(
        bundle.diagnostic_path,
        bundle.bundle_dir.join(CRASH_DIAGNOSTIC_FILE_NAME)
    );
    assert_eq!(
        bundle.tail_replay_path,
        bundle.bundle_dir.join(TAIL_REPLAY_FILE_NAME)
    );
    assert!(bundle.diagnostic_path.is_file());
    assert!(bundle.tail_replay_path.is_file());

    let entries: Vec<String> = fs::read_dir(&bundle.bundle_dir)
        .expect("read bundle dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(
        entries.iter().all(|name| !name.ends_with(".tmp")),
        "bundle directory must not contain leftover .tmp files: {entries:?}"
    );
    assert_eq!(entries.len(), 2);

    let raw_json = fs::read_to_string(&bundle.diagnostic_path).expect("read diagnostic json");
    let parsed = CrashDiagnosticDocument::from_json_str(&raw_json).expect("parse diagnostic json");
    assert_eq!(parsed, bundle.diagnostic);
    assert_eq!(parsed.schema_version, CRASH_DIAGNOSTIC_SCHEMA_VERSION);
    assert_eq!(parsed.last_tick, 60);
    assert_eq!(parsed.active_scene, "blackbox_scene_alpha");
    assert_eq!(parsed.build_id, "build-e5-2-20261226");
    assert_eq!(parsed.target_triple, "x86_64-unknown-linux-gnu");
    assert_eq!(parsed.symbolization_input.build_id, "build-e5-2-20261226");
    assert_eq!(parsed.symbolization_input.binary_blake3, binary_digest);
    assert_eq!(
        parsed.symbolization_input.target_triple,
        "x86_64-unknown-linux-gnu"
    );

    let decoded_layered = parsed
        .layered_world_hash
        .to_layered()
        .expect("decode 6-layer world hash from json");
    assert_eq!(decoded_layered, last_hash);

    let tail_bytes = fs::read(&bundle.tail_replay_path).expect("read tail.replay");
    assert_eq!(parsed.tail_replay.bytes, tail_bytes.len());
    assert_eq!(
        parsed.tail_replay.blake3,
        hash_to_hex(&blake3_hash(&tail_bytes))
    );
    assert!(parsed.tail_replay.dropped_frames > 0);

    let replay_file = ReplayFile::from_bytes(&tail_bytes).expect("decode tail.replay");
    let mut player = ReplayPlayer::new(replay_file);
    let snap60 = player.sample_tick(60);
    assert_eq!(snap60.tick, 60);
    assert_eq!(snap60.active_source, InputSourceKind::Gamepad);
    assert_eq!(player.verify_final_layered(&last_hash), Ok(()));

    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn crash_blackbox_reentrancy_and_lock_contention_guards_never_deadlock_or_panic() {
    let out_dir = unique_temp_dir("reentrancy");
    let cfg = CrashBlackboxConfig {
        enabled: true,
        output_dir: out_dir.clone(),
        max_tail_ticks: 16,
        max_bytes: 16 * 1024,
        build_id: "build-reentrancy".to_owned(),
        target_triple: "x86_64-unknown-linux-gnu".to_owned(),
    };
    let header = ReplayHeader::new_layered(7, "0.1.0", "guard_scene", 60, make_layered_hash(0), 10);
    let recorder =
        CrashBlackboxRecorder::new_with_binary_blake3(cfg, header, sample_binary_blake3())
            .expect("create recorder");

    let reentered = recorder
        .with_reentrancy_active(|| recorder.capture_crash("nested panic", Vec::new()))
        .expect("enter reentrancy scope");
    assert_eq!(reentered, Err(CrashBlackboxError::Reentered));

    let contended_capture = recorder
        .with_locked_state(|| recorder.capture_crash("contended panic", Vec::new()))
        .expect("enter locked scope");
    assert_eq!(contended_capture, Err(CrashBlackboxError::LockContended));

    let contended_tick = recorder
        .with_locked_state(|| {
            recorder.record_tick_boundary(
                1,
                make_layered_hash(1),
                "guard_scene",
                &ActionSnapshot::new(1, InputSourceKind::KeyboardMouse),
                Vec::new(),
                false,
            )
        })
        .expect("enter locked scope");
    assert_eq!(contended_tick, Err(CrashBlackboxError::LockContended));

    let explicit_frames = vec![BacktraceFrame {
        index: 0,
        instruction_addr: "0x00007ff712345678".to_owned(),
        module_name: "unbound-game.exe".to_owned(),
        module_base_addr: "0x00007ff712300000".to_owned(),
        relative_offset: "0x45678".to_owned(),
    }];
    let recovered = recorder
        .capture_crash("post-guard clean capture", explicit_frames.clone())
        .expect("capture after guard release must succeed");
    assert_eq!(
        recovered.diagnostic.symbolization_input.frames,
        explicit_frames
    );

    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn crash_blackbox_disabled_and_explicit_crash_runtime_builder_mount() {
    let out_dir = unique_temp_dir("disabled-mount");
    let disabled_cfg = CrashBlackboxConfig {
        enabled: false,
        output_dir: out_dir.clone(),
        max_tail_ticks: 16,
        max_bytes: 16 * 1024,
        build_id: "build-disabled".to_owned(),
        target_triple: "x86_64-unknown-linux-gnu".to_owned(),
    };
    let header =
        ReplayHeader::new_layered(9, "0.1.0", "disabled_scene", 60, make_layered_hash(0), 10);
    let recorder = Arc::new(
        CrashBlackboxRecorder::new_with_binary_blake3(disabled_cfg, header, sample_binary_blake3())
            .expect("create disabled recorder"),
    );

    assert_eq!(
        recorder.capture_crash("should skip", Vec::new()),
        Err(CrashBlackboxError::Disabled)
    );
    assert!(!out_dir.exists());

    let builder = unbound_engine::default_game_crash_runtime_builder("e5-test", out_dir.clone());
    let _attached = attach_blackbox_to_crash_runtime(builder, recorder);
}
