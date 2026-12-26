use std::fs;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::core::{LayeredWorldHash, Stage, Transform, Vec3, blake3_hash, hash_to_hex};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputRuntime, KeyCode, RawInputEvent, ReplayFile, ReplayHeader,
};
use unbound_engine::physics::{Collider, RigidBody};
use unbound_engine::prelude::{
    CRASH_BUNDLE_DIR_NAME, CRASH_DIAGNOSTIC_FILE_NAME, CRASH_DIAGNOSTIC_SCHEMA_VERSION,
    CrashBlackboxConfig, CrashBlackboxHook, CrashBlackboxRecorder, CrashDiagnosticDocument,
    FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_NAME, GameWindowConfig, StandardEngineConfig,
    TAIL_REPLAY_FILE_NAME, assemble_headless_app, assemble_standard_app,
    attach_blackbox_to_crash_runtime, compute_layered_world_hash, default_build_id,
    install_default_game_crash_runtime,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_test_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::AcqRel);
    let dir = std::env::temp_dir()
        .join("unbound-engine-e5-track-b")
        .join(format!("{tag}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test output dir");
    dir
}

fn parse_hex_u64(raw: &str) -> u64 {
    let hex = raw
        .strip_prefix("0x")
        .expect("address/offset must start with 0x");
    u64::from_str_radix(hex, 16).expect("valid hex u64")
}

fn build_input_runtime() -> InputRuntime {
    let move_action = ActionId::from_name("move_forward");
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "gameplay", 0, false);
    ctx.add_binding(ActionBinding::key(move_action, KeyCode::KeyW));
    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);
    InputRuntime::new(map, stack)
}

#[test]
fn e5_prelude_exports_and_default_host_wiring_opt_out() {
    let dir = unique_test_dir("host-wiring");
    let default_cfg = GameWindowConfig::new("E5HostWiring").with_crash_dir(&dir);
    assert!(default_cfg.crash_blackbox_enabled);
    let resolved = default_cfg
        .resolved_crash_blackbox_config()
        .expect("default host config must enable crash blackbox");
    assert_eq!(resolved.output_dir, dir);
    assert!(!resolved.build_id.trim().is_empty());
    assert!(!resolved.target_triple.trim().is_empty());

    let (builder, recorder) = default_cfg.default_crash_runtime_builder_with_blackbox();
    assert!(recorder.is_some());
    let _ = builder;

    let opted_out = GameWindowConfig::new("E5HostOptOut")
        .with_crash_dir(&dir)
        .with_crash_blackbox_enabled(false);
    assert!(opted_out.resolved_crash_blackbox_config().is_none());
    assert!(
        opted_out
            .resolve_or_create_crash_blackbox_recorder()
            .is_none()
    );

    let custom_blackbox = CrashBlackboxConfig::for_output_dir(&dir)
        .with_build_id(default_build_id())
        .with_max_tail_ticks(120);
    let custom_cfg = GameWindowConfig::new("E5CustomBlackbox").with_crash_blackbox(custom_blackbox);
    assert_eq!(
        custom_cfg
            .resolved_crash_blackbox_config()
            .expect("custom blackbox enabled")
            .max_tail_ticks,
        120
    );

    let header = ReplayHeader::new_layered(
        7,
        env!("CARGO_PKG_VERSION"),
        "e5_arena",
        60,
        LayeredWorldHash::default(),
        10,
    );
    let shared_recorder = Arc::new(
        CrashBlackboxRecorder::new(CrashBlackboxConfig::for_output_dir(&dir), header)
            .expect("create shared recorder"),
    );
    let bound_cfg = GameWindowConfig::new("E5BoundRecorder")
        .with_crash_blackbox_recorder(Arc::clone(&shared_recorder));
    assert!(bound_cfg.crash_blackbox_recorder().is_some());

    let _attached = attach_blackbox_to_crash_runtime(
        bound_cfg.crash_runtime_builder("E5BoundRecorder", &dir),
        shared_recorder,
    );
    let no_runtime_cfg = GameWindowConfig::new("E5NoRuntime").with_auto_crash_runtime(false);
    assert!(install_default_game_crash_runtime(&no_runtime_cfg).is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e5_fixed_update_auto_feed_zero_hash_drift_and_real_aslr_panic_bundle_contract() {
    const SEED: u64 = 0xE500_2026_0001;
    const TICKS: u64 = 24;

    let dir = unique_test_dir("fixed-feed-aslr");
    let mut baseline_app = assemble_headless_app(SEED);
    baseline_app.insert_resource(build_input_runtime());
    baseline_app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 2.0, 0.0)),
        RigidBody::dynamic(),
        Collider::ball(0.5),
    ));

    let initial_hash = compute_layered_world_hash(&baseline_app);
    let header = ReplayHeader::new_layered(
        SEED,
        env!("CARGO_PKG_VERSION"),
        "e5_auto_feed_scene",
        60,
        initial_hash,
        6,
    );
    let blackbox_cfg = CrashBlackboxConfig::for_output_dir(&dir)
        .with_build_id("e5-track-b-build")
        .with_max_tail_ticks(64);
    let recorder =
        Arc::new(CrashBlackboxRecorder::new(blackbox_cfg, header).expect("create recorder"));

    let mut tracked_app = assemble_standard_app(
        StandardEngineConfig::headless(SEED)
            .with_crash_blackbox(Arc::clone(&recorder))
            .with_crash_blackbox_checkpoint_interval(6),
    );
    assert!(
        tracked_app
            .stage_system_names(Stage::FixedUpdate)
            .contains(&FIXED_UPDATE_CRASH_BLACKBOX_SYSTEM_NAME)
    );
    tracked_app.insert_resource(build_input_runtime());
    tracked_app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 2.0, 0.0)),
        RigidBody::dynamic(),
        Collider::ball(0.5),
    ));

    for tick in 1..=TICKS {
        let key_event = match tick {
            3 => Some(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            }),
            11 => Some(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: false,
            }),
            _ => None,
        };
        if let Some(ev) = key_event {
            if let Some(input) = baseline_app.resources_mut().get_mut::<InputRuntime>() {
                input.push_raw(ev.clone());
            }
            if let Some(input) = tracked_app.resources_mut().get_mut::<InputRuntime>() {
                input.push_raw(ev);
            }
        }

        baseline_app.step_fixed_ticks(1);
        tracked_app.step_fixed_ticks(1);

        assert_eq!(
            compute_layered_world_hash(&baseline_app),
            compute_layered_world_hash(&tracked_app),
            "enabling crash blackbox fixed-update hook must cause zero LayeredWorldHash drift at tick {tick}"
        );
    }

    let hook = tracked_app
        .resources()
        .get::<CrashBlackboxHook>()
        .expect("CrashBlackboxHook registered");
    assert!(hook.is_enabled());
    assert_eq!(hook.recorded_ticks(), TICKS);

    let outcome = recorder
        .run_guarded(AssertUnwindSafe(|| -> () {
            panic!("e5 simulated host crash after fixed updates");
        }))
        .expect_err("run_guarded must intercept panic");
    assert!(
        outcome
            .panic_summary
            .contains("e5 simulated host crash after fixed updates")
    );

    let bundle = outcome
        .capture_result
        .expect("crash blackbox must produce crash bundle");
    assert!(
        bundle
            .bundle_dir
            .starts_with(dir.join(CRASH_BUNDLE_DIR_NAME))
    );
    assert_eq!(
        bundle.diagnostic_path.file_name().and_then(|n| n.to_str()),
        Some(CRASH_DIAGNOSTIC_FILE_NAME)
    );
    assert_eq!(
        bundle.tail_replay_path.file_name().and_then(|n| n.to_str()),
        Some(TAIL_REPLAY_FILE_NAME)
    );

    let raw_json = fs::read_to_string(&bundle.diagnostic_path).expect("read crash-diagnostic.json");
    let doc = CrashDiagnosticDocument::from_json_str(&raw_json).expect("parse diagnostic JSON");
    assert_eq!(doc.schema_version, CRASH_DIAGNOSTIC_SCHEMA_VERSION);
    assert_eq!(doc.last_tick, TICKS);
    assert_eq!(doc.build_id, "e5-track-b-build");
    assert_eq!(doc.build_id, doc.symbolization_input.build_id);
    assert_eq!(doc.target_triple, doc.symbolization_input.target_triple);
    assert_eq!(doc.symbolization_input.binary_blake3.len(), 64);
    assert!(
        doc.layered_world_hash
            .to_layered()
            .expect("valid layered hash")
            .verify_world_hash()
    );
    assert!(!doc.input_devices.is_empty());

    let tail_bytes = fs::read(&bundle.tail_replay_path).expect("read tail.replay");
    assert_eq!(tail_bytes.len(), doc.tail_replay.bytes);
    assert_eq!(
        hash_to_hex(&blake3_hash(&tail_bytes)),
        doc.tail_replay.blake3
    );
    let replay = ReplayFile::from_bytes(&tail_bytes).expect("decode tail.replay");
    assert_eq!(replay.final_tick, TICKS);
    assert!(replay.checkpoints.len() >= 4);

    assert!(
        !doc.symbolization_input.frames.is_empty(),
        "real panic must capture backtrace frames"
    );
    let mut verified_aslr_frames = 0_usize;
    for frame in &doc.symbolization_input.frames {
        let ip = parse_hex_u64(&frame.instruction_addr);
        let base = parse_hex_u64(&frame.module_base_addr);
        let rel = parse_hex_u64(&frame.relative_offset);
        if !frame.module_name.is_empty() && base != 0 && rel != 0 {
            assert_eq!(
                base.wrapping_add(rel),
                ip,
                "ASLR invariant instruction_addr == module_base_addr + relative_offset must hold"
            );
            verified_aslr_frames += 1;
        }
    }
    assert!(
        verified_aslr_frames > 0,
        "expected at least one real panic frame with non-zero module_base_addr and relative_offset: {:?}",
        doc.symbolization_input.frames
    );

    let _ = fs::remove_dir_all(&dir);
}
