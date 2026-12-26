use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use unbound_engine::assets::{
    AssetServer, AssetSource, CookOptions, PipelineMode, ScanOptions, ShipVfsSource,
    ValidationMode, cook_directory_to_bytes,
};
use unbound_engine::audio::{
    AttenuationCurve, AudioBus, AudioCommandEvent, AudioListenerState, AudioPlayRequest,
    AudioService, Envelope, SfxPatch, SfxVoiceSpec, SpatialAudioParams, Waveform,
};
use unbound_engine::core::spatial::{CircleBody, solve_circle_separations_with_scratch};
use unbound_engine::core::{
    AllocBudgetReport, AllocSnapshot, Blake3Hasher, BudgetVerdict, CameraTarget, DeterministicRng,
    LayeredWorldHash, PerfBudgetBaseline, PerfPercentiles, PreviousTransform, SimPerfRecorder,
    SpatialHashGrid, Transform, Vec2, Vec3, evaluate_budget, hash_to_hex,
};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputRuntime, InputSource, KeyCode, RawInputEvent, ReplayFile, ReplayHeader, ReplayPlayer,
    ReplayRecorder,
};
use unbound_engine::nav::{
    CrowdFlowScratch, FlowFieldGrid, GridCoord, IMPASSABLE_CELL, compute_crowd_velocities_into,
};
use unbound_engine::render::offscreen_qa::{
    FrameDiffConfig, KeyframeSampleContract, RgbaFrameBuffer, compare_rgba_frames,
    render_debug_queue_reference_frame,
};
use unbound_engine::render::{
    Aabb, CameraProjection, DebugWireframeQueue, FollowCameraConfig, FollowCameraRig, ShakePreset,
};
use unbound_engine::ui::{HudAnimClockKind, UiRuntime, WorldAnchor3D};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash, sync_camera_state_to_ui};

const SWARM_SEED: u64 = 0x5A01_2026_0012;
const DEFAULT_TICKS: u64 = 360;
const CHECKPOINT_INTERVAL: u64 = 60;
const SWARM_UNIT_COUNT: usize = 1024;
const FLOW_GRID_WIDTH: u32 = 128;
const FLOW_GRID_HEIGHT: u32 = 128;
const FLOW_GRID_CELL_SIZE: f32 = 0.5;
const ARENA_HALF_EXTENT: f32 = 28.0;
const FIXED_DT: f32 = 1.0 / 60.0;
const HERO_ANCHOR_ID: u64 = 1001;
const KEYFRAME_TICKS: [u64; 2] = [120, 300];
const KEYFRAME_WIDTH: u32 = 320;
const KEYFRAME_HEIGHT: u32 = 180;
const KEYFRAME_BG: [u8; 4] = [12, 16, 24, 255];

const SWARM_SHIP_CONFIG_PATH: &str = "config/swarm_slice.ron";
const SWARM_SHIP_CONFIG_RON: &str = "(scene_id: \"swarm_slice\", unit_count: 1024, grid_width: 128, grid_height: 128, arena_half_extent: 28.0)\n";

struct ThreadCountingAllocator;

thread_local! {
    static COUNTING_ENABLED: Cell<bool> = const { Cell::new(false) };
    static THREAD_ALLOC_COUNT: Cell<u64> = const { Cell::new(0) };
    static THREAD_ALLOC_BYTES: Cell<u64> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for ThreadCountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING_ENABLED.try_with(|enabled| {
            if enabled.get() {
                let _ = THREAD_ALLOC_COUNT.try_with(|count| count.set(count.get() + 1));
                let _ = THREAD_ALLOC_BYTES
                    .try_with(|bytes| bytes.set(bytes.get() + layout.size() as u64));
            }
        });
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL_ALLOCATOR: ThreadCountingAllocator = ThreadCountingAllocator;

fn measure_thread_alloc_snapshot<F: FnOnce()>(f: F) -> AllocSnapshot {
    THREAD_ALLOC_COUNT.with(|count| count.set(0));
    THREAD_ALLOC_BYTES.with(|bytes| bytes.set(0));
    COUNTING_ENABLED.with(|enabled| enabled.set(true));
    f();
    COUNTING_ENABLED.with(|enabled| enabled.set(false));
    let alloc_count = THREAD_ALLOC_COUNT.with(Cell::get);
    let alloc_bytes = THREAD_ALLOC_BYTES.with(Cell::get);
    AllocSnapshot::new(alloc_count, alloc_bytes)
}

#[derive(Debug, Clone)]
struct CliConfig {
    total_ticks: u64,
    record_golden: Option<PathBuf>,
    verify_golden: bool,
    perf_check: bool,
    keyframe_check: bool,
    contract_version: Option<u64>,
    scenario: Option<String>,
    seed: Option<u64>,
    tick_hz: Option<u32>,
    entities: Option<usize>,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            total_ticks: DEFAULT_TICKS,
            record_golden: None,
            verify_golden: false,
            perf_check: false,
            keyframe_check: false,
            contract_version: None,
            scenario: None,
            seed: None,
            tick_hz: None,
            entities: None,
        }
    }
}

fn fail_cli(message: &str) -> ! {
    eprintln!("swarm_slice error: {message}");
    process::exit(2);
}

fn parse_required_arg<T: std::str::FromStr>(
    args: &mut std::iter::Peekable<std::iter::Skip<env::Args>>,
    flag: &str,
) -> T {
    let raw = args
        .next()
        .unwrap_or_else(|| fail_cli(&format!("missing value for `{flag}`")));
    raw.parse::<T>()
        .unwrap_or_else(|_| fail_cli(&format!("invalid value `{raw}` for `{flag}`")))
}

fn default_golden_replay_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/swarm_golden.replay")
}

fn default_perf_baseline_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/swarm_perf_baseline.ron")
}

fn parse_cli() -> CliConfig {
    let mut cfg = CliConfig::default();
    let mut explicit_ticks: Option<u64> = None;
    let mut args = env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--contract-version" => {
                cfg.contract_version = Some(parse_required_arg(&mut args, "--contract-version"));
            }
            "--scenario" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail_cli("missing value for `--scenario`"));
                if raw.trim().is_empty() {
                    fail_cli("`--scenario` must not be empty");
                }
                cfg.scenario = Some(raw);
            }
            "--seed" => {
                cfg.seed = Some(parse_required_arg(&mut args, "--seed"));
            }
            "--ticks" => {
                explicit_ticks = Some(parse_required_arg(&mut args, "--ticks"));
            }
            "--tick-hz" => {
                let parsed: u32 = parse_required_arg(&mut args, "--tick-hz");
                if parsed == 0 {
                    fail_cli("`--tick-hz` must be greater than 0");
                }
                cfg.tick_hz = Some(parsed);
            }
            "--entities" => {
                let parsed: usize = parse_required_arg(&mut args, "--entities");
                if parsed == 0 {
                    fail_cli("`--entities` must be greater than 0");
                }
                cfg.entities = Some(parsed);
            }
            "--record-golden" => {
                let path = match args.peek() {
                    Some(next) if !next.starts_with("--") => PathBuf::from(args.next().unwrap()),
                    _ => default_golden_replay_path(),
                };
                cfg.record_golden = Some(path);
            }
            "--verify-golden" => {
                cfg.verify_golden = true;
            }
            "--perf-check" => {
                cfg.perf_check = true;
            }
            "--keyframe-check" => {
                cfg.keyframe_check = true;
            }
            _ => {}
        }
    }
    if let Some(version) = cfg.contract_version
        && version != 1
    {
        fail_cli(&format!(
            "unsupported `--contract-version` {version} (expected 1)"
        ));
    }
    if let Some(parsed) = explicit_ticks {
        if cfg.contract_version.is_some() {
            if parsed == 0 {
                fail_cli("`--ticks` must be greater than 0");
            }
        } else {
            assert!(parsed >= 300, "--ticks must be >= 300 for verification");
        }
        cfg.total_ticks = parsed;
    }
    cfg
}

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ShipVfsMetadata {
    archive_bytes: usize,
    asset_count: usize,
    config_bytes: usize,
}

fn load_ship_vfs_metadata() -> ShipVfsMetadata {
    let staging_dir = env::temp_dir().join(format!(
        "unbound_swarm_slice_ship_vfs_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&staging_dir);
    let _guard = TempDirGuard {
        path: staging_dir.clone(),
    };

    let config_dir = staging_dir.join("config");
    fs::create_dir_all(&config_dir).expect("create staging config dir for ship vfs");
    fs::write(
        staging_dir.join(SWARM_SHIP_CONFIG_PATH),
        SWARM_SHIP_CONFIG_RON,
    )
    .expect("write swarm slice config RON");

    let _dev = AssetServer::from_dev_dir(
        &staging_dir,
        ScanOptions {
            generate_missing_meta: true,
            validation_mode: ValidationMode::Dev,
        },
    )
    .expect("generate .meta sidecar for swarm slice config");

    let pak_bytes_a = cook_directory_to_bytes(&staging_dir, CookOptions::default())
        .expect("cook deterministic swarm .ubpk archive (pass A)");
    let pak_bytes_b = cook_directory_to_bytes(&staging_dir, CookOptions::default())
        .expect("cook deterministic swarm .ubpk archive (pass B)");
    assert_eq!(
        pak_bytes_a, pak_bytes_b,
        "deterministic ship .ubpk cook output diverged"
    );

    let archive_bytes = pak_bytes_a.len();
    let ship_vfs = ShipVfsSource::from_bytes(pak_bytes_a)
        .expect("mount read-only ShipVfsSource from .ubpk bytes");
    assert_eq!(ship_vfs.mode(), PipelineMode::Ship);

    let by_path = ship_vfs
        .read_bytes(SWARM_SHIP_CONFIG_PATH)
        .expect("read swarm slice metadata by path from ShipVfsSource");
    assert_eq!(
        by_path,
        SWARM_SHIP_CONFIG_RON.as_bytes(),
        "ShipVfsSource path read bytes mismatch"
    );

    let record = ship_vfs
        .index()
        .get_by_path(SWARM_SHIP_CONFIG_PATH)
        .expect("swarm slice metadata indexed in ShipVfsSource");
    let by_uid = ship_vfs
        .read_bytes_by_uid(record.uid)
        .expect("read swarm slice metadata by UID from ShipVfsSource");
    assert_eq!(
        by_uid,
        SWARM_SHIP_CONFIG_RON.as_bytes(),
        "ShipVfsSource UID read bytes mismatch"
    );

    ShipVfsMetadata {
        archive_bytes,
        asset_count: ship_vfs.index().len(),
        config_bytes: by_path.len(),
    }
}

#[derive(Debug, Clone)]
struct SwarmUnit {
    id: u64,
    pos: Vec2,
    hp: i32,
    radius: f32,
}

#[derive(Debug, Clone)]
struct HeroCombatState {
    pos: Vec2,
    hp: i32,
    xp: u32,
    level: u32,
    kills: u32,
    attack_cooldown_ticks: u32,
    hurt_invuln_ticks: u32,
}

impl HeroCombatState {
    fn new() -> Self {
        Self {
            pos: Vec2::ZERO,
            hp: 100,
            xp: 0,
            level: 1,
            kills: 0,
            attack_cooldown_ticks: 0,
            hurt_invuln_ticks: 0,
        }
    }
}

struct SwarmPerfSummary {
    fixed_update: PerfPercentiles,
    flow_field: PerfPercentiles,
    separation: PerfPercentiles,
}

struct SwarmRunResult {
    hashes: Vec<LayeredWorldHash>,
    gameplay_hash: [u8; 32],
    replay_bytes: Option<Vec<u8>>,
    keyframes: Vec<(u64, RgbaFrameBuffer)>,
    perf: Option<SwarmPerfSummary>,
    final_units: Vec<SwarmUnit>,
    final_flow_grid: FlowFieldGrid,
    kills: u32,
    level: u32,
    hero_hp: i32,
    hero_pos: Vec2,
    audio_total_played: u64,
    audio_ui_played: u64,
    audio_critical_played: u64,
    audio_cooldown_dropped: u64,
    hud_floating_spawned: u64,
    visible_projection_ticks: u64,
}

struct SwarmActions {
    move_up: ActionId,
    move_down: ActionId,
    move_left: ActionId,
    move_right: ActionId,
    nova: ActionId,
}

fn build_swarm_input_runtime() -> (InputRuntime, SwarmActions) {
    let actions = SwarmActions {
        move_up: ActionId::from_name("swarm_move_up"),
        move_down: ActionId::from_name("swarm_move_down"),
        move_left: ActionId::from_name("swarm_move_left"),
        move_right: ActionId::from_name("swarm_move_right"),
        nova: ActionId::from_name("swarm_nova"),
    };
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "swarm_combat", 0, false);
    ctx.add_binding(ActionBinding::key(actions.move_up, KeyCode::KeyW));
    ctx.add_binding(ActionBinding::key(actions.move_down, KeyCode::KeyS));
    ctx.add_binding(ActionBinding::key(actions.move_left, KeyCode::KeyA));
    ctx.add_binding(ActionBinding::key(actions.move_right, KeyCode::KeyD));
    ctx.add_binding(ActionBinding::key(actions.nova, KeyCode::Space));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);
    (InputRuntime::new(map, stack), actions)
}

fn build_sfx_patch(name: &'static str, start_hz: f32, end_hz: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: start_hz,
            end_freq_hz: end_hz,
            duration_secs: 0.18,
            delay_secs: 0.0,
            gain: 0.35,
            envelope: Envelope::percussive(0.005, 0.14),
        }],
    }
}

fn build_arena_flow_field() -> FlowFieldGrid {
    let mut grid = FlowFieldGrid::new(
        FLOW_GRID_WIDTH,
        FLOW_GRID_HEIGHT,
        Vec2::new(-32.0, -32.0),
        FLOW_GRID_CELL_SIZE,
    )
    .expect("valid 128x128 arena flow field");
    for offset in 40..56_u32 {
        grid.set_cost(GridCoord::new(offset, 40), IMPASSABLE_CELL);
        grid.set_cost(GridCoord::new(127 - offset, 87), IMPASSABLE_CELL);
    }
    grid.set_goals(&[GridCoord::new(64, 64)]);
    grid.rebuild();
    grid
}

fn spawn_initial_swarm(rng: &mut DeterministicRng, unit_count: usize) -> Vec<SwarmUnit> {
    let mut units = Vec::with_capacity(unit_count);
    for idx in 0..unit_count {
        let angle = (idx as f32) * (std::f32::consts::TAU / unit_count as f32);
        let ring = 7.5 + (rng.next_f32() * 18.5);
        let pos = Vec2::new(angle.cos() * ring, angle.sin() * ring);
        units.push(SwarmUnit {
            id: (idx as u64) + 1,
            pos,
            hp: 40,
            radius: 0.45,
        });
    }
    units
}

fn respawn_unit_on_perimeter(unit: &mut SwarmUnit, rng: &mut DeterministicRng, hero_pos: Vec2) {
    let quadrant = (rng.next_u64() % 4) as u32;
    let offset = (rng.next_f32() * 2.0 - 1.0) * 18.0;
    let spawn_pos = match quadrant {
        0 => Vec2::new(hero_pos.x + offset, hero_pos.y + 18.0),
        1 => Vec2::new(hero_pos.x + offset, hero_pos.y - 18.0),
        2 => Vec2::new(hero_pos.x + 18.0, hero_pos.y + offset),
        _ => Vec2::new(hero_pos.x - 18.0, hero_pos.y + offset),
    };
    unit.pos = Vec2::new(
        spawn_pos.x.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
        spawn_pos.y.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
    );
    unit.hp = 40;
}

fn push_scripted_swarm_input(input: &mut InputRuntime, tick: u64) {
    match tick {
        1 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyD,
            pressed: true,
        }),
        70 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            });
        }
        140 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyA,
                pressed: true,
            });
        }
        210 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyA,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyS,
                pressed: true,
            });
        }
        280 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyS,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: true,
            });
        }
        340 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyD,
            pressed: false,
        }),
        _ => {}
    }

    if tick == 90 || tick == 180 || tick == 270 {
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
    } else if tick == 91 || tick == 181 || tick == 271 {
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        });
    }
}

fn compute_gameplay_state_hash(hero: &HeroCombatState, units: &[SwarmUnit]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_vec2(hero.pos);
    hasher.write_u64(hero.hp as u64);
    hasher.write_u64(u64::from(hero.xp));
    hasher.write_u64(u64::from(hero.level));
    hasher.write_u64(u64::from(hero.kills));
    hasher.write_u64(units.len() as u64);
    for unit in units {
        hasher.write_u64(unit.id);
        hasher.write_vec2(unit.pos);
        hasher.write_u64(unit.hp as u64);
    }
    hasher.finalize()
}

fn capture_swarm_keyframe(
    tick: u64,
    camera_rig: &FollowCameraRig,
    hero_pos: Vec2,
    units: &[SwarmUnit],
) -> RgbaFrameBuffer {
    let mut queue = DebugWireframeQueue::new();
    queue.aabb(
        Aabb::new(
            [-ARENA_HALF_EXTENT, 0.0, -ARENA_HALF_EXTENT],
            [ARENA_HALF_EXTENT, 2.0, ARENA_HALF_EXTENT],
        ),
        [0.25, 0.55, 0.85, 1.0],
    );
    let hero_world = Vec3::new(hero_pos.x, 0.5, hero_pos.y);
    queue.axes(hero_world, 2.0);
    queue.sphere_wireframe(hero_world, 1.1, 12, [0.15, 1.0, 0.45, 1.0]);

    for unit in units.iter().step_by(16) {
        let min = [unit.pos.x - unit.radius, 0.0, unit.pos.y - unit.radius];
        let max = [unit.pos.x + unit.radius, 1.1, unit.pos.y + unit.radius];
        queue.aabb(Aabb::new(min, max), [1.0, 0.35, 0.25, 1.0]);
    }

    let contract = KeyframeSampleContract::new(tick, KEYFRAME_WIDTH, KEYFRAME_HEIGHT);
    assert_eq!(contract.interpolation_alpha, 0.0);
    let cam_state = camera_rig.camera_state();
    render_debug_queue_reference_frame(contract, &cam_state, &queue, KEYFRAME_BG)
        .expect("render deterministic swarm software reference keyframe")
}

fn run_swarm_slice(
    seed: u64,
    total_ticks: u64,
    unit_count: usize,
    tick_hz: u32,
    record_replay: bool,
    capture_keyframes: bool,
    collect_perf: bool,
) -> SwarmRunResult {
    let fixed_dt = if tick_hz == 60 {
        FIXED_DT
    } else {
        1.0 / (tick_hz as f32)
    };
    let mut app = assemble_headless_app(seed);
    let (input_runtime, actions) = build_swarm_input_runtime();
    app.insert_resource(input_runtime);
    app.insert_resource(build_arena_flow_field());

    let hero_entity = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 0.5, 0.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(0.0, 0.5, 0.0))),
        WorldAnchor3D::new(HERO_ANCHOR_ID, Vec3::new(0.0, 2.2, 0.0)),
    ));

    let mut hero = HeroCombatState::new();
    let mut units = {
        let rng = app
            .resources_mut()
            .get_mut::<DeterministicRng>()
            .expect("DeterministicRng registered");
        spawn_initial_swarm(rng, unit_count)
    };

    let mut spatial_grid = SpatialHashGrid::new(2.0);
    let mut crowd_scratch = CrowdFlowScratch::with_capacity(unit_count);
    let mut circle_bodies = Vec::with_capacity(unit_count);
    let mut crowd_velocities = Vec::with_capacity(unit_count);

    let mut camera_rig = FollowCameraRig::with_config(FollowCameraConfig::default());
    camera_rig.snap_to(CameraTarget {
        focus: Vec3::new(0.0, 0.5, 0.0),
        offset: Vec3::new(0.0, 14.0, 14.0),
        shake_intensity: 0.0,
    });

    let bgm_req = AudioPlayRequest::procedural(
        "swarm_bgm_loop",
        AudioBus::BgmAmbience,
        build_sfx_patch("bgm_pad", 110.0, 110.0),
    );
    app.events_mut()
        .send(AudioCommandEvent::play(0, 1, bgm_req));

    let initial_layered = compute_layered_world_hash(&app);
    let mut recorder = record_replay.then(|| {
        let header = ReplayHeader::new_layered(
            seed,
            "0.1.0",
            "swarm_slice",
            tick_hz,
            initial_layered,
            CHECKPOINT_INTERVAL,
        );
        ReplayRecorder::new(header)
    });

    let mut fixed_perf = collect_perf.then(|| SimPerfRecorder::with_capacity(total_ticks as usize));
    let mut flow_perf = collect_perf.then(|| SimPerfRecorder::with_capacity(total_ticks as usize));
    let mut sep_perf = collect_perf.then(|| SimPerfRecorder::with_capacity(total_ticks as usize));

    let mut hashes = Vec::with_capacity(total_ticks as usize);
    let mut keyframes = Vec::with_capacity(KEYFRAME_TICKS.len());
    let mut hud_floating_spawned = 0_u64;
    let mut visible_projection_ticks = 0_u64;
    let mut audio_seq = 2_u32;

    for tick in 1..=total_ticks {
        let tick_start = collect_perf.then(Instant::now);

        if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            push_scripted_swarm_input(input, tick);
        }

        app.step_fixed_ticks(1);

        let (move_dir, nova_pressed) = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| {
                let mut dir = Vec2::ZERO;
                if input.current_snapshot.is_pressed(actions.move_up) {
                    dir.y -= 1.0;
                }
                if input.current_snapshot.is_pressed(actions.move_down) {
                    dir.y += 1.0;
                }
                if input.current_snapshot.is_pressed(actions.move_left) {
                    dir.x -= 1.0;
                }
                if input.current_snapshot.is_pressed(actions.move_right) {
                    dir.x += 1.0;
                }
                let norm = if dir.length_squared() > 1e-6 {
                    dir.normalize()
                } else {
                    Vec2::ZERO
                };
                let nova = input.current_snapshot.just_pressed(actions.nova);
                (norm, nova)
            })
            .unwrap_or((Vec2::ZERO, false));

        let prev_hero_pos = hero.pos;
        hero.pos += move_dir * (5.5 * fixed_dt);
        hero.pos = Vec2::new(
            hero.pos.x.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
            hero.pos.y.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
        );

        if let Ok(mut prev) = app.world_mut().get_mut::<PreviousTransform>(hero_entity) {
            prev.0 = Transform::from_translation(Vec3::new(prev_hero_pos.x, 0.5, prev_hero_pos.y));
        }
        if let Ok(mut tf) = app.world_mut().get_mut::<Transform>(hero_entity) {
            tf.translation = Vec3::new(hero.pos.x, 0.5, hero.pos.y);
        }

        if let Some(grid) = app.resources_mut().get_mut::<FlowFieldGrid>() {
            let flow_start = collect_perf.then(Instant::now);
            if let Some(goal_cell) = grid.world_to_grid(hero.pos) {
                grid.set_goals(&[goal_cell]);
            }
            let _ = grid.rebuild_if_needed(tick);
            if let (Some(start), Some(rec)) = (flow_start, flow_perf.as_mut()) {
                rec.record_sample_us(start.elapsed().as_micros() as u64);
            }

            circle_bodies.clear();
            for unit in &units {
                circle_bodies.push(CircleBody {
                    id: unit.id,
                    position: unit.pos,
                    radius: unit.radius,
                });
            }

            let sep_start = collect_perf.then(Instant::now);
            compute_crowd_velocities_into(
                grid,
                &mut spatial_grid,
                &circle_bodies,
                3.2,
                1.6,
                &mut crowd_scratch,
                &mut crowd_velocities,
            );
            if let (Some(start), Some(rec)) = (sep_start, sep_perf.as_mut()) {
                rec.record_sample_us(start.elapsed().as_micros() as u64);
            }
        }

        for (unit, vel) in units.iter_mut().zip(crowd_velocities.iter()) {
            unit.pos += *vel * fixed_dt;
            unit.pos = Vec2::new(
                unit.pos.x.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
                unit.pos.y.clamp(-ARENA_HALF_EXTENT, ARENA_HALF_EXTENT),
            );
        }

        hero.attack_cooldown_ticks = hero.attack_cooldown_ticks.saturating_sub(1);
        hero.hurt_invuln_ticks = hero.hurt_invuln_ticks.saturating_sub(1);

        let attack_radius = if nova_pressed { 11.0 } else { 4.2 };
        let attack_damage = if nova_pressed { 50 } else { 25 };
        let trigger_attack = nova_pressed || hero.attack_cooldown_ticks == 0;
        if trigger_attack && !nova_pressed {
            hero.attack_cooldown_ticks = 12;
        }

        let mut hit_count_this_tick = 0_u32;
        let mut kills_this_tick = 0_u32;
        let mut hero_took_damage = false;

        for unit in &mut units {
            let dist = unit.pos.distance(hero.pos);
            if trigger_attack && dist <= attack_radius {
                unit.hp -= attack_damage;
                hit_count_this_tick = hit_count_this_tick.saturating_add(1);
                if unit.hp <= 0 {
                    kills_this_tick = kills_this_tick.saturating_add(1);
                    hero.kills = hero.kills.saturating_add(1);
                    hero.xp = hero.xp.saturating_add(15);
                    if let Some(rng) = app.resources_mut().get_mut::<DeterministicRng>() {
                        respawn_unit_on_perimeter(unit, rng, hero.pos);
                    }
                }
            } else if dist < 0.95 && hero.hurt_invuln_ticks == 0 {
                hero.hp = (hero.hp - 4).max(10);
                hero.hurt_invuln_ticks = 20;
                hero_took_damage = true;
            }
        }

        let mut leveled_up = false;
        while hero.xp >= hero.level * 120 {
            hero.xp -= hero.level * 120;
            hero.level = hero.level.saturating_add(1);
            hero.hp = (hero.hp + 15).min(100);
            leveled_up = true;
        }

        if let Some(audio) = app.resources_mut().get_mut::<AudioService>() {
            audio.set_listener(AudioListenerState {
                position: Vec3::new(hero.pos.x, 1.5, hero.pos.y),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
            audio.advance_sim_tick(tick);
        }

        let burst_sfx = hit_count_this_tick.min(12);
        for sfx_i in 0..burst_sfx {
            let req = AudioPlayRequest::procedural(
                "swarm_hit",
                AudioBus::WorldSfx,
                build_sfx_patch("hit", 320.0, 180.0),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(hero.pos.x + (sfx_i as f32) * 0.2, 0.5, hero.pos.y),
                2.0,
                32.0,
                AttenuationCurve::InverseDistance,
            ));
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
            audio_seq = audio_seq.saturating_add(1);
        }

        if nova_pressed || hero_took_damage {
            let cue = if nova_pressed {
                "hero_nova"
            } else {
                "hero_hurt"
            };
            let req = AudioPlayRequest::procedural(
                cue,
                AudioBus::PlayerCritical,
                build_sfx_patch("critical", 520.0, 260.0),
            );
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
            audio_seq = audio_seq.saturating_add(1);
            camera_rig.trigger_shake_preset(ShakePreset::LightHit);
        }

        if leveled_up || tick == 120 {
            let req = AudioPlayRequest::procedural(
                "level_up_chime",
                AudioBus::Ui,
                build_sfx_patch("ui_chime", 660.0, 990.0),
            );
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
            audio_seq = audio_seq.saturating_add(1);
        }

        let hero_world = Vec3::new(hero.pos.x, 0.5, hero.pos.y);
        camera_rig.update(
            CameraTarget {
                focus: hero_world,
                offset: Vec3::new(0.0, 14.0, 14.0),
                shake_intensity: 0.0,
            },
            fixed_dt,
        );
        let cam_state = camera_rig.camera_state();
        let cam_pos = Vec3::from_array(cam_state.position);
        let cam_target = Vec3::from_array(cam_state.target);

        if let Some(ui) = app.resources_mut().get_mut::<UiRuntime>() {
            let _vp = sync_camera_state_to_ui(
                ui,
                cam_pos,
                cam_target,
                Vec3::Y,
                0.1,
                200.0,
                CameraProjection::Perspective {
                    fov_y_rad: std::f32::consts::FRAC_PI_4,
                },
            );

            if kills_this_tick > 0 {
                let label = format!("-{attack_damage}");
                ui.hud.spawn_floating_text(
                    label,
                    Vec2::new(640.0, 320.0),
                    Vec2::new(0.0, -35.0),
                    0.65,
                    HudAnimClockKind::Scaled,
                );
                hud_floating_spawned = hud_floating_spawned.saturating_add(1);
            }
            if leveled_up {
                ui.hud.spawn_floating_text(
                    "LEVEL UP",
                    Vec2::new(640.0, 260.0),
                    Vec2::new(0.0, -25.0),
                    1.0,
                    HudAnimClockKind::Unscaled,
                );
                hud_floating_spawned = hud_floating_spawned.saturating_add(1);
            }
            if let Some(projected) = ui.projected_anchor(HERO_ANCHOR_ID)
                && projected.visible
                && projected.screen_position.x.is_finite()
                && projected.screen_position.y.is_finite()
            {
                visible_projection_ticks = visible_projection_ticks.saturating_add(1);
            }
        }

        if let (Some(start), Some(rec)) = (tick_start, fixed_perf.as_mut()) {
            rec.record_sample_us(start.elapsed().as_micros() as u64);
        }

        if capture_keyframes && KEYFRAME_TICKS.contains(&tick) {
            let frame = capture_swarm_keyframe(tick, &camera_rig, hero.pos, &units);
            keyframes.push((tick, frame));
        }

        let layered = compute_layered_world_hash(&app);
        assert!(
            layered.verify_world_hash(),
            "LayeredWorldHash self-check failed at tick {tick}"
        );

        if let Some(rec) = recorder.as_mut() {
            let snap = app
                .resources()
                .get::<InputRuntime>()
                .map(|input| input.current_snapshot.clone())
                .unwrap_or_default();
            rec.record_tick(&snap).expect("record swarm tick");
            if tick % CHECKPOINT_INTERVAL == 0 {
                rec.record_layered_checkpoint(tick, layered)
                    .expect("record swarm layered checkpoint");
            }
        }

        hashes.push(layered);
    }

    let final_layered = *hashes.last().expect("non-empty swarm hash list");
    let replay_bytes = recorder.map(|rec| {
        rec.finish_layered(total_ticks, final_layered)
            .expect("finish swarm replay recording")
            .to_bytes()
    });

    let audio = app
        .resources()
        .get::<AudioService>()
        .expect("AudioService registered");
    let telemetry = audio.telemetry();
    let gameplay_hash = compute_gameplay_state_hash(&hero, &units);
    let final_flow_grid = app
        .resources()
        .get::<FlowFieldGrid>()
        .expect("FlowFieldGrid registered")
        .clone();

    let perf = match (fixed_perf, flow_perf, sep_perf) {
        (Some(fixed_rec), Some(flow_rec), Some(sep_rec)) => Some(SwarmPerfSummary {
            fixed_update: fixed_rec.percentiles(),
            flow_field: flow_rec.percentiles(),
            separation: sep_rec.percentiles(),
        }),
        _ => None,
    };

    SwarmRunResult {
        hashes,
        gameplay_hash,
        replay_bytes,
        keyframes,
        perf,
        final_units: units,
        final_flow_grid,
        kills: hero.kills,
        level: hero.level,
        hero_hp: hero.hp,
        hero_pos: hero.pos,
        audio_total_played: telemetry.total_played(),
        audio_ui_played: telemetry.played_on(AudioBus::Ui),
        audio_critical_played: telemetry.played_on(AudioBus::PlayerCritical),
        audio_cooldown_dropped: telemetry.dropped_by_cooldown,
        hud_floating_spawned,
        visible_projection_ticks,
    }
}

fn verify_steady_state_zero_alloc(
    grid: &FlowFieldGrid,
    units: &[SwarmUnit],
) -> (AllocBudgetReport, AllocBudgetReport) {
    let mut bodies: Vec<CircleBody> = units
        .iter()
        .map(|unit| CircleBody {
            id: unit.id,
            position: unit.pos,
            radius: unit.radius,
        })
        .collect();
    let snapshot = bodies.clone();
    let mut spatial_grid = SpatialHashGrid::new(2.0);
    let mut query_scratch = Vec::with_capacity(64);
    let mut offsets_scratch = Vec::with_capacity(bodies.len());

    solve_circle_separations_with_scratch(
        &mut bodies,
        &mut spatial_grid,
        &mut query_scratch,
        &mut offsets_scratch,
        0.45,
        0.5,
    );

    let sep_after = measure_thread_alloc_snapshot(|| {
        for _ in 0..8 {
            bodies.copy_from_slice(&snapshot);
            solve_circle_separations_with_scratch(
                &mut bodies,
                &mut spatial_grid,
                &mut query_scratch,
                &mut offsets_scratch,
                0.45,
                0.5,
            );
        }
    });
    let sep_report = AllocBudgetReport::from_snapshots(
        "swarm_1024_separation_steady_state",
        AllocSnapshot::default(),
        sep_after,
        0,
    );
    assert!(
        sep_report.is_within_budget(),
        "separation hot path exceeded zero-alloc budget: {} allocs ({} bytes)",
        sep_report.alloc_count,
        sep_report.alloc_bytes
    );

    let mut crowd_scratch = CrowdFlowScratch::with_capacity(bodies.len());
    let mut crowd_velocities = Vec::with_capacity(bodies.len());
    compute_crowd_velocities_into(
        grid,
        &mut spatial_grid,
        &snapshot,
        3.2,
        1.6,
        &mut crowd_scratch,
        &mut crowd_velocities,
    );

    let crowd_after = measure_thread_alloc_snapshot(|| {
        for _ in 0..8 {
            compute_crowd_velocities_into(
                grid,
                &mut spatial_grid,
                &snapshot,
                3.2,
                1.6,
                &mut crowd_scratch,
                &mut crowd_velocities,
            );
        }
    });
    let crowd_report = AllocBudgetReport::from_snapshots(
        "swarm_1024_crowd_flow_steady_state",
        AllocSnapshot::default(),
        crowd_after,
        0,
    );
    assert!(
        crowd_report.is_within_budget(),
        "crowd flow hot path exceeded zero-alloc budget: {} allocs ({} bytes)",
        crowd_report.alloc_count,
        crowd_report.alloc_bytes
    );

    (sep_report, crowd_report)
}

fn verify_golden_replay_fixture(
    golden_path: &Path,
    total_ticks: u64,
    actual_hashes: &[LayeredWorldHash],
    expected_bytes: &[u8],
) {
    let golden_bytes = fs::read(golden_path).unwrap_or_else(|err| {
        panic!(
            "failed to read golden replay fixture `{}`: {err}",
            golden_path.display()
        )
    });
    assert_eq!(
        golden_bytes, expected_bytes,
        "golden replay binary diverged from current deterministic run"
    );

    let decoded = ReplayFile::from_bytes(&golden_bytes).expect("decode golden swarm replay");
    assert_eq!(decoded.header.seed, SWARM_SEED);
    assert_eq!(
        decoded.checkpoints.len() as u64,
        total_ticks / CHECKPOINT_INTERVAL
    );

    let mut player = ReplayPlayer::new(decoded);
    for tick in 1..=total_ticks {
        let _sampled = player.sample_tick(tick);
        if tick % CHECKPOINT_INTERVAL == 0 {
            let actual = &actual_hashes[(tick - 1) as usize];
            player
                .verify_layered_checkpoint(tick, actual)
                .unwrap_or_else(|err| {
                    panic!("golden replay checkpoint mismatch at tick {tick}: {err}")
                });
        }
    }
    let final_hash = actual_hashes.last().expect("final swarm hash");
    player
        .verify_final_layered(final_hash)
        .expect("golden replay final layered hash must match bit-for-bit");
}

fn verify_keyframes_match(
    frames_a: &[(u64, RgbaFrameBuffer)],
    frames_b: &[(u64, RgbaFrameBuffer)],
) -> String {
    assert_eq!(
        frames_a.len(),
        KEYFRAME_TICKS.len(),
        "expected all keyframe ticks to be captured in run A"
    );
    assert_eq!(
        frames_b.len(),
        KEYFRAME_TICKS.len(),
        "expected all keyframe ticks to be captured in run B"
    );

    let mut digests = Vec::with_capacity(frames_a.len());
    for ((tick_a, fb_a), (tick_b, fb_b)) in frames_a.iter().zip(frames_b.iter()) {
        assert_eq!(tick_a, tick_b, "keyframe tick mismatch");
        fb_a.validate().expect("valid run A keyframe");
        fb_b.validate().expect("valid run B keyframe");
        assert!(
            fb_a.is_non_empty(KEYFRAME_BG),
            "keyframe at tick {tick_a} rendered empty background"
        );
        let diff = compare_rgba_frames(fb_a, fb_b, FrameDiffConfig::strict())
            .expect("compare run A and run B keyframes");
        assert_eq!(
            diff.diff_pixels, 0,
            "keyframe pixel divergence at tick {tick_a}: {} differing pixels",
            diff.diff_pixels
        );
        assert!(diff.passed, "strict keyframe diff must pass");
        assert_eq!(fb_a.fnv1a_64_hash(), fb_b.fnv1a_64_hash());
        digests.push(format!("t{tick_a}:{}", fb_a.digest_hex()));
    }
    digests.join(",")
}

fn format_hash_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn json_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

struct ContractV1Report<'a> {
    seed: u64,
    survived_ticks: u64,
    total_ticks: u64,
    won: bool,
    assertion_failed: Option<&'a str>,
    final_layered: &'a LayeredWorldHash,
    percentiles: PerfPercentiles,
    wall_elapsed_us: u64,
}

fn format_contract_v1_json(report: &ContractV1Report<'_>) -> String {
    let assertion_json = match report.assertion_failed {
        Some(msg) => format!("\"{}\"", json_escape(msg)),
        None => String::from("null"),
    };
    format!(
        "{{\"contract_version\":1,\"seed\":{},\"survived_ticks\":{},\"total_ticks\":{},\"won\":{},\"assertion_failed\":{},\"final_layered_hash\":{{\"ecs\":\"{}\",\"physics\":\"{}\",\"nav\":\"{}\",\"input\":\"{}\",\"rng_clock\":\"{}\",\"animation\":\"{}\"}},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"max_us\":{},\"wall_elapsed_us\":{}}}",
        report.seed,
        report.survived_ticks,
        report.total_ticks,
        report.won,
        assertion_json,
        hash_to_hex(&report.final_layered.ecs_hash),
        hash_to_hex(&report.final_layered.physics_hash),
        hash_to_hex(&report.final_layered.nav_hash),
        hash_to_hex(&report.final_layered.input_hash),
        hash_to_hex(&report.final_layered.rng_clock_hash),
        hash_to_hex(&report.final_layered.animation_hash),
        report.percentiles.p50_us,
        report.percentiles.p95_us,
        report.percentiles.p99_us,
        report.percentiles.max_us,
        report.wall_elapsed_us,
    )
}

fn run_contract_v1_mode(cli: &CliConfig) {
    let seed = cli.seed.unwrap_or(SWARM_SEED);
    let total_ticks = cli.total_ticks;
    let tick_hz = cli.tick_hz.unwrap_or(60);
    let unit_count = cli.entities.unwrap_or(SWARM_UNIT_COUNT);
    let _scenario = cli.scenario.as_deref().unwrap_or("swarm_slice");

    let wall_start = Instant::now();
    let run = run_swarm_slice(seed, total_ticks, unit_count, tick_hz, false, false, true);
    let wall_elapsed_us = u64::try_from(wall_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let survived_ticks = run.hashes.len() as u64;
    let final_layered = *run.hashes.last().expect("non-empty swarm hash list");
    let percentiles = run
        .perf
        .as_ref()
        .map_or(PerfPercentiles::default(), |summary| summary.fixed_update);

    let assertion_failed = if !run.hero_pos.x.is_finite() || !run.hero_pos.y.is_finite() {
        Some(String::from("hero position became non-finite"))
    } else if run
        .final_units
        .iter()
        .any(|u| !u.pos.x.is_finite() || !u.pos.y.is_finite())
    {
        Some(String::from("swarm unit position became non-finite"))
    } else if !final_layered.verify_world_hash() {
        Some(String::from("final layered world hash verification failed"))
    } else {
        None
    };
    let won = assertion_failed.is_none() && run.hero_hp > 0;

    let report = ContractV1Report {
        seed,
        survived_ticks,
        total_ticks,
        won,
        assertion_failed: assertion_failed.as_deref(),
        final_layered: &final_layered,
        percentiles,
        wall_elapsed_us,
    };
    println!("{}", format_contract_v1_json(&report));
}

fn main() {
    let cli = parse_cli();
    if cli.contract_version.is_some() {
        run_contract_v1_mode(&cli);
        return;
    }
    let total_ticks = cli.total_ticks;

    let vfs_meta = load_ship_vfs_metadata();

    let capture_keyframes = cli.keyframe_check || cli.record_golden.is_none();
    let collect_perf = cli.perf_check || cli.record_golden.is_some();

    let run_a = run_swarm_slice(
        SWARM_SEED,
        total_ticks,
        SWARM_UNIT_COUNT,
        60,
        true,
        capture_keyframes,
        collect_perf,
    );
    let run_b = run_swarm_slice(
        SWARM_SEED,
        total_ticks,
        SWARM_UNIT_COUNT,
        60,
        false,
        capture_keyframes,
        false,
    );

    assert_eq!(run_a.hashes.len(), total_ticks as usize);
    assert_eq!(run_b.hashes.len(), total_ticks as usize);
    for (idx, (ha, hb)) in run_a.hashes.iter().zip(run_b.hashes.iter()).enumerate() {
        assert_eq!(
            ha,
            hb,
            "swarm_slice LayeredWorldHash diverged at tick {}",
            idx + 1
        );
    }
    assert_eq!(
        run_a.gameplay_hash, run_b.gameplay_hash,
        "swarm_slice gameplay state hash diverged across dual runs"
    );

    let raw_bytes = run_a.replay_bytes.expect("run A recorded replay bytes");
    let decoded = ReplayFile::from_bytes(&raw_bytes).expect("decode swarm replay bytes");
    assert_eq!(decoded.header.seed, SWARM_SEED);
    assert_eq!(
        decoded.checkpoints.len() as u64,
        total_ticks / CHECKPOINT_INTERVAL
    );

    let mut player = ReplayPlayer::new(decoded);
    for tick in 1..=total_ticks {
        let _sampled = player.sample_tick(tick);
        if tick % CHECKPOINT_INTERVAL == 0 {
            let actual = &run_b.hashes[(tick - 1) as usize];
            player
                .verify_layered_checkpoint(tick, actual)
                .expect("swarm replay checkpoint must match bit-for-bit");
        }
    }
    let final_hash = run_b.hashes.last().expect("final swarm hash");
    player
        .verify_final_layered(final_hash)
        .expect("swarm replay final layered hash must match bit-for-bit");

    assert!(run_a.kills > 0, "expected swarm hero to defeat swarm units");
    assert!(
        run_a.audio_total_played >= 4,
        "expected multi-bus audio playback"
    );
    assert!(
        run_a.audio_ui_played >= 1,
        "expected Ui bus audio to remain protected"
    );
    assert!(
        run_a.audio_critical_played >= 1,
        "expected PlayerCritical bus audio to play"
    );
    assert!(
        run_a.hud_floating_spawned >= 1,
        "expected HUD floating text pool to spawn entries"
    );
    assert!(
        run_a.visible_projection_ticks > total_ticks / 2,
        "expected hero 3D anchor to project visibly on screen"
    );

    if let Some(target_path) = cli.record_golden.as_ref() {
        if let Some(parent) = target_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).expect("create parent directory for golden replay");
        }
        fs::write(target_path, &raw_bytes).expect("write golden replay fixture");
    }

    let golden_path = default_golden_replay_path();
    if cli.verify_golden || golden_path.is_file() {
        verify_golden_replay_fixture(&golden_path, total_ticks, &run_b.hashes, &raw_bytes);
    }

    let (sep_alloc, crowd_alloc) =
        verify_steady_state_zero_alloc(&run_a.final_flow_grid, &run_a.final_units);

    let baseline_path = default_perf_baseline_path();
    let baseline_raw = fs::read_to_string(&baseline_path).unwrap_or_else(|err| {
        panic!(
            "failed to read perf baseline fixture `{}`: {err}",
            baseline_path.display()
        )
    });
    let baseline = PerfBudgetBaseline::from_ron_str(&baseline_raw)
        .expect("parse swarm_perf_baseline.ron fixture");

    let mut perf_note = String::from("perf=parsed");
    if cli.perf_check {
        let perf = run_a
            .perf
            .as_ref()
            .expect("perf samples collected when --perf-check is active");
        let verdict = evaluate_budget(&perf.fixed_update, &baseline);
        match &verdict {
            BudgetVerdict::Pass => {}
            BudgetVerdict::Warn { regression_pct } => {
                eprintln!(
                    "swarm_slice perf warning: fixed_update p95={}us regressed {:.2}% over baseline {}us",
                    perf.fixed_update.p95_us, regression_pct, baseline.baseline_p95_us
                );
            }
            BudgetVerdict::Fail { reason } => {
                panic!("swarm_slice perf budget failed: {reason}");
            }
        }
        perf_note = format!(
            "fixed_p95={}us(budget={}/{}us) flow_p95={}us sep_p95={}us",
            perf.fixed_update.p95_us,
            baseline.baseline_p95_us,
            baseline.hard_max_p95_us,
            perf.flow_field.p95_us,
            perf.separation.p95_us
        );
    }

    let keyframe_digests = if capture_keyframes {
        verify_keyframes_match(&run_a.keyframes, &run_b.keyframes)
    } else {
        String::from("skipped")
    };

    println!(
        "swarm_slice OK | ticks={} | units={} | grid={}x{} | vfs_ubpk={}B(assets={},cfg={}B) | kills={} | level={} | hp={} | pos=({:.2},{:.2}) | audio_played={} (ui={}, crit={}, cd_drop={}) | hud_popups={} | allocs=(sep={},crowd={}) | {} | keyframes=[{}] | replay_bytes={} | world_hash={}.. | gameplay_hash={}..",
        total_ticks,
        SWARM_UNIT_COUNT,
        FLOW_GRID_WIDTH,
        FLOW_GRID_HEIGHT,
        vfs_meta.archive_bytes,
        vfs_meta.asset_count,
        vfs_meta.config_bytes,
        run_a.kills,
        run_a.level,
        run_a.hero_hp,
        run_a.hero_pos.x,
        run_a.hero_pos.y,
        run_a.audio_total_played,
        run_a.audio_ui_played,
        run_a.audio_critical_played,
        run_a.audio_cooldown_dropped,
        run_a.hud_floating_spawned,
        sep_alloc.alloc_count,
        crowd_alloc.alloc_count,
        perf_note,
        keyframe_digests,
        raw_bytes.len(),
        format_hash_prefix(&final_hash.world_hash),
        format_hash_prefix(&run_a.gameplay_hash),
    );
}
