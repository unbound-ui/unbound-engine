use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use unbound_engine::animation::{
    AnimatedSkeleton, AnimationClip, AnimationPlayer, BoneSocket, Interpolation, Joint,
    JointChannel, JointTransform, PlaybackMode, RootMotionConfig, Skeleton, Vec3Track,
};
use unbound_engine::app::{FocusId, ScopeId};
use unbound_engine::assets::{
    AssetSource, ComponentData, ComponentRegistry, CookOptions, EntityBlueprint, LocalId,
    PipelineMode, SceneAsset, SerializedFieldValue, ShipVfsSource, cook_directory_to_bytes,
};
use unbound_engine::audio::{
    AttenuationCurve, AudioBus, AudioCommand, AudioCommandEvent, AudioListenerState,
    AudioPlayRequest, AudioService, Envelope, SfxPatch, SfxVoiceSpec, SpatialAudioParams, Waveform,
};
use unbound_engine::core::perf::{
    BudgetVerdict, PerfBudgetBaseline, PerfPercentiles, SimPerfRecorder, evaluate_budget,
};
use unbound_engine::core::{
    Blake3Hasher, CameraTarget, DirtyDomain, EngineApp, Inspectable, LayeredWorldHash, Mat4,
    PreviousTransform, Quat, Transform, Vec2, Vec3, hash_to_hex,
};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, GamepadBackend, GamepadButton, GamepadId, InputContext,
    InputContextId, InputContextStack, InputRuntime, InputSource, KeyCode, NullGamepadBackend,
    RawInputEvent, ReplayFile, ReplayHeader, ReplayPlayer, ReplayRecorder,
};
use unbound_engine::nav::{
    AgentState, AnimationLinkPhase, NavAgentConfig, NavMeshAsset, NavMeshBakeConfig,
    NavMeshInputGeometry, NavRuntime, bake_navmesh,
};
use unbound_engine::persist::{
    ChecksumKind, PayloadEncoding, PersistentIdGenerator, SaveCodec, SaveData, SlotPreview,
};
use unbound_engine::physics::{Collider, KccConfig, KccInput, KccState, PhysicsWorld, RigidBody};
use unbound_engine::render::offscreen_qa::{
    FrameDiffConfig, KeyframeSampleContract, RgbaFrameBuffer, compare_rgba_frames,
    render_debug_queue_reference_frame,
};
use unbound_engine::render::{
    CameraProjection, DebugWireframeQueue, FollowCameraRig, SpringArmConfig, SpringArmState,
};
use unbound_engine::ui::{ScreenDescriptor, ScreenId, UiRuntime, WorldAnchor3D};
use unbound_engine::{
    EnginePieParticipants, assemble_headless_app, compute_layered_world_hash,
    resolve_spring_arm_with_physics, sync_camera_state_to_ui,
};
#[cfg(feature = "editor")]
use unbound_engine_inspector::{EditorController, EditorHealth, PlayStepGateOutcome};
use unbound_engine_inspector::{EntityName, InspectorComponentRegistry, PieState};
#[cfg(not(feature = "editor"))]
use unbound_engine_inspector::{PieSession, PieStepOutcome};

const DIORAMA_SEED: u64 = 0xD10A_2026_0012;
const DEFAULT_TICKS: u64 = 360;
const CHECKPOINT_INTERVAL: u64 = 60;
const FIXED_DT: f32 = 1.0 / 60.0;
const HERO_ANCHOR_ID: u64 = 2001;
const KEYFRAME_TICKS: [u64; 3] = [60, 180, 360];
const KEYFRAME_WIDTH: u32 = 320;
const KEYFRAME_HEIGHT: u32 = 180;
const KEYFRAME_BG: [u8; 4] = [12, 16, 24, 255];

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct DioramaPropMarker {
    position: Vec3,
    activated: bool,
}

#[derive(Debug, Clone)]
struct CliOptions {
    total_ticks: u64,
    verify_golden: bool,
    perf_check: bool,
    keyframe_check: bool,
    write_golden: bool,
    contract_version: Option<u64>,
    scenario: Option<String>,
    seed: Option<u64>,
    tick_hz: Option<u32>,
    entities: Option<usize>,
}

#[derive(Debug, Clone)]
struct DioramaPuzzleState {
    plate_activated: bool,
    gate_opened: bool,
    relics_collected: u32,
    platform_carry_ticks: u32,
    coyote_or_buffer_observed: bool,
    jump_triggered_count: u32,
    gamepad_jump_triggered: bool,
    camera_occluded_ticks: u32,
    nav_link_traversed: bool,
    nav_climber_final_y: f32,
    socket_synced_ticks: u32,
    ui_stack_roundtrips: u32,
    stair_climb_height: f32,
    stair_monotonic_ok: bool,
    push_box_displacement: f32,
    push_box_max_overlap: f32,
    audio_culled_by_distance: u64,
    debug_wireframe_max_lines: usize,
}

impl DioramaPuzzleState {
    fn new() -> Self {
        Self {
            plate_activated: false,
            gate_opened: false,
            relics_collected: 0,
            platform_carry_ticks: 0,
            coyote_or_buffer_observed: false,
            jump_triggered_count: 0,
            gamepad_jump_triggered: false,
            camera_occluded_ticks: 0,
            nav_link_traversed: false,
            nav_climber_final_y: 0.0,
            socket_synced_ticks: 0,
            ui_stack_roundtrips: 0,
            stair_climb_height: 0.0,
            stair_monotonic_ok: true,
            push_box_displacement: 0.0,
            push_box_max_overlap: 0.0,
            audio_culled_by_distance: 0,
            debug_wireframe_max_lines: 0,
        }
    }
}

struct DioramaRunResult {
    hashes: Vec<LayeredWorldHash>,
    puzzle_hash: [u8; 32],
    replay_bytes: Option<Vec<u8>>,
    puzzle: DioramaPuzzleState,
    hero_pos: Vec3,
    scene_ron_len: usize,
    save_envelope_len: usize,
    ubpk_bytes_len: usize,
    perf_recorder: SimPerfRecorder,
    keyframes: Vec<(u64, RgbaFrameBuffer)>,
}

struct DioramaActions {
    move_forward: ActionId,
    move_right: ActionId,
    jump: ActionId,
    toggle_menu: ActionId,
}

fn fail_cli(message: &str) -> ! {
    eprintln!("diorama_slice error: {message}");
    process::exit(2);
}

fn parse_required_arg<T: std::str::FromStr>(
    args: &mut std::iter::Skip<env::Args>,
    flag: &str,
) -> T {
    let raw = args
        .next()
        .unwrap_or_else(|| fail_cli(&format!("missing value for `{flag}`")));
    raw.parse::<T>()
        .unwrap_or_else(|_| fail_cli(&format!("invalid value `{raw}` for `{flag}`")))
}

fn parse_cli_options() -> CliOptions {
    let mut args = env::args().skip(1);
    let mut explicit_ticks: Option<u64> = None;
    let mut opts = CliOptions {
        total_ticks: DEFAULT_TICKS,
        verify_golden: false,
        perf_check: false,
        keyframe_check: false,
        write_golden: false,
        contract_version: None,
        scenario: None,
        seed: None,
        tick_hz: None,
        entities: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--contract-version" => {
                opts.contract_version = Some(parse_required_arg(&mut args, "--contract-version"));
            }
            "--scenario" => {
                let raw = args
                    .next()
                    .unwrap_or_else(|| fail_cli("missing value for `--scenario`"));
                if raw.trim().is_empty() {
                    fail_cli("`--scenario` must not be empty");
                }
                opts.scenario = Some(raw);
            }
            "--seed" => {
                opts.seed = Some(parse_required_arg(&mut args, "--seed"));
            }
            "--tick-hz" => {
                let parsed: u32 = parse_required_arg(&mut args, "--tick-hz");
                if parsed == 0 {
                    fail_cli("`--tick-hz` must be greater than 0");
                }
                opts.tick_hz = Some(parsed);
            }
            "--entities" => {
                let parsed: usize = parse_required_arg(&mut args, "--entities");
                if parsed == 0 {
                    fail_cli("`--entities` must be greater than 0");
                }
                opts.entities = Some(parsed);
            }
            "--verify-golden" => opts.verify_golden = true,
            "--perf-check" => opts.perf_check = true,
            "--keyframe-check" => opts.keyframe_check = true,
            "--write-golden" => opts.write_golden = true,
            "--ticks" => {
                explicit_ticks = Some(parse_required_arg(&mut args, "--ticks"));
            }
            _ => {}
        }
    }
    if let Some(version) = opts.contract_version
        && version != 1
    {
        fail_cli(&format!(
            "unsupported `--contract-version` {version} (expected 1)"
        ));
    }
    if let Some(parsed) = explicit_ticks {
        if opts.contract_version.is_some() {
            if parsed == 0 {
                fail_cli("`--ticks` must be greater than 0");
            }
        } else {
            assert!(parsed >= 300, "--ticks must be >= 300 for verification");
        }
        opts.total_ticks = parsed;
    }
    opts
}

fn fixture_path(file_name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(file_name)
}

fn build_diorama_input_runtime() -> (InputRuntime, DioramaActions) {
    let actions = DioramaActions {
        move_forward: ActionId::from_name("diorama_forward"),
        move_right: ActionId::from_name("diorama_right"),
        jump: ActionId::from_name("diorama_jump"),
        toggle_menu: ActionId::from_name("diorama_menu"),
    };
    let ctx_id = InputContextId(1);
    let mut ctx = InputContext::new(ctx_id, "diorama_explore", 0, false);
    ctx.add_binding(ActionBinding::key(actions.move_forward, KeyCode::KeyW));
    ctx.add_binding(ActionBinding::key(actions.move_right, KeyCode::KeyD));
    ctx.add_binding(ActionBinding::key(actions.jump, KeyCode::Space));
    ctx.add_binding(ActionBinding::gamepad_button(
        actions.jump,
        GamepadButton::South,
    ));
    ctx.add_binding(ActionBinding::key(actions.toggle_menu, KeyCode::Escape));

    let mut map = ActionMap::new();
    map.insert_context(ctx);
    let mut stack = InputContextStack::new();
    stack.push(ctx_id);
    (InputRuntime::new(map, stack), actions)
}

fn build_diorama_skeleton() -> AnimatedSkeleton {
    let root = Joint::new("root", None, JointTransform::IDENTITY, Mat4::IDENTITY);
    let hand_local =
        JointTransform::from_trs(Vec3::new(0.35, 1.15, 0.25), Quat::IDENTITY, Vec3::ONE);
    let hand = Joint::new(
        "right_hand",
        Some(0),
        hand_local,
        Mat4::from_translation(-Vec3::new(0.35, 1.15, 0.25)),
    );
    let skeleton = Skeleton::new(vec![root, hand]).expect("valid 2-joint diorama skeleton");

    let root_track = Vec3Track::new_linear_or_step(
        vec![0.0, 1.0],
        vec![Vec3::ZERO, Vec3::new(0.0, 0.0, 0.9)],
        Interpolation::Linear,
    )
    .expect("valid diorama root motion track");

    let mut channels = BTreeMap::new();
    channels.insert(
        0,
        JointChannel {
            joint_index: 0,
            translation: Some(root_track),
            rotation: None,
            scale: None,
        },
    );

    let clip = AnimationClip::new("diorama_stride", 1.0, channels).expect("valid diorama clip");
    let mut player = AnimationPlayer::new(vec![clip]);
    let base_layer = player.add_layer("base", 1.0, None);
    player
        .play(base_layer, 0, PlaybackMode::Loop, 1.0)
        .expect("play diorama stride");

    let mut animated =
        AnimatedSkeleton::new(skeleton, player).with_root_motion(RootMotionConfig::new(0));
    animated.sockets.attach(BoneSocket::new(
        "lantern_socket",
        "right_hand",
        JointTransform::from_trs(Vec3::new(0.0, 0.0, 0.25), Quat::IDENTITY, Vec3::ONE),
    ));
    animated
}

fn build_diorama_sfx(name: &'static str, start_hz: f32, end_hz: f32) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: start_hz,
            end_freq_hz: end_hz,
            duration_secs: 0.2,
            delay_secs: 0.0,
            gain: 0.35,
            envelope: Envelope::percussive(0.01, 0.16),
        }],
    }
}

fn build_diorama_navmesh() -> NavMeshAsset {
    let mut geom = NavMeshInputGeometry::new();
    geom.add_horizontal_plate(0.0, 16.0, 0.0, 16.0, 0.0);
    geom.add_box(Vec3::new(7.0, 0.0, 6.0), Vec3::new(9.0, 3.0, 10.0));
    geom.add_horizontal_plate(18.0, 26.0, 4.0, 12.0, 2.5);

    let cfg = NavMeshBakeConfig {
        agent_radius: 0.4,
        agent_height: 1.8,
        walkable_climb: 0.4,
        walkable_slope_angle_rad: 45.0_f32.to_radians(),
        cell_size_fraction: 2.0,
        cell_height_fraction: 4.0,
        min_region_size: 4,
        merge_region_size: 12,
        max_vertices_per_polygon: 6,
        detail_sample_dist: 6.0,
        detail_sample_max_error: 1.0,
    };
    let baked = bake_navmesh(&geom, &cfg).expect("diorama navmesh bake");
    let raw = baked.to_bytes();
    let decoded = NavMeshAsset::from_bytes(&raw).expect("diorama navmesh binary roundtrip");
    assert_eq!(baked.deterministic_hash(), decoded.deterministic_hash());
    decoded
}

fn deterministic_platform_x(tick: u64) -> f32 {
    let phase = tick % 120;
    let frac = if phase <= 60 {
        phase as f32 / 60.0
    } else {
        (120 - phase) as f32 / 60.0
    };
    2.4 * frac
}

fn push_scripted_diorama_input(
    input: &mut InputRuntime,
    gamepad: &mut NullGamepadBackend,
    tick: u64,
) {
    match tick {
        81 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyW,
            pressed: true,
        }),
        108 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        }),
        112 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        }),
        180 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Escape,
            pressed: true,
        }),
        181 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Escape,
            pressed: false,
        }),
        200 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Escape,
            pressed: true,
        }),
        201 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Escape,
            pressed: false,
        }),
        220 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyD,
            pressed: true,
        }),
        250 => gamepad.inject_event(RawInputEvent::GamepadButton {
            id: GamepadId(0),
            button: GamepadButton::South,
            pressed: true,
        }),
        254 => gamepad.inject_event(RawInputEvent::GamepadButton {
            id: GamepadId(0),
            button: GamepadButton::South,
            pressed: false,
        }),
        300 => {
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: false,
            });
            input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyD,
                pressed: false,
            });
        }
        _ => {}
    }

    let mut pad_events = Vec::new();
    let drained = gamepad.poll_events(&mut pad_events);
    if drained > 0 {
        for ev in pad_events {
            input.push_raw(ev);
        }
    }
}

fn build_diorama_scene_asset(hero_pos: Vec3, puzzle: &DioramaPuzzleState) -> SceneAsset {
    let mut scene = SceneAsset::new("diorama_courtyard");
    let mut prop_components = BTreeMap::new();
    prop_components.insert(
        "DioramaPropMarker".to_owned(),
        ComponentData::new()
            .with_field(
                "position",
                SerializedFieldValue::Vec3([hero_pos.x, hero_pos.y, hero_pos.z]),
            )
            .with_field(
                "activated",
                SerializedFieldValue::Bool(puzzle.plate_activated),
            ),
    );
    scene.entities.push(EntityBlueprint {
        local_id: LocalId(1),
        name: "courtyard_gate".to_owned(),
        parent: None,
        components: prop_components,
    });
    scene
}

fn verify_ship_vfs_ubpk_roundtrip(scene: &SceneAsset, scene_ron: &str) -> usize {
    let staging_root =
        env::temp_dir().join(format!("unbound_diorama_ship_vfs_{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging_root);
    let scenes_dir = staging_root.join("scenes");
    fs::create_dir_all(&scenes_dir).expect("create staging scenes dir");
    fs::write(scenes_dir.join("diorama_courtyard.scene.ron"), scene_ron)
        .expect("write staging diorama scene ron");

    let cook_opts = CookOptions {
        allow_missing_meta: true,
    };
    let ubpk_a = cook_directory_to_bytes(&staging_root, cook_opts).expect("cook ubpk pass A");
    let ubpk_b = cook_directory_to_bytes(&staging_root, cook_opts).expect("cook ubpk pass B");
    let _ = fs::remove_dir_all(&staging_root);

    assert_eq!(
        ubpk_a, ubpk_b,
        "deterministic .ubpk cook must be byte-for-byte identical"
    );
    let ubpk_len = ubpk_a.len();

    let mut vfs = ShipVfsSource::from_bytes(ubpk_a).expect("mount read-only ShipVfsSource");
    assert_eq!(vfs.mode(), PipelineMode::Ship);
    assert!(
        vfs.refresh_changed_paths()
            .expect("ship vfs refresh")
            .is_empty(),
        "ShipVfsSource must never report hot-reload changes"
    );

    let asset_path = "scenes/diorama_courtyard.scene.ron";
    let by_path = vfs
        .read_bytes(asset_path)
        .expect("read scene ron by path from ShipVfsSource");
    let record = vfs
        .index()
        .get_by_path(asset_path)
        .expect("indexed diorama scene record");
    let by_uid = vfs
        .read_bytes_by_uid(record.uid)
        .expect("read scene ron by AssetUid from ShipVfsSource");
    assert_eq!(by_path, scene_ron.as_bytes());
    assert_eq!(by_uid, scene_ron.as_bytes());

    let loaded_ron = std::str::from_utf8(&by_uid).expect("valid utf8 scene ron from ShipVfsSource");
    let decoded =
        SceneAsset::from_ron_str(asset_path, loaded_ron).expect("parse scene from ShipVfsSource");
    assert_eq!(&decoded, scene);
    ubpk_len
}

fn verify_ron_scene_and_save_roundtrip(
    hero_pos: Vec3,
    puzzle: &DioramaPuzzleState,
    total_ticks: u64,
) -> (usize, usize, usize) {
    let scene = build_diorama_scene_asset(hero_pos, puzzle);
    let ron_text = scene.to_ron_pretty().expect("serialize diorama scene ron");
    let decoded_scene = SceneAsset::from_ron_str("scenes/diorama_courtyard.scene.ron", &ron_text)
        .expect("deserialize diorama scene ron");
    assert_eq!(scene, decoded_scene);
    let ubpk_len = verify_ship_vfs_ubpk_roundtrip(&scene, &ron_text);

    let mut id_gen = PersistentIdGenerator::new();
    let gate_pid = id_gen.next_id().expect("allocate gate persistent id");
    let mut payload = BTreeMap::new();
    payload.insert("gate_id".to_owned(), gate_pid.raw().to_string());
    payload.insert("gate_opened".to_owned(), puzzle.gate_opened.to_string());
    payload.insert(
        "relics_collected".to_owned(),
        puzzle.relics_collected.to_string(),
    );
    payload.insert(
        "nav_link_traversed".to_owned(),
        puzzle.nav_link_traversed.to_string(),
    );
    let save_data = SaveData::new(1, &id_gen, payload);

    let mut tags = BTreeMap::new();
    tags.insert("scene".to_owned(), "diorama_courtyard".to_owned());
    let preview = SlotPreview {
        label: "Diorama Courtyard".to_owned(),
        playtime_ticks: total_ticks,
        saved_epoch_secs: 0,
        tags,
    };

    let codec = SaveCodec::<SaveData<BTreeMap<String, String>>>::new(
        1,
        PayloadEncoding::Ron,
        ChecksumKind::Blake3,
    );
    let encoded = codec
        .encode(&save_data, &preview)
        .expect("encode diorama save envelope");
    let loaded = codec
        .decode(&encoded)
        .expect("decode diorama save envelope");
    assert_eq!(loaded.data, save_data);
    assert_eq!(loaded.header.preview.playtime_ticks, total_ticks);
    assert_eq!(loaded.migrated_from, None);

    (ron_text.len(), encoded.len(), ubpk_len)
}

fn populate_diorama_debug_wireframes(
    queue: &mut DebugWireframeQueue,
    hero_pos: Vec3,
    stair_pos: Vec3,
    anchor: Vec3,
    cam_pos: Vec3,
    navmesh: &NavMeshAsset,
) -> usize {
    queue.clear();
    queue.set_enabled(true);
    queue.capsule_wireframe(hero_pos, 0.5, 0.35, [0.2, 0.95, 0.35, 1.0]);
    queue.capsule_wireframe(stair_pos, 0.5, 0.35, [0.95, 0.85, 0.2, 1.0]);
    queue.arrow(anchor, cam_pos, 0.25, [0.95, 0.45, 0.15, 1.0]);

    for poly in navmesh.polygons.iter().take(16) {
        let verts: Vec<Vec3> = poly
            .iter()
            .filter_map(|&idx| navmesh.vertices.get(idx as usize).copied())
            .collect();
        if verts.len() >= 3 {
            queue.polygon_outline(&verts, [0.25, 0.65, 1.0, 1.0]);
        }
    }

    assert!(
        !queue.is_empty() && queue.line_count() > 0,
        "enabled DebugWireframeQueue must contain KCC/spring-arm/NavMesh lines"
    );
    for v in queue.vertices() {
        assert!(
            v.position.iter().all(|c| c.is_finite()) && v.color.iter().all(|c| c.is_finite()),
            "DebugWireframeQueue emitted non-finite vertex: {v:?}"
        );
    }
    queue.line_count()
}

fn pollute_pie_transient_state(
    pie_parts: &mut EnginePieParticipants,
    prop_entity: unbound_engine::core::Entity,
) {
    pie_parts
        .ui
        .runtime_mut()
        .stack
        .push(ScreenDescriptor::screen(
            ScreenId::from_name("diorama_pause"),
            ScopeId::from_raw(10),
            true,
            Some(FocusId::new(101)),
            vec![FocusId::new(101), FocusId::new(102)],
        ));
    let _ = pie_parts.audio.service_mut().play(
        AudioPlayRequest::procedural(
            "pie_gate_rumble",
            AudioBus::WorldSfx,
            build_diorama_sfx("rumble", 180.0, 90.0),
        ),
        1,
    );
    pie_parts
        .core_runtime
        .dirty_mut()
        .mark(DirtyDomain::Transform, prop_entity);
    pie_parts.render_camera.debug_queue.capsule_wireframe(
        Vec3::new(0.0, 1.0, 0.0),
        0.5,
        0.35,
        [0.2, 0.9, 0.3, 1.0],
    );
    pie_parts.render_camera.debug_queue.arrow(
        Vec3::new(0.0, 1.2, 0.0),
        Vec3::new(0.0, 1.2, -2.5),
        0.2,
        [1.0, 0.6, 0.1, 1.0],
    );
    pie_parts.render_camera.debug_queue.polygon_outline(
        &[
            Vec3::new(0.0, 0.0, 0.0),
            Vec3::new(2.0, 0.0, 0.0),
            Vec3::new(2.0, 0.0, 2.0),
        ],
        [0.2, 0.6, 1.0, 1.0],
    );
    assert!(!pie_parts.render_camera.debug_queue.is_empty());
}

fn prepare_pie_fixture() -> (
    InspectorComponentRegistry,
    ComponentRegistry,
    EngineApp,
    unbound_engine::core::Entity,
    EnginePieParticipants,
) {
    let mut inspector_reg = InspectorComponentRegistry::new();
    inspector_reg.register::<DioramaPropMarker>();
    let mut asset_reg = ComponentRegistry::new();
    asset_reg.register::<DioramaPropMarker>();

    let mut editing_app = EngineApp::new();
    let prop_entity = editing_app.world_mut().spawn((
        EntityName::new("CourtyardGate"),
        DioramaPropMarker {
            position: Vec3::new(0.0, 1.0, 6.0),
            activated: false,
        },
    ));

    let mut pie_parts = EnginePieParticipants::new_headless(DIORAMA_SEED);
    pie_parts.animation.push_skeleton(build_diorama_skeleton());
    let (input_rt, _) = build_diorama_input_runtime();
    pie_parts.input = input_rt;
    pie_parts
        .ui
        .runtime_mut()
        .set_viewport(Vec2::new(1280.0, 720.0));
    (
        inspector_reg,
        asset_reg,
        editing_app,
        prop_entity,
        pie_parts,
    )
}

#[cfg(feature = "editor")]
fn verify_diorama_pie_zero_leak() -> &'static str {
    let (inspector_reg, asset_reg, mut editing_app, prop_entity, mut pie_parts) =
        prepare_pie_fixture();
    let pre_hash = pie_parts.layered_world_hash(&editing_app);
    assert!(pie_parts.all_transient_states_clean());

    let mut controller = EditorController::new("diorama_courtyard");
    controller.sync_hierarchy(editing_app.world());

    let mut play_app = {
        let mut participants = pie_parts.participants_mut();
        controller
            .enter_pie(&editing_app, &inspector_reg, &asset_reg, &mut participants)
            .expect("editor enter diorama PIE")
    };
    assert_eq!(controller.pie_state(), &PieState::Playing);

    let step_outcome = controller
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(3);
        })
        .expect("editor step diorama PIE");
    assert_eq!(step_outcome, PlayStepGateOutcome::Stepped);
    pollute_pie_transient_state(&mut pie_parts, prop_entity);

    let normal_summary = {
        let mut participants = pie_parts.participants_mut();
        controller
            .exit_pie(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
            )
            .expect("editor exit diorama PIE")
    };
    assert!(
        normal_summary.report.is_zero_leak(),
        "editor normal PIE leaked: {:?}",
        normal_summary.report
    );
    assert_eq!(normal_summary.report.participant_count, 9);
    assert_eq!(normal_summary.health, EditorHealth::Healthy);
    assert!(!normal_summary.forced_taint_reload);
    assert!(pie_parts.all_transient_states_clean());
    assert!(pie_parts.ui.runtime().stack.is_empty());
    assert_eq!(pie_parts.audio.service().active_voices(), 0);
    assert!(pie_parts.render_camera.debug_queue.is_empty());
    assert_eq!(pie_parts.layered_world_hash(&editing_app), pre_hash);

    let mut panic_play_app = {
        let mut participants = pie_parts.participants_mut();
        controller
            .enter_pie(&editing_app, &inspector_reg, &asset_reg, &mut participants)
            .expect("editor re-enter diorama PIE for panic rollback")
    };
    assert_eq!(controller.pie_state(), &PieState::Playing);

    let pre_panic = controller
        .step_play_guarded(&mut panic_play_app, |app| {
            app.step_fixed_ticks(2);
        })
        .expect("editor step before simulated panic");
    assert_eq!(pre_panic, PlayStepGateOutcome::Stepped);
    pollute_pie_transient_state(&mut pie_parts, prop_entity);

    let panic_outcome = controller
        .step_play_guarded(&mut panic_play_app, |_app| {
            panic!("simulated diorama gameplay panic at tick 3");
        })
        .expect("editor catch_unwind during PIE step");
    assert!(
        matches!(panic_outcome, PlayStepGateOutcome::Panicked { .. }),
        "expected Panicked outcome, got {panic_outcome:?}"
    );
    assert!(matches!(controller.pie_state(), PieState::Aborted { .. }));

    let panic_summary = {
        let mut participants = pie_parts.participants_mut();
        controller
            .exit_pie(
                &mut editing_app,
                panic_play_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
            )
            .expect("editor exit diorama PIE after panic")
    };
    assert!(
        panic_summary.report.is_zero_leak(),
        "editor post-panic PIE leaked: {:?}",
        panic_summary.report
    );
    assert_eq!(panic_summary.report.participant_count, 9);
    assert_eq!(panic_summary.health, EditorHealth::Healthy);
    assert!(pie_parts.all_transient_states_clean());
    assert!(pie_parts.render_camera.debug_queue.is_empty());
    assert_eq!(pie_parts.layered_world_hash(&editing_app), pre_hash);

    "editor_controller"
}

#[cfg(not(feature = "editor"))]
fn verify_diorama_pie_zero_leak() -> &'static str {
    let (inspector_reg, asset_reg, mut editing_app, prop_entity, mut pie_parts) =
        prepare_pie_fixture();
    let pre_hash = pie_parts.layered_world_hash(&editing_app);
    assert!(pie_parts.all_transient_states_clean());

    let mut session = PieSession::new();

    let mut play_app = {
        let mut participants = pie_parts.participants_mut();
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("enter diorama PIE")
    };
    assert_eq!(session.state(), &PieState::Playing);

    let step_outcome = session
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(3);
        })
        .expect("step diorama PIE");
    assert_eq!(step_outcome, PieStepOutcome::Completed);
    pollute_pie_transient_state(&mut pie_parts, prop_entity);

    let report = {
        let mut participants = pie_parts.participants_mut();
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("exit diorama PIE")
    };
    assert!(report.is_zero_leak(), "diorama PIE leaked: {report:?}");
    assert_eq!(report.participant_count, 9);
    assert!(pie_parts.all_transient_states_clean());
    assert!(pie_parts.ui.runtime().stack.is_empty());
    assert_eq!(pie_parts.audio.service().active_voices(), 0);
    assert!(pie_parts.render_camera.debug_queue.is_empty());
    assert_eq!(pie_parts.layered_world_hash(&editing_app), pre_hash);

    let mut panic_play_app = {
        let mut participants = pie_parts.participants_mut();
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("re-enter diorama PIE for panic rollback")
    };
    let pre_panic = session
        .step_play_guarded(&mut panic_play_app, |app| {
            app.step_fixed_ticks(2);
        })
        .expect("step before simulated panic");
    assert_eq!(pre_panic, PieStepOutcome::Completed);
    pollute_pie_transient_state(&mut pie_parts, prop_entity);

    let panic_outcome = session
        .step_play_guarded(&mut panic_play_app, |_app| {
            panic!("simulated diorama gameplay panic at tick 3");
        })
        .expect("catch_unwind during PIE step");
    assert!(
        matches!(panic_outcome, PieStepOutcome::Panicked { .. }),
        "expected Panicked outcome, got {panic_outcome:?}"
    );
    assert!(matches!(session.state(), PieState::Aborted { .. }));

    let panic_report = {
        let mut participants = pie_parts.participants_mut();
        session
            .exit(
                &mut editing_app,
                panic_play_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                0,
            )
            .expect("exit diorama PIE after panic")
    };
    assert!(
        panic_report.is_zero_leak(),
        "diorama post-panic PIE leaked: {panic_report:?}"
    );
    assert_eq!(panic_report.participant_count, 9);
    assert!(pie_parts.all_transient_states_clean());
    assert!(pie_parts.render_camera.debug_queue.is_empty());
    assert_eq!(pie_parts.layered_world_hash(&editing_app), pre_hash);

    "pie_session"
}

fn compute_puzzle_hash(hero_pos: Vec3, puzzle: &DioramaPuzzleState) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_vec3(hero_pos);
    hasher.write_bool(puzzle.plate_activated);
    hasher.write_bool(puzzle.gate_opened);
    hasher.write_u64(u64::from(puzzle.relics_collected));
    hasher.write_u64(u64::from(puzzle.platform_carry_ticks));
    hasher.write_bool(puzzle.coyote_or_buffer_observed);
    hasher.write_u64(u64::from(puzzle.jump_triggered_count));
    hasher.write_bool(puzzle.gamepad_jump_triggered);
    hasher.write_u64(u64::from(puzzle.camera_occluded_ticks));
    hasher.write_bool(puzzle.nav_link_traversed);
    hasher.write_f32(puzzle.nav_climber_final_y);
    hasher.write_u64(u64::from(puzzle.socket_synced_ticks));
    hasher.write_u64(u64::from(puzzle.ui_stack_roundtrips));
    hasher.write_f32(puzzle.stair_climb_height);
    hasher.write_bool(puzzle.stair_monotonic_ok);
    hasher.write_f32(puzzle.push_box_displacement);
    hasher.write_u64(puzzle.audio_culled_by_distance);
    hasher.write_u64(puzzle.debug_wireframe_max_lines as u64);
    hasher.finalize()
}

fn run_diorama_slice(
    seed: u64,
    total_ticks: u64,
    tick_hz: u32,
    record_replay: bool,
    capture_keyframes: bool,
    verify_roundtrip: bool,
) -> DioramaRunResult {
    let fixed_dt = if tick_hz == 60 {
        FIXED_DT
    } else {
        1.0 / (tick_hz as f32)
    };
    let mut app = assemble_headless_app(seed);
    let (input_runtime, actions) = build_diorama_input_runtime();
    app.insert_resource(input_runtime);
    let mut gamepad = NullGamepadBackend::new();

    let navmesh_asset = build_diorama_navmesh();
    let nav_climber = {
        let nav = app
            .resources_mut()
            .get_mut::<NavRuntime>()
            .expect("NavRuntime registered");
        nav.add_island(&navmesh_asset, Vec3::ZERO, 0.0)
            .expect("add diorama nav island");
        let _link = nav.add_animation_link(
            (Vec3::new(14.8, 0.0, 6.0), Vec3::new(14.8, 0.0, 10.0)),
            (Vec3::new(19.2, 2.5, 6.0), Vec3::new(19.2, 2.5, 10.0)),
            1,
            1.0,
            true,
        );
        nav.step(fixed_dt);
        let climber = nav.add_agent(
            Vec3::new(12.5, 0.0, 8.0),
            NavAgentConfig {
                radius: 0.4,
                desired_speed: 3.5,
                max_speed: 4.5,
                target_reached_distance: Some(0.5),
            },
        );
        nav.set_agent_target(climber, Some(Vec3::new(22.0, 2.5, 8.0)))
            .expect("set diorama climber target");
        climber
    };

    let _floor = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(25.0, 0.5, 25.0),
    ));

    let _rear_wall = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 2.0, -2.0)),
        RigidBody::fixed(),
        Collider::cuboid(12.0, 3.0, 0.25),
    ));

    let moving_platform = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 0.0, 0.0)),
        RigidBody::kinematic_position(),
        Collider::cuboid(2.2, 0.2, 2.2),
    ));

    let hero = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 1.07, 0.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(0.0, 1.07, 0.0))),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
        KccConfig::default(),
        KccInput::default(),
        KccState::default(),
        build_diorama_skeleton(),
        WorldAnchor3D::new(HERO_ANCHOR_ID, Vec3::new(0.0, 2.0, 0.0)),
    ));

    for i in 0..6 {
        let step_top = (i as f32 + 1.0) * 0.25;
        let center_x = 1.5 + (i as f32) * 0.40 + 0.20;
        app.world_mut().spawn((
            Transform::from_translation(Vec3::new(center_x, step_top * 0.5, 10.0)),
            RigidBody::fixed(),
            Collider::cuboid(0.20, step_top * 0.5, 2.0),
        ));
    }
    app.world_mut().spawn((
        Transform::from_translation(Vec3::new(5.9, 0.75, 10.0)),
        RigidBody::fixed(),
        Collider::cuboid(2.0, 0.75, 2.0),
    ));
    let stair_climber = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.5, 0.92, 10.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(0.5, 0.92, 10.0))),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
        KccConfig::default(),
        KccInput::default(),
        KccState::default(),
    ));

    let push_crate_start_x = 1.2_f32;
    let push_crate = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(push_crate_start_x, 0.5, -10.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(
            push_crate_start_x,
            0.5,
            -10.0,
        ))),
        RigidBody::dynamic().with_additional_mass(20.0),
        Collider::cuboid(0.45, 0.45, 0.45).with_friction(0.2),
    ));
    let box_pusher = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 0.92, -10.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(0.0, 0.92, -10.0))),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
        KccConfig::default(),
        KccInput::default(),
        KccState::default(),
    ));

    let mut spring_arm = SpringArmState::new(SpringArmConfig {
        desired_arm_len: 5.0,
        min_arm_len: 0.6,
        return_speed: 6.0,
        probe_radius: SpringArmConfig::probe_radius_for_near(0.1),
    });

    let initial_layered = compute_layered_world_hash(&app);
    let mut recorder = record_replay.then(|| {
        let header = ReplayHeader::new_layered(
            seed,
            "0.1.0",
            "diorama_slice",
            tick_hz,
            initial_layered,
            CHECKPOINT_INTERVAL,
        );
        ReplayRecorder::new(header)
    });

    let mut puzzle = DioramaPuzzleState::new();
    let mut hashes = Vec::with_capacity(total_ticks as usize);
    let mut perf_recorder = SimPerfRecorder::with_capacity(total_ticks as usize);
    let mut keyframes = Vec::new();
    let mut vertical_vel = 0.0_f32;
    let mut audio_seq = 1_u32;
    let mut stair_y_start = 0.0_f32;
    let mut stair_max_y = 0.0_f32;

    for tick in 1..=total_ticks {
        if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            push_scripted_diorama_input(input, &mut gamepad, tick);
        }

        let plat_x = deterministic_platform_x(tick);
        if let Ok(mut pt) = app.world_mut().get_mut::<Transform>(moving_platform) {
            pt.translation.x = plat_x;
        }
        app.dirty_mut()
            .mark(DirtyDomain::Transform, moving_platform);

        let root_motion = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(hero)
            .map(|mut anim| anim.take_root_motion())
            .expect("hero has AnimatedSkeleton");

        let (forward, right, jump_edge, menu_edge) = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| {
                let s = &input.current_snapshot;
                (
                    s.is_pressed(actions.move_forward),
                    s.is_pressed(actions.move_right),
                    s.just_pressed(actions.jump),
                    s.just_pressed(actions.toggle_menu),
                )
            })
            .unwrap_or((false, false, false, false));

        if menu_edge && let Some(ui) = app.resources_mut().get_mut::<UiRuntime>() {
            if ui.stack.is_empty() {
                ui.stack.push(ScreenDescriptor::screen(
                    ScreenId::from_name("diorama_journal"),
                    ScopeId::from_raw(20),
                    false,
                    Some(FocusId::new(201)),
                    vec![FocusId::new(201), FocusId::new(202)],
                ));
            } else {
                let _ = ui.stack.pop();
                puzzle.ui_stack_roundtrips = puzzle.ui_stack_roundtrips.saturating_add(1);
            }
        }

        let kcc_grounded = app
            .world()
            .get::<KccState>(hero)
            .map(|s| s.grounded)
            .unwrap_or(false);
        let kcc_coyote = app
            .world()
            .get::<KccState>(hero)
            .map(|s| s.coyote_ticks_remaining)
            .unwrap_or(0);

        if jump_edge && (kcc_grounded || kcc_coyote > 0) {
            vertical_vel = 5.4;
            puzzle.jump_triggered_count = puzzle.jump_triggered_count.saturating_add(1);
            if tick >= 250 {
                puzzle.gamepad_jump_triggered = true;
            }
        } else if kcc_grounded && vertical_vel < 0.0 {
            vertical_vel = -0.3;
        } else {
            vertical_vel = (vertical_vel - 18.0 * fixed_dt).max(-12.0);
        }

        let mut horiz = Vec3::ZERO;
        if forward {
            horiz.z += 0.07;
        }
        if right {
            horiz.x += 0.06;
        }
        let rm_horiz = if forward || right {
            Vec3::new(
                root_motion.delta_translation.x,
                0.0,
                root_motion.delta_translation.z,
            )
        } else {
            Vec3::ZERO
        };

        if let Ok(mut kcc_in) = app.world_mut().get_mut::<KccInput>(hero) {
            kcc_in.desired_translation =
                horiz + rm_horiz + Vec3::new(0.0, vertical_vel * fixed_dt, 0.0);
            kcc_in.jump_pressed = jump_edge;
            kcc_in.jump_velocity = 5.4;
        }

        if let Ok(mut stair_in) = app.world_mut().get_mut::<KccInput>(stair_climber) {
            stair_in.desired_translation = match tick {
                2..=3 => Vec3::new(0.0, -0.05, 0.0),
                4..=123 => Vec3::new(0.05, 0.0, 0.0),
                _ => Vec3::ZERO,
            };
        }

        if let Ok(mut push_in) = app.world_mut().get_mut::<KccInput>(box_pusher) {
            push_in.desired_translation = if (2..=61).contains(&tick) {
                Vec3::new(0.08, -0.04, 0.0)
            } else {
                Vec3::ZERO
            };
        }

        let step_start = Instant::now();
        app.step_fixed_ticks(1);
        perf_recorder.record_sample_us(step_start.elapsed().as_micros() as u64);

        let stair_pos = app
            .world()
            .get::<Transform>(stair_climber)
            .expect("stair climber transform")
            .translation;
        if tick == 3 {
            stair_y_start = stair_pos.y;
            stair_max_y = stair_y_start;
        } else if (4..=123).contains(&tick) {
            let grounded = app
                .world()
                .get::<KccState>(stair_climber)
                .map(|s| s.grounded)
                .unwrap_or(false);
            if !grounded || stair_pos.y < stair_max_y - 0.02 {
                puzzle.stair_monotonic_ok = false;
            }
            if stair_pos.y > stair_max_y {
                stair_max_y = stair_pos.y;
            }
            if tick == 123 {
                puzzle.stair_climb_height = stair_pos.y - stair_y_start;
            }
        }

        if (2..=61).contains(&tick) {
            let pusher_x = app
                .world()
                .get::<Transform>(box_pusher)
                .expect("box pusher transform")
                .translation
                .x;
            let crate_x = app
                .world()
                .get::<Transform>(push_crate)
                .expect("push crate transform")
                .translation
                .x;
            let overlap = (pusher_x + 0.35) - (crate_x - 0.45);
            if overlap > puzzle.push_box_max_overlap {
                puzzle.push_box_max_overlap = overlap;
            }
            puzzle.push_box_displacement = crate_x - push_crate_start_x;
        }

        if let Ok(kcc_state) = app.world().get::<KccState>(hero) {
            if kcc_state.last_platform_delta.length_squared() > 1e-6 {
                puzzle.platform_carry_ticks = puzzle.platform_carry_ticks.saturating_add(1);
            }
            if kcc_state.coyote_ticks_remaining > 0 || kcc_state.jump_buffer_ticks_remaining > 0 {
                puzzle.coyote_or_buffer_observed = true;
            }
        }

        let hero_pos = app
            .world()
            .get::<Transform>(hero)
            .expect("hero transform")
            .translation;
        if let Ok(anim) = app.world().get::<AnimatedSkeleton>(hero)
            && let Some(socket) = anim.sockets.get("lantern_socket")
            && socket.world_position().distance(hero_pos) < 3.0
        {
            puzzle.socket_synced_ticks = puzzle.socket_synced_ticks.saturating_add(1);
        }

        if let Some(nav) = app.resources_mut().get_mut::<NavRuntime>() {
            if nav.agent_state(nav_climber) != Some(AgentState::ReachedTarget) {
                match nav.agent_link_phase(nav_climber) {
                    Some(AnimationLinkPhase::Approaching { .. }) => {
                        nav.begin_animation_link_traversal(nav_climber)
                            .expect("begin diorama animation link");
                    }
                    Some(AnimationLinkPhase::Traversing { .. }) => {
                        let _ = nav
                            .advance_animation_link_traversal(nav_climber, 0.25)
                            .expect("advance diorama animation link");
                        if matches!(
                            nav.agent_link_phase(nav_climber),
                            Some(AnimationLinkPhase::Recovering { .. })
                        ) {
                            puzzle.nav_link_traversed = true;
                        }
                    }
                    _ => {
                        let pos = nav.agent_position(nav_climber).unwrap_or(Vec3::ZERO);
                        let vel = nav.desired_velocity(nav_climber).unwrap_or(Vec3::ZERO);
                        let _ = nav.sync_agent_state(nav_climber, pos + vel * fixed_dt, vel);
                    }
                }
            }
            if let Some(pos) = nav.agent_position(nav_climber) {
                puzzle.nav_climber_final_y = pos.y;
            }
        }

        if !puzzle.plate_activated && hero_pos.z >= 3.0 {
            puzzle.plate_activated = true;
            puzzle.gate_opened = true;
            app.events_mut().send(AudioCommandEvent {
                sim_tick: tick,
                event_seq: audio_seq,
                command: AudioCommand::SetListener(AudioListenerState {
                    position: hero_pos,
                    forward: Vec3::Z,
                    up: Vec3::Y,
                }),
            });
            audio_seq = audio_seq.saturating_add(1);

            let near_gate = AudioPlayRequest::procedural(
                "diorama_gate_open",
                AudioBus::PlayerCritical,
                build_diorama_sfx("gate_open", 220.0, 440.0),
            )
            .with_spatial(SpatialAudioParams::new(
                hero_pos + Vec3::new(0.0, 0.0, 2.0),
                1.0,
                12.0,
                AttenuationCurve::InverseDistance,
            ));
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, near_gate));
            audio_seq = audio_seq.saturating_add(1);

            let distant_bell = AudioPlayRequest::procedural(
                "diorama_distant_bell",
                AudioBus::WorldSfx,
                build_diorama_sfx("distant_bell", 320.0, 260.0),
            )
            .with_spatial(SpatialAudioParams::new(
                hero_pos + Vec3::new(40.0, 0.0, 40.0),
                1.0,
                10.0,
                AttenuationCurve::InverseDistance,
            ));
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, distant_bell));
            audio_seq = audio_seq.saturating_add(1);
        }
        if puzzle.gate_opened && puzzle.relics_collected == 0 && hero_pos.x >= 2.0 {
            puzzle.relics_collected = 1;
            let req = AudioPlayRequest::procedural(
                "diorama_relic_chime",
                AudioBus::Ui,
                build_diorama_sfx("relic", 587.0, 880.0),
            );
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
            audio_seq = audio_seq.saturating_add(1);
        }

        let anchor = hero_pos + Vec3::new(0.0, 1.2, 0.0);
        let cam_pos = {
            let physics = app
                .resources()
                .get::<PhysicsWorld>()
                .expect("PhysicsWorld registered");
            resolve_spring_arm_with_physics(
                &mut spring_arm,
                physics,
                Some(hero),
                anchor,
                Vec3::NEG_Z,
                fixed_dt,
            )
        };
        if spring_arm.current_arm_len() < 4.5 {
            puzzle.camera_occluded_ticks = puzzle.camera_occluded_ticks.saturating_add(1);
        }

        if let Some(ui) = app.resources_mut().get_mut::<UiRuntime>() {
            let _vp = sync_camera_state_to_ui(
                ui,
                cam_pos + Vec3::new(0.0, 0.6, 0.0),
                anchor,
                Vec3::Y,
                0.1,
                200.0,
                CameraProjection::Perspective {
                    fov_y_rad: std::f32::consts::FRAC_PI_4,
                },
            );
        }

        if let Some(debug_queue) = app.resources_mut().get_mut::<DebugWireframeQueue>() {
            let lines = populate_diorama_debug_wireframes(
                debug_queue,
                hero_pos,
                stair_pos,
                anchor,
                cam_pos,
                &navmesh_asset,
            );
            if lines > puzzle.debug_wireframe_max_lines {
                puzzle.debug_wireframe_max_lines = lines;
            }
            if capture_keyframes && KEYFRAME_TICKS.contains(&tick) {
                let mut rig = FollowCameraRig::default();
                rig.snap_to(CameraTarget {
                    focus: anchor,
                    offset: (cam_pos + Vec3::new(0.0, 0.6, 0.0)) - anchor,
                    shake_intensity: 0.0,
                });
                let cam_state = rig.camera_state();
                let contract = KeyframeSampleContract::new(tick, KEYFRAME_WIDTH, KEYFRAME_HEIGHT);
                assert_eq!(contract.interpolation_alpha, 0.0);
                let frame = render_debug_queue_reference_frame(
                    contract,
                    &cam_state,
                    debug_queue,
                    KEYFRAME_BG,
                )
                .expect("render diorama keyframe");
                assert!(
                    frame.is_non_empty(KEYFRAME_BG),
                    "diorama keyframe at tick {tick} must be non-empty"
                );
                keyframes.push((tick, frame));
            }
        }

        let layered = compute_layered_world_hash(&app);
        assert!(
            layered.verify_world_hash(),
            "diorama LayeredWorldHash self-check failed at tick {tick}"
        );

        if let Some(rec) = recorder.as_mut() {
            let snap = app
                .resources()
                .get::<InputRuntime>()
                .map(|input| input.current_snapshot.clone())
                .unwrap_or_default();
            rec.record_tick(&snap).expect("record diorama tick");
            if tick % CHECKPOINT_INTERVAL == 0 {
                rec.record_layered_checkpoint(tick, layered)
                    .expect("record diorama layered checkpoint");
            }
        }

        hashes.push(layered);
    }

    if let Some(audio) = app.resources().get::<AudioService>() {
        puzzle.audio_culled_by_distance = audio.telemetry().culled_by_distance;
    }

    let hero_pos = app
        .world()
        .get::<Transform>(hero)
        .expect("final hero transform")
        .translation;
    let final_layered = *hashes.last().expect("non-empty diorama hash list");
    let replay_bytes = recorder.map(|rec| {
        rec.finish_layered(total_ticks, final_layered)
            .expect("finish diorama replay recording")
            .to_bytes()
    });
    let (scene_ron_len, save_envelope_len, ubpk_bytes_len) = if verify_roundtrip {
        verify_ron_scene_and_save_roundtrip(hero_pos, &puzzle, total_ticks)
    } else {
        (0, 0, 0)
    };
    let puzzle_hash = compute_puzzle_hash(hero_pos, &puzzle);

    DioramaRunResult {
        hashes,
        puzzle_hash,
        replay_bytes,
        puzzle,
        hero_pos,
        scene_ron_len,
        save_envelope_len,
        ubpk_bytes_len,
        perf_recorder,
        keyframes,
    }
}

fn verify_golden_replay(hashes: &[LayeredWorldHash], total_ticks: u64) -> usize {
    let path = fixture_path("diorama_golden.replay");
    let raw = fs::read(&path).unwrap_or_else(|err| {
        panic!(
            "failed to read golden replay fixture `{}`: {err}",
            path.display()
        )
    });
    let decoded = ReplayFile::from_bytes(&raw).expect("decode golden diorama replay");
    assert_eq!(decoded.header.seed, DIORAMA_SEED);
    assert_eq!(
        decoded.checkpoints.len() as u64,
        total_ticks / CHECKPOINT_INTERVAL
    );

    let mut player = ReplayPlayer::new(decoded);
    for tick in 1..=total_ticks {
        let _ = player.sample_tick(tick);
        if tick % CHECKPOINT_INTERVAL == 0 {
            let actual = &hashes[(tick - 1) as usize];
            player
                .verify_layered_checkpoint(tick, actual)
                .unwrap_or_else(|err| {
                    panic!("golden replay checkpoint mismatch at tick {tick}: {err}")
                });
        }
    }
    let final_hash = hashes.last().expect("final diorama hash");
    player
        .verify_final_layered(final_hash)
        .expect("golden replay final LayeredWorldHash must match bit-for-bit");
    raw.len()
}

fn verify_perf_budget(recorder: &SimPerfRecorder) -> (u64, u64, &'static str) {
    let percentiles = recorder.percentiles();
    let path = fixture_path("diorama_perf_baseline.ron");
    let raw = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "failed to read perf baseline fixture `{}`: {err}",
            path.display()
        )
    });
    let baseline = PerfBudgetBaseline::from_ron_str(&raw).expect("parse diorama perf baseline ron");
    let verdict = evaluate_budget(&percentiles, &baseline);
    let label = match &verdict {
        BudgetVerdict::Pass => "pass",
        BudgetVerdict::Warn { .. } => "warn",
        BudgetVerdict::Fail { reason } => {
            panic!("diorama_slice perf budget failed: {reason} (measured={percentiles:?})")
        }
    };
    (percentiles.p50_us, percentiles.p95_us, label)
}

fn verify_keyframes_match(
    frames_a: &[(u64, RgbaFrameBuffer)],
    frames_b: &[(u64, RgbaFrameBuffer)],
) -> usize {
    assert_eq!(frames_a.len(), KEYFRAME_TICKS.len());
    assert_eq!(frames_a.len(), frames_b.len());
    for ((tick_a, fa), (tick_b, fb)) in frames_a.iter().zip(frames_b.iter()) {
        assert_eq!(tick_a, tick_b);
        assert!(fa.is_non_empty(KEYFRAME_BG));
        let report = compare_rgba_frames(fa, fb, FrameDiffConfig::strict())
            .expect("strict keyframe pixel comparison");
        assert!(
            report.passed && report.diff_pixels == 0,
            "keyframe at tick {tick_a} diverged: {report:?}"
        );
    }
    frames_a.len()
}

fn write_golden_fixtures(replay_bytes: &[u8], recorder: &SimPerfRecorder) {
    let fixtures_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    fs::create_dir_all(&fixtures_dir).expect("create fixtures directory");
    fs::write(fixtures_dir.join("diorama_golden.replay"), replay_bytes)
        .expect("write diorama_golden.replay");

    let percentiles = recorder.percentiles();
    let baseline_p95 = percentiles.p95_us.saturating_mul(2).clamp(2_000, 10_000);
    let baseline = PerfBudgetBaseline::new("diorama_slice_fixed_tick", baseline_p95, 16_600);
    fs::write(
        fixtures_dir.join("diorama_perf_baseline.ron"),
        baseline.to_ron_string(),
    )
    .expect("write diorama_perf_baseline.ron");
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

fn run_contract_v1_mode(opts: &CliOptions) {
    let seed = opts.seed.unwrap_or(DIORAMA_SEED);
    let total_ticks = opts.total_ticks;
    let tick_hz = opts.tick_hz.unwrap_or(60);
    let _entities = opts.entities.unwrap_or(1);
    let _scenario = opts.scenario.as_deref().unwrap_or("diorama_slice");

    let wall_start = Instant::now();
    let run = run_diorama_slice(seed, total_ticks, tick_hz, false, false, false);
    let wall_elapsed_us = u64::try_from(wall_start.elapsed().as_micros()).unwrap_or(u64::MAX);

    let survived_ticks = run.hashes.len() as u64;
    let final_layered = *run.hashes.last().expect("non-empty diorama hash list");
    let percentiles = run.perf_recorder.percentiles();

    let assertion_failed = if !run.hero_pos.x.is_finite()
        || !run.hero_pos.y.is_finite()
        || !run.hero_pos.z.is_finite()
    {
        Some(String::from("hero position became non-finite"))
    } else if !final_layered.verify_world_hash() {
        Some(String::from("final layered world hash verification failed"))
    } else {
        None
    };
    let won = assertion_failed.is_none();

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
    let opts = parse_cli_options();
    if opts.contract_version.is_some() {
        run_contract_v1_mode(&opts);
        return;
    }
    let total_ticks = opts.total_ticks;

    let pie_mode = verify_diorama_pie_zero_leak();

    let run_a = run_diorama_slice(
        DIORAMA_SEED,
        total_ticks,
        60,
        true,
        opts.keyframe_check,
        true,
    );
    let run_b = run_diorama_slice(
        DIORAMA_SEED,
        total_ticks,
        60,
        false,
        opts.keyframe_check,
        true,
    );

    assert_eq!(run_a.hashes.len(), total_ticks as usize);
    assert_eq!(run_b.hashes.len(), total_ticks as usize);
    for (idx, (ha, hb)) in run_a.hashes.iter().zip(run_b.hashes.iter()).enumerate() {
        assert_eq!(
            ha,
            hb,
            "diorama_slice LayeredWorldHash diverged at tick {}",
            idx + 1
        );
    }
    assert_eq!(
        run_a.puzzle_hash, run_b.puzzle_hash,
        "diorama_slice puzzle state hash diverged across dual runs"
    );

    let raw_bytes = run_a.replay_bytes.expect("run A recorded replay bytes");
    let decoded = ReplayFile::from_bytes(&raw_bytes).expect("decode diorama replay bytes");
    assert_eq!(decoded.header.seed, DIORAMA_SEED);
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
                .expect("diorama replay checkpoint must match bit-for-bit");
        }
    }
    let final_hash = run_b.hashes.last().expect("final diorama hash");
    player
        .verify_final_layered(final_hash)
        .expect("diorama replay final layered hash must match bit-for-bit");

    assert!(
        run_a.puzzle.stair_monotonic_ok && (run_a.puzzle.stair_climb_height - 1.50).abs() <= 0.03,
        "AC-KCC-02 failed: stair climb expected 1.50m +- 0.03m monotonic, got {:.3}m (monotonic={})",
        run_a.puzzle.stair_climb_height,
        run_a.puzzle.stair_monotonic_ok
    );
    assert!(
        run_a.puzzle.push_box_displacement > 0.5 && run_a.puzzle.push_box_max_overlap <= 0.03,
        "AC-KCC-04 failed: push-box displacement expected > 0.5m (overlap <= 0.03m), got {:.3}m (overlap={:.4}m)",
        run_a.puzzle.push_box_displacement,
        run_a.puzzle.push_box_max_overlap
    );
    assert!(
        run_a.puzzle.platform_carry_ticks >= 20,
        "expected KCC dynamic platform carry ticks >= 20, got {}",
        run_a.puzzle.platform_carry_ticks
    );
    assert!(
        run_a.puzzle.coyote_or_buffer_observed,
        "expected KCC coyote/jump-buffer window to engage"
    );
    assert!(
        run_a.puzzle.gamepad_jump_triggered,
        "expected gamepad semantic jump action via NullGamepadBackend"
    );
    assert!(
        run_a.puzzle.camera_occluded_ticks >= 10,
        "expected spring arm obstacle adapter to pull inward near wall"
    );
    assert!(
        run_a.puzzle.socket_synced_ticks == total_ticks as u32,
        "expected BoneSocket to stay synced every tick"
    );
    assert!(
        run_a.puzzle.nav_link_traversed && run_a.puzzle.nav_climber_final_y > 2.0,
        "expected NavMesh AnimationLink climber to reach upper platform (y={})",
        run_a.puzzle.nav_climber_final_y
    );
    assert!(
        run_a.puzzle.plate_activated && run_a.puzzle.gate_opened,
        "expected diorama pressure plate to open courtyard gate"
    );
    assert!(
        run_a.puzzle.ui_stack_roundtrips >= 1,
        "expected UI screen stack push/pop roundtrip"
    );
    assert!(
        run_a.puzzle.audio_culled_by_distance >= 1,
        "expected 3D audio out-of-range early culling >= 1, got {}",
        run_a.puzzle.audio_culled_by_distance
    );
    assert!(
        run_a.puzzle.debug_wireframe_max_lines > 0,
        "expected non-empty DebugWireframeQueue submission"
    );

    if opts.write_golden {
        write_golden_fixtures(&raw_bytes, &run_a.perf_recorder);
    }

    let golden_bytes = if opts.verify_golden {
        verify_golden_replay(&run_a.hashes, total_ticks)
    } else {
        0
    };

    let (p50_us, p95_us, perf_label) = if opts.perf_check {
        verify_perf_budget(&run_a.perf_recorder)
    } else {
        let p = run_a.perf_recorder.percentiles();
        (p.p50_us, p.p95_us, "skip")
    };

    let keyframes_verified = if opts.keyframe_check {
        verify_keyframes_match(&run_a.keyframes, &run_b.keyframes)
    } else {
        0
    };

    println!(
        "diorama_slice OK | ticks={} | pie={} | hero=({:.2},{:.2},{:.2}) | stair_h={:.3}m | push_dx={:.3}m | carry_ticks={} | cam_occluded={} | nav_y={:.2} | audio_cull={} | wf_lines={} | ubpk_bytes={} | ron_bytes={} | save_bytes={} | replay_bytes={} | golden_bytes={} | perf_p50_p95={}us/{}us({}) | keyframes={} | world_hash={}.. | puzzle_hash={}..",
        total_ticks,
        pie_mode,
        run_a.hero_pos.x,
        run_a.hero_pos.y,
        run_a.hero_pos.z,
        run_a.puzzle.stair_climb_height,
        run_a.puzzle.push_box_displacement,
        run_a.puzzle.platform_carry_ticks,
        run_a.puzzle.camera_occluded_ticks,
        run_a.puzzle.nav_climber_final_y,
        run_a.puzzle.audio_culled_by_distance,
        run_a.puzzle.debug_wireframe_max_lines,
        run_a.ubpk_bytes_len,
        run_a.scene_ron_len,
        run_a.save_envelope_len,
        raw_bytes.len(),
        golden_bytes,
        p50_us,
        p95_us,
        perf_label,
        keyframes_verified,
        format_hash_prefix(&final_hash.world_hash),
        format_hash_prefix(&run_a.puzzle_hash),
    );
}
