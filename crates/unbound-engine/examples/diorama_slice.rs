//! 品类 B 纯 CPU 无头垂直切片：3D 箱庭动作/解谜（3D Diorama Action-Puzzle Vertical Slice）。
//!
//! 严格遵守引擎零玩法耦合红线：箱庭庭院压力板机关、石门开关与遗物收集逻辑仅存在于
//! 本示例文件内，通过 `unbound-engine` L3 门面装配以下引擎子系统：
//! - 3D 物理 `KCC`（含往返动态平台携带、整数 Tick 土狼时间与跳跃缓冲）
//! - `PhysicsCameraObstacleAdapter` 球体扫掠弹簧臂相机防穿模
//! - `Animation` Root Motion 提取 + `BoneSocket` 实时挂点同步
//! - 3D `NavMesh` 离线烘焙 + `AnimationLink` 跨层穿越（低庭院 -> 二层高台）
//! - `SceneAsset` RON 场景往返与 `SaveCodec`/`SaveData` RON+BLAKE3 存档往返
//! - `UiScreenStack` 界面栈与全 9 类 `EnginePieParticipants` + `PieSession` 零泄漏校验
//! - 稀疏 `.replay` 录制/二进制往返与双跑 `LayeredWorldHash` 逐比特一致性校验

use std::collections::BTreeMap;
use std::env;

use unbound_engine::animation::{
    AnimatedSkeleton, AnimationClip, AnimationPlayer, BoneSocket, Interpolation, Joint,
    JointChannel, JointTransform, PlaybackMode, RootMotionConfig, Skeleton, Vec3Track,
};
use unbound_engine::app::{FocusId, ScopeId};
use unbound_engine::assets::{
    ComponentData, ComponentRegistry, EntityBlueprint, LocalId, SceneAsset, SerializedFieldValue,
};
use unbound_engine::audio::{
    AudioBus, AudioCommandEvent, AudioPlayRequest, Envelope, SfxPatch, SfxVoiceSpec, Waveform,
};
use unbound_engine::core::{
    Blake3Hasher, DirtyDomain, EngineApp, Inspectable, LayeredWorldHash, Mat4, PreviousTransform,
    Quat, Transform, Vec2, Vec3,
};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputRuntime, InputSource, KeyCode, RawInputEvent, ReplayFile, ReplayHeader, ReplayPlayer,
    ReplayRecorder,
};
use unbound_engine::nav::{
    AgentState, AnimationLinkPhase, NavAgentConfig, NavMeshAsset, NavMeshBakeConfig,
    NavMeshInputGeometry, NavRuntime, bake_navmesh,
};
use unbound_engine::persist::{
    ChecksumKind, PayloadEncoding, PersistentIdGenerator, SaveCodec, SaveData, SlotPreview,
};
use unbound_engine::physics::{Collider, KccConfig, KccInput, KccState, PhysicsWorld, RigidBody};
use unbound_engine::render::{CameraProjection, SpringArmConfig, SpringArmState};
use unbound_engine::ui::{ScreenDescriptor, ScreenId, UiRuntime, WorldAnchor3D};
use unbound_engine::{
    EnginePieParticipants, assemble_headless_app, compute_layered_world_hash,
    resolve_spring_arm_with_physics, sync_camera_state_to_ui,
};
use unbound_engine_inspector::{
    EntityName, InspectorComponentRegistry, PieSession, PieState, PieStepOutcome,
};

const DIORAMA_SEED: u64 = 0xD10A_2026_0012;
const DEFAULT_TICKS: u64 = 360;
const CHECKPOINT_INTERVAL: u64 = 60;
const FIXED_DT: f32 = 1.0 / 60.0;
const HERO_ANCHOR_ID: u64 = 2001;

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct DioramaPropMarker {
    position: Vec3,
    activated: bool,
}

#[derive(Debug, Clone)]
struct DioramaPuzzleState {
    plate_activated: bool,
    gate_opened: bool,
    relics_collected: u32,
    platform_carry_ticks: u32,
    coyote_or_buffer_observed: bool,
    jump_triggered_count: u32,
    camera_occluded_ticks: u32,
    nav_link_traversed: bool,
    nav_climber_final_y: f32,
    socket_synced_ticks: u32,
    ui_stack_roundtrips: u32,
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
            camera_occluded_ticks: 0,
            nav_link_traversed: false,
            nav_climber_final_y: 0.0,
            socket_synced_ticks: 0,
            ui_stack_roundtrips: 0,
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
}

struct DioramaActions {
    move_forward: ActionId,
    move_right: ActionId,
    jump: ActionId,
    toggle_menu: ActionId,
}

fn parse_total_ticks() -> u64 {
    let mut args = env::args().skip(1);
    let mut ticks = DEFAULT_TICKS;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => {}
            "--ticks" => {
                if let Some(raw) = args.next() {
                    let parsed = raw.parse::<u64>().expect("valid u64 for --ticks");
                    assert!(parsed >= 300, "--ticks must be >= 300 for M2 verification");
                    ticks = parsed;
                }
            }
            _ => {}
        }
    }
    ticks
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
    // 主庭院地面：X in [0, 16], Z in [0, 16], Y = 0.0。
    geom.add_horizontal_plate(0.0, 16.0, 0.0, 16.0, 0.0);
    // 中央机关立柱：X in [7, 9], Z in [6, 10], Y in [0, 3]。
    geom.add_box(Vec3::new(7.0, 0.0, 6.0), Vec3::new(9.0, 3.0, 10.0));
    // 独立二层高台：X in [18, 26], Z in [4, 12], Y = 2.5。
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

/// 纯算术确定性往返位移（零超越函数漂移）：周期 120 Tick，在 `[0.0, 2.4]` 之间线性折返。
fn deterministic_platform_x(tick: u64) -> f32 {
    let phase = tick % 120;
    let frac = if phase <= 60 {
        phase as f32 / 60.0
    } else {
        (120 - phase) as f32 / 60.0
    };
    2.4 * frac
}

fn push_scripted_diorama_input(input: &mut InputRuntime, tick: u64) {
    match tick {
        // 前 80 Tick 站立在往返移动平台上验证动态平台携带，第 81 Tick 起向 +Z 离开平台。
        81 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyW,
            pressed: true,
        }),
        // 离开平台后利用跳跃缓冲与土狼时间窗口触发起跳。
        108 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        }),
        112 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: false,
        }),
        // 第 180 Tick 切换一次暂停/机关日志界面栈。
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
        // 第 220 Tick 起右移接近庭院侧墙与遗物机关区域。
        220 => input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyD,
            pressed: true,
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
}

fn verify_ron_scene_and_save_roundtrip(
    hero_pos: Vec3,
    puzzle: &DioramaPuzzleState,
    total_ticks: u64,
) -> (usize, usize) {
    // 1. SceneAsset RON 往返验证。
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
    let ron_text = scene.to_ron_pretty().expect("serialize diorama scene ron");
    let decoded_scene = SceneAsset::from_ron_str("scenes/diorama_courtyard.scene.ron", &ron_text)
        .expect("deserialize diorama scene ron");
    assert_eq!(scene, decoded_scene);

    // 2. SaveCodec + SaveData（RON + BLAKE3 信封）往返验证。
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

    (ron_text.len(), encoded.len())
}

fn verify_diorama_pie_zero_leak() {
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

    // 试玩态污染 UI 界面栈、音频与脏实体标记，验证退出后全部零泄漏还原。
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
    assert_eq!(pie_parts.layered_world_hash(&editing_app), pre_hash);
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
    hasher.write_u64(u64::from(puzzle.camera_occluded_ticks));
    hasher.write_bool(puzzle.nav_link_traversed);
    hasher.write_f32(puzzle.nav_climber_final_y);
    hasher.write_u64(u64::from(puzzle.socket_synced_ticks));
    hasher.write_u64(u64::from(puzzle.ui_stack_roundtrips));
    hasher.finalize()
}

fn run_diorama_slice(seed: u64, total_ticks: u64, record_replay: bool) -> DioramaRunResult {
    let mut app = assemble_headless_app(seed);
    let (input_runtime, actions) = build_diorama_input_runtime();
    app.insert_resource(input_runtime);

    // 1. 离线烘焙 3D NavMesh 并挂载跨层 AnimationLink 与箱庭巡逻/攀爬代理。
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
        nav.step(FIXED_DT);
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

    // 2. 构建 3D 箱庭白盒物理场景：地面、往返悬浮平台、相机遮挡石墙与主角 KCC。
    let _floor = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(25.0, 0.5, 25.0),
    ));

    // 后方遮挡石墙位于 z = -2.0，弹簧臂向 -Z 探测时将命中石墙并瞬间拉近防穿模。
    let _rear_wall = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 2.0, -2.0)),
        RigidBody::fixed(),
        Collider::cuboid(12.0, 3.0, 0.25),
    ));

    // 往返悬浮平台：顶面高度 y = 0.20。
    let moving_platform = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 0.0, 0.0)),
        RigidBody::kinematic_position(),
        Collider::cuboid(2.2, 0.2, 2.2),
    ));

    // 主角胶囊半高 0.5 + 半径 0.35 = 0.85，初始站在平台顶面（0.20 + 0.85 + 0.02 = 1.07）。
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
            60,
            initial_layered,
            CHECKPOINT_INTERVAL,
        );
        ReplayRecorder::new(header)
    });

    let mut puzzle = DioramaPuzzleState::new();
    let mut hashes = Vec::with_capacity(total_ticks as usize);
    let mut vertical_vel = 0.0_f32;
    let mut audio_seq = 1_u32;

    for tick in 1..=total_ticks {
        if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            push_scripted_diorama_input(input, tick);
        }

        // 驱动动态悬浮平台沿 X 轴确定性往返移动。
        let plat_x = deterministic_platform_x(tick);
        if let Ok(mut pt) = app.world_mut().get_mut::<Transform>(moving_platform) {
            pt.translation.x = plat_x;
        }
        app.dirty_mut()
            .mark(DirtyDomain::Transform, moving_platform);

        // 读取上一帧动画 Root Motion 与当前输入状态。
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

        // 切换 UI 界面栈（暂停/机关日志界面进出）。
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
        } else if kcc_grounded && vertical_vel < 0.0 {
            vertical_vel = -0.3;
        } else {
            vertical_vel = (vertical_vel - 18.0 * FIXED_DT).max(-12.0);
        }

        // 合成输入移动、Root Motion 与重力写入 KccInput。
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
                horiz + rm_horiz + Vec3::new(0.0, vertical_vel * FIXED_DT, 0.0);
            kcc_in.jump_pressed = jump_edge;
            kcc_in.jump_velocity = 5.4;
        }

        // 推进 1 个 60Hz 固定步。
        app.step_fixed_ticks(1);

        // 统计动态平台携带、土狼时间/跳跃缓冲状态观测。
        if let Ok(kcc_state) = app.world().get::<KccState>(hero) {
            if kcc_state.last_platform_delta.length_squared() > 1e-6 {
                puzzle.platform_carry_ticks = puzzle.platform_carry_ticks.saturating_add(1);
            }
            if kcc_state.coyote_ticks_remaining > 0 || kcc_state.jump_buffer_ticks_remaining > 0 {
                puzzle.coyote_or_buffer_observed = true;
            }
        }

        // 验证 BoneSocket 世界坐标与主角实时同步。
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

        // 驱动 NavMesh 守卫代理自动沿 AnimationLink 跨越至二层高台。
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
                        let _ = nav.sync_agent_state(nav_climber, pos + vel * FIXED_DT, vel);
                    }
                }
            }
            if let Some(pos) = nav.agent_position(nav_climber) {
                puzzle.nav_climber_final_y = pos.y;
            }
        }

        // 箱庭机关逻辑：主角前进至 z >= 3.0 踩下压力板开门，右移至 x >= 2.0 拾取遗物。
        if !puzzle.plate_activated && hero_pos.z >= 3.0 {
            puzzle.plate_activated = true;
            puzzle.gate_opened = true;
            let req = AudioPlayRequest::procedural(
                "diorama_gate_open",
                AudioBus::PlayerCritical,
                build_diorama_sfx("gate_open", 220.0, 440.0),
            );
            app.events_mut()
                .send(AudioCommandEvent::play(tick, audio_seq, req));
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

        // PhysicsCameraObstacleAdapter 弹簧臂防穿模 + 同步同源 view_proj 给 UI。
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
                FIXED_DT,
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
    let (scene_ron_len, save_envelope_len) =
        verify_ron_scene_and_save_roundtrip(hero_pos, &puzzle, total_ticks);
    let puzzle_hash = compute_puzzle_hash(hero_pos, &puzzle);

    DioramaRunResult {
        hashes,
        puzzle_hash,
        replay_bytes,
        puzzle,
        hero_pos,
        scene_ron_len,
        save_envelope_len,
    }
}

fn format_hash_prefix(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn main() {
    let total_ticks = parse_total_ticks();

    // 1. 验证全 9 类隐式状态 PIE 进入/试玩污染/退出零泄漏。
    verify_diorama_pie_zero_leak();

    // 2. 双次独立无头运行 300+ Tick，断言 LayeredWorldHash 与玩法状态逐比特一致。
    let run_a = run_diorama_slice(DIORAMA_SEED, total_ticks, true);
    let run_b = run_diorama_slice(DIORAMA_SEED, total_ticks, false);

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

    // 3. 验证 .replay 二进制往返、检查点与终态哈希零失步。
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

    // 4. 校验箱庭各子系统硬验收指标。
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

    println!(
        "diorama_slice OK | ticks={} | hero=({:.2},{:.2},{:.2}) | carry_ticks={} | cam_occluded={} | nav_y={:.2} | gate={} | relics={} | ron_bytes={} | save_bytes={} | replay_bytes={} | world_hash={}.. | puzzle_hash={}..",
        total_ticks,
        run_a.hero_pos.x,
        run_a.hero_pos.y,
        run_a.hero_pos.z,
        run_a.puzzle.platform_carry_ticks,
        run_a.puzzle.camera_occluded_ticks,
        run_a.puzzle.nav_climber_final_y,
        run_a.puzzle.gate_opened,
        run_a.puzzle.relics_collected,
        run_a.scene_ron_len,
        run_a.save_envelope_len,
        raw_bytes.len(),
        format_hash_prefix(&final_hash.world_hash),
        format_hash_prefix(&run_a.puzzle_hash),
    );
}
