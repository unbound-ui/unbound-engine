//! `unbound-engine` L3 门面全链路纯 CPU 无头集成测试套件。
//!
//! 覆盖三大核心验证：
//! 1. 跨子系统全链路无头联调（Input -> Physics KCC -> Animation Root Motion / BoneSocket ->
//!    Physics SphereCast -> Render SpringArm -> Nav FlowField -> Audio -> UI 3D 挂点投影）；
//! 2. 全 9 类隐式状态 3 轮正常 PIE 进出 + 1 轮 `catch_unwind` panic 回滚零泄漏回归；
//! 3. `.replay` 录制 + 双跑 `LayeredWorldHash` 位精确一致 + 单 tick 物理扰动二分定位 `DivergenceReport`。

use std::collections::BTreeMap;

use unbound_engine::animation::{
    AnimatedSkeleton, AnimationClip, AnimationPlayer, BoneSocket, Interpolation, Joint,
    JointChannel, JointTransform, PlaybackMode, RootMotionConfig, Skeleton, Vec3Track,
};
use unbound_engine::assets::ComponentRegistry;
use unbound_engine::audio::{
    AttenuationCurve, AudioBus, AudioCommandEvent, AudioListenerState, AudioPlayRequest,
    AudioService, Envelope, SfxPatch, SfxVoiceSpec, SpatialAudioParams, Waveform,
};
use unbound_engine::core::{
    DeterministicRng, DirtyDomain, EngineApp, FieldValue, Inspectable, LayeredWorldHash, Mat4,
    PreviousTransform, Quat, Transform, Vec2, Vec3,
};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputRuntime, InputSource, KeyCode, RawInputEvent, ReplayFile, ReplayHeader, ReplayPlayer,
    ReplayRecorder,
};
use unbound_engine::nav::{FlowFieldGrid, GridCoord};
use unbound_engine::physics::{Collider, KccConfig, KccInput, KccState, PhysicsWorld, RigidBody};
use unbound_engine::render::{
    CameraObstacleQuery, CameraProjection, FollowCameraConfig, FollowCameraRig, ShakePreset,
    SpringArmConfig, SpringArmState,
};
use unbound_engine::ui::{
    HudAnimClockKind, SwallowKey, UiInputSourceKind, UiRuntime, WorldAnchor3D,
};
use unbound_engine::{
    EnginePieParticipants, PhysicsCameraObstacleAdapter, assemble_headless_app,
    compute_layered_world_hash, resolve_spring_arm_with_physics, sync_camera_state_to_ui,
};
use unbound_engine_inspector::{
    DivergenceReport, EntityName, InspectorComponentRegistry, MergeKey, PieSession, PieState,
    PieStepOutcome, ReplayBisector, SceneUndoManager,
};

#[derive(Debug, Default, Clone, PartialEq, Inspectable)]
struct ActorMarker {
    position: Vec3,
    speed: f32,
    active: bool,
}

fn build_test_registries() -> (InspectorComponentRegistry, ComponentRegistry) {
    let mut inspector_reg = InspectorComponentRegistry::new();
    inspector_reg.register::<ActorMarker>();

    let mut asset_reg = ComponentRegistry::new();
    asset_reg.register::<ActorMarker>();

    (inspector_reg, asset_reg)
}

fn build_demo_animated_skeleton() -> AnimatedSkeleton {
    let root = Joint::new("root", None, JointTransform::IDENTITY, Mat4::IDENTITY);
    let hand_local = JointTransform::from_trs(Vec3::new(0.4, 1.2, 0.2), Quat::IDENTITY, Vec3::ONE);
    let hand = Joint::new(
        "right_hand",
        Some(0),
        hand_local,
        Mat4::from_translation(-Vec3::new(0.4, 1.2, 0.2)),
    );
    let skeleton = Skeleton::new(vec![root, hand]).expect("valid 2-joint skeleton");

    let root_track = Vec3Track::new_linear_or_step(
        vec![0.0, 1.0],
        vec![Vec3::ZERO, Vec3::new(0.0, 0.0, 1.2)],
        Interpolation::Linear,
    )
    .expect("valid root motion track");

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

    let clip = AnimationClip::new("stride_forward", 1.0, channels).expect("valid clip");
    let mut player = AnimationPlayer::new(vec![clip]);
    let base_layer = player.add_layer("base", 1.0, None);
    player
        .play(base_layer, 0, PlaybackMode::Loop, 1.0)
        .expect("play stride clip");

    let mut animated =
        AnimatedSkeleton::new(skeleton, player).with_root_motion(RootMotionConfig::new(0));
    animated.sockets.attach(BoneSocket::new(
        "weapon_socket",
        "right_hand",
        JointTransform::from_trs(Vec3::new(0.0, 0.0, 0.3), Quat::IDENTITY, Vec3::ONE),
    ));
    animated
}

fn build_test_sfx_patch(name: &'static str) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 440.0,
            end_freq_hz: 520.0,
            duration_secs: 0.25,
            delay_secs: 0.0,
            gain: 0.4,
            envelope: Envelope::percussive(0.01, 0.20),
        }],
    }
}

fn build_gameplay_input_runtime() -> (InputRuntime, ActionId, ActionId, InputContextId) {
    let move_forward = ActionId::from_name("move_forward");
    let jump = ActionId::from_name("jump");
    let gameplay_ctx_id = InputContextId(1);

    let mut ctx = InputContext::new(gameplay_ctx_id, "gameplay", 0, false);
    ctx.add_binding(ActionBinding::key(move_forward, KeyCode::KeyW));
    ctx.add_binding(ActionBinding::key(jump, KeyCode::Space));

    let mut map = ActionMap::new();
    map.insert_context(ctx);

    let mut stack = InputContextStack::new();
    stack.push(gameplay_ctx_id);

    (
        InputRuntime::new(map, stack),
        move_forward,
        jump,
        gameplay_ctx_id,
    )
}

#[test]
fn cross_subsystem_headless_pipeline_end_to_end() {
    let mut app = assemble_headless_app(0x2026_0011);
    let (input_runtime, move_forward, _jump, _ctx_id) = build_gameplay_input_runtime();
    app.insert_resource(input_runtime);

    // 1. 构建全整数导航流场并注入资源容器。
    let mut flow_grid = FlowFieldGrid::new(16, 16, Vec2::new(-8.0, -8.0), 1.0)
        .expect("valid 16x16 flow field grid");
    flow_grid.set_goals(&[GridCoord::new(12, 12)]);
    assert!(flow_grid.rebuild_if_needed(0));
    app.insert_resource(flow_grid);

    // 2. 生成静态地面、相机遮挡后墙与带 KCC + 骨骼动画 + UI 3D 挂点的角色实体。
    let _floor = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(25.0, 0.5, 25.0),
    ));

    // 后墙位于 z = -2.2 处，用于在弹簧臂向 -Z 伸展 5m 时触发 SphereCast 瞬间拉近。
    let _rear_wall = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 1.5, -2.2)),
        RigidBody::fixed(),
        Collider::cuboid(6.0, 3.0, 0.25),
    ));

    let hero = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(0.0, 1.0, 0.0))),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
        KccConfig::default(),
        KccInput::default(),
        KccState::default(),
        build_demo_animated_skeleton(),
        WorldAnchor3D::new(1001, Vec3::new(0.0, 2.0, 0.0)),
    ));

    // 3. 推入前进按键并在 20 个固定步中打通 Input -> Animation Root Motion -> Physics KCC -> Audio -> Nav。
    if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyW,
            pressed: true,
        });
    }

    for step in 0..20_u64 {
        // 读取上一帧动画提取的 Root Motion 与当前输入状态，共同合成 KCC 期望位移。
        let root_motion_delta = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(hero)
            .map(|mut anim| anim.take_root_motion())
            .expect("hero has AnimatedSkeleton");

        let moving = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| input.current_snapshot.is_pressed(move_forward))
            .unwrap_or(false);

        if let Ok(mut kcc_in) = app.world_mut().get_mut::<KccInput>(hero) {
            let input_step = if moving {
                Vec3::new(0.0, 0.0, 0.08)
            } else {
                Vec3::ZERO
            };
            kcc_in.desired_translation = input_step + root_motion_delta.delta_translation;
            kcc_in.jump_pressed = false;
        }

        // 在第 5 Tick 发射 3D 空间音效命令，由 Stage::Update 自动路由至 AudioService。
        if step == 5 {
            let req = AudioPlayRequest::procedural(
                "hero_step",
                AudioBus::WorldSfx,
                build_test_sfx_patch("step_sfx"),
            )
            .with_spatial(SpatialAudioParams::new(
                Vec3::new(0.0, 1.0, 1.0),
                2.0,
                30.0,
                AttenuationCurve::InverseDistance,
            ));
            app.events_mut()
                .send(AudioCommandEvent::play(step + 1, 1, req));
        }

        app.step_fixed_ticks(1);
    }

    // 4. 验证 KCC 位移、Root Motion 推进与 BoneSocket 世界坐标零滞后同步。
    let hero_pos = app
        .world()
        .get::<Transform>(hero)
        .expect("hero transform")
        .translation;
    assert!(
        hero_pos.z > 0.5,
        "expected hero to advance along +Z via input + root motion, got {hero_pos:?}"
    );
    assert!(
        hero_pos.y > 0.5 && hero_pos.y < 2.0,
        "expected hero to remain grounded on floor, got y = {}",
        hero_pos.y
    );

    let socket_pos = app
        .world()
        .get::<AnimatedSkeleton>(hero)
        .expect("hero animation")
        .sockets
        .get("weapon_socket")
        .expect("weapon_socket exists")
        .world_position();
    assert!(
        (socket_pos.z - hero_pos.z).abs() < 1.5,
        "expected weapon_socket world position to follow hero, hero={hero_pos:?}, socket={socket_pos:?}"
    );

    // 5. 验证 L3 PhysicsCameraObstacleAdapter 桥接 SphereCast -> Render SpringArm。
    let mut spring_arm = SpringArmState::new(SpringArmConfig {
        desired_arm_len: 5.0,
        min_arm_len: 0.6,
        return_speed: 6.0,
        probe_radius: SpringArmConfig::probe_radius_for_near(0.1),
    });

    let camera_anchor = Vec3::new(0.0, 1.6, 0.0);
    let occluded_cam_pos = {
        let physics = app
            .resources()
            .get::<PhysicsWorld>()
            .expect("PhysicsWorld registered");
        let adapter = PhysicsCameraObstacleAdapter::new(physics, Some(hero));
        // 向 -Z（朝向位于 z = -2.2 的静态后墙）探测，期望命中后墙并瞬间拉近臂长。
        let direct_hit = adapter.sphere_cast(camera_anchor, Vec3::NEG_Z, 5.0, 0.2);
        assert!(
            direct_hit.is_some(),
            "SphereCast adapter must detect static rear wall"
        );
        let hit_dist = direct_hit.expect("hit distance");
        assert!(
            hit_dist < 2.2 && hit_dist > 1.0,
            "unexpected hit distance to rear wall: {hit_dist}"
        );

        let cam_pos = resolve_spring_arm_with_physics(
            &mut spring_arm,
            physics,
            Some(hero),
            camera_anchor,
            Vec3::NEG_Z,
            1.0 / 60.0,
        );
        assert!(
            spring_arm.current_arm_len() <= hit_dist + 0.01,
            "spring arm must snap inward on occlusion: arm={}, hit={hit_dist}",
            spring_arm.current_arm_len()
        );
        cam_pos
    };

    // 6. 验证 Nav FlowField 方向采样有效。
    let flow_vec = app
        .resources()
        .get::<FlowFieldGrid>()
        .expect("FlowFieldGrid present")
        .sample_flow_vec2(Vec2::new(hero_pos.x, hero_pos.z));
    assert!(
        flow_vec.length_squared() > 0.1,
        "expected non-zero flow field vector toward goal, got {flow_vec:?}"
    );

    // 7. 验证 AudioService 无头消费并记录遥测。
    let audio = app
        .resources()
        .get::<AudioService>()
        .expect("AudioService present");
    assert!(
        audio.telemetry().total_played() >= 1,
        "expected audio service to play queued spatial SFX"
    );

    // 8. 验证 Render 相机矩阵同步至 UI 3D 挂点投影。
    let cam_target = hero_pos + Vec3::new(0.0, 1.0, 0.0);
    let cam_pos = occluded_cam_pos + Vec3::new(0.0, 0.8, 0.0);
    {
        let ui = app
            .resources_mut()
            .get_mut::<UiRuntime>()
            .expect("UiRuntime present");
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
    }
    // 推进一帧触发 Stage::RenderExtract 自动提取 3D 挂点。
    app.step_fixed_ticks(1);
    let ui = app
        .resources()
        .get::<UiRuntime>()
        .expect("UiRuntime present");
    let projected = ui
        .projected_anchor(1001)
        .expect("hero WorldAnchor3D must be projected");
    assert!(
        projected.visible,
        "hero anchor in front of spring-arm camera must be visible"
    );
    assert!(
        projected.screen_position.x.is_finite() && projected.screen_position.y.is_finite(),
        "projected screen position must be finite"
    );

    // 9. 验证 6 子层 LayeredWorldHash 实时聚合有效。
    let layered = compute_layered_world_hash(&app);
    assert!(layered.verify_world_hash());
    assert_ne!(layered.ecs_hash, [0; 32]);
    assert_ne!(layered.physics_hash, [0; 32]);
    assert_ne!(layered.nav_hash, [0; 32]);
    assert_ne!(layered.input_hash, [0; 32]);
    assert_ne!(layered.rng_clock_hash, [0; 32]);
    assert_ne!(layered.animation_hash, [0; 32]);
}

#[test]
fn pie_nine_implicit_states_three_rounds_and_panic_rollback_zero_leak() {
    let (inspector_reg, asset_reg) = build_test_registries();
    let mut editing_app = EngineApp::new();
    let editor_actor = editing_app.world_mut().spawn((
        EntityName::new("EditorHero"),
        ActorMarker {
            position: Vec3::new(1.0, 2.0, 3.0),
            speed: 5.0,
            active: true,
        },
    ));

    // 建立编辑态 Undo 栈基线（PIE 期间严禁污染 Undo 栈）。
    let mut undo_manager = SceneUndoManager::new();
    undo_manager
        .apply_and_record(
            "main_scene",
            editing_app.world_mut(),
            &inspector_reg,
            editor_actor,
            "ActorMarker",
            "speed",
            FieldValue::F32(6.5),
            Some(MergeKey::new(
                editor_actor.to_bits().get(),
                "ActorMarker",
                "speed",
                1,
            )),
            "Edit speed",
        )
        .expect("record baseline editor undo");
    let baseline_undo_len = undo_manager
        .stack("main_scene")
        .expect("undo stack exists")
        .undo_len();
    assert_eq!(baseline_undo_len, 1);

    // 装配全部 9 类隐式状态 PIE 参与者并设置确定性编辑态基线。
    let mut pie_parts = EnginePieParticipants::new_headless(0xA11C_E001);
    let flow = FlowFieldGrid::new(8, 8, Vec2::ZERO, 1.0).expect("valid flow grid");
    pie_parts.nav = unbound_engine::NavPieParticipant::new(0.4).with_flow_field(flow);
    pie_parts
        .animation
        .push_skeleton(build_demo_animated_skeleton());
    let (input_rt, _move_action, _jump_action, _ctx_id) = build_gameplay_input_runtime();
    pie_parts.input = input_rt;
    pie_parts
        .ui
        .runtime_mut()
        .set_viewport(Vec2::new(1920.0, 1080.0));
    pie_parts.render_camera.follow_rig =
        FollowCameraRig::with_config(FollowCameraConfig::default());

    let pre_layered = pie_parts.layered_world_hash(&editing_app);
    assert!(pie_parts.all_transient_states_clean());

    let mut session = PieSession::new();

    // 辅助闭包：在试玩期间同时重度污染全部 9 类子系统状态。
    let dirty_all_nine_subsystems =
        |parts: &mut EnginePieParticipants,
         round: u64,
         actor_entity: unbound_engine::core::Entity| {
            // 1. Core runtime (RNG, Clock, SpatialHashGrid, DirtySet)
            let _ = parts.core_runtime.rng_mut().next_u64();
            parts.core_runtime.clock_mut().advance_one_fixed_step();
            parts
                .core_runtime
                .spatial_2d_mut()
                .insert(round + 10, Vec2::new(3.0, 4.0));
            parts
                .core_runtime
                .dirty_mut()
                .mark(DirtyDomain::Transform, actor_entity);

            // 2. Physics
            let mut temp_world = unbound_engine::core::World::new();
            let mut temp_dirty = unbound_engine::core::DirtySet::new();
            let dyn_ent = temp_world.spawn((
                Transform::from_translation(Vec3::new(0.0, 5.0 + round as f32, 0.0)),
                RigidBody::dynamic(),
                Collider::ball(0.5),
            ));
            temp_dirty.mark(DirtyDomain::Physics, dyn_ent);
            parts
                .physics
                .world_mut()
                .sync_from_ecs(&mut temp_world, &mut temp_dirty);
            let _ = parts.physics.world_mut().step(1.0 / 60.0);

            // 3. Nav
            if let Some(grid) = parts.nav.flow_field_mut() {
                grid.set_goals(&[GridCoord::new(5, 5)]);
                grid.rebuild();
            }
            parts.nav.runtime_mut().step(1.0 / 60.0);

            // 4. Animation
            if let Some(anim) = parts.animation.skeletons_mut().first_mut() {
                let _ = anim.player.step_fixed_with_root_motion(
                    1.0 / 60.0,
                    &anim.skeleton,
                    &mut anim.pose,
                    Mat4::IDENTITY,
                    anim.root_motion_config,
                );
            }

            // 5. Audio
            parts.audio.service_mut().set_listener(AudioListenerState {
                position: Vec3::new(10.0, 2.0, -3.0),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
            let req = AudioPlayRequest::procedural(
                "pie_test_boom",
                AudioBus::WorldSfx,
                build_test_sfx_patch("boom"),
            );
            let _ = parts.audio.service_mut().play(req, round + 1);

            // 6. Assets ReloadQueue
            parts
                .assets_reload
                .queue_mut()
                .enqueue("scenes/temp_pie.scene.ron", 100 + round * 10);

            // 7. Input
            parts.input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            });
            let _ = parts.input.step_fixed_tick(round + 1, true);
            parts.input.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            });

            // 8. UI
            parts
                .ui
                .runtime_mut()
                .stack
                .set_input_source(UiInputSourceKind::Gamepad);
            parts
                .ui
                .runtime_mut()
                .arbiter
                .swallow_until_released(SwallowKey::LogicalAction(1));
            parts.ui.runtime_mut().active_view_proj = Some(Mat4::IDENTITY);
            parts.ui.runtime_mut().hud.spawn_floating_text(
                "999",
                Vec2::new(640.0, 360.0),
                Vec2::new(0.0, -20.0),
                1.0,
                HudAnimClockKind::Unscaled,
            );

            // 9. Render / Camera
            parts.render_camera.debug_queue.line(
                Vec3::ZERO,
                Vec3::new(1.0, 2.0, 3.0),
                [1.0, 0.0, 0.0, 1.0],
            );
            parts
                .render_camera
                .follow_rig
                .trigger_shake_preset(ShakePreset::HeavyHit);
            parts
                .render_camera
                .lock_rig
                .set_locked_target(Some(Vec3::new(4.0, 1.0, 4.0)));
        };

    // 连续执行 3 轮正常 PIE 进出。
    for round in 0..3_u64 {
        let mut play_app = {
            let mut participants = pie_parts.participants_mut();
            session
                .enter(
                    &editing_app,
                    &inspector_reg,
                    &asset_reg,
                    &mut participants,
                    baseline_undo_len,
                )
                .expect("enter normal PIE round")
        };
        assert_eq!(session.state(), &PieState::Playing);

        let step_outcome = session
            .step_play_guarded(&mut play_app, |app| {
                app.step_fixed_ticks(2);
            })
            .expect("step guarded play");
        assert_eq!(step_outcome, PieStepOutcome::Completed);

        dirty_all_nine_subsystems(&mut pie_parts, round, editor_actor);
        assert_ne!(
            pie_parts.layered_world_hash(&editing_app),
            pre_layered,
            "PIE mutations must visibly diverge layered hash before exit"
        );

        let current_undo_len = undo_manager
            .stack("main_scene")
            .expect("undo stack")
            .undo_len();
        let report = {
            let mut participants = pie_parts.participants_mut();
            session
                .exit(
                    &mut editing_app,
                    play_app,
                    &inspector_reg,
                    &asset_reg,
                    &mut participants,
                    current_undo_len,
                )
                .expect("exit normal PIE round")
        };

        assert!(
            report.is_zero_leak(),
            "round {round} PIE exit leaked: {report:?}"
        );
        assert!(!report.recovered_from_panic);
        assert_eq!(report.participant_count, 9);
        assert!(report.leaked_participants.is_empty());
        assert!(pie_parts.all_transient_states_clean());
        assert_eq!(pie_parts.audio.service().active_voices(), 0);
        assert_eq!(pie_parts.input.pending_queue_len(), 0);
        assert_eq!(pie_parts.assets_reload.queue().pending_len(), 0);
        assert_eq!(
            pie_parts.layered_world_hash(&editing_app),
            pre_layered,
            "round {round} LayeredWorldHash must match pre-PIE hash bit-for-bit"
        );
    }

    // 第 4 轮：注入 panic! 验证 catch_unwind 拦截与全 9 类无条件回滚。
    let mut play_app = {
        let mut participants = pie_parts.participants_mut();
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                baseline_undo_len,
            )
            .expect("enter panic PIE round")
    };

    dirty_all_nine_subsystems(&mut pie_parts, 99, editor_actor);

    let panic_outcome = session
        .step_play_guarded(&mut play_app, |_app| {
            panic!("simulated play-mode crash in PIE");
        })
        .expect("catch_unwind intercepts panic");
    assert!(matches!(panic_outcome, PieStepOutcome::Panicked { .. }));
    assert!(matches!(session.state(), PieState::Aborted { .. }));

    let current_undo_len = undo_manager
        .stack("main_scene")
        .expect("undo stack")
        .undo_len();
    let panic_report = {
        let mut participants = pie_parts.participants_mut();
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
                current_undo_len,
            )
            .expect("exit aborted PIE round")
    };

    assert!(panic_report.recovered_from_panic);
    assert!(
        panic_report.is_zero_leak(),
        "panic PIE exit leaked: {panic_report:?}"
    );
    assert_eq!(panic_report.participant_count, 9);
    assert!(panic_report.leaked_participants.is_empty());
    assert!(pie_parts.all_transient_states_clean());
    assert_eq!(pie_parts.audio.service().active_voices(), 0);
    assert_eq!(pie_parts.input.pending_queue_len(), 0);
    assert_eq!(pie_parts.assets_reload.queue().pending_len(), 0);
    assert_eq!(
        undo_manager
            .stack("main_scene")
            .expect("undo stack")
            .undo_len(),
        baseline_undo_len
    );
    assert_eq!(
        pie_parts.layered_world_hash(&editing_app),
        pre_layered,
        "post-panic LayeredWorldHash must match pre-PIE hash bit-for-bit"
    );
}

fn run_replay_scenario(
    seed: u64,
    total_ticks: u64,
    perturb_physics_at_tick: Option<u64>,
    mut replay_player: Option<&mut ReplayPlayer>,
    mut recorder: Option<&mut ReplayRecorder>,
) -> Vec<LayeredWorldHash> {
    let mut app = assemble_headless_app(seed);
    let (input_runtime, move_forward, _jump, _ctx_id) = build_gameplay_input_runtime();
    app.insert_resource(input_runtime);

    let mut flow_grid =
        FlowFieldGrid::new(12, 12, Vec2::new(-6.0, -6.0), 1.0).expect("valid flow grid");
    flow_grid.set_goals(&[GridCoord::new(10, 10)]);
    let _ = flow_grid.rebuild_if_needed(0);
    app.insert_resource(flow_grid);

    let _floor = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(20.0, 0.5, 20.0),
    ));

    let dynamic_crate = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(2.0, 3.0, 0.0)),
        RigidBody::dynamic().with_additional_mass(10.0),
        Collider::cuboid(0.5, 0.5, 0.5),
    ));

    let hero = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
        KccConfig::default(),
        KccInput::default(),
        KccState::default(),
        build_demo_animated_skeleton(),
    ));

    let mut hashes = Vec::with_capacity(total_ticks as usize);

    for tick in 1..=total_ticks {
        if let Some(player) = replay_player.as_deref_mut() {
            let snap = player.sample_tick(tick);
            if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
                input.current_snapshot = snap;
            }
        } else if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            match tick {
                5 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                }),
                25 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                }),
                35 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                }),
                50 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                }),
                _ => {}
            }
        }

        let moving = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| input.current_snapshot.is_pressed(move_forward))
            .unwrap_or(false);
        if let Ok(mut kcc_in) = app.world_mut().get_mut::<KccInput>(hero) {
            kcc_in.desired_translation = if moving {
                Vec3::new(0.0, 0.0, 0.06)
            } else {
                Vec3::ZERO
            };
        }

        // 每步推进 1 个固定 Tick（使用 DeterministicRng 同步推进模拟确定性消耗）。
        if let Some(rng) = app.resources_mut().get_mut::<DeterministicRng>() {
            let _ = rng.next_u64();
        }
        app.step_fixed_ticks(1);

        // 在固定步结束后，若命中单 tick 扰动点，仅向动态刚体注入 1e-4 速度扰动，
        // 使首个漂移精确归因至 physics 子层并在后续 tick 传播至 ECS。
        if perturb_physics_at_tick == Some(tick)
            && let Some(physics) = app.resources_mut().get_mut::<PhysicsWorld>()
        {
            let cur_vel = physics
                .body_linear_velocity(dynamic_crate)
                .unwrap_or(Vec3::ZERO);
            let _ =
                physics.set_linear_velocity(dynamic_crate, cur_vel + Vec3::new(1.0e-4, 0.0, 0.0));
        }

        let layered = compute_layered_world_hash(&app);
        assert!(layered.verify_world_hash());

        if let Some(rec) = recorder.as_deref_mut() {
            let snap = app
                .resources()
                .get::<InputRuntime>()
                .map(|input| input.current_snapshot.clone())
                .unwrap_or_default();
            rec.record_tick(&snap).expect("record tick into replay");
            if tick % 10 == 0 {
                rec.record_layered_checkpoint(tick, layered)
                    .expect("record layered checkpoint");
            }
        }

        hashes.push(layered);
    }

    hashes
}

#[test]
fn replay_recording_dual_run_bit_exact_and_single_tick_bisect_divergence() {
    const SEED: u64 = 0xD00D_2026_0011;
    const TOTAL_TICKS: u64 = 60;
    const PERTURB_TICK: u64 = 37;

    // 初始 0-tick 基准哈希。
    let initial_app = assemble_headless_app(SEED);
    let initial_layered = compute_layered_world_hash(&initial_app);

    // 1. 首跑录制 .replay（含每 10 Tick 分层检查点）。
    let header =
        ReplayHeader::new_layered(SEED, "0.1.0", "headless_arena", 60, initial_layered, 10);
    let mut recorder = ReplayRecorder::new(header);
    let baseline_hashes = run_replay_scenario(SEED, TOTAL_TICKS, None, None, Some(&mut recorder));
    let final_layered = *baseline_hashes.last().expect("non-empty hashes");
    let replay_file = recorder.finish_layered(TOTAL_TICKS, final_layered);

    // 验证 .replay 二进制序列化与反序列化往返无损。
    let bytes = replay_file.expect("finish replay recording").to_bytes();
    let decoded = ReplayFile::from_bytes(&bytes).expect("decode replay binary");
    assert_eq!(decoded.header.seed, SEED);
    assert_eq!(decoded.checkpoints.len(), 6);

    // 2. 双跑复现并校验全部 60 Tick 的 6 子层 LayeredWorldHash 位精确一致。
    let second_run_hashes = run_replay_scenario(SEED, TOTAL_TICKS, None, None, None);
    assert_eq!(baseline_hashes.len(), second_run_hashes.len());
    for (idx, (a, b)) in baseline_hashes
        .iter()
        .zip(second_run_hashes.iter())
        .enumerate()
    {
        assert_eq!(
            a,
            b,
            "dual run LayeredWorldHash diverged at tick {}",
            idx + 1
        );
    }

    // 通过 ReplayPlayer 校验全部检查点与终态哈希。
    let player = ReplayPlayer::new(decoded);
    for tick in (10..=TOTAL_TICKS).step_by(10) {
        let actual = &second_run_hashes[(tick - 1) as usize];
        player
            .verify_layered_checkpoint(tick, actual)
            .expect("layered checkpoint must match bit-for-bit");
    }
    player
        .verify_final_layered(second_run_hashes.last().expect("final hash"))
        .expect("final layered hash must match bit-for-bit");

    // 3. 在第 37 Tick 注入单次 1e-4 物理速度扰动，使用 ReplayBisector O(log N) 定位首帧失步与归因。
    let perturbed_hashes = run_replay_scenario(SEED, TOTAL_TICKS, Some(PERTURB_TICK), None, None);
    let report: DivergenceReport = ReplayBisector::bisect_tick_range(
        1,
        TOTAL_TICKS,
        |tick| baseline_hashes[(tick - 1) as usize],
        |tick| perturbed_hashes[(tick - 1) as usize],
    )
    .expect("bisect must succeed")
    .expect("must detect injected physics divergence");

    assert_eq!(report.first_divergent_tick, PERTURB_TICK);
    assert_eq!(report.first_divergent_subsystem, "physics");
    assert!(
        report.replay_evaluations <= 8,
        "expected O(log N) evaluations <= 8, got {}",
        report.replay_evaluations
    );
    assert!(
        report
            .divergent_layers
            .iter()
            .any(|layer| layer.layer == "physics"),
        "divergent_layers must include physics: {:?}",
        report.divergent_layers
    );

    // 验证 DivergenceReport JSON 与 RON 确定性往返序列化。
    let json = report.to_json().expect("serialize report json");
    let from_json = DivergenceReport::from_json(&json).expect("deserialize report json");
    assert_eq!(from_json, report);

    let ron_str = report.to_ron().expect("serialize report ron");
    let from_ron = DivergenceReport::from_ron(&ron_str).expect("deserialize report ron");
    assert_eq!(from_ron, report);
}

#[test]
fn dual_genre_vertical_slices_exist_and_keep_gameplay_out_of_engine_crates() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let swarm_example = manifest_dir.join("examples").join("swarm_slice.rs");
    let diorama_example = manifest_dir.join("examples").join("diorama_slice.rs");
    assert!(
        swarm_example.is_file(),
        "swarm_slice.rs example must exist under crates/unbound-engine/examples/"
    );
    assert!(
        diorama_example.is_file(),
        "diorama_slice.rs example must exist under crates/unbound-engine/examples/"
    );

    let forbidden_demo_symbols = [
        concat!("Swarm", "Unit"),
        concat!("HeroCombat", "State"),
        concat!("DioramaPuzzle", "State"),
        concat!("DioramaProp", "Marker"),
    ];
    let facade_src = manifest_dir.join("src");
    for entry in std::fs::read_dir(&facade_src).expect("read facade src dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = std::fs::read_to_string(&path).expect("read facade source");
        for symbol in forbidden_demo_symbols {
            assert!(
                !content.contains(symbol),
                "demo gameplay symbol `{symbol}` must not leak into {}",
                path.display()
            );
        }
    }
}
