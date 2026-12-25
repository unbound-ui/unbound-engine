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

#[test]
fn m3_debug_viz_bridge_toggles_finite_and_pie_reset() {
    use unbound_engine::nav::{NavMeshBakeConfig, NavMeshInputGeometry, bake_navmesh};
    use unbound_engine::render::DebugWireframeQueue;
    use unbound_engine::{
        DebugVizBridgeToggles, FlowFieldDebugVizConfig, KccDebugVizParams, NavAnimationLinkViz,
        SpringArmDebugVizParams, emit_flow_field_debug_wireframe, emit_kcc_debug_wireframe,
        emit_navmesh_debug_wireframe, emit_spring_arm_debug_wireframe,
    };

    let kcc_config = KccConfig::default();
    let kcc_state = KccState {
        grounded: true,
        last_platform_delta: Vec3::new(0.25, 0.0, -0.15),
        ..KccState::default()
    };
    let kcc_params = KccDebugVizParams {
        center: Vec3::new(0.0, 1.0, 0.0),
        half_height: 0.5,
        radius: 0.35,
        ground_normal: Some(Vec3::new(0.1, 0.99, 0.0)),
    };

    let spring_arm = SpringArmState::new(SpringArmConfig {
        desired_arm_len: 5.0,
        min_arm_len: 0.6,
        return_speed: 6.0,
        probe_radius: 0.25,
    });
    let spring_params = SpringArmDebugVizParams {
        anchor: Vec3::new(0.0, 1.6, 0.0),
        arm_direction: Vec3::NEG_Z,
        occlusion_hit_distance: Some(2.1),
    };

    let mut nav_geom = NavMeshInputGeometry::new();
    nav_geom.add_horizontal_plate(-6.0, 6.0, -6.0, 6.0, 0.0);
    let navmesh = bake_navmesh(&nav_geom, &NavMeshBakeConfig::default()).expect("bake navmesh");
    assert!(navmesh.polygon_count() > 0);
    let links = [NavAnimationLinkViz {
        start_edge: (Vec3::new(-1.0, 0.0, 0.0), Vec3::new(1.0, 0.0, 0.0)),
        end_edge: (Vec3::new(-1.0, 1.5, 2.0), Vec3::new(1.0, 1.5, 2.0)),
        bidirectional: true,
    }];

    let mut flow_grid = FlowFieldGrid::new(8, 8, Vec2::ZERO, 1.0).expect("valid 8x8 flow grid");
    flow_grid.fill_rect_blocked(GridCoord::new(0, 0), GridCoord::new(2, 2), true);
    flow_grid.set_blocked(GridCoord::new(0, 0), false);
    flow_grid.set_goals(&[GridCoord::new(6, 6)]);
    flow_grid.rebuild();
    let flow_cfg = FlowFieldDebugVizConfig::default();

    let mut queue = DebugWireframeQueue::new();
    let disabled = DebugVizBridgeToggles::new();
    assert!(!disabled.any_enabled());

    assert_eq!(
        emit_kcc_debug_wireframe(&mut queue, &disabled, &kcc_params, &kcc_config, &kcc_state),
        0
    );
    assert_eq!(
        emit_spring_arm_debug_wireframe(&mut queue, &disabled, &spring_arm, &spring_params),
        0
    );
    assert_eq!(
        emit_navmesh_debug_wireframe(&mut queue, &disabled, &navmesh, &links, 0.05),
        0
    );
    assert_eq!(
        emit_flow_field_debug_wireframe(&mut queue, &disabled, &flow_grid, &flow_cfg),
        0
    );
    assert_eq!(queue.vertices().len(), 0);

    #[cfg(any(feature = "debug-overlay", feature = "editor"))]
    let enabled = {
        let inspector_toggles = unbound_engine::inspector::DebugVizToggles {
            physics_kcc: true,
            camera_arm: true,
            navmesh: true,
            flow_field: true,
            skin_bounds: false,
        };
        let converted: DebugVizBridgeToggles = inspector_toggles.into();
        let roundtrip: unbound_engine::inspector::DebugVizToggles = converted.into();
        assert_eq!(roundtrip, inspector_toggles);
        converted
    };
    #[cfg(not(any(feature = "debug-overlay", feature = "editor")))]
    let enabled = DebugVizBridgeToggles::all_enabled();

    assert!(enabled.any_enabled());

    let kcc_verts =
        emit_kcc_debug_wireframe(&mut queue, &enabled, &kcc_params, &kcc_config, &kcc_state);
    let arm_verts =
        emit_spring_arm_debug_wireframe(&mut queue, &enabled, &spring_arm, &spring_params);
    let nav_verts = emit_navmesh_debug_wireframe(&mut queue, &enabled, &navmesh, &links, 0.05);
    let flow_verts = emit_flow_field_debug_wireframe(&mut queue, &enabled, &flow_grid, &flow_cfg);

    assert!(kcc_verts > 0, "KCC wireframe must emit vertices");
    assert!(arm_verts > 0, "spring-arm wireframe must emit vertices");
    assert!(nav_verts > 0, "navmesh wireframe must emit vertices");
    assert!(flow_verts > 0, "flow-field wireframe must emit vertices");
    assert_eq!(
        queue.vertices().len(),
        kcc_verts + arm_verts + nav_verts + flow_verts
    );

    // Non-finite inputs must be safely ignored without injecting NaN/Inf vertices.
    let bad_kcc = KccDebugVizParams {
        center: Vec3::new(f32::NAN, 1.0, 0.0),
        half_height: 0.5,
        radius: 0.35,
        ground_normal: None,
    };
    assert_eq!(
        emit_kcc_debug_wireframe(&mut queue, &enabled, &bad_kcc, &kcc_config, &kcc_state),
        0
    );

    for vertex in queue.vertices() {
        assert!(
            vertex.position.iter().all(|c| c.is_finite()),
            "vertex position must be finite: {:?}",
            vertex.position
        );
        assert!(
            vertex.color.iter().all(|c| c.is_finite()),
            "vertex color must be finite: {:?}",
            vertex.color
        );
    }

    queue.reset_for_pie();
    assert!(queue.vertices().is_empty());
    assert_eq!(queue.line_count(), 0);
    assert!(queue.is_enabled());
}

#[cfg(feature = "editor")]
#[test]
fn m3_editor_controller_nine_pie_participants_normal_and_panic_zero_leak() {
    use unbound_engine::inspector::{EditorController, EditorHealth, PlayStepGateOutcome};

    let (inspector_reg, asset_reg) = build_test_registries();
    let mut editing_app = EngineApp::new();
    let editor_actor = editing_app.world_mut().spawn((
        EntityName::new("M3EditorHero"),
        ActorMarker {
            position: Vec3::new(1.0, 2.0, 3.0),
            speed: 5.0,
            active: true,
        },
    ));

    let mut controller = EditorController::new("m3_editor_scene");
    controller.sync_hierarchy(editing_app.world());
    let _drag_key = controller
        .begin_gizmo_drag(editor_actor, "ActorMarker", "speed")
        .expect("begin baseline gizmo drag");
    controller
        .update_gizmo_drag(
            editing_app.world_mut(),
            &inspector_reg,
            editor_actor,
            FieldValue::F32(7.5),
        )
        .expect("update baseline gizmo drag");
    assert!(controller.end_gizmo_drag().is_some());
    assert_eq!(controller.undo_len(), 1);
    controller.bind_observer_viewport(1, "main_observer");

    let mut pie_parts = EnginePieParticipants::new_headless(0xE017_0005);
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

    let dirty_all_nine =
        |parts: &mut EnginePieParticipants, round: u64, actor: unbound_engine::core::Entity| {
            let _ = parts.core_runtime.rng_mut().next_u64();
            parts.core_runtime.clock_mut().advance_one_fixed_step();
            parts
                .core_runtime
                .spatial_2d_mut()
                .insert(round + 20, Vec2::new(2.0, 5.0));
            parts
                .core_runtime
                .dirty_mut()
                .mark(DirtyDomain::Transform, actor);

            let mut temp_world = unbound_engine::core::World::new();
            let mut temp_dirty = unbound_engine::core::DirtySet::new();
            let dyn_ent = temp_world.spawn((
                Transform::from_translation(Vec3::new(0.0, 4.0 + round as f32, 0.0)),
                RigidBody::dynamic(),
                Collider::ball(0.5),
            ));
            temp_dirty.mark(DirtyDomain::Physics, dyn_ent);
            parts
                .physics
                .world_mut()
                .sync_from_ecs(&mut temp_world, &mut temp_dirty);
            let _ = parts.physics.world_mut().step(1.0 / 60.0);

            if let Some(grid) = parts.nav.flow_field_mut() {
                grid.set_goals(&[GridCoord::new(6, 6)]);
                grid.rebuild();
            }
            parts.nav.runtime_mut().step(1.0 / 60.0);

            if let Some(anim) = parts.animation.skeletons_mut().first_mut() {
                let _ = anim.player.step_fixed_with_root_motion(
                    1.0 / 60.0,
                    &anim.skeleton,
                    &mut anim.pose,
                    Mat4::IDENTITY,
                    anim.root_motion_config,
                );
            }

            parts.audio.service_mut().set_listener(AudioListenerState {
                position: Vec3::new(5.0, 1.0, -2.0),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
            let req = AudioPlayRequest::procedural(
                "m3_pie_sfx",
                AudioBus::WorldSfx,
                build_test_sfx_patch("m3_boom"),
            );
            let _ = parts.audio.service_mut().play(req, round + 1);

            parts
                .assets_reload
                .queue_mut()
                .enqueue("scenes/m3_pie.scene.ron", 200 + round * 10);

            parts.input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            });
            let _ = parts.input.step_fixed_tick(round + 1, true);
            parts.input.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            });

            parts
                .ui
                .runtime_mut()
                .stack
                .set_input_source(UiInputSourceKind::Gamepad);
            parts
                .ui
                .runtime_mut()
                .arbiter
                .swallow_until_released(SwallowKey::LogicalAction(2));
            parts.ui.runtime_mut().active_view_proj = Some(Mat4::IDENTITY);
            parts.ui.runtime_mut().hud.spawn_floating_text(
                "42",
                Vec2::new(320.0, 180.0),
                Vec2::new(0.0, -10.0),
                0.8,
                HudAnimClockKind::Unscaled,
            );

            parts.render_camera.debug_queue.line(
                Vec3::ZERO,
                Vec3::new(2.0, 1.0, 0.0),
                [0.2, 0.9, 0.4, 1.0],
            );
            parts
                .render_camera
                .follow_rig
                .trigger_shake_preset(ShakePreset::LightHit);
            parts
                .render_camera
                .lock_rig
                .set_locked_target(Some(Vec3::new(3.0, 1.0, 2.0)));
        };

    // Round 1: Normal PIE entry, viewport observation, 9-state mutation, and clean exit.
    let mut play_app = {
        let mut participants = pie_parts.participants_mut();
        controller
            .enter_pie(&editing_app, &inspector_reg, &asset_reg, &mut participants)
            .expect("enter normal PIE via EditorController")
    };
    assert!(controller.is_playing());

    let step_res = controller
        .step_play_guarded(&mut play_app, |app| {
            app.step_fixed_ticks(2);
        })
        .expect("step normal play tick");
    assert_eq!(step_res, PlayStepGateOutcome::Stepped);

    let obs = controller
        .observe_play_viewport(1, &play_app, &inspector_reg)
        .expect("observe play viewport");
    assert_eq!(obs.viewport_id, 1);
    assert_eq!(obs.entities.len(), 1);
    assert_eq!(controller.undo_len(), 1);

    dirty_all_nine(&mut pie_parts, 1, editor_actor);
    assert_ne!(pie_parts.layered_world_hash(&editing_app), pre_layered);

    let normal_exit = {
        let mut participants = pie_parts.participants_mut();
        controller
            .exit_pie(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                &mut participants,
            )
            .expect("exit normal PIE via EditorController")
    };
    assert!(
        normal_exit.report.is_zero_leak(),
        "normal PIE exit leaked: {:?}",
        normal_exit.report
    );
    assert!(!normal_exit.report.recovered_from_panic);
    assert_eq!(normal_exit.report.participant_count, 9);
    assert_eq!(normal_exit.health, EditorHealth::Healthy);
    assert!(!normal_exit.forced_taint_reload);
    assert!(pie_parts.all_transient_states_clean());
    assert_eq!(pie_parts.layered_world_hash(&editing_app), pre_layered);

    // Round 2: Panic at tick k=3 during play; verify catch_unwind halt and zero-leak rollback.
    let mut play_app_panic = {
        let mut participants = pie_parts.participants_mut();
        controller
            .enter_pie(&editing_app, &inspector_reg, &asset_reg, &mut participants)
            .expect("enter panic PIE via EditorController")
    };

    const PANIC_TICK: u64 = 3;
    for tick in 1..PANIC_TICK {
        let res = controller
            .step_play_guarded(&mut play_app_panic, |app| {
                app.step_fixed_ticks(1);
            })
            .expect("step pre-panic tick");
        assert_eq!(res, PlayStepGateOutcome::Stepped, "tick {tick} must step");
    }

    dirty_all_nine(&mut pie_parts, PANIC_TICK, editor_actor);

    let panic_outcome = controller
        .step_play_guarded(&mut play_app_panic, |_app| {
            panic!("simulated crash at tick {PANIC_TICK}");
        })
        .expect("catch_unwind intercepts play panic");
    assert!(matches!(
        panic_outcome,
        PlayStepGateOutcome::Panicked { .. }
    ));
    assert!(matches!(controller.pie_state(), PieState::Aborted { .. }));

    let halted_outcome = controller
        .step_play_guarded(&mut play_app_panic, |_app| {
            panic!("must not execute while aborted");
        })
        .expect("halted gate returns Ok(Halted)");
    assert!(matches!(halted_outcome, PlayStepGateOutcome::Halted { .. }));

    let panic_exit = {
        let mut participants = pie_parts.participants_mut();
        controller
            .exit_pie(
                &mut editing_app,
                play_app_panic,
                &inspector_reg,
                &asset_reg,
                &mut participants,
            )
            .expect("exit panicked PIE via EditorController")
    };
    assert!(panic_exit.report.recovered_from_panic);
    assert!(
        panic_exit.report.is_zero_leak(),
        "panic PIE exit leaked: {:?}",
        panic_exit.report
    );
    assert_eq!(panic_exit.report.participant_count, 9);
    assert_eq!(panic_exit.health, EditorHealth::Healthy);
    assert!(!panic_exit.forced_taint_reload);
    assert!(pie_parts.all_transient_states_clean());
    assert_eq!(controller.undo_len(), 1);
    assert_eq!(pie_parts.layered_world_hash(&editing_app), pre_layered);
}

fn run_m3_bisect_scenario(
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
                10 | 52 | 71 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                }),
                28 | 74 | 90 => input.push_raw(RawInputEvent::Key {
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

        if let Some(rng) = app.resources_mut().get_mut::<DeterministicRng>() {
            let _ = rng.next_u64();
        }
        app.step_fixed_ticks(1);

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
fn m3_replay_bisector_repro_window_and_input_window_roundtrip() {
    use unbound_engine_inspector::{HashLayer, format_input_window};

    const SEED: u64 = 0xB15E_C720_2605;
    const TOTAL_TICKS: u64 = 100;
    const PERTURB_TICK: u64 = 75;

    let initial_app = assemble_headless_app(SEED);
    let initial_layered = compute_layered_world_hash(&initial_app);
    let header =
        ReplayHeader::new_layered(SEED, "0.1.0", "m3_bisect_arena", 60, initial_layered, 10);
    let mut recorder = ReplayRecorder::new(header);

    let baseline_hashes =
        run_m3_bisect_scenario(SEED, TOTAL_TICKS, None, None, Some(&mut recorder));
    let final_layered = *baseline_hashes.last().expect("non-empty baseline hashes");
    let full_replay = recorder
        .finish_layered(TOTAL_TICKS, final_layered)
        .expect("finish full layered replay");

    let perturbed_hashes =
        run_m3_bisect_scenario(SEED, TOTAL_TICKS, Some(PERTURB_TICK), None, None);

    let report = ReplayBisector::bisect_tick_range(
        1,
        TOTAL_TICKS,
        |tick| baseline_hashes[(tick - 1) as usize],
        |tick| perturbed_hashes[(tick - 1) as usize],
    )
    .expect("bisect must succeed")
    .expect("must detect 1e-4 physics perturbation");

    assert_eq!(report.first_divergent_tick, PERTURB_TICK);
    assert_eq!(
        report.first_divergent_subsystem,
        HashLayer::Physics.as_str()
    );
    let exact_diffs = baseline_hashes[(PERTURB_TICK - 1) as usize]
        .diff_layers(&perturbed_hashes[(PERTURB_TICK - 1) as usize]);
    assert_eq!(exact_diffs[0].layer, HashLayer::Physics);

    // Extract [T*-5, T*] input window and attach to DivergenceReport.
    let window_entries = full_replay.extract_input_window(PERTURB_TICK - 5, PERTURB_TICK);
    assert!(
        !window_entries.is_empty(),
        "expected recorded input events inside [T*-5, T*]"
    );
    assert!(
        window_entries
            .iter()
            .all(|entry| entry.tick >= PERTURB_TICK - 5 && entry.tick <= PERTURB_TICK)
    );
    let input_summary = format_input_window(PERTURB_TICK, |tick| {
        let count = window_entries
            .iter()
            .filter(|entry| entry.tick == tick)
            .count();
        format!("events={count}")
    });
    assert_eq!(input_summary.len(), 6);
    let enriched_report = report.with_input_window(input_summary);
    let roundtrip_json = enriched_report.to_json().expect("serialize report json");
    assert_eq!(
        DivergenceReport::from_json(&roundtrip_json).expect("deserialize report json"),
        enriched_report
    );

    // Slice minimal [T*-60, T*+10] repro fixture and verify replay reproduces the exact divergence.
    let repro_replay = full_replay
        .slice_repro_window(PERTURB_TICK, 60, 10)
        .expect("slice [T*-60, T*+10] repro window");
    assert_eq!(repro_replay.final_tick, PERTURB_TICK + 10);
    assert!(
        repro_replay
            .checkpoints
            .iter()
            .all(|cp| cp.tick >= PERTURB_TICK - 60 && cp.tick <= PERTURB_TICK + 10)
    );

    let repro_bytes = repro_replay.to_bytes();
    let decoded_repro = ReplayFile::from_bytes(&repro_bytes).expect("decode sliced repro replay");
    assert_eq!(decoded_repro.final_tick, PERTURB_TICK + 10);

    let mut clean_player = ReplayPlayer::new(decoded_repro.clone());
    let repro_clean_hashes = run_m3_bisect_scenario(
        SEED,
        decoded_repro.final_tick,
        None,
        Some(&mut clean_player),
        None,
    );

    let mut perturbed_player = ReplayPlayer::new(decoded_repro.clone());
    let repro_perturbed_hashes = run_m3_bisect_scenario(
        SEED,
        decoded_repro.final_tick,
        Some(PERTURB_TICK),
        Some(&mut perturbed_player),
        None,
    );

    let repro_report = ReplayBisector::bisect_tick_range(
        1,
        decoded_repro.final_tick,
        |tick| repro_clean_hashes[(tick - 1) as usize],
        |tick| repro_perturbed_hashes[(tick - 1) as usize],
    )
    .expect("repro bisect must succeed")
    .expect("repro fixture must reproduce physics divergence");

    assert_eq!(repro_report.first_divergent_tick, PERTURB_TICK);
    assert_eq!(
        repro_report.first_divergent_subsystem,
        HashLayer::Physics.as_str()
    );
}

#[test]
fn layered_world_hash_and_pie_participant_cover_layer_mask_and_material_handle() {
    use unbound_engine::core::PieParticipant;
    use unbound_engine::render::{
        MaterialHandle, MeshId, RenderLayerMask, RenderMesh, RetainedRenderWorld, VisibilityPolicy,
    };

    let mut app = assemble_headless_app(0x2026_0203);
    let initial_mask = RenderLayerMask::layer(0) | RenderLayerMask::layer(48);
    let initial_mat = MaterialHandle::new(11);
    let entity = app.world_mut().spawn((
        Transform::from_xyz(1.0, 0.0, 2.0),
        RenderMesh::new(MeshId::new(3)),
        initial_mask,
        initial_mat,
    ));
    app.dirty_mut().mark(DirtyDomain::Render, entity);
    app.step_fixed_ticks(1);

    let hash_baseline = compute_layered_world_hash(&app);
    assert!(hash_baseline.verify_world_hash());

    // 1. 仅修改 RenderLayerMask：ecs_hash 与 world_hash 必须灵敏变化。
    *app.world_mut()
        .get_mut::<RenderLayerMask>(entity)
        .expect("layer mask") = RenderLayerMask::layer(55);
    app.dirty_mut().mark(DirtyDomain::Render, entity);
    app.step_fixed_ticks(1);
    let hash_after_layer = compute_layered_world_hash(&app);
    assert_ne!(hash_after_layer.ecs_hash, hash_baseline.ecs_hash);
    assert_ne!(hash_after_layer.world_hash, hash_baseline.world_hash);

    // 2. 仅修改 MaterialHandle：ecs_hash 与 world_hash 必须再次变化。
    *app.world_mut()
        .get_mut::<MaterialHandle>(entity)
        .expect("material handle") = MaterialHandle::new(77);
    app.dirty_mut().mark(DirtyDomain::Render, entity);
    app.step_fixed_ticks(1);
    let hash_after_mat = compute_layered_world_hash(&app);
    assert_ne!(hash_after_mat.ecs_hash, hash_after_layer.ecs_hash);
    assert_ne!(hash_after_mat.world_hash, hash_after_layer.world_hash);

    // 3. 验证 RenderCameraPieParticipant 完整覆盖 RetainedRenderWorld 中的层掩码与材质句柄回滚。
    let mut pie_render = unbound_engine::RenderCameraPieParticipant::new();
    let mut dirty = unbound_engine::core::DirtySet::new();
    dirty.mark(DirtyDomain::Render, entity);
    let policy = VisibilityPolicy::new();
    let _ = pie_render
        .retained
        .extract_dirty(app.world(), &mut dirty, &policy, 1.0);
    let pre_pie_hash = pie_render.state_hash();
    assert_eq!(
        pie_render.retained.layer_mask_of(entity),
        Some(RenderLayerMask::layer(55))
    );
    assert_eq!(
        pie_render.retained.material_handle_of(entity),
        Some(MaterialHandle::new(77))
    );

    pie_render.capture_pie_snapshot();

    // PIE 期间仅在原位修改实体层掩码与材质句柄（保持实例总数不变，检验 state_hash 深度覆盖）。
    *app.world_mut()
        .get_mut::<RenderLayerMask>(entity)
        .expect("layer mask") = RenderLayerMask::layer(62);
    *app.world_mut()
        .get_mut::<MaterialHandle>(entity)
        .expect("material handle") = MaterialHandle::new(303);
    dirty.mark(DirtyDomain::Render, entity);
    let _ = pie_render
        .retained
        .extract_dirty(app.world(), &mut dirty, &policy, 1.0);
    assert_eq!(pie_render.retained.len(), 1);
    assert_ne!(
        pie_render.state_hash(),
        pre_pie_hash,
        "in-place RenderLayerMask/MaterialHandle mutation must change RenderCameraPieParticipant::state_hash"
    );

    pie_render.reset_pie_state();
    assert!(pie_render.retained.is_empty());

    pie_render.restore_pie_snapshot();
    assert_eq!(pie_render.state_hash(), pre_pie_hash);
    assert_eq!(
        pie_render.retained.layer_mask_of(entity),
        Some(RenderLayerMask::layer(55))
    );
    assert_eq!(
        pie_render.retained.material_handle_of(entity),
        Some(MaterialHandle::new(77))
    );

    // 验证 RetainedRenderWorld 资源本身也被 compute_ecs_layer_hash 纳入（清空保留世界后 ecs_hash 变化）。
    let hash_before_clear = compute_layered_world_hash(&app);
    app.resources_mut()
        .get_mut::<RetainedRenderWorld>()
        .expect("retained resource")
        .clear();
    let hash_after_clear = compute_layered_world_hash(&app);
    assert_ne!(hash_before_clear.ecs_hash, hash_after_clear.ecs_hash);
}
