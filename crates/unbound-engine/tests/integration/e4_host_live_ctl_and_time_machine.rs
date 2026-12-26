use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use unbound_engine::animation::{
    AnimatedSkeleton, AnimationClip, AnimationPlayer, Ease, Interpolation, Joint, JointChannel,
    JointTransform, PlaybackMode, RootMotionConfig, Skeleton, Tween, TweenLoopMode, TweenPlayer,
    TweenTarget, TweenValue, Vec3Track,
};
use unbound_engine::assets::ComponentRegistry;
use unbound_engine::audio::{AudioService, BusDuckingPreset, MixerSnapshotPreset};
use unbound_engine::core::{
    DirtyDomain, DirtySet, EvictionPolicy, HashLayer, LayeredWorldHash, Mat4, PieParticipant, Quat,
    TimeMachineParticipant, TimelineConfig, Transform, Vec2, Vec3, World,
};
use unbound_engine::input::{InputRuntime, KeyCode, RawInputEvent};
use unbound_engine::nav::{
    FlowFieldGrid, GridCoord, NavRuntime, ScheduledEntity, StaggeredScheduler,
};
use unbound_engine::physics::{Collider, PhysicsWorld, RigidBody};
use unbound_engine::pie::{
    EnginePieParticipants, NavPieParticipant, PieTimeMachineAdapter, UiPieParticipant,
};
use unbound_engine::ui::{UiInputSourceKind, UiRuntime};
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};
use unbound_engine_inspector::live_ctl::{
    CtlCommand, LiveCtlConfig, LiveCtlDispatcher, LoopbackCtlClient, LoopbackCtlServer,
    TimeMachineSeekParams, TimeMachineSnapshotParams, TimeMachineStepParams,
};
use unbound_engine_inspector::{HeadlessInspector, InspectorComponentRegistry, PieSession};

fn build_test_skeleton() -> AnimatedSkeleton {
    let root = Joint::new("root", None, JointTransform::IDENTITY, Mat4::IDENTITY);
    let tip = Joint::new(
        "tip",
        Some(0),
        JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::from_translation(Vec3::new(0.0, -1.0, 0.0)),
    );
    let skeleton = Skeleton::new(vec![root, tip]).expect("valid 2-joint skeleton");
    let track = Vec3Track::new_linear_or_step(
        vec![0.0, 1.0],
        vec![Vec3::ZERO, Vec3::new(1.0, 0.0, 0.0)],
        Interpolation::Linear,
    )
    .expect("valid track");
    let mut channels = BTreeMap::new();
    channels.insert(
        0,
        JointChannel {
            joint_index: 0,
            translation: Some(track),
            rotation: None,
            scale: None,
        },
    );
    let clip = AnimationClip::new("stride", 1.0, channels).expect("valid clip");
    let mut player = AnimationPlayer::new(vec![clip]);
    let base_layer = player.add_layer("base", 1.0, None);
    player
        .play(base_layer, 0, PlaybackMode::Loop, 1.0)
        .expect("play stride clip");
    AnimatedSkeleton::new(skeleton, player).with_root_motion(RootMotionConfig::new(0))
}

fn build_test_tween_player() -> TweenPlayer {
    let mut player = TweenPlayer::new();
    let tween = Tween::new(
        TweenTarget::UniformScale,
        TweenValue::Scalar(1.0),
        TweenValue::Scalar(2.5),
        1.0,
        Ease::Linear,
        TweenLoopMode::Once,
    )
    .expect("valid scalar tween");
    player.add(tween);
    player
}

#[test]
fn all_engine_pie_participants_time_machine_roundtrip_zero_drift() {
    let mut engine = EnginePieParticipants::new_headless(0xE4B0_0001);

    // Populate Physics
    {
        let mut temp_world = World::new();
        let mut temp_dirty = DirtySet::new();
        let ent = temp_world.spawn((
            Transform::from_translation(Vec3::new(0.0, 12.0, 0.0)),
            RigidBody::dynamic(),
            Collider::ball(0.5),
        ));
        temp_dirty.mark(DirtyDomain::Physics, ent);
        engine
            .physics
            .world_mut()
            .sync_from_ecs(&mut temp_world, &mut temp_dirty);
    }

    // Populate Nav (NavRuntime + FlowFieldGrid + StaggeredScheduler)
    let mut flow = FlowFieldGrid::new(6, 6, Vec2::ZERO, 1.0).expect("valid 6x6 flow field");
    flow.set_goals(&[GridCoord::new(5, 5)]);
    flow.rebuild_if_needed(0);
    engine.nav = NavPieParticipant::new(0.4).with_flow_field(flow);

    // Populate Animation (AnimatedSkeleton + TweenPlayer)
    engine.animation.push_skeleton(build_test_skeleton());
    engine
        .animation
        .push_tween_player(build_test_tween_player());

    // Populate Audio
    engine.audio.service_mut().register_standard_mixer_presets();
    engine
        .audio
        .service_mut()
        .register_standard_ducking_presets();

    // Populate UI
    engine
        .ui
        .runtime_mut()
        .set_viewport(Vec2::new(1280.0, 720.0));
    engine
        .ui
        .runtime_mut()
        .sync_prompt_glyph_source(UiInputSourceKind::KeyboardMouse);

    assert_eq!(
        engine.ui.state_hash(),
        <UiRuntime as PieParticipant>::state_hash(engine.ui.runtime()),
        "UiPieParticipant::state_hash must delegate directly to UiRuntime::time_machine_hash"
    );

    let cfg = TimelineConfig::new(3, 8, 4 * 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut adapter = PieTimeMachineAdapter::new(1, cfg).expect("valid timeline config");

    // Capture baseline tick 0 across all 5 primary layers + audio + ui
    let _ = adapter
        .capture_engine_keyframe(0, &mut engine)
        .expect("capture tick 0 keyframe");
    assert_eq!(adapter.audio_snapshot_count(), 1);
    assert_eq!(adapter.ui_snapshot_count(), 1);
    assert!(adapter.audio_snapshot_at(0).is_some());
    assert!(adapter.ui_snapshot_at(0).is_some());

    let tick0_core = engine.core_runtime.state_hash();
    let tick0_physics = engine.physics.state_hash();
    let tick0_nav = engine.nav.state_hash();
    let tick0_input = engine.input.state_hash();
    let tick0_anim = engine.animation.state_hash();
    let tick0_audio = engine.audio.state_hash();
    let tick0_ui = engine.ui.state_hash();

    let sched_candidates = [
        ScheduledEntity::new(1, 0),
        ScheduledEntity::new(2, 0),
        ScheduledEntity::new(3, 0),
    ];

    // Advance all 7 subsystems to tick 3
    for tick in 1..=3_u64 {
        let _ = engine.core_runtime.rng_mut().next_u64();
        engine
            .core_runtime
            .clock_mut()
            .accumulator_state_mut()
            .advance_one_fixed_step();
        let dt = engine.core_runtime.clock().fixed_dt();
        let _ = engine.physics.world_mut().step(dt);
        if let Some(grid) = engine.nav.flow_field_mut() {
            grid.set_goals(&[GridCoord::new(tick as u32, 4)]);
            grid.rebuild_if_needed(tick);
        }
        let _ = engine
            .nav
            .scheduler_mut()
            .select_next_due_entities(&sched_candidates);
        engine.input.push_raw(RawInputEvent::Key {
            code: KeyCode::KeyW,
            pressed: tick % 2 == 1,
        });
        let _ = engine.input.step_fixed_tick(tick, true);
        for skel in engine.animation.skeletons_mut() {
            let _ = skel.player.step_fixed_with_root_motion(
                dt,
                &skel.skeleton,
                &mut skel.pose,
                Mat4::IDENTITY,
                skel.root_motion,
            );
        }
        for tween in engine.animation.tweens_mut() {
            tween.advance_all(dt);
        }
        if tick == 2 {
            let _ = engine
                .audio
                .service_mut()
                .activate_mixer_preset(MixerSnapshotPreset::Underwater, 0.25);
        }
        engine.audio.service_mut().advance_sim_tick(tick);
        engine
            .ui
            .runtime_mut()
            .sync_prompt_glyph_source(UiInputSourceKind::Gamepad);
        engine.ui.runtime_mut().step_animations(dt, dt);

        let _ = adapter
            .record_engine_tick(tick, &mut engine)
            .expect("record engine tick");
    }

    assert_eq!(adapter.audio_snapshot_count(), 2);
    assert_eq!(adapter.ui_snapshot_count(), 2);

    let tick3_core = engine.core_runtime.state_hash();
    let tick3_physics = engine.physics.state_hash();
    let tick3_nav = engine.nav.state_hash();
    let tick3_input = engine.input.state_hash();
    let tick3_anim = engine.animation.state_hash();
    let tick3_audio = engine.audio.state_hash();
    let tick3_ui = engine.ui.state_hash();

    assert_ne!(tick3_core, tick0_core);
    assert_ne!(tick3_physics, tick0_physics);
    assert_ne!(tick3_nav, tick0_nav);
    assert_ne!(tick3_input, tick0_input);
    assert_ne!(tick3_anim, tick0_anim);
    assert_ne!(tick3_audio, tick0_audio);
    assert_ne!(tick3_ui, tick0_ui);

    // Mutate further to tick 5
    for tick in 4..=5_u64 {
        let _ = engine.core_runtime.rng_mut().next_u64();
        engine
            .core_runtime
            .clock_mut()
            .accumulator_state_mut()
            .advance_one_fixed_step();
        let dt = engine.core_runtime.clock().fixed_dt();
        let _ = engine.physics.world_mut().step(dt);
        let _ = engine
            .audio
            .service_mut()
            .trigger_bus_ducking(BusDuckingPreset::VoiceOverBgm.name(), Some(0.5));
        engine.audio.service_mut().advance_sim_tick(tick);
        engine
            .ui
            .runtime_mut()
            .set_viewport(Vec2::new(1920.0, 1080.0));
        engine.ui.runtime_mut().step_animations(dt, dt);
    }

    // Restore back to tick 0 and verify bit-exact zero drift across ALL 7 subsystems
    let restored0 = adapter
        .restore_engine_keyframe(0, &mut engine)
        .expect("restore tick 0 keyframe");
    assert!(restored0.verify_world_hash());
    assert_eq!(engine.core_runtime.state_hash(), tick0_core);
    assert_eq!(engine.physics.state_hash(), tick0_physics);
    assert_eq!(engine.nav.state_hash(), tick0_nav);
    assert_eq!(engine.input.state_hash(), tick0_input);
    assert_eq!(engine.animation.state_hash(), tick0_anim);
    assert_eq!(engine.audio.state_hash(), tick0_audio);
    assert_eq!(engine.ui.state_hash(), tick0_ui);

    // Restore forward to tick 3 and verify bit-exact zero drift across ALL 7 subsystems
    let restored3 = adapter
        .restore_engine_keyframe(3, &mut engine)
        .expect("restore tick 3 keyframe");
    assert!(restored3.verify_world_hash());
    assert_eq!(engine.core_runtime.state_hash(), tick3_core);
    assert_eq!(engine.physics.state_hash(), tick3_physics);
    assert_eq!(engine.nav.state_hash(), tick3_nav);
    assert_eq!(engine.input.state_hash(), tick3_input);
    assert_eq!(engine.animation.state_hash(), tick3_anim);
    assert_eq!(engine.audio.state_hash(), tick3_audio);
    assert_eq!(engine.ui.state_hash(), tick3_ui);

    // Corrupted nav/animation blobs must fail cleanly without mutating participant state
    let nav_before = engine.nav.state_hash();
    assert!(engine.nav.decode_snapshot_blob(b"BAD!").is_err());
    assert_eq!(engine.nav.state_hash(), nav_before);

    let anim_before = engine.animation.state_hash();
    assert!(engine.animation.decode_snapshot_blob(b"BAD!").is_err());
    assert_eq!(engine.animation.state_hash(), anim_before);

    // Verify UiPieParticipant standalone TimeMachineParticipant roundtrip
    let mut ui_pie = UiPieParticipant::new();
    ui_pie.runtime_mut().set_viewport(Vec2::new(1600.0, 900.0));
    let ui_blob = ui_pie.encode_snapshot_blob();
    let expected_ui_hash = ui_pie.state_hash();
    ui_pie.runtime_mut().set_viewport(Vec2::new(800.0, 600.0));
    assert_ne!(ui_pie.state_hash(), expected_ui_hash);
    ui_pie
        .decode_snapshot_blob(&ui_blob)
        .expect("ui decode must succeed");
    assert_eq!(ui_pie.state_hash(), expected_ui_hash);
}

#[test]
fn standard_headless_app_time_machine_capture_and_restore_zero_drift() {
    let mut app = assemble_headless_app(0xE4B0_0002);

    // Spawn physics + animation entities on the standard assembled EngineApp
    let phys_entity = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 8.0, 0.0)),
        RigidBody::dynamic(),
        Collider::ball(0.5),
    ));
    app.dirty_mut().mark(DirtyDomain::Physics, phys_entity);
    app.world_mut()
        .spawn((build_test_skeleton(), build_test_tween_player()));

    // Insert FlowFieldGrid alongside default NavRuntime & StaggeredScheduler
    let mut flow = FlowFieldGrid::new(4, 4, Vec2::ZERO, 1.0).expect("valid 4x4 flow field");
    flow.set_goals(&[GridCoord::new(3, 3)]);
    flow.rebuild_if_needed(0);
    app.insert_resource(flow);

    if let Some(audio) = app.resources_mut().get_mut::<AudioService>() {
        audio.register_standard_mixer_presets();
    }
    if let Some(ui) = app.resources_mut().get_mut::<UiRuntime>() {
        ui.set_viewport(Vec2::new(1280.0, 720.0));
    }

    app.step_fixed_ticks(2);
    assert_eq!(app.tick(), 2);

    let cfg = TimelineConfig::new(2, 8, 4 * 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut adapter = PieTimeMachineAdapter::new(1, cfg).expect("valid timeline config");

    let _ = adapter
        .capture_standard_app_keyframe(&app)
        .expect("capture standard app keyframe at tick 2");

    let snap_physics = <PhysicsWorld as PieParticipant>::state_hash(
        app.resources()
            .get::<PhysicsWorld>()
            .expect("PhysicsWorld present"),
    );
    let snap_nav = unbound_engine::compute_nav_layer_hash(&app);
    let snap_input = <InputRuntime as PieParticipant>::state_hash(
        app.resources()
            .get::<InputRuntime>()
            .expect("InputRuntime present"),
    );
    let snap_audio = <AudioService as PieParticipant>::state_hash(
        app.resources()
            .get::<AudioService>()
            .expect("AudioService present"),
    );
    let snap_ui = <UiRuntime as PieParticipant>::state_hash(
        app.resources()
            .get::<UiRuntime>()
            .expect("UiRuntime present"),
    );
    let snap_rng_clock = unbound_engine::compute_rng_clock_layer_hash(&app);

    // Mutate all standard subsystems and advance to tick 6
    if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
        input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
    }
    if let Some(flow) = app.resources_mut().get_mut::<FlowFieldGrid>() {
        flow.set_goals(&[GridCoord::new(0, 0)]);
        flow.rebuild_if_needed(3);
    }
    if let Some(sched) = app.resources_mut().get_mut::<StaggeredScheduler>() {
        let _ = sched.select_next_due_entities(&[
            ScheduledEntity::new(1, 0),
            ScheduledEntity::new(2, 0),
        ]);
    }
    if let Some(audio) = app.resources_mut().get_mut::<AudioService>() {
        let _ = audio.activate_mixer_preset(MixerSnapshotPreset::Pause, 0.2);
        audio.advance_sim_tick(4);
    }
    if let Some(ui) = app.resources_mut().get_mut::<UiRuntime>() {
        ui.sync_prompt_glyph_source(UiInputSourceKind::Gamepad);
        ui.set_viewport(Vec2::new(1920.0, 1080.0));
    }
    app.step_fixed_ticks(4);
    assert_eq!(app.tick(), 6);

    // Restore back to tick 2 and verify zero drift across all standard subsystems
    let restored_hash = adapter
        .restore_standard_app_keyframe(2, &mut app)
        .expect("restore standard app keyframe to tick 2");
    assert!(restored_hash.verify_world_hash());
    assert_eq!(app.tick(), 2);
    assert_eq!(
        unbound_engine::compute_rng_clock_layer_hash(&app),
        snap_rng_clock
    );
    assert_eq!(
        <PhysicsWorld as PieParticipant>::state_hash(
            app.resources()
                .get::<PhysicsWorld>()
                .expect("PhysicsWorld present")
        ),
        snap_physics
    );
    assert_eq!(unbound_engine::compute_nav_layer_hash(&app), snap_nav);
    assert_eq!(
        <InputRuntime as PieParticipant>::state_hash(
            app.resources()
                .get::<InputRuntime>()
                .expect("InputRuntime present")
        ),
        snap_input
    );
    assert_eq!(
        <AudioService as PieParticipant>::state_hash(
            app.resources()
                .get::<AudioService>()
                .expect("AudioService present")
        ),
        snap_audio
    );
    assert_eq!(
        <UiRuntime as PieParticipant>::state_hash(
            app.resources()
                .get::<UiRuntime>()
                .expect("UiRuntime present")
        ),
        snap_ui
    );
    assert!(app.resources().get::<NavRuntime>().is_some());
}

#[test]
fn pie_session_full_bundle_roundtrip_with_all_time_machine_subsystems() {
    let mut editing_app = assemble_headless_app(0xE4B0_0003);
    let mut participants = EnginePieParticipants::new_headless(0xE4B0_0003);
    participants.animation.push_skeleton(build_test_skeleton());
    participants
        .animation
        .push_tween_player(build_test_tween_player());
    let mut flow = FlowFieldGrid::new(4, 4, Vec2::ZERO, 1.0).expect("valid 4x4 flow field");
    flow.set_goals(&[GridCoord::new(2, 2)]);
    flow.rebuild_if_needed(0);
    participants.nav = NavPieParticipant::new(0.4).with_flow_field(flow);

    let baseline_full_hash = participants.full_pie_state_hash(&editing_app);
    let inspector_reg = InspectorComponentRegistry::new();
    let asset_reg = ComponentRegistry::new();
    let mut session = PieSession::new();

    let mut play_app = {
        let mut bundle = participants.bundle();
        session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("PIE enter must succeed")
    };

    // Mutate play-mode state across subsystems
    play_app.step_fixed_ticks(3);
    let _ = participants.core_runtime.rng_mut().next_u64();
    participants
        .ui
        .runtime_mut()
        .set_viewport(Vec2::new(800.0, 600.0));
    participants.input.push_raw(RawInputEvent::Key {
        code: KeyCode::KeyA,
        pressed: true,
    });
    for skel in participants.animation.skeletons_mut() {
        let _ = skel.player.step_fixed_with_root_motion(
            1.0 / 60.0,
            &skel.skeleton,
            &mut skel.pose,
            Mat4::IDENTITY,
            skel.root_motion,
        );
    }

    let report = {
        let mut bundle = participants.bundle();
        session
            .exit(
                &mut editing_app,
                play_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("PIE exit must succeed")
    };

    assert!(report.is_zero_leak());
    assert_eq!(
        participants.full_pie_state_hash(&editing_app),
        baseline_full_hash
    );
    assert!(participants.all_transient_states_clean());
}

#[test]
fn loopback_live_ctl_ipc_with_standard_headless_app_and_time_machine() {
    let mut app = assemble_headless_app(0xE4B0_0004);
    let mut server = LoopbackCtlServer::bind_ephemeral().expect("bind ephemeral loopback");
    let addr = server.local_addr();
    let mut dispatcher = LiveCtlDispatcher::with_config(
        HeadlessInspector::new(),
        LiveCtlConfig {
            max_step_ticks: 64,
            allow_world_mutations: true,
        },
    );

    let done = Arc::new(AtomicBool::new(false));
    let done_client = Arc::clone(&done);
    let client_handle = thread::spawn(move || {
        let mut client = LoopbackCtlClient::connect(addr).expect("connect loopback client");
        let ping = client
            .send_command(1_u64, &CtlCommand::Ping)
            .expect("ping roundtrip");
        assert!(ping.error.is_none() && ping.result.is_some());

        let snap = client
            .send_command(
                2_u64,
                &CtlCommand::TimeMachineSnapshot(TimeMachineSnapshotParams {}),
            )
            .expect("snapshot roundtrip");
        assert!(snap.error.is_none() && snap.result.is_some());

        let step = client
            .send_command(
                3_u64,
                &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                    ticks: 4,
                    capture_keyframe: true,
                }),
            )
            .expect("step roundtrip");
        assert!(step.error.is_none() && step.result.is_some());

        let seek = client
            .send_command(
                4_u64,
                &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                    target_tick: 0,
                    branch_id: None,
                }),
            )
            .expect("seek roundtrip");
        assert!(seek.error.is_none() && seek.result.is_some());

        let status = client
            .send_command(5_u64, &CtlCommand::TimeMachineStatus)
            .expect("status roundtrip");
        assert!(status.error.is_none() && status.result.is_some());

        done_client.store(true, Ordering::Release);
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while !done.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for loopback live_ctl client"
        );
        let layered: LayeredWorldHash = compute_layered_world_hash(&app);
        dispatcher.set_subsystems(unbound_engine_inspector::SubsystemHashes {
            physics_hash: layered.layer_hash(HashLayer::Physics),
            nav_hash: layered.layer_hash(HashLayer::Nav),
            input_hash: layered.layer_hash(HashLayer::Input),
            animation_hash: layered.layer_hash(HashLayer::Animation),
        });
        let _ = server
            .poll_and_pump(&mut dispatcher, &mut app)
            .expect("poll_and_pump must succeed");
        thread::sleep(Duration::from_millis(2));
    }

    client_handle.join().expect("client thread must succeed");
    assert_eq!(app.tick(), 0);
    assert!(dispatcher.commands_dispatched() >= 5);
    assert_eq!(dispatcher.commands_failed(), 0);
}

#[cfg(any(feature = "live-ctl", feature = "debug-overlay", feature = "editor"))]
#[test]
fn game_host_opt_in_live_ctl_ipc_roundtrip_and_subsystem_hash_sync() {
    use unbound_engine::app::prelude::{
        AppContext, AppEvent, AppRuntime, Application, DirtyFlags, EventOutcome, Vec2 as UiVec2,
        ViewBuilder,
    };
    use unbound_engine::{
        GameLiveCtlConfig, GameWindowConfig, LiveCtlEnvError, collect_inspector_subsystem_hashes,
        compute_inspector_layered_world_hash, parse_live_ctl_addr_env,
    };

    // 1. Default GameWindowConfig must keep live_ctl disabled (opt-in)
    let default_cfg = GameWindowConfig::default();
    assert!(default_cfg.live_ctl_config().is_none());
    assert!(
        default_cfg
            .create_live_ctl_host(HeadlessInspector::new())
            .expect("disabled live_ctl returns Ok(None)")
            .is_none()
    );

    // 2. Env parser validates loopback-only addresses
    assert_eq!(parse_live_ctl_addr_env(None), Ok(None));
    assert_eq!(parse_live_ctl_addr_env(Some("")), Ok(None));
    assert!(
        parse_live_ctl_addr_env(Some("127.0.0.1:0"))
            .expect("loopback IPv4 valid")
            .is_some()
    );
    assert!(matches!(
        parse_live_ctl_addr_env(Some("0.0.0.0:9455")),
        Err(LiveCtlEnvError::NonLoopbackAddr { .. })
    ));
    assert!(matches!(
        parse_live_ctl_addr_env(Some("not-an-addr")),
        Err(LiveCtlEnvError::InvalidAddr { .. })
    ));

    // 3. Opt-in GameHostApp mounting + automatic tick pumping over real loopback IPC
    struct LiveCtlProbeState {
        engine_app: unbound_engine::core::EngineApp,
    }

    struct LiveCtlProbeApp;

    impl Application for LiveCtlProbeApp {
        type State = LiveCtlProbeState;

        fn init(&mut self, _ctx: &mut AppContext) -> Self::State {
            LiveCtlProbeState {
                engine_app: assemble_headless_app(0xE4B0_0005),
            }
        }

        fn reduce(
            &mut self,
            _state: &mut Self::State,
            _event: AppEvent,
            _ctx: &mut AppContext,
        ) -> EventOutcome {
            EventOutcome::new(DirtyFlags::NONE)
        }

        fn view(&mut self, _state: &Self::State, _view: &mut ViewBuilder<'_>) {}
    }

    let cfg = GameWindowConfig::new("E4LiveCtlHost")
        .with_hover_window_controls(false)
        .with_live_ctl(GameLiveCtlConfig::ephemeral());
    let options = cfg
        .into_run_options_with_live_ctl(LiveCtlProbeApp, HeadlessInspector::new(), |state| {
            &mut state.engine_app
        })
        .expect("opt-in live_ctl host mount must succeed");
    assert!(options.app.is_live_ctl_mounted());
    let addr = options
        .app
        .live_ctl_addr()
        .expect("mounted live_ctl must report loopback address");

    let mut runtime = AppRuntime::with_host_capabilities(
        options.app,
        UiVec2::new(1280.0, 720.0),
        options.host_capabilities,
    );

    // Verify assembly helpers are available under live-ctl feature
    let probe_app = assemble_headless_app(0xE4B0_0006);
    let _subsystems = collect_inspector_subsystem_hashes(&probe_app);
    let _layered =
        compute_inspector_layered_world_hash(&probe_app, &InspectorComponentRegistry::new());

    let done = Arc::new(AtomicBool::new(false));
    let done_client = Arc::clone(&done);
    let client_handle = thread::spawn(move || {
        let mut client = LoopbackCtlClient::connect(addr).expect("connect to GameHostApp live_ctl");
        let ping = client
            .send_command(1_u64, &CtlCommand::Ping)
            .expect("ping through GameHostApp");
        assert!(ping.error.is_none() && ping.result.is_some());

        let hash = client
            .send_command(2_u64, &CtlCommand::SnapshotHash)
            .expect("snapshot_hash through GameHostApp");
        assert!(hash.error.is_none() && hash.result.is_some());

        let step = client
            .send_command(
                3_u64,
                &CtlCommand::TimeMachineStep(TimeMachineStepParams {
                    ticks: 3,
                    capture_keyframe: true,
                }),
            )
            .expect("time_machine.step through GameHostApp");
        assert!(step.error.is_none() && step.result.is_some());

        let seek = client
            .send_command(
                4_u64,
                &CtlCommand::TimeMachineSeek(TimeMachineSeekParams {
                    target_tick: 0,
                    branch_id: None,
                }),
            )
            .expect("time_machine.seek through GameHostApp");
        assert!(seek.error.is_none() && seek.result.is_some());

        done_client.store(true, Ordering::Release);
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while !done.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for GameHostApp live_ctl tick pump"
        );
        let _ = runtime.tick(1.0 / 60.0);
        thread::sleep(Duration::from_millis(2));
    }

    client_handle.join().expect("client thread must succeed");
}
