use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine::animation::{
    ANIM_GRAPH_SCHEMA_VERSION, AnimEventPayload, AnimGraphAsset, AnimGraphRuntime,
    AnimGraphStateDef, AnimParamDef, AnimParamKind, AnimParamLiteral, AnimatedSkeleton,
    AnimationClip, AnimationPlayer, BoneSocket, CompiledAnimGraph, GraphTransitionDef,
    Interpolation, Joint, JointChannel, JointTransform, PlaybackMode, PoseNodeDef,
    RootMotionConfig, Skeleton, StateEventEmitDef, StateMachineDef, TransitionConditionExpr,
    Vec3Track, compile_anim_graph,
};
use unbound_engine::assets::ComponentRegistry;
use unbound_engine::audio::{
    AttenuationCurve, AudioBus, AudioCommandEvent, AudioListenerState, AudioPlayRequest,
    AudioService, BusDuckingPreset, Envelope, MixerSnapshotPreset, SfxPatch, SfxVoiceSpec,
    SpatialAudioParams, Waveform,
};
use unbound_engine::bridge::AnimEventPhaseFilter;
use unbound_engine::core::{
    DesyncStatus, DeterministicRng, DirtyDomain, DirtySet, Entity, EventRegistry, EvictionPolicy,
    FsmEvent, FsmState, GameplayTag, HitstopRequest, KeyframeSnapshot, LayeredWorldHash, Mat4,
    ModifierId, ModifierOp, PieParticipant, PreviousTransform, Quat, Resources, StatId,
    StatModifier, StateMachine, SystemContext, TimeContext, TimeMachineDriver, TimeMachineError,
    TimeMachineParticipant, TimelineConfig, Transform, TransitionOutcome, Vec2, Vec3, World,
    capture_keyframe_from_participants, restore_keyframe_to_participants,
};
use unbound_engine::event_blueprint::{
    BlueprintCommandBuffer, BlueprintEntityState, BlueprintTriggerInput, BpActionExpr,
    BpBlackboardWriteValue, BpConditionExpr, EventBlueprintAsset, EventBlueprintRuleDef,
    EventBlueprintRuntime, EventTriggerDef, GameplayTagOp, compile_event_blueprint,
    dispatch_blueprint_commands_to_world,
};
use unbound_engine::input::{
    ActionBinding, ActionId, ActionMap, InputContext, InputContextId, InputContextStack,
    InputRuntime, InputSource, KeyCode, RawInputEvent, ReplayHeader, ReplayPlayer, ReplayRecorder,
};
use unbound_engine::nav::{
    AvoidanceAgent, AvoidanceScratch, DeterministicLocalAvoidanceSolver, FlowFieldGrid, GridCoord,
    LocalAvoidanceConfig,
};
use unbound_engine::net_bridge::{
    InMemoryBridgeLinkProfile, InMemoryBridgeNetSim, NetBridgeConfig, NetBridgeInputBytes,
    NetBridgeStepOutcome, NetFrameInputs, NetPlayerHandle, RollbackTimeMachineBridge,
    bisect_desync_between_timelines,
};
use unbound_engine::persist::{
    ChecksumKind, CloudSyncDecision, ConflictResolution, InMemoryCloudSyncAdapter, PayloadEncoding,
    SaveCodec, SaveSlotManager, SlotPreview,
};
use unbound_engine::physics::{Collider, KccConfig, KccInput, KccState, RigidBody};
use unbound_engine::pie::{
    AudioPieParticipant, CoreRuntimePieParticipant, EnginePieParticipants,
    GameplayPrimitivesPieParticipant, NavPieParticipant, PhysicsPieParticipant,
    PieTimeMachineAdapter,
};
use unbound_engine::ui::WorldAnchor3D;
use unbound_engine::{assemble_headless_app, compute_layered_world_hash};
use unbound_engine_inspector::{InspectorComponentRegistry, PieSession, PieState, PieStepOutcome};

static SOAK_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_soak_temp_dir(label: &str) -> PathBuf {
    let seq = SOAK_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "unbound-engine-l3-soak-{label}-{}-{seq}",
        std::process::id()
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SoakFsmState {
    Idle,
    Patrol,
    Combat,
    Recovery,
}

impl FsmState for SoakFsmState {
    fn state_code(self) -> u64 {
        match self {
            Self::Idle => 1,
            Self::Patrol => 2,
            Self::Combat => 3,
            Self::Recovery => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SoakFsmEvent {
    BeginPatrol,
    Engage,
    FinishSwing,
    CalmDown,
}

impl FsmEvent for SoakFsmEvent {
    fn event_code(self) -> u64 {
        match self {
            Self::BeginPatrol => 10,
            Self::Engage => 20,
            Self::FinishSwing => 30,
            Self::CalmDown => 40,
        }
    }
}

fn build_soak_fsm() -> StateMachine<SoakFsmState, SoakFsmEvent, ()> {
    let mut fsm = StateMachine::new(SoakFsmState::Idle);
    fsm.add_transition(
        SoakFsmState::Idle,
        SoakFsmEvent::BeginPatrol,
        SoakFsmState::Patrol,
    )
    .expect("idle to patrol");
    fsm.add_transition(
        SoakFsmState::Patrol,
        SoakFsmEvent::Engage,
        SoakFsmState::Combat,
    )
    .expect("patrol to combat");
    fsm.add_transition(
        SoakFsmState::Combat,
        SoakFsmEvent::FinishSwing,
        SoakFsmState::Recovery,
    )
    .expect("combat to recovery");
    fsm.add_transition(
        SoakFsmState::Recovery,
        SoakFsmEvent::CalmDown,
        SoakFsmState::Idle,
    )
    .expect("recovery to idle");
    fsm
}

fn build_soak_sfx_patch(name: &'static str) -> SfxPatch {
    SfxPatch {
        name,
        voices: vec![SfxVoiceSpec {
            waveform: Waveform::Sine,
            start_freq_hz: 360.0,
            end_freq_hz: 520.0,
            duration_secs: 0.2,
            delay_secs: 0.0,
            gain: 0.35,
            envelope: Envelope::percussive(0.01, 0.16),
        }],
    }
}

fn build_soak_animated_skeleton() -> AnimatedSkeleton {
    let root = Joint::new("root", None, JointTransform::IDENTITY, Mat4::IDENTITY);
    let hand_local =
        JointTransform::from_trs(Vec3::new(0.35, 1.15, 0.15), Quat::IDENTITY, Vec3::ONE);
    let hand = Joint::new(
        "right_hand",
        Some(0),
        hand_local,
        Mat4::from_translation(-Vec3::new(0.35, 1.15, 0.15)),
    );
    let skeleton = Skeleton::new(vec![root, hand]).expect("valid 2-joint soak skeleton");

    let root_track = Vec3Track::new_linear_or_step(
        vec![0.0, 1.0],
        vec![Vec3::ZERO, Vec3::new(0.0, 0.0, 0.9)],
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

    let clip = AnimationClip::new("soak_stride", 1.0, channels).expect("valid soak clip");
    let mut player = AnimationPlayer::new(vec![clip]);
    let base_layer = player.add_layer("base", 1.0, None);
    player
        .play(base_layer, 0, PlaybackMode::Loop, 1.0)
        .expect("play soak stride");

    let mut animated =
        AnimatedSkeleton::new(skeleton, player).with_root_motion(RootMotionConfig::new(0));
    animated.sockets.attach(BoneSocket::new(
        "blade_socket",
        "right_hand",
        JointTransform::from_trs(Vec3::new(0.0, 0.0, 0.25), Quat::IDENTITY, Vec3::ONE),
    ));
    animated
}

fn build_soak_anim_graph() -> (CompiledAnimGraph, Skeleton, Vec<AnimationClip>) {
    let skeleton = Skeleton::new(vec![Joint::new(
        "root",
        None,
        JointTransform::IDENTITY,
        Mat4::IDENTITY,
    )])
    .expect("valid graph skeleton");

    let idle_clip = AnimationClip::new("idle", 1.0, BTreeMap::new()).expect("valid idle clip");
    let slash_clip =
        AnimationClip::new("attack_slash", 0.5, BTreeMap::new()).expect("valid slash clip");

    let mut asset = AnimGraphAsset::new("l3_soak_combat_graph", "soak.skel.ron", "final_out");
    asset.schema_version = ANIM_GRAPH_SCHEMA_VERSION;
    asset
        .clips
        .insert("idle".to_owned(), "clips/idle.gltf#0".to_owned());
    asset
        .clips
        .insert("attack_slash".to_owned(), "clips/slash.gltf#0".to_owned());
    asset.parameters.insert(
        "attack_trigger".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );
    asset.parameters.insert(
        "recover_trigger".to_owned(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );

    let mut states = BTreeMap::new();
    states.insert(
        "idle_state".to_owned(),
        AnimGraphStateDef {
            pose_node: "idle_clip".to_owned(),
            looping: true,
            speed: 1.0,
            enter_events: Vec::new(),
            exit_events: Vec::new(),
        },
    );
    states.insert(
        "attack_state".to_owned(),
        AnimGraphStateDef {
            pose_node: "slash_clip".to_owned(),
            looping: false,
            speed: 1.0,
            enter_events: vec![StateEventEmitDef {
                event_id: "combat.swing_hit".to_owned(),
                payload: AnimEventPayload::tag("melee"),
            }],
            exit_events: Vec::new(),
        },
    );

    asset.nodes.insert(
        "idle_clip".to_owned(),
        PoseNodeDef::ClipPlayer {
            clip_key: "idle".to_owned(),
            looping: true,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "slash_clip".to_owned(),
        PoseNodeDef::ClipPlayer {
            clip_key: "attack_slash".to_owned(),
            looping: false,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "combat_sm".to_owned(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "idle_state".to_owned(),
            min_transition_interval_sec: 0.0,
            states,
            transitions: vec![
                GraphTransitionDef {
                    rule_id: "to_attack".to_owned(),
                    from: Some("idle_state".to_owned()),
                    to: "attack_state".to_owned(),
                    priority: 100,
                    crossfade_sec: 0.02,
                    exit_time: None,
                    interruptible: false,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::TriggerFired("attack_trigger".to_owned()),
                },
                GraphTransitionDef {
                    rule_id: "to_idle".to_owned(),
                    from: Some("attack_state".to_owned()),
                    to: "idle_state".to_owned(),
                    priority: 50,
                    crossfade_sec: 0.02,
                    exit_time: None,
                    interruptible: false,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::TriggerFired("recover_trigger".to_owned()),
                },
            ],
        }),
    );
    asset.nodes.insert(
        "final_out".to_owned(),
        PoseNodeDef::OutputPose {
            source: "combat_sm".to_owned(),
        },
    );

    let compiled = compile_anim_graph(&asset).expect("soak anim graph must compile");
    (compiled, skeleton, vec![idle_clip, slash_clip])
}

fn build_soak_blueprint(anim_graph: &CompiledAnimGraph) -> EventBlueprintRuntime {
    let asset = EventBlueprintAsset::new("l3_soak_blueprint")
        .with_rule(EventBlueprintRuleDef {
            rule_id: "soak_swing_hit".to_owned(),
            priority: 100,
            trigger: EventTriggerDef::OnAnimEvent {
                event_id: "combat.swing_hit".to_owned(),
                phase_filter: AnimEventPhaseFilter::InstantOrBegin,
            },
            guard: BpConditionExpr::HasGameplayTag("state.armed".to_owned()),
            cooldown_ticks: 2,
            actions: vec![
                BpActionExpr::PlayAudio {
                    cue_id: "sfx/soak_slash".to_owned(),
                    bus: AudioBus::WorldSfx,
                    spatial_from_entity: false,
                    volume_scale: 0.85,
                    pitch: 1.0,
                },
                BpActionExpr::TriggerHaptic {
                    low_frequency: 0.25,
                    high_frequency: 0.65,
                    duration_ticks: 2,
                },
                BpActionExpr::WriteBlackboard {
                    key: "combat.last_hit_tick".to_owned(),
                    value: BpBlackboardWriteValue::CurrentSimTick,
                },
                BpActionExpr::RecordTelemetry {
                    tag: "soak.hit".to_owned(),
                },
                BpActionExpr::ModifyGameplayTag {
                    op: GameplayTagOp::Add,
                    tag: "state.combo_chain".to_owned(),
                },
            ],
        })
        .with_rule(EventBlueprintRuleDef {
            rule_id: "soak_cascade".to_owned(),
            priority: 50,
            trigger: EventTriggerDef::OnBlackboardChanged {
                key: "combat.last_hit_tick".to_owned(),
            },
            guard: BpConditionExpr::Always,
            cooldown_ticks: 0,
            actions: vec![BpActionExpr::RecordTelemetry {
                tag: "soak.cascade".to_owned(),
            }],
        });

    let compiled =
        compile_event_blueprint(&asset, Some(anim_graph)).expect("soak blueprint must compile");
    EventBlueprintRuntime::new(compiled)
}

fn build_soak_input_runtime() -> (InputRuntime, ActionId, ActionId, ActionId) {
    let move_forward = ActionId::from_name("soak_move_forward");
    let strafe_right = ActionId::from_name("soak_strafe_right");
    let pulse_jump = ActionId::from_name("soak_jump");
    let ctx_id = InputContextId(1);

    let mut ctx = InputContext::new(ctx_id, "soak_gameplay", 0, false);
    ctx.add_binding(ActionBinding::key(move_forward, KeyCode::KeyW));
    ctx.add_binding(ActionBinding::key(strafe_right, KeyCode::KeyD));
    ctx.add_binding(ActionBinding::key(pulse_jump, KeyCode::Space));

    let mut map = ActionMap::new();
    map.insert_context(ctx);

    let mut stack = InputContextStack::new();
    stack.push(ctx_id);

    (
        InputRuntime::new(map, stack),
        move_forward,
        strafe_right,
        pulse_jump,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SoakCheckpointDigest {
    tick: u64,
    layered_hash: LayeredWorldHash,
    gameplay_hash: [u8; 32],
    fsm_hash: [u8; 32],
    anim_graph_hash: [u8; 32],
    blueprint_hash: [u8; 32],
    audio_hash: [u8; 32],
}

#[derive(Debug)]
struct SoakRunSummary {
    checkpoints: Vec<SoakCheckpointDigest>,
    final_hero_pos: Vec3,
    timer_triggers: u64,
    cooldown_readies: u64,
    fsm_transitions: u64,
    blueprint_hits: u64,
    blueprint_cascades: u64,
    audio_played: u64,
}

fn execute_long_headless_soak(
    seed: u64,
    total_ticks: u64,
    mut replay_player: Option<&mut ReplayPlayer>,
    mut recorder: Option<&mut ReplayRecorder>,
) -> SoakRunSummary {
    let mut app = assemble_headless_app(seed);
    let (input_runtime, move_forward, strafe_right, pulse_jump) = build_soak_input_runtime();
    app.insert_resource(input_runtime);

    let mut flow_grid =
        FlowFieldGrid::new(16, 16, Vec2::new(-8.0, -8.0), 1.0).expect("valid 16x16 flow grid");
    flow_grid.set_goals(&[GridCoord::new(13, 13)]);
    let _ = flow_grid.rebuild_if_needed(0);
    app.insert_resource(flow_grid);

    if let Some(audio) = app.resources_mut().get_mut::<AudioService>() {
        audio.register_standard_mixer_presets();
        audio.register_standard_ducking_presets();
    }

    let _floor = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
        RigidBody::fixed(),
        Collider::cuboid(40.0, 0.5, 40.0),
    ));

    let _crate_a = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(3.0, 2.5, 2.0)),
        RigidBody::dynamic().with_additional_mass(8.0),
        Collider::cuboid(0.5, 0.5, 0.5),
    ));

    let _crate_b = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(-2.5, 3.5, 4.0)),
        RigidBody::dynamic().with_additional_mass(6.0),
        Collider::ball(0.45),
    ));

    let hero = app.world_mut().spawn((
        Transform::from_translation(Vec3::new(0.0, 1.0, 0.0)),
        PreviousTransform(Transform::from_translation(Vec3::new(0.0, 1.0, 0.0))),
        RigidBody::kinematic_position(),
        Collider::capsule_y(0.5, 0.35),
        KccConfig::default(),
        KccInput::default(),
        KccState::default(),
        build_soak_animated_skeleton(),
        WorldAnchor3D::new(7001, Vec3::new(0.0, 2.0, 0.0)),
    ));

    let mut gameplay = GameplayPrimitivesPieParticipant::new();
    let speed_stat = StatId::new("move_speed").expect("valid move_speed stat");
    gameplay
        .stats_mut()
        .set_base(speed_stat.clone(), 4.5)
        .expect("set base speed");
    gameplay
        .timers_mut()
        .schedule_repeating(0.5, "pulse_wave")
        .expect("schedule repeating timer");
    gameplay
        .cooldowns_mut()
        .register("dash", 0.75)
        .expect("register dash cooldown");
    gameplay
        .tags_mut()
        .insert(GameplayTag::new("state.armed").expect("valid armed tag"));

    let mut fsm = build_soak_fsm();
    let (anim_graph, graph_skeleton, graph_clips) = build_soak_anim_graph();
    let mut anim_graph_runtime = AnimGraphRuntime::new(anim_graph.clone(), &graph_skeleton);
    let mut bp_runtime = build_soak_blueprint(&anim_graph);

    let mut bp_world = World::new();
    let bp_hero = bp_world.spawn((Transform::IDENTITY,));
    let mut bp_entities = BTreeMap::new();
    let mut bp_hero_state = BlueprintEntityState::default();
    bp_hero_state
        .tags
        .insert(GameplayTag::new("state.armed").expect("valid tag"));
    bp_entities.insert(bp_hero, bp_hero_state);

    let mut bp_resources = Resources::new();
    bp_resources.insert(InputRuntime::new(
        ActionMap::new(),
        InputContextStack::new(),
    ));
    let mut bp_events = EventRegistry::new();
    bp_events.register::<AudioCommandEvent>();
    let mut bp_dirty = DirtySet::new();
    let mut trigger_scratch = Vec::new();
    let mut command_buffer = BlueprintCommandBuffer::new();

    let avoidance_solver = DeterministicLocalAvoidanceSolver::new(LocalAvoidanceConfig::default());
    let mut avoidance_scratch = AvoidanceScratch::new();
    let mut avoidance_out: Vec<(u64, Vec3)> = Vec::with_capacity(4);
    let mut expired_mod_scratch: Vec<ModifierId> = Vec::with_capacity(8);

    let mut checkpoints = Vec::new();
    let mut timer_triggers = 0_u64;
    let mut cooldown_readies = 0_u64;
    let mut fsm_transitions = 0_u64;
    let mut ally_pos_a = Vec3::new(1.2, 0.0, 1.8);
    let mut ally_pos_b = Vec3::new(-1.1, 0.0, 2.4);

    let fixed_dt = 1.0_f64 / 60.0_f64;

    for tick in 1..=total_ticks {
        if let Some(player) = replay_player.as_deref_mut() {
            let snap = player.sample_tick(tick);
            if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
                input.current_snapshot = snap;
            }
        } else if let Some(input) = app.resources_mut().get_mut::<InputRuntime>() {
            match tick % 40 {
                1 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: true,
                }),
                15 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyD,
                    pressed: true,
                }),
                22 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: true,
                }),
                24 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::Space,
                    pressed: false,
                }),
                30 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyD,
                    pressed: false,
                }),
                36 => input.push_raw(RawInputEvent::Key {
                    code: KeyCode::KeyW,
                    pressed: false,
                }),
                _ => {}
            }
        }

        if tick % 120 == 0
            && let Some(flow) = app.resources_mut().get_mut::<FlowFieldGrid>()
        {
            let goal = match (tick / 120) % 3 {
                0 => GridCoord::new(13, 13),
                1 => GridCoord::new(3, 12),
                _ => GridCoord::new(11, 4),
            };
            flow.set_goals(&[goal]);
            let _ = flow.rebuild_if_needed(tick);
        }

        let _ = gameplay
            .time_scale_mut()
            .tick(fixed_dt)
            .expect("tick time scale");
        let fired = gameplay
            .timers_mut()
            .tick_with(fixed_dt, |_, _| {})
            .expect("tick timers");
        timer_triggers += fired as u64;

        let readied = gameplay
            .cooldowns_mut()
            .tick_with(fixed_dt, |_| {})
            .expect("tick cooldowns");
        cooldown_readies += readied as u64;

        expired_mod_scratch.clear();
        gameplay
            .stats_mut()
            .tick_into(fixed_dt, &mut expired_mod_scratch)
            .expect("tick stat modifiers");

        if tick % 45 == 5 && gameplay.cooldowns_mut().try_use("dash").expect("try dash") {
            let mod_id = gameplay.stats_mut().allocate_modifier_id();
            let boost =
                StatModifier::timed(mod_id, speed_stat.clone(), ModifierOp::Additive, 1.5, 0.4)
                    .expect("valid timed modifier");
            let _ = gameplay.stats_mut().add_modifier(boost).expect("add boost");
        }
        if tick % 90 == 12 {
            gameplay
                .time_scale_mut()
                .trigger_global_hitstop(HitstopRequest::freeze(0.05).expect("valid hitstop"));
        }

        let fsm_event = match tick % 24 {
            2 => Some(SoakFsmEvent::BeginPatrol),
            8 => Some(SoakFsmEvent::Engage),
            14 => Some(SoakFsmEvent::FinishSwing),
            20 => Some(SoakFsmEvent::CalmDown),
            _ => None,
        };
        if let Some(ev) = fsm_event
            && matches!(fsm.trigger(ev, &mut ()), TransitionOutcome::Transitioned(_))
        {
            fsm_transitions += 1;
        }

        let attack_now = tick % 18 == 3;
        let recover_now = tick % 18 == 11;
        if attack_now {
            let _ = anim_graph_runtime.fire_trigger("attack_trigger");
        }
        if recover_now {
            let _ = anim_graph_runtime.fire_trigger("recover_trigger");
        }
        let graph_out = anim_graph_runtime.step_fixed(
            &graph_skeleton,
            &graph_clips,
            1.0 / 60.0,
            Mat4::IDENTITY,
            None,
        );

        trigger_scratch.clear();
        BlueprintTriggerInput::push_from_emitted_graph_events(
            bp_hero,
            tick,
            &anim_graph,
            &graph_out.state_events,
            &mut trigger_scratch,
        );
        let _ = bp_runtime.evaluate_tick(
            tick,
            &trigger_scratch,
            &mut bp_entities,
            Some(&anim_graph),
            &mut command_buffer,
        );
        let bp_ctx_time = TimeContext {
            fixed_dt: 1.0 / 60.0,
            frame_dt: 1.0 / 60.0,
            unscaled_dt: 1.0 / 60.0,
            alpha: 0.0,
            tick,
            is_first_fixed_tick_in_frame: true,
            fixed_steps_this_frame: 1,
        };
        let mut bp_ctx = SystemContext {
            world: &mut bp_world,
            resources: &mut bp_resources,
            events: &mut bp_events,
            dirty: &mut bp_dirty,
            time: bp_ctx_time,
        };
        let _ = dispatch_blueprint_commands_to_world(
            &mut bp_ctx,
            &mut bp_runtime,
            &mut bp_entities,
            Some(&anim_graph),
            &mut command_buffer,
        );

        let hero_pos = app
            .world()
            .get::<Transform>(hero)
            .expect("hero transform")
            .translation;
        let flow_dir = app
            .resources()
            .get::<FlowFieldGrid>()
            .expect("flow grid")
            .sample_flow_vec2(Vec2::new(hero_pos.x, hero_pos.z));

        let speed_scale = gameplay.stats_mut().get_value(&speed_stat).unwrap_or(4.5) as f32;
        let preferred_hero = Vec3::new(flow_dir.x, 0.0, flow_dir.y) * (speed_scale * 0.25);
        let agents = [
            AvoidanceAgent::new(1, hero_pos, Vec3::ZERO, preferred_hero, 0.4, 3.0),
            AvoidanceAgent::new(
                2,
                ally_pos_a,
                Vec3::ZERO,
                Vec3::new(-0.4, 0.0, 0.2),
                0.4,
                2.0,
            ),
            AvoidanceAgent::new(
                3,
                ally_pos_b,
                Vec3::ZERO,
                Vec3::new(0.3, 0.0, -0.2),
                0.4,
                2.0,
            ),
        ];
        avoidance_solver.solve_into(&agents, &mut avoidance_scratch, &mut avoidance_out);
        let hero_avoid_vel = avoidance_out
            .iter()
            .find(|(id, _)| *id == 1)
            .map_or(Vec3::ZERO, |(_, vel)| *vel);
        if let Some((_, vel_a)) = avoidance_out.iter().find(|(id, _)| *id == 2) {
            ally_pos_a += *vel_a * (1.0 / 60.0);
        }
        if let Some((_, vel_b)) = avoidance_out.iter().find(|(id, _)| *id == 3) {
            ally_pos_b += *vel_b * (1.0 / 60.0);
        }

        let root_motion_delta = app
            .world_mut()
            .get_mut::<AnimatedSkeleton>(hero)
            .map(|mut anim| anim.take_root_motion())
            .expect("hero skeleton");

        let (moving_fwd, strafing, jumping) = app
            .resources()
            .get::<InputRuntime>()
            .map(|input| {
                (
                    input.current_snapshot.is_pressed(move_forward),
                    input.current_snapshot.is_pressed(strafe_right),
                    input.current_snapshot.is_pressed(pulse_jump),
                )
            })
            .unwrap_or((false, false, false));

        if let Ok(mut kcc_in) = app.world_mut().get_mut::<KccInput>(hero) {
            let input_vec = Vec3::new(
                if strafing { 0.025 } else { 0.0 },
                0.0,
                if moving_fwd { 0.04 } else { 0.0 },
            );
            kcc_in.desired_translation = input_vec
                + hero_avoid_vel * (1.0 / 60.0)
                + root_motion_delta.delta_translation * 0.2;
            kcc_in.jump_pressed = jumping;
        }

        if tick % 30 == 7 {
            let req = AudioPlayRequest::procedural(
                "soak_step_sfx",
                AudioBus::WorldSfx,
                build_soak_sfx_patch("soak_step"),
            )
            .with_spatial(SpatialAudioParams::new(
                hero_pos + Vec3::new(0.5, 0.0, 1.0),
                1.5,
                25.0,
                AttenuationCurve::InverseDistance,
            ));
            app.events_mut().send(AudioCommandEvent::play(tick, 1, req));
        }

        if let Some(audio) = app.resources_mut().get_mut::<AudioService>() {
            if tick % 150 == 25 {
                let _ = audio.activate_mixer_preset(MixerSnapshotPreset::Underwater, 0.2);
            } else if tick % 150 == 95 {
                let _ = audio.trigger_bus_ducking(BusDuckingPreset::VoiceOverBgm.name(), Some(0.3));
            }
            audio.advance_sim_tick(tick);
        }

        if let Some(rng) = app.resources_mut().get_mut::<DeterministicRng>() {
            let _ = rng.next_u64();
        }

        app.step_fixed_ticks(1);

        let layered = compute_layered_world_hash(&app);
        assert!(
            layered.verify_world_hash(),
            "layered world hash integrity failed at tick {tick}"
        );

        if let Some(rec) = recorder.as_deref_mut() {
            let snap = app
                .resources()
                .get::<InputRuntime>()
                .map(|input| input.current_snapshot.clone())
                .unwrap_or_default();
            rec.record_tick(&snap).expect("record soak tick");
            if tick % 100 == 0 {
                rec.record_layered_checkpoint(tick, layered)
                    .expect("record soak checkpoint");
            }
        }

        if tick % 100 == 0 || tick == total_ticks {
            let audio_hash = app
                .resources()
                .get::<AudioService>()
                .map(<AudioService as PieParticipant>::state_hash)
                .expect("AudioService present");
            checkpoints.push(SoakCheckpointDigest {
                tick,
                layered_hash: layered,
                gameplay_hash: gameplay.state_hash(),
                fsm_hash: fsm.state_hash(),
                anim_graph_hash: anim_graph_runtime.state_hash(),
                blueprint_hash: bp_runtime.state_hash(),
                audio_hash,
            });
        }
    }

    let final_hero_pos = app
        .world()
        .get::<Transform>(hero)
        .expect("final hero transform")
        .translation;
    let audio_played = app
        .resources()
        .get::<AudioService>()
        .map(|svc| svc.telemetry().total_played())
        .unwrap_or(0);

    SoakRunSummary {
        checkpoints,
        final_hero_pos,
        timer_triggers,
        cooldown_readies,
        fsm_transitions,
        blueprint_hits: bp_runtime.telemetry_count("soak.hit"),
        blueprint_cascades: bp_runtime.telemetry_count("soak.cascade"),
        audio_played,
    }
}

#[test]
fn long_headless_multi_subsystem_soak_600_ticks_bit_exact_determinism() {
    const SEED: u64 = 0x50A4_2026_0228;
    const TOTAL_TICKS: u64 = 660;

    let initial_app = assemble_headless_app(SEED);
    let initial_layered = compute_layered_world_hash(&initial_app);
    let header =
        ReplayHeader::new_layered(SEED, "0.1.0", "l3_soak_arena", 60, initial_layered, 100);
    let mut recorder = ReplayRecorder::new(header);

    let run_a = execute_long_headless_soak(SEED, TOTAL_TICKS, None, Some(&mut recorder));
    let final_layered = run_a
        .checkpoints
        .last()
        .expect("at least one soak checkpoint")
        .layered_hash;
    let replay_file = recorder
        .finish_layered(TOTAL_TICKS, final_layered)
        .expect("finish layered soak replay");

    let run_b = execute_long_headless_soak(SEED, TOTAL_TICKS, None, None);

    let mut replay_player = ReplayPlayer::new(replay_file);
    let run_replay = execute_long_headless_soak(SEED, TOTAL_TICKS, Some(&mut replay_player), None);

    assert_eq!(run_a.checkpoints.len(), 7);
    assert_eq!(run_a.checkpoints, run_b.checkpoints);
    assert_eq!(run_a.checkpoints.len(), run_replay.checkpoints.len());

    for (cp_a, cp_b) in run_a.checkpoints.iter().zip(run_b.checkpoints.iter()) {
        assert_eq!(cp_a.tick, cp_b.tick);
        assert_eq!(cp_a.layered_hash.ecs_hash, cp_b.layered_hash.ecs_hash);
        assert_eq!(
            cp_a.layered_hash.physics_hash,
            cp_b.layered_hash.physics_hash
        );
        assert_eq!(cp_a.layered_hash.nav_hash, cp_b.layered_hash.nav_hash);
        assert_eq!(cp_a.layered_hash.input_hash, cp_b.layered_hash.input_hash);
        assert_eq!(
            cp_a.layered_hash.rng_clock_hash,
            cp_b.layered_hash.rng_clock_hash
        );
        assert_eq!(
            cp_a.layered_hash.animation_hash,
            cp_b.layered_hash.animation_hash
        );
        assert_eq!(cp_a.layered_hash.world_hash, cp_b.layered_hash.world_hash);
        assert_eq!(cp_a.gameplay_hash, cp_b.gameplay_hash);
        assert_eq!(cp_a.fsm_hash, cp_b.fsm_hash);
        assert_eq!(cp_a.anim_graph_hash, cp_b.anim_graph_hash);
        assert_eq!(cp_a.blueprint_hash, cp_b.blueprint_hash);
        assert_eq!(cp_a.audio_hash, cp_b.audio_hash);
        assert_ne!(cp_a.layered_hash.ecs_hash, [0; 32]);
        assert_ne!(cp_a.layered_hash.physics_hash, [0; 32]);
        assert_ne!(cp_a.layered_hash.nav_hash, [0; 32]);
        assert_ne!(cp_a.layered_hash.input_hash, [0; 32]);
        assert_ne!(cp_a.layered_hash.rng_clock_hash, [0; 32]);
        assert_ne!(cp_a.layered_hash.animation_hash, [0; 32]);
    }

    assert!(run_a.final_hero_pos.length() > 0.5);
    assert!(run_a.timer_triggers >= 15);
    assert!(run_a.cooldown_readies >= 8);
    assert!(run_a.fsm_transitions >= 60);
    assert!(run_a.blueprint_hits >= 20);
    assert!(run_a.blueprint_cascades >= 20);
    assert!(run_a.audio_played >= 15);
    assert_eq!(run_a.final_hero_pos, run_b.final_hero_pos);
    assert_eq!(run_a.blueprint_hits, run_replay.blueprint_hits);
}

struct ChaosCrossSubsystemDriver {
    core: CoreRuntimePieParticipant,
    physics: PhysicsPieParticipant,
    nav: NavPieParticipant,
    input: InputRuntime,
    audio: AudioPieParticipant,
    anim_graph: CompiledAnimGraph,
    skeleton: Skeleton,
    clips: Vec<AnimationClip>,
    anim_runtime: AnimGraphRuntime,
    bp_runtime: EventBlueprintRuntime,
    world: World,
    hero: Entity,
    entities: BTreeMap<Entity, BlueprintEntityState>,
    resources: Resources,
    events: EventRegistry,
    dirty: DirtySet,
    trigger_scratch: Vec<BlueprintTriggerInput>,
    command_buffer: BlueprintCommandBuffer,
    audio_snapshots: BTreeMap<u64, Vec<u8>>,
}

impl ChaosCrossSubsystemDriver {
    fn new(seed: u64) -> Self {
        let core = CoreRuntimePieParticipant::new(seed);
        let mut physics = PhysicsPieParticipant::default();
        let mut init_world = World::new();
        let mut init_dirty = DirtySet::new();
        let _floor = init_world.spawn((
            Transform::from_translation(Vec3::new(0.0, -0.5, 0.0)),
            RigidBody::fixed(),
            Collider::cuboid(20.0, 0.5, 20.0),
        ));
        let falling = init_world.spawn((
            Transform::from_translation(Vec3::new(0.0, 6.0, 0.0)),
            RigidBody::dynamic(),
            Collider::ball(0.4),
        ));
        init_dirty.mark(DirtyDomain::Physics, falling);
        physics
            .world_mut()
            .sync_from_ecs(&mut init_world, &mut init_dirty);

        let mut flow = FlowFieldGrid::new(10, 10, Vec2::ZERO, 1.0).expect("valid chaos flow grid");
        flow.set_goals(&[GridCoord::new(8, 8)]);
        flow.rebuild();
        let nav = NavPieParticipant::new(0.4).with_flow_field(flow);

        let (input, _, _, _) = build_soak_input_runtime();

        let mut audio = AudioPieParticipant::headless();
        audio.service_mut().register_standard_mixer_presets();
        audio.service_mut().register_standard_ducking_presets();

        let (anim_graph, skeleton, clips) = build_soak_anim_graph();
        let anim_runtime = AnimGraphRuntime::new(anim_graph.clone(), &skeleton);
        let bp_runtime = build_soak_blueprint(&anim_graph);

        let mut world = World::new();
        let hero = world.spawn((Transform::IDENTITY,));
        let mut entities = BTreeMap::new();
        let mut hero_state = BlueprintEntityState::default();
        hero_state
            .tags
            .insert(GameplayTag::new("state.armed").expect("valid armed tag"));
        entities.insert(hero, hero_state);

        let mut resources = Resources::new();
        resources.insert(InputRuntime::new(
            ActionMap::new(),
            InputContextStack::new(),
        ));
        let mut events = EventRegistry::new();
        events.register::<AudioCommandEvent>();

        Self {
            core,
            physics,
            nav,
            input,
            audio,
            anim_graph,
            skeleton,
            clips,
            anim_runtime,
            bp_runtime,
            world,
            hero,
            entities,
            resources,
            events,
            dirty: DirtySet::new(),
            trigger_scratch: Vec::new(),
            command_buffer: BlueprintCommandBuffer::new(),
            audio_snapshots: BTreeMap::new(),
        }
    }

    fn reset_entity_mirrors(&mut self) {
        let hero_state = self.entities.entry(self.hero).or_default();
        hero_state.blackboard = Default::default();
        hero_state.tags.clear();
        hero_state
            .tags
            .insert(GameplayTag::new("state.armed").expect("valid armed tag"));
    }

    fn step_with_flags(
        &mut self,
        tick: u64,
        attack: bool,
        recover: bool,
        pulse_burst: bool,
        mixer_toggle: u8,
    ) -> LayeredWorldHash {
        let _ = self.core.rng_mut().next_u64();
        self.core
            .clock_mut()
            .accumulator_state_mut()
            .advance_one_fixed_step();
        let dt = self.core.clock().fixed_dt();

        if pulse_burst {
            self.input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: true,
            });
            self.input.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: true,
            });
        } else {
            self.input.push_raw(RawInputEvent::Key {
                code: KeyCode::KeyW,
                pressed: attack,
            });
            self.input.push_raw(RawInputEvent::Key {
                code: KeyCode::Space,
                pressed: false,
            });
        }
        let _ = self.input.step_fixed_tick(tick, true);

        let _ = self.physics.world_mut().step(dt);
        self.nav.runtime_mut().step(dt);

        if attack {
            let _ = self.anim_runtime.fire_trigger("attack_trigger");
        }
        if recover {
            let _ = self.anim_runtime.fire_trigger("recover_trigger");
        }
        let anim_out =
            self.anim_runtime
                .step_fixed(&self.skeleton, &self.clips, dt, Mat4::IDENTITY, None);

        self.trigger_scratch.clear();
        BlueprintTriggerInput::push_from_emitted_graph_events(
            self.hero,
            tick,
            &self.anim_graph,
            &anim_out.state_events,
            &mut self.trigger_scratch,
        );
        let _ = self.bp_runtime.evaluate_tick(
            tick,
            &self.trigger_scratch,
            &mut self.entities,
            Some(&self.anim_graph),
            &mut self.command_buffer,
        );

        let time = TimeContext {
            fixed_dt: dt,
            frame_dt: dt,
            unscaled_dt: dt,
            alpha: 0.0,
            tick,
            is_first_fixed_tick_in_frame: true,
            fixed_steps_this_frame: 1,
        };
        let mut ctx = SystemContext {
            world: &mut self.world,
            resources: &mut self.resources,
            events: &mut self.events,
            dirty: &mut self.dirty,
            time,
        };
        let _ = dispatch_blueprint_commands_to_world(
            &mut ctx,
            &mut self.bp_runtime,
            &mut self.entities,
            Some(&self.anim_graph),
            &mut self.command_buffer,
        );

        match mixer_toggle % 3 {
            1 => {
                let _ = self
                    .audio
                    .service_mut()
                    .activate_mixer_preset(MixerSnapshotPreset::Underwater, 0.1);
            }
            2 => {
                let _ = self
                    .audio
                    .service_mut()
                    .trigger_bus_ducking(BusDuckingPreset::VoiceOverBgm.name(), Some(0.2));
            }
            _ => {}
        }
        self.audio.service_mut().advance_sim_tick(tick);

        self.current_layered_hash()
    }

    fn current_layered_hash(&self) -> LayeredWorldHash {
        LayeredWorldHash::from_layers(
            self.bp_runtime.state_hash(),
            self.physics.state_hash(),
            self.nav.state_hash(),
            self.input.state_hash(),
            self.core.state_hash(),
            self.anim_runtime.state_hash(),
        )
    }

    fn export_all_blobs(&self) -> BTreeMap<String, Vec<u8>> {
        let mut blobs = BTreeMap::new();
        blobs.insert("ecs_bp".to_owned(), self.bp_runtime.encode_snapshot_blob());
        blobs.insert("physics".to_owned(), self.physics.encode_snapshot_blob());
        blobs.insert("nav".to_owned(), self.nav.encode_snapshot_blob());
        blobs.insert("input".to_owned(), self.input.encode_snapshot_blob());
        blobs.insert("rng_clock".to_owned(), self.core.encode_snapshot_blob());
        blobs.insert(
            "animation".to_owned(),
            self.anim_runtime.encode_snapshot_blob(),
        );
        blobs.insert("audio".to_owned(), self.audio.export_time_machine_bytes());
        blobs
    }

    fn import_all_blobs(&mut self, blobs: &BTreeMap<String, Vec<u8>>) {
        self.bp_runtime
            .decode_snapshot_blob(blobs.get("ecs_bp").expect("ecs_bp blob"))
            .expect("decode ecs_bp");
        self.physics
            .decode_snapshot_blob(blobs.get("physics").expect("physics blob"))
            .expect("decode physics");
        self.nav
            .decode_snapshot_blob(blobs.get("nav").expect("nav blob"))
            .expect("decode nav");
        self.input
            .decode_snapshot_blob(blobs.get("input").expect("input blob"))
            .expect("decode input");
        self.core
            .decode_snapshot_blob(blobs.get("rng_clock").expect("rng_clock blob"))
            .expect("decode rng_clock");
        self.anim_runtime
            .decode_snapshot_blob(blobs.get("animation").expect("animation blob"))
            .expect("decode animation");
        self.audio.reset_pie_state();
        self.audio
            .import_time_machine_bytes(blobs.get("audio").expect("audio blob"))
            .expect("decode audio");
        self.reset_entity_mirrors();
    }
}

impl TimeMachineDriver for ChaosCrossSubsystemDriver {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        let mut participants: [&mut dyn TimeMachineParticipant; 6] = [
            &mut self.bp_runtime,
            &mut self.physics,
            &mut self.nav,
            &mut self.input,
            &mut self.core,
            &mut self.anim_runtime,
        ];
        let _ = restore_keyframe_to_participants(snapshot, &mut participants)?;
        if let Some(audio_bytes) = self.audio_snapshots.get(&snapshot.tick) {
            self.audio.reset_pie_state();
            self.audio
                .import_time_machine_bytes(audio_bytes)
                .map_err(|err| TimeMachineError::ParticipantDecodeFailed {
                    participant_name: self.audio.participant_name().to_owned(),
                    detail: err.to_string(),
                })?;
        }
        self.reset_entity_mirrors();
        Ok(())
    }

    fn step_tick(
        &mut self,
        tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        let frame = match recorded_input {
            Some(bytes) if !bytes.is_empty() => {
                NetFrameInputs::decode_deterministic(bytes).unwrap_or_default()
            }
            _ => NetFrameInputs::new(),
        };
        let p0 = frame
            .get(NetPlayerHandle::new(0))
            .map_or(&[][..], NetBridgeInputBytes::as_slice);
        let p1 = frame
            .get(NetPlayerHandle::new(1))
            .map_or(&[][..], NetBridgeInputBytes::as_slice);

        let b0 = p0.first().copied().unwrap_or(0);
        let b1 = p1.first().copied().unwrap_or(0);
        let attack = (b0 & 1) != 0;
        let recover = (b1 & 2) != 0;
        let pulse_burst = b0 == 0xFF || b1 == 0xFF;
        let mixer_toggle = p0
            .get(1)
            .copied()
            .unwrap_or(0)
            .wrapping_add(p1.get(1).copied().unwrap_or(0));

        Ok(self.step_with_flags(tick, attack, recover, pulse_burst, mixer_toggle))
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        self.current_layered_hash()
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        let mut participants: [&mut dyn TimeMachineParticipant; 6] = [
            &mut self.bp_runtime,
            &mut self.physics,
            &mut self.nav,
            &mut self.input,
            &mut self.core,
            &mut self.anim_runtime,
        ];
        let mut snap = capture_keyframe_from_participants(tick, &mut participants)?;
        snap.participant_hashes.insert(
            self.audio.participant_name().to_owned(),
            self.audio.state_hash(),
        );
        self.audio_snapshots
            .insert(tick, self.audio.export_time_machine_bytes());
        Ok(snap)
    }
}

fn chaotic_pulse_input(player: NetPlayerHandle, step: u64) -> NetBridgeInputBytes {
    if step % 29 == 0 {
        return NetBridgeInputBytes::from_slice(&[0xFF, (step % 7) as u8]).expect("valid spike");
    }
    if player.0 == 0 {
        let flags = u8::from(step % 6 == 1);
        let mixer = u8::from(step % 15 == 0);
        NetBridgeInputBytes::from_slice(&[flags, mixer]).expect("valid p0 input")
    } else {
        let flags = if step % 6 == 4 { 2 } else { 0 };
        let mixer = if step % 21 == 0 { 2 } else { 0 };
        NetBridgeInputBytes::from_slice(&[flags, mixer]).expect("valid p1 input")
    }
}

#[test]
fn chaos_rollback_time_machine_and_pie_interleaved_stress_convergence() {
    const SEED: u64 = 0xCA05_2026_0228;
    let timeline_cfg =
        TimelineConfig::new(8, 64, 16 * 1024 * 1024, EvictionPolicy::RingOldest, true);

    let make_cfg = |player: u8| NetBridgeConfig {
        session_id: "l3-chaos-soak".to_owned(),
        player_count: 2,
        local_player: NetPlayerHandle::new(player),
        max_rollback_frames: 16,
        input_delay: 2,
        max_prediction_frames: 14,
        frame_advantage_limit: 8,
        checksum_interval_ticks: 8,
        disconnect_timeout_ticks: 120,
        tail_max_ticks: 512,
        tail_max_bytes: 512 * 1024,
        output_dir: None,
    };

    let header = ReplayHeader::new(SEED, "0.1.0", "l3_chaos_arena", 60, 0, 8);
    let mut bridge_p0 =
        RollbackTimeMachineBridge::new(make_cfg(0), header.clone(), timeline_cfg.clone())
            .expect("p0 bridge");
    let mut bridge_p1 = RollbackTimeMachineBridge::new(make_cfg(1), header, timeline_cfg.clone())
        .expect("p1 bridge");

    let mut driver_p0 = ChaosCrossSubsystemDriver::new(SEED);
    let mut driver_p1 = ChaosCrossSubsystemDriver::new(SEED);
    let init_p0 = bridge_p0
        .capture_initial_state(&mut driver_p0)
        .expect("p0 initial state");
    let init_p1 = bridge_p1
        .capture_initial_state(&mut driver_p1)
        .expect("p1 initial state");
    assert_eq!(init_p0, init_p1);

    let profile = InMemoryBridgeLinkProfile {
        base_latency_ticks: 3,
        jitter_ticks: 2,
        loss_rate_ppm: 90_000,
        reorder_rate_ppm: 140_000,
        duplicate_rate_ppm: 50_000,
        blackout_windows: vec![(48, 53)],
    };
    let mut net_sim = InMemoryBridgeNetSim::new(0x7777_u64, profile).expect("chaos net sim");

    let mut p0_step = 1_u64;
    let mut p1_step = 1_u64;
    for _ in 0..160_u64 {
        net_sim.advance_sim_tick();
        bridge_p0.poll_transport(&mut net_sim).expect("p0 poll");
        bridge_p1.poll_transport(&mut net_sim).expect("p1 poll");

        let in0 = chaotic_pulse_input(NetPlayerHandle::new(0), p0_step);
        if let NetBridgeStepOutcome::Advanced { .. } =
            bridge_p0.step_frame(&mut driver_p0, in0).expect("p0 step")
        {
            p0_step += 1;
        }
        let in1 = chaotic_pulse_input(NetPlayerHandle::new(1), p1_step);
        if let NetBridgeStepOutcome::Advanced { .. } =
            bridge_p1.step_frame(&mut driver_p1, in1).expect("p1 step")
        {
            p1_step += 1;
        }

        bridge_p0.flush_outbound(&mut net_sim);
        bridge_p1.flush_outbound(&mut net_sim);
    }

    let idle = NetBridgeInputBytes::from_slice(&[0, 0]).expect("idle input");
    for _ in 0..24_u64 {
        net_sim.advance_sim_tick();
        bridge_p0
            .poll_transport(&mut net_sim)
            .expect("p0 drain poll");
        bridge_p1
            .poll_transport(&mut net_sim)
            .expect("p1 drain poll");
        let _ = bridge_p0
            .step_frame(&mut driver_p0, idle.clone())
            .expect("p0 drain step");
        let _ = bridge_p1
            .step_frame(&mut driver_p1, idle.clone())
            .expect("p1 drain step");
        bridge_p0.flush_outbound(&mut net_sim);
        bridge_p1.flush_outbound(&mut net_sim);
    }

    let stats_p0 = bridge_p0.stats();
    let stats_p1 = bridge_p1.stats();
    assert!(
        stats_p0.rollback_count + stats_p1.rollback_count >= 3,
        "chaotic network with blackout must trigger multiple rollbacks"
    );
    assert_eq!(stats_p0.desync_count, 0);
    assert_eq!(stats_p1.desync_count, 0);

    let diff =
        bisect_desync_between_timelines(bridge_p0.audit_timeline(), bridge_p1.audit_timeline());
    assert_eq!(diff.status, DesyncStatus::Synchronized);

    let common_confirmed = stats_p0
        .committed_audit_tick
        .min(stats_p1.committed_audit_tick);
    assert!(
        common_confirmed >= 80,
        "both peers must confirm at least 80 ticks, got {common_confirmed}"
    );

    let mut clean_driver = ChaosCrossSubsystemDriver::new(SEED);
    let mut tm_adapter = PieTimeMachineAdapter::new(1, timeline_cfg).expect("tm adapter");
    let mut reference_hashes = BTreeMap::new();
    let init_snap = clean_driver.capture_keyframe(0).expect("clean init snap");
    reference_hashes.insert(0_u64, init_snap.world_hash);
    tm_adapter
        .timeline_mut()
        .record_keyframe(init_snap)
        .expect("record init keyframe");

    for tick in 1..=common_confirmed {
        let recorded = bridge_p0
            .audit_timeline()
            .input_tape()
            .get(&tick)
            .expect("committed audit input");
        tm_adapter
            .timeline_mut()
            .record_input(tick, recorded.to_vec());
        let clean_hash = clean_driver
            .step_tick(tick, Some(recorded))
            .expect("clean step");
        let p0_hash = bridge_p0.local_world_hash_at(tick).expect("p0 tick hash");
        assert_eq!(
            clean_hash, p0_hash,
            "mismatch against rollback run at tick {tick}"
        );
        reference_hashes.insert(tick, clean_hash);

        if tick % 8 == 0 {
            let snap = clean_driver.capture_keyframe(tick).expect("capture kf");
            tm_adapter
                .timeline_mut()
                .record_keyframe(snap)
                .expect("record kf");
        } else {
            tm_adapter
                .timeline_mut()
                .record_tick_hash(tick, clean_hash)
                .expect("record tick hash");
        }
    }

    for seek_tick in [65_u64, 27, 51, common_confirmed, 19] {
        let outcome = tm_adapter
            .seek_to_tick(seek_tick, &mut clean_driver)
            .expect("interleaved time machine seek must succeed");
        assert_eq!(outcome.verified_hash, reference_hashes[&seek_tick]);
    }

    let fork_tick = 44_u64;
    let takeover = tm_adapter
        .branch_takeover(fork_tick, 2, &mut clean_driver)
        .expect("branch takeover must succeed");
    assert_eq!(takeover.branch_id, 2);
    assert_eq!(takeover.forked_from_tick, fork_tick);
    assert_eq!(
        clean_driver.current_world_hash(),
        reference_hashes[&fork_tick]
    );

    let mut editing_app = assemble_headless_app(SEED);
    let inspector_reg = InspectorComponentRegistry::new();
    let asset_reg = ComponentRegistry::new();
    let mut pie_session = PieSession::new();

    let mut pie_engine = EnginePieParticipants::new_headless(SEED);
    let mut pie_gameplay = GameplayPrimitivesPieParticipant::new();
    let speed_stat = StatId::new("chaos_speed").expect("valid stat");
    pie_gameplay
        .stats_mut()
        .set_base(speed_stat.clone(), 8.0)
        .expect("base stat");
    pie_gameplay
        .timers_mut()
        .schedule_once(1.5, "chaos_timer")
        .expect("schedule timer");
    pie_gameplay
        .cooldowns_mut()
        .register("chaos_dash", 2.0)
        .expect("register cooldown");
    let mut pie_fsm = build_soak_fsm();

    let baseline_layered = pie_engine.layered_world_hash(&editing_app);
    let baseline_full = pie_engine.full_pie_state_hash(&editing_app);
    let baseline_gameplay = pie_gameplay.state_hash();
    let baseline_fsm = pie_fsm.state_hash();

    for round in 0..3_u64 {
        let mut play_app = {
            let mut bundle = pie_engine
                .bundle()
                .with_gameplay_primitives(&mut pie_gameplay)
                .with_state_machine(&mut pie_fsm);
            assert_eq!(bundle.len(), 15);
            pie_session
                .enter(
                    &editing_app,
                    &inspector_reg,
                    &asset_reg,
                    bundle.as_mut_slice(),
                    0,
                )
                .expect("enter pie round")
        };
        assert_eq!(pie_session.state(), &PieState::Playing);

        let step_out = pie_session
            .step_play_guarded(&mut play_app, |app| {
                app.step_fixed_ticks(4);
            })
            .expect("guarded step");
        assert_eq!(step_out, PieStepOutcome::Completed);

        let _ = pie_engine.core_runtime.rng_mut().next_u64();
        pie_engine.core_runtime.clock_mut().advance_one_fixed_step();
        pie_engine.input.push_raw(RawInputEvent::Key {
            code: KeyCode::Space,
            pressed: true,
        });
        let _ = pie_engine.input.step_fixed_tick(round + 1, true);
        pie_engine
            .audio
            .service_mut()
            .set_listener(AudioListenerState {
                position: Vec3::new(3.0, 1.0, round as f32),
                forward: Vec3::NEG_Z,
                up: Vec3::Y,
            });
        let _ = pie_engine.audio.service_mut().play(
            AudioPlayRequest::procedural(
                "pie_pulse",
                AudioBus::WorldSfx,
                build_soak_sfx_patch("pie_pulse"),
            ),
            round + 1,
        );
        let _ = pie_gameplay
            .timers_mut()
            .tick(0.25)
            .expect("pie timer tick");
        let _ = pie_gameplay
            .cooldowns_mut()
            .try_use("chaos_dash")
            .expect("pie dash");
        let mod_id = pie_gameplay.stats_mut().allocate_modifier_id();
        let _ = pie_gameplay
            .stats_mut()
            .add_modifier(
                StatModifier::permanent(mod_id, speed_stat.clone(), ModifierOp::Additive, 4.0)
                    .expect("valid mod"),
            )
            .expect("add pie mod");
        let _ = pie_fsm.trigger(SoakFsmEvent::BeginPatrol, &mut ());

        assert_ne!(
            pie_engine.layered_world_hash(&editing_app),
            baseline_layered
        );
        assert_ne!(pie_gameplay.state_hash(), baseline_gameplay);
        assert_ne!(pie_fsm.state_hash(), baseline_fsm);

        let report = {
            let mut bundle = pie_engine
                .bundle()
                .with_gameplay_primitives(&mut pie_gameplay)
                .with_state_machine(&mut pie_fsm);
            pie_session
                .exit(
                    &mut editing_app,
                    play_app,
                    &inspector_reg,
                    &asset_reg,
                    bundle.as_mut_slice(),
                    0,
                )
                .expect("exit pie round")
        };

        assert!(
            report.is_zero_leak(),
            "PIE round {round} leaked: {report:?}"
        );
        assert_eq!(report.participant_count, 15);
        assert!(pie_engine.all_transient_states_clean());
        assert_eq!(
            pie_engine.layered_world_hash(&editing_app),
            baseline_layered
        );
        assert_eq!(pie_engine.full_pie_state_hash(&editing_app), baseline_full);
        assert_eq!(pie_gameplay.state_hash(), baseline_gameplay);
        assert_eq!(pie_fsm.state_hash(), baseline_fsm);
    }

    let mut panic_play_app = {
        let mut bundle = pie_engine
            .bundle()
            .with_gameplay_primitives(&mut pie_gameplay)
            .with_state_machine(&mut pie_fsm);
        pie_session
            .enter(
                &editing_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("enter panic pie round")
    };
    let _ = pie_engine.core_runtime.rng_mut().next_u64();
    let _ = pie_fsm.trigger(SoakFsmEvent::BeginPatrol, &mut ());
    let panic_out = pie_session
        .step_play_guarded(&mut panic_play_app, |_| {
            panic!("chaos pie panic injection");
        })
        .expect("catch panic in pie");
    assert!(matches!(panic_out, PieStepOutcome::Panicked { .. }));
    assert!(matches!(pie_session.state(), PieState::Aborted { .. }));

    let panic_report = {
        let mut bundle = pie_engine
            .bundle()
            .with_gameplay_primitives(&mut pie_gameplay)
            .with_state_machine(&mut pie_fsm);
        pie_session
            .exit(
                &mut editing_app,
                panic_play_app,
                &inspector_reg,
                &asset_reg,
                bundle.as_mut_slice(),
                0,
            )
            .expect("exit panic pie round")
    };
    assert!(panic_report.recovered_from_panic);
    assert!(panic_report.is_zero_leak());
    assert_eq!(
        pie_engine.layered_world_hash(&editing_app),
        baseline_layered
    );
    assert_eq!(pie_engine.full_pie_state_hash(&editing_app), baseline_full);
    assert_eq!(pie_gameplay.state_hash(), baseline_gameplay);
    assert_eq!(pie_fsm.state_hash(), baseline_fsm);
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let raw = hex.as_bytes();
    assert_eq!(raw.len() % 2, 0, "hex string must have even length");
    let nibble = |c: u8| -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex digit"),
        }
    };
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        out.push((nibble(pair[0]) << 4) | nibble(pair[1]));
    }
    out
}

fn pack_driver_save_payload(
    tick: u64,
    driver: &ChaosCrossSubsystemDriver,
) -> BTreeMap<String, String> {
    let mut payload = BTreeMap::new();
    payload.insert("meta.tick".to_owned(), tick.to_string());
    payload.insert(
        "meta.world_hash".to_owned(),
        encode_hex(&driver.current_layered_hash().world_hash),
    );
    for (layer, bytes) in driver.export_all_blobs() {
        payload.insert(format!("blob.{layer}"), encode_hex(&bytes));
    }
    payload
}

fn unpack_driver_save_payload(
    payload: &BTreeMap<String, String>,
) -> (u64, [u8; 32], BTreeMap<String, Vec<u8>>) {
    let tick: u64 = payload
        .get("meta.tick")
        .expect("meta.tick present")
        .parse()
        .expect("valid tick");
    let hash_vec = decode_hex(payload.get("meta.world_hash").expect("meta.world_hash"));
    let expected_world_hash: [u8; 32] = hash_vec.try_into().expect("32-byte world hash");
    let mut blobs = BTreeMap::new();
    for (k, v) in payload {
        if let Some(layer) = k.strip_prefix("blob.") {
            blobs.insert(layer.to_owned(), decode_hex(v));
        }
    }
    (tick, expected_world_hash, blobs)
}

fn drive_save_scenario_tick(driver: &mut ChaosCrossSubsystemDriver, tick: u64) -> LayeredWorldHash {
    let attack = tick % 10 == 2;
    let recover = tick % 10 == 7;
    let pulse = tick % 35 == 0;
    let mixer = if tick % 25 == 0 {
        1
    } else if tick % 40 == 0 {
        2
    } else {
        0
    };
    driver.step_with_flags(tick, attack, recover, pulse, mixer)
}

#[test]
fn cross_subsystem_save_game_cloud_lineage_and_corruption_fault_injection() {
    const SEED: u64 = 0x5A7E_2026_0228;
    const SAVE_TICK: u64 = 120;
    const FINAL_TICK: u64 = 300;

    let root_a = unique_soak_temp_dir("save-lineage-a");
    let root_b = unique_soak_temp_dir("save-lineage-b");
    let _ = fs::remove_dir_all(&root_a);
    let _ = fs::remove_dir_all(&root_b);

    let codec: SaveCodec<BTreeMap<String, String>> =
        SaveCodec::new(1, PayloadEncoding::Ron, ChecksumKind::Blake3);
    let mut cloud = InMemoryCloudSyncAdapter::new();
    let mut mgr_a =
        SaveSlotManager::with_device_id(&root_a, "device-alpha").expect("manager alpha");
    let mut mgr_b = SaveSlotManager::with_device_id(&root_b, "device-beta").expect("manager beta");

    let mut continuous_driver = ChaosCrossSubsystemDriver::new(SEED);
    let mut saved_payload_at_120 = None;
    let mut reference_hashes = BTreeMap::new();

    for tick in 1..=FINAL_TICK {
        let hash = drive_save_scenario_tick(&mut continuous_driver, tick);
        if tick == SAVE_TICK {
            saved_payload_at_120 = Some(pack_driver_save_payload(tick, &continuous_driver));
        }
        if tick == SAVE_TICK || tick % 50 == 0 || tick == FINAL_TICK {
            reference_hashes.insert(tick, hash);
        }
    }

    let payload_120 = saved_payload_at_120.expect("payload at tick 120 must be captured");
    let preview_120 = SlotPreview {
        label: "Checkpoint 120".to_owned(),
        playtime_ticks: SAVE_TICK,
        saved_epoch_secs: 1_700_100_000,
        tags: BTreeMap::new(),
    };

    mgr_a
        .save_slot("slot_primary", &codec, &payload_120, &preview_120)
        .expect("save slot_primary");
    mgr_a
        .save_slot("slot_healthy_side", &codec, &payload_120, &preview_120)
        .expect("save slot_healthy_side");
    mgr_a
        .save_slot("slot_corrupted", &codec, &payload_120, &preview_120)
        .expect("save slot_corrupted");

    let up_primary = mgr_a
        .sync_slot_with_adapter("slot_primary", &mut cloud)
        .expect("upload slot_primary");
    assert_eq!(up_primary.decision, CloudSyncDecision::FastForwardLocal);
    let up_side = mgr_a
        .sync_slot_with_adapter("slot_healthy_side", &mut cloud)
        .expect("upload slot_healthy_side");
    assert_eq!(up_side.decision, CloudSyncDecision::FastForwardLocal);

    let down_primary = mgr_b
        .sync_slot_with_adapter("slot_primary", &mut cloud)
        .expect("download slot_primary on B");
    assert_eq!(down_primary.decision, CloudSyncDecision::FastForwardRemote);
    let down_side = mgr_b
        .sync_slot_with_adapter("slot_healthy_side", &mut cloud)
        .expect("download slot_healthy_side on B");
    assert_eq!(down_side.decision, CloudSyncDecision::FastForwardRemote);

    let mut alpha_branch = payload_120.clone();
    alpha_branch.insert("branch.marker".to_owned(), "alpha_cloud".to_owned());
    let preview_alpha = SlotPreview {
        label: "Alpha Cloud Branch".to_owned(),
        playtime_ticks: SAVE_TICK + 10,
        saved_epoch_secs: 1_700_100_100,
        tags: BTreeMap::new(),
    };
    mgr_a
        .save_slot("slot_primary", &codec, &alpha_branch, &preview_alpha)
        .expect("save alpha branch");
    let up_alpha = mgr_a
        .sync_slot_with_adapter("slot_primary", &mut cloud)
        .expect("upload alpha branch");
    assert_eq!(up_alpha.decision, CloudSyncDecision::FastForwardLocal);

    let mut beta_branch = payload_120.clone();
    beta_branch.insert("branch.marker".to_owned(), "beta_local".to_owned());
    let preview_beta = SlotPreview {
        label: "Beta Local Branch".to_owned(),
        playtime_ticks: SAVE_TICK + 20,
        saved_epoch_secs: 1_700_100_200,
        tags: BTreeMap::new(),
    };
    mgr_b
        .save_slot("slot_primary", &codec, &beta_branch, &preview_beta)
        .expect("save beta branch");

    let conflict = mgr_b
        .sync_slot_with_adapter("slot_primary", &mut cloud)
        .expect("detect cloud true conflict");
    assert_eq!(conflict.decision, CloudSyncDecision::TrueConflict);
    assert!(conflict.staged_conflict.is_some());

    let resolved = mgr_b
        .resolve_cloud_conflict(
            "slot_primary",
            ConflictResolution::KeepBothForkNewSlot {
                new_slot_name: "slot_primary_cloud_fork".to_owned(),
            },
        )
        .expect("resolve conflict by forking");
    assert_eq!(
        resolved.forked_slot_name.as_deref(),
        Some("slot_primary_cloud_fork")
    );
    assert!(
        mgr_b
            .list_pending_conflicts("slot_primary")
            .expect("list conflicts")
            .is_empty()
    );

    let corrupted_primary_path = mgr_a
        .primary_path("slot_corrupted")
        .expect("corrupted primary path");
    let mut raw_bytes = fs::read(&corrupted_primary_path).expect("read slot_corrupted bytes");
    assert!(raw_bytes.len() > 16);
    let mid = raw_bytes.len() / 2;
    raw_bytes[mid] ^= 0xFF;
    fs::write(&corrupted_primary_path, &raw_bytes).expect("write corrupted primary bytes");

    for backup_path in [
        mgr_a.backup_path("slot_corrupted").expect("backup path"),
        mgr_a
            .primary_backup_alias_path("slot_corrupted")
            .expect("backup alias path"),
        mgr_a
            .secondary_backup_path("slot_corrupted")
            .expect("secondary backup path"),
    ] {
        if backup_path.exists() {
            fs::write(&backup_path, b"CORRUPTED_FAULT_INJECTION_BYTES")
                .expect("corrupt backup file");
        }
    }

    assert!(
        mgr_a.load_slot("slot_corrupted", &codec).is_err(),
        "corrupted slot with damaged backups must be explicitly rejected"
    );

    let verify_a = mgr_a.verify_all_slots().expect("verify device A slots");
    assert_eq!(verify_a.corrupted_count, 1);
    assert!(verify_a.healthy_count >= 2);

    let healthy_side = mgr_a
        .load_slot("slot_healthy_side", &codec)
        .expect("healthy side slot must remain unpolluted");
    assert_eq!(healthy_side.loaded.data, payload_120);

    let cold_mgr_b =
        SaveSlotManager::with_device_id(&root_b, "device-beta").expect("cold reload device B");
    let verify_b = cold_mgr_b
        .verify_all_slots()
        .expect("verify device B slots");
    assert!(verify_b.all_valid());
    assert_eq!(verify_b.total_slots, 3);

    let loaded_beta = cold_mgr_b
        .load_slot("slot_primary", &codec)
        .expect("load beta slot_primary");
    assert_eq!(
        loaded_beta
            .loaded
            .data
            .get("branch.marker")
            .map(String::as_str),
        Some("beta_local")
    );
    let loaded_fork = cold_mgr_b
        .load_slot("slot_primary_cloud_fork", &codec)
        .expect("load forked alpha slot");
    assert_eq!(
        loaded_fork
            .loaded
            .data
            .get("branch.marker")
            .map(String::as_str),
        Some("alpha_cloud")
    );

    let (restored_tick, expected_world_hash, blobs) =
        unpack_driver_save_payload(&loaded_beta.loaded.data);
    assert_eq!(restored_tick, SAVE_TICK);

    let mut resumed_driver = ChaosCrossSubsystemDriver::new(0);
    resumed_driver.import_all_blobs(&blobs);
    assert_eq!(
        resumed_driver.current_layered_hash().world_hash,
        expected_world_hash
    );
    assert_eq!(
        resumed_driver.current_layered_hash(),
        reference_hashes[&SAVE_TICK]
    );

    for tick in (SAVE_TICK + 1)..=FINAL_TICK {
        let resumed_hash = drive_save_scenario_tick(&mut resumed_driver, tick);
        if let Some(expected_hash) = reference_hashes.get(&tick) {
            assert_eq!(resumed_hash.ecs_hash, expected_hash.ecs_hash);
            assert_eq!(resumed_hash.physics_hash, expected_hash.physics_hash);
            assert_eq!(resumed_hash.nav_hash, expected_hash.nav_hash);
            assert_eq!(resumed_hash.input_hash, expected_hash.input_hash);
            assert_eq!(resumed_hash.rng_clock_hash, expected_hash.rng_clock_hash);
            assert_eq!(resumed_hash.animation_hash, expected_hash.animation_hash);
            assert_eq!(resumed_hash.world_hash, expected_hash.world_hash);
        }
    }

    let _ = fs::remove_dir_all(&root_a);
    let _ = fs::remove_dir_all(&root_b);
}
