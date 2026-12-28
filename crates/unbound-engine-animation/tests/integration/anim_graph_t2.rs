use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec3};
use unbound_engine_animation::{
    AnimEventPayload, AnimGraphAsset, AnimGraphRuntime, AnimGraphStateDef, AnimNotifyPhase,
    AnimParamDef, AnimParamKind, AnimParamLiteral, AnimatedSkeleton, AnimationClip,
    AnimationEventMarker, AnimationNotifyState, AnimationPlayer, AnimationPlugin,
    AnimationTimeMachineParticipant, Blend1DSampleDef, Blend2DSampleDef, BlendEventMode,
    BlendSyncMode, BoneMaskDef, CompareOp, E_AG_HOT_RELOAD_ORPHAN_STATE, EntityAnimationEvent,
    GraphHotReloadOrphanPolicy, GraphTransitionDef, HotReloadError, I_AG_HOT_RELOAD_PARAM_DROPPED,
    I_AG_HOT_RELOAD_PARAM_RETYPED, Interpolation, Joint, JointChannel, JointTransform,
    LayerBlendMode, MAGIC_ANIM_GRAPH, MAX_TRANSITIONS_PER_TICK, NotifyEndReason, PoseNodeDef,
    RootMotionConfig, Skeleton, StateEventEmitDef, StateMachineDef, TransitionConditionExpr,
    TwoBoneIkNodeDef, Vec3Track, W_AG_HOT_RELOAD_ORPHAN_RESET, animation_world_state_hash_blake3,
    capture_animation_world_snapshot_blob, restore_animation_world_snapshot_blob,
};
use unbound_engine_core::time_machine::{
    TimeMachineError, TimeMachineParticipant, capture_keyframe_from_participants,
    restore_keyframe_to_participants,
};
use unbound_engine_core::{EngineApp, FixedTimestepClock, HashLayer, PieParticipant, Transform};

fn make_t2_skeleton() -> Skeleton {
    let hips = Joint::new(
        "hips",
        None,
        JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    let spine = Joint::new(
        "spine",
        Some(0),
        JointTransform::from_trs(Vec3::new(0.0, 0.5, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    let arm = Joint::new(
        "arm",
        Some(1),
        JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    let hand = Joint::new(
        "hand",
        Some(2),
        JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE),
        Mat4::IDENTITY,
    );
    Skeleton::new(vec![hips, spine, arm, hand]).expect("valid t2 skeleton")
}

fn make_linear_clip(
    name: &str,
    joint_index: usize,
    start: Vec3,
    end: Vec3,
    duration: f32,
) -> AnimationClip {
    let mut channels = BTreeMap::new();
    let track =
        Vec3Track::new_linear_or_step(vec![0.0, duration], vec![start, end], Interpolation::Linear)
            .expect("valid vec3 track");
    channels.insert(
        joint_index,
        JointChannel {
            joint_index,
            translation: Some(track),
            rotation: None,
            scale: None,
        },
    );
    AnimationClip::new(name, duration, channels).expect("valid clip")
}

fn make_t2_clips() -> Vec<AnimationClip> {
    // Alphabetical clip keys in BTreeMap:
    // 0: aim_upper
    // 1: attack_slash
    // 2: idle
    // 3: run
    // 4: walk
    let aim_upper = make_linear_clip(
        "aim_upper",
        2,
        Vec3::new(0.5, 0.25, 0.0),
        Vec3::new(0.5, 0.35, 0.0),
        1.0,
    );

    let mut attack_slash = make_linear_clip(
        "attack_slash",
        3,
        Vec3::new(0.5, 0.0, 0.0),
        Vec3::new(1.5, 0.2, 0.0),
        0.8,
    );
    attack_slash.add_event(
        AnimationEventMarker::new(0.2, "combat.hit_frame")
            .with_payload(AnimEventPayload::tag("sword")),
    );
    attack_slash.add_notify_state(
        AnimationNotifyState::new(901, 0.1, 0.6, "sword_hitbox")
            .with_payload(AnimEventPayload::int(42)),
    );

    let mut idle = make_linear_clip(
        "idle",
        0,
        Vec3::new(0.0, 1.0, 0.0),
        Vec3::new(0.0, 1.0, 0.0),
        1.0,
    );
    idle.add_event(AnimationEventMarker::new(0.5, "idle.breath"));

    let mut run = make_linear_clip(
        "run",
        0,
        Vec3::new(0.0, 1.0, 0.0),
        Vec3::new(0.0, 1.0, 4.0),
        1.0,
    );
    run.add_event(AnimationEventMarker::new(0.25, "run.footstep"));

    let mut walk = make_linear_clip(
        "walk",
        0,
        Vec3::new(0.0, 1.0, 0.0),
        Vec3::new(0.0, 1.0, 2.0),
        1.0,
    );
    walk.add_event(AnimationEventMarker::new(0.25, "walk.footstep"));

    vec![aim_upper, attack_slash, idle, run, walk]
}

fn build_combat_locomotion_graph() -> AnimGraphAsset {
    let mut asset = AnimGraphAsset::new("hero_combat_t2", "skeletons/hero.skel", "final_out");
    for key in ["aim_upper", "attack_slash", "idle", "run", "walk"] {
        asset
            .clips
            .insert(key.to_string(), format!("clips/{key}.gltf#0"));
    }

    asset.bone_masks.insert(
        "upper_body".to_string(),
        BoneMaskDef {
            include_bones: vec!["spine".to_string(), "arm".to_string(), "hand".to_string()],
            exclude_bones: vec![],
            default_weight: 0.0,
        },
    );

    asset.parameters.insert(
        "speed".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(0.0),
        },
    );
    asset.parameters.insert(
        "is_grounded".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Bool,
            default: AnimParamLiteral::Bool(true),
        },
    );
    asset.parameters.insert(
        "attack_trigger".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );
    asset.parameters.insert(
        "aim_weight".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(0.5),
        },
    );
    asset.parameters.insert(
        "ik_weight".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(0.0),
        },
    );

    let mut states = BTreeMap::new();
    states.insert(
        "locomotion".to_string(),
        AnimGraphStateDef {
            pose_node: "loco_blend_1d".to_string(),
            looping: true,
            speed: 1.0,
            enter_events: vec![StateEventEmitDef {
                event_id: "state.enter_locomotion".to_string(),
                payload: AnimEventPayload::None,
            }],
            exit_events: vec![],
        },
    );
    states.insert(
        "attack".to_string(),
        AnimGraphStateDef {
            pose_node: "attack_clip".to_string(),
            looping: false,
            speed: 1.0,
            enter_events: vec![StateEventEmitDef {
                event_id: "state.enter_attack".to_string(),
                payload: AnimEventPayload::tag("melee"),
            }],
            exit_events: vec![StateEventEmitDef {
                event_id: "state.exit_attack".to_string(),
                payload: AnimEventPayload::None,
            }],
        },
    );

    asset.nodes.insert(
        "loco_blend_1d".to_string(),
        PoseNodeDef::Blend1D {
            param: "speed".to_string(),
            samples: vec![
                Blend1DSampleDef {
                    clip_key: "idle".to_string(),
                    threshold: 0.0,
                    speed: 1.0,
                },
                Blend1DSampleDef {
                    clip_key: "walk".to_string(),
                    threshold: 2.0,
                    speed: 1.0,
                },
                Blend1DSampleDef {
                    clip_key: "run".to_string(),
                    threshold: 6.0,
                    speed: 1.0,
                },
            ],
            sync_mode: BlendSyncMode::NormalizedPhase,
            event_mode: BlendEventMode::DominantClipOnly,
        },
    );
    asset.nodes.insert(
        "attack_clip".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "attack_slash".to_string(),
            looping: false,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "upper_aim".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "aim_upper".to_string(),
            looping: true,
            speed: 1.0,
        },
    );
    asset.nodes.insert(
        "locomotion_sm".to_string(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "locomotion".to_string(),
            min_transition_interval_sec: 0.05,
            states,
            transitions: vec![
                GraphTransitionDef {
                    rule_id: "to_attack".to_string(),
                    from: Some("locomotion".to_string()),
                    to: "attack".to_string(),
                    priority: 100,
                    crossfade_sec: 0.15,
                    exit_time: None,
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::And(vec![
                        TransitionConditionExpr::TriggerFired("attack_trigger".to_string()),
                        TransitionConditionExpr::ParamCmp {
                            param: "is_grounded".to_string(),
                            op: CompareOp::Equal,
                            rhs: AnimParamLiteral::Bool(true),
                        },
                    ]),
                },
                GraphTransitionDef {
                    rule_id: "attack_done".to_string(),
                    from: Some("attack".to_string()),
                    to: "locomotion".to_string(),
                    priority: 10,
                    crossfade_sec: 0.1,
                    exit_time: Some(0.85),
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::Always,
                },
            ],
        }),
    );
    asset.nodes.insert(
        "layered".to_string(),
        PoseNodeDef::LayeredBlendPerBone {
            base: "locomotion_sm".to_string(),
            overlay: "upper_aim".to_string(),
            mask_key: "upper_body".to_string(),
            blend_mode: LayerBlendMode::Override,
            weight_param: Some("aim_weight".to_string()),
            weight_literal: 1.0,
        },
    );
    asset.nodes.insert(
        "arm_ik".to_string(),
        PoseNodeDef::TwoBoneIk(TwoBoneIkNodeDef {
            source: "layered".to_string(),
            root_bone: "spine".to_string(),
            mid_bone: "arm".to_string(),
            tip_bone: "hand".to_string(),
            target_pos: [0.8, 1.7, 0.2],
            pole_target: [0.0, 2.5, 1.0],
            max_extension_margin: 0.01,
            weight_param: Some("ik_weight".to_string()),
            weight_literal: 0.0,
        }),
    );
    asset.nodes.insert(
        "final_out".to_string(),
        PoseNodeDef::OutputPose {
            source: "arm_ik".to_string(),
        },
    );

    asset
}

#[test]
fn t2_dual_run_bitwise_determinism_and_plugin_integration() {
    let skeleton = make_t2_skeleton();
    let clips = make_t2_clips();
    let asset = build_combat_locomotion_graph();

    let run_simulation = || {
        let fixed_dt = 1.0 / 60.0;
        let mut app = EngineApp::with_clock(FixedTimestepClock::new(fixed_dt, 0.25));
        app.add_plugin(AnimationPlugin);

        let rt = AnimGraphRuntime::from_asset(&asset, &skeleton).expect("valid runtime");
        let player = AnimationPlayer::new(clips.clone());
        let anim_skel = AnimatedSkeleton::new(skeleton.clone(), player)
            .with_root_motion(RootMotionConfig::new(0))
            .with_anim_graph(rt);
        let entity = app.world_mut().spawn((Transform::default(), anim_skel));
        app.initialize();

        let mut all_events: Vec<EntityAnimationEvent> = Vec::new();
        let mut hashes: Vec<[u8; 32]> = Vec::new();

        for tick in 0..90 {
            if let Ok(mut anim) = app.world_mut().get_mut::<AnimatedSkeleton>(entity)
                && let Some(g) = anim.anim_graph_mut()
            {
                match tick {
                    0 => {
                        assert!(g.set_param("speed", AnimParamLiteral::Float(4.0)));
                        assert!(g.set_param("ik_weight", AnimParamLiteral::Float(0.6)));
                    }
                    12 => {
                        assert!(g.fire_trigger("attack_trigger"));
                    }
                    40 => {
                        assert!(g.set_param("speed", AnimParamLiteral::Float(1.0)));
                    }
                    _ => {}
                }
            }
            app.step_frame(fixed_dt);
            let evs: Vec<EntityAnimationEvent> = app
                .events()
                .read::<EntityAnimationEvent>()
                .into_iter()
                .cloned()
                .collect();
            all_events.extend(evs);
            hashes.push(animation_world_state_hash_blake3(app.world()));
        }
        (hashes, all_events)
    };

    let (hashes_a, events_a) = run_simulation();
    let (hashes_b, events_b) = run_simulation();

    assert_eq!(
        hashes_a, hashes_b,
        "dual run world hashes must be bitwise equal"
    );
    assert_eq!(
        events_a, events_b,
        "dual run emitted events must be identical"
    );
    assert!(
        events_a.iter().any(|e| e.event_id == "state.enter_attack"),
        "expected attack enter event"
    );
    assert!(
        events_a.iter().any(|e| e.event_id == "combat.hit_frame"),
        "expected clip instant event"
    );
    assert!(
        events_a
            .iter()
            .any(|e| e.event_id == "sword_hitbox"
                && matches!(e.phase, AnimNotifyPhase::Begin { .. })),
        "expected notify state begin event"
    );
}

#[test]
fn t2_blend1d_blend2d_multi_clip_and_trigger_parallel_self_consumption() {
    let skeleton = make_t2_skeleton();
    let clips = make_t2_clips();

    // Test Blend2D + two parallel state machines sharing one Trigger.
    let mut asset = AnimGraphAsset::new("blend2d_parallel_sm", "skeletons/hero.skel", "out");
    for key in ["aim_upper", "attack_slash", "idle", "run", "walk"] {
        asset
            .clips
            .insert(key.to_string(), format!("clips/{key}.gltf#0"));
    }
    asset.bone_masks.insert(
        "upper".to_string(),
        BoneMaskDef {
            include_bones: vec!["arm".to_string(), "hand".to_string()],
            exclude_bones: vec![],
            default_weight: 0.0,
        },
    );
    asset.parameters.insert(
        "move_vec".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Vec2,
            default: AnimParamLiteral::Vec2([0.5, 0.5]),
        },
    );
    asset.parameters.insert(
        "go_trigger".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );

    asset.nodes.insert(
        "b2d".to_string(),
        PoseNodeDef::Blend2D {
            param: "move_vec".to_string(),
            samples: vec![
                Blend2DSampleDef {
                    clip_key: "idle".to_string(),
                    position: [0.0, 0.0],
                    speed: 1.0,
                },
                Blend2DSampleDef {
                    clip_key: "walk".to_string(),
                    position: [1.0, 0.0],
                    speed: 1.0,
                },
                Blend2DSampleDef {
                    clip_key: "run".to_string(),
                    position: [0.0, 1.0],
                    speed: 1.0,
                },
            ],
            sync_mode: BlendSyncMode::NormalizedPhase,
            event_mode: BlendEventMode::AllActiveAboveThreshold(0.2),
        },
    );
    asset.nodes.insert(
        "attack_c".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "attack_slash".to_string(),
            looping: false,
            speed: 1.0,
        },
    );

    let make_sm = |prefix: &str| {
        let mut states = BTreeMap::new();
        states.insert(
            "a".to_string(),
            AnimGraphStateDef {
                pose_node: "b2d".to_string(),
                looping: true,
                speed: 1.0,
                enter_events: vec![],
                exit_events: vec![],
            },
        );
        states.insert(
            "b".to_string(),
            AnimGraphStateDef {
                pose_node: "attack_c".to_string(),
                looping: false,
                speed: 1.0,
                enter_events: vec![],
                exit_events: vec![],
            },
        );
        StateMachineDef {
            entry_state: "a".to_string(),
            min_transition_interval_sec: 0.0,
            states,
            transitions: vec![GraphTransitionDef {
                rule_id: format!("{prefix}_go"),
                from: Some("a".to_string()),
                to: "b".to_string(),
                priority: 10,
                crossfade_sec: 0.0,
                exit_time: None,
                interruptible: true,
                allow_self_transition: false,
                condition: TransitionConditionExpr::TriggerFired("go_trigger".to_string()),
            }],
        }
    };

    asset.nodes.insert(
        "sm_lower".to_string(),
        PoseNodeDef::StateMachine(make_sm("low")),
    );
    asset.nodes.insert(
        "sm_upper".to_string(),
        PoseNodeDef::StateMachine(make_sm("up")),
    );
    asset.nodes.insert(
        "mix".to_string(),
        PoseNodeDef::LayeredBlendPerBone {
            base: "sm_lower".to_string(),
            overlay: "sm_upper".to_string(),
            mask_key: "upper".to_string(),
            blend_mode: LayerBlendMode::Override,
            weight_param: None,
            weight_literal: 1.0,
        },
    );
    asset.nodes.insert(
        "out".to_string(),
        PoseNodeDef::OutputPose {
            source: "mix".to_string(),
        },
    );

    let mut rt = AnimGraphRuntime::from_asset(&asset, &skeleton).expect("valid blend2d graph");
    let low_id = rt.machine_id_by_node("sm_lower").unwrap();
    let up_id = rt.machine_id_by_node("sm_upper").unwrap();

    // Advance half a second in Blend2D at (0.5, 0.5) -> blends walk(z=1.0) and run(z=2.0).
    let out0 = rt.step_fixed(&skeleton, &clips, 0.5, Mat4::IDENTITY, None);
    let hips_z = out0.local_poses[0].translation.z;
    assert!(
        hips_z > 0.5 && hips_z < 2.0,
        "Blend2D must interpolate multiple clips (got hips_z={hips_z})"
    );

    // Fire shared trigger: BOTH parallel state machines must transition in the same tick,
    // and the trigger must reset to false at end of tick.
    assert!(rt.fire_trigger("go_trigger"));
    let out1 = rt.step_fixed(&skeleton, &clips, 1.0 / 60.0, Mat4::IDENTITY, None);
    assert_eq!(out1.total_transitions_this_tick, 2);
    assert_eq!(rt.active_state_name(low_id), Some("b"));
    assert_eq!(rt.active_state_name(up_id), Some("b"));
    assert_eq!(
        rt.param("go_trigger"),
        Some(AnimParamLiteral::Trigger(false))
    );
}

#[test]
fn t2_max_transitions_per_tick_budget_cap() {
    let skeleton = make_t2_skeleton();
    let clips = make_t2_clips();
    let mut asset = AnimGraphAsset::new("chain_cap", "skeletons/hero.skel", "out");
    asset
        .clips
        .insert("idle".to_string(), "clips/idle.gltf#0".to_string());
    asset.nodes.insert(
        "c".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "idle".to_string(),
            looping: true,
            speed: 1.0,
        },
    );

    // Build an acyclic 6-state chain s0 -> s1 -> s2 -> s3 -> s4 -> s5 (all Always, crossfade=0).
    let mut states = BTreeMap::new();
    let mut transitions = Vec::new();
    for i in 0..=5 {
        states.insert(
            format!("s{i}"),
            AnimGraphStateDef {
                pose_node: "c".to_string(),
                looping: true,
                speed: 1.0,
                enter_events: vec![],
                exit_events: vec![],
            },
        );
        if i < 5 {
            transitions.push(GraphTransitionDef {
                rule_id: format!("r{i}"),
                from: Some(format!("s{i}")),
                to: format!("s{}", i + 1),
                priority: 10,
                crossfade_sec: 0.0,
                exit_time: None,
                interruptible: true,
                allow_self_transition: false,
                condition: TransitionConditionExpr::Always,
            });
        }
    }
    asset.nodes.insert(
        "sm".to_string(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "s0".to_string(),
            min_transition_interval_sec: 0.0,
            states,
            transitions,
        }),
    );
    asset.nodes.insert(
        "out".to_string(),
        PoseNodeDef::OutputPose {
            source: "sm".to_string(),
        },
    );

    let mut rt = AnimGraphRuntime::from_asset(&asset, &skeleton).expect("valid chain graph");
    let sm_id = rt.machine_id_by_node("sm").unwrap();
    let out = rt.step_fixed(&skeleton, &clips, 1.0 / 60.0, Mat4::IDENTITY, None);
    assert_eq!(out.total_transitions_this_tick, MAX_TRANSITIONS_PER_TICK);
    assert!(out.capped_by_transition_budget);
    assert_eq!(rt.active_state_name(sm_id), Some("s4"));
}

#[test]
fn t2_angp_time_machine_seek_and_step_bitwise_equivalence() {
    let skeleton = make_t2_skeleton();
    let clips = make_t2_clips();
    let asset = build_combat_locomotion_graph();

    let mut rt = AnimGraphRuntime::from_asset(&asset, &skeleton).expect("valid runtime");
    assert_eq!(rt.hash_layer(), HashLayer::Animation);
    let blob0 = rt.encode_snapshot_blob();
    assert_eq!(&blob0[0..4], &MAGIC_ANIM_GRAPH);

    let dt = 1.0 / 60.0;
    let rm_cfg = Some(RootMotionConfig::new(0));
    let mut keyframe_at_20 = None;
    let mut events_after_20_direct = Vec::new();

    for tick in 0..60 {
        if tick == 0 {
            rt.set_param("speed", AnimParamLiteral::Float(3.5));
        }
        if tick == 15 {
            rt.fire_trigger("attack_trigger");
        }
        if tick == 20 {
            keyframe_at_20 = Some(
                capture_keyframe_from_participants(20, &mut [&mut rt])
                    .expect("capture ANGP keyframe at tick 20"),
            );
        }
        let out = rt.step_fixed(&skeleton, &clips, dt, Mat4::IDENTITY, rm_cfg);
        if tick >= 20 {
            events_after_20_direct.extend(out.fired_events);
        }
    }
    let hash_at_60_direct = rt.state_hash();
    let pose_at_60_direct = rt.pose().blake3_hash();

    // Seek back to tick 20 and re-simulate ticks 20..60.
    let kf = keyframe_at_20.expect("keyframe at tick 20");
    restore_keyframe_to_participants(&kf, &mut [&mut rt]).expect("restore ANGP keyframe");

    let mut events_after_20_replayed = Vec::new();
    for _tick in 20..60 {
        let out = rt.step_fixed(&skeleton, &clips, dt, Mat4::IDENTITY, rm_cfg);
        events_after_20_replayed.extend(out.fired_events);
    }

    assert_eq!(
        rt.state_hash(),
        hash_at_60_direct,
        "step(0..60) must equal seek(20)+step(20..60) bitwise"
    );
    assert_eq!(rt.pose().blake3_hash(), pose_at_60_direct);
    assert_eq!(events_after_20_replayed, events_after_20_direct);

    // Also verify AnimationTimeMachineParticipant and World snapshot integration.
    let mut participant = AnimationTimeMachineParticipant::new().with_anim_graph(rt.clone());
    let p_blob = participant.encode_snapshot_blob();
    let p_hash_before = participant.state_hash();
    let _ = participant.anim_graphs[0].step_fixed(&skeleton, &clips, dt, Mat4::IDENTITY, rm_cfg);
    assert_ne!(participant.state_hash(), p_hash_before);
    participant
        .decode_snapshot_blob(&p_blob)
        .expect("decode participant with anim_graph");
    assert_eq!(participant.state_hash(), p_hash_before);

    // World snapshot roundtrip with AnimatedSkeleton::with_anim_graph.
    let mut app = EngineApp::with_clock(FixedTimestepClock::new(dt, 0.5));
    app.add_plugin(AnimationPlugin);
    let player = AnimationPlayer::new(clips.clone());
    let anim_skel = AnimatedSkeleton::new(skeleton, player).with_anim_graph(rt);
    app.world_mut().spawn((Transform::default(), anim_skel));
    app.initialize();
    app.step_frame(dt);
    let world_hash_before = animation_world_state_hash_blake3(app.world());
    let world_blob = capture_animation_world_snapshot_blob(app.world());
    app.step_frame(dt);
    assert_ne!(
        animation_world_state_hash_blake3(app.world()),
        world_hash_before
    );
    restore_animation_world_snapshot_blob(app.world_mut(), &world_blob)
        .expect("restore animation world with anim_graph");
    assert_eq!(
        animation_world_state_hash_blake3(app.world()),
        world_hash_before
    );
}

#[test]
fn t2_angp_rejects_structure_hash_mismatch_and_tolerates_layout_changes() {
    let skeleton = make_t2_skeleton();
    let clips = make_t2_clips();
    let asset_v1 = build_combat_locomotion_graph();

    let mut rt_v1 = AnimGraphRuntime::from_asset(&asset_v1, &skeleton).expect("v1");
    let _ = rt_v1.step_fixed(&skeleton, &clips, 0.1, Mat4::IDENTITY, None);
    let blob_v1 = rt_v1.encode_snapshot_blob();

    // Layout-only change must keep identical structure_hash and accept v1 ANGP blob.
    let mut asset_layout_only = asset_v1.clone();
    let mut layout = BTreeMap::new();
    layout.insert("final_out".to_string(), [300.0, 150.0]);
    asset_layout_only.editor_layout = Some(layout);
    let mut rt_layout =
        AnimGraphRuntime::from_asset(&asset_layout_only, &skeleton).expect("layout");
    rt_layout
        .decode_snapshot_blob(&blob_v1)
        .expect("editor_layout change must not break ANGP snapshot");
    assert_eq!(rt_layout.state_hash(), rt_v1.state_hash());

    // Semantic topology change must reject v1 ANGP blob with ParticipantDecodeFailed.
    let mut asset_v2 = asset_v1;
    asset_v2.parameters.insert(
        "extra_flag".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Bool,
            default: AnimParamLiteral::Bool(false),
        },
    );
    let mut rt_v2 = AnimGraphRuntime::from_asset(&asset_v2, &skeleton).expect("v2");
    let hash_v2_before = rt_v2.state_hash();
    let err = rt_v2
        .decode_snapshot_blob(&blob_v1)
        .expect_err("topology mismatch must be rejected");
    assert!(matches!(
        err,
        TimeMachineError::ParticipantDecodeFailed { .. }
    ));
    assert_eq!(
        rt_v2.state_hash(),
        hash_v2_before,
        "failed decode must not mutate runtime state"
    );
}

#[test]
fn t2_hot_reload_reanchoring_orphan_policies_cancelled_notifies_and_lock() {
    let skeleton = make_t2_skeleton();
    let clips = make_t2_clips();
    let asset_v1 = build_combat_locomotion_graph();

    let mut rt = AnimGraphRuntime::from_asset(&asset_v1, &skeleton).expect("v1");
    let sm_id = rt.machine_id_by_node("locomotion_sm").unwrap();

    // Move into attack state and advance into active sword_hitbox NotifyState (0.1..0.6).
    rt.set_param("speed", AnimParamLiteral::Float(4.25));
    rt.fire_trigger("attack_trigger");
    let _ = rt.step_fixed(&skeleton, &clips, 0.25, Mat4::IDENTITY, None);
    assert_eq!(rt.active_state_name(sm_id), Some("attack"));
    assert!(rt.is_notify_active("sword_hitbox"));

    // 1. Replay/TimeMachine lock freezes Stage 2 commit.
    rt.set_reload_locked(true);
    let locked_err = rt
        .hot_reload(
            &asset_v1,
            &clips,
            GraphHotReloadOrphanPolicy::ResetToEntryState,
        )
        .expect_err("locked runtime must reject hot reload");
    assert_eq!(locked_err, HotReloadError::LockedByReplayOrTimeMachine);
    rt.set_reload_locked(false);

    // 2. Stage 1 invalid graph fails with zero mutation.
    let hash_before_bad = rt.state_hash();
    let mut bad_asset = asset_v1.clone();
    bad_asset.root_node = "does_not_exist".to_string();
    let bad_err = rt
        .hot_reload(
            &bad_asset,
            &clips,
            GraphHotReloadOrphanPolicy::ResetToEntryState,
        )
        .expect_err("invalid graph must fail stage 1");
    assert!(matches!(bad_err, HotReloadError::ValidationFailed(_)));
    assert_eq!(rt.state_hash(), hash_before_bad);

    // 3. Valid hot-reload that preserves 'attack' state, adds param 'combo', drops 'ik_weight' (after removing ik),
    //    and retypes 'aim_weight' -> preserves state & 'speed' param!
    let mut asset_v2 = asset_v1.clone();
    asset_v2.parameters.insert(
        "combo".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Int,
            default: AnimParamLiteral::Int(3),
        },
    );
    asset_v2.parameters.remove("ik_weight");
    if let Some(PoseNodeDef::TwoBoneIk(ik)) = asset_v2.nodes.get_mut("arm_ik") {
        ik.weight_param = None;
    }
    asset_v2.parameters.insert(
        "aim_weight".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Int,
            default: AnimParamLiteral::Int(1),
        },
    );
    if let Some(PoseNodeDef::LayeredBlendPerBone { weight_param, .. }) =
        asset_v2.nodes.get_mut("layered")
    {
        *weight_param = None;
    }

    let report_v2 = rt
        .hot_reload(
            &asset_v2,
            &clips,
            GraphHotReloadOrphanPolicy::ResetToEntryState,
        )
        .expect("v2 hot reload should succeed");
    assert_eq!(rt.active_state_name(sm_id), Some("attack"));
    assert_eq!(rt.param("speed"), Some(AnimParamLiteral::Float(4.25)));
    assert_eq!(rt.param("combo"), Some(AnimParamLiteral::Int(3)));
    assert_eq!(rt.param("aim_weight"), Some(AnimParamLiteral::Int(1)));
    assert!(report_v2.preserved_params.iter().any(|i| i == "speed"));
    assert!(report_v2.added_params.iter().any(|i| i == "combo"));
    assert!(report_v2.dropped_params.iter().any(|i| i == "ik_weight"));
    assert!(
        report_v2
            .reanchored_machines
            .iter()
            .any(|i| i == "locomotion_sm")
    );
    assert!(
        report_v2
            .diagnostics
            .iter()
            .any(|d| d.code == I_AG_HOT_RELOAD_PARAM_DROPPED)
    );
    assert!(
        report_v2
            .diagnostics
            .iter()
            .any(|d| d.code == I_AG_HOT_RELOAD_PARAM_RETYPED)
    );

    // 4. Delete the active 'attack' state:
    //    (a) AbortWithDiagnostic must fail and keep 100% of old state.
    let mut asset_no_attack = asset_v2.clone();
    if let Some(PoseNodeDef::StateMachine(sm)) = asset_no_attack.nodes.get_mut("locomotion_sm") {
        sm.states.remove("attack");
        sm.transitions.clear();
    }
    let hash_before_abort = rt.state_hash();
    let abort_err = rt
        .hot_reload(
            &asset_no_attack,
            &clips,
            GraphHotReloadOrphanPolicy::AbortWithDiagnostic,
        )
        .expect_err("AbortWithDiagnostic must reject deleted active state");
    match abort_err {
        HotReloadError::OrphanStateAborted {
            machine_id,
            missing_state_id,
            diagnostics,
        } => {
            assert_eq!(machine_id, "locomotion_sm");
            assert_eq!(missing_state_id, "attack");
            assert!(
                diagnostics
                    .iter()
                    .any(|d| d.code == E_AG_HOT_RELOAD_ORPHAN_STATE)
            );
        }
        other => panic!("expected OrphanStateAborted, got {other:?}"),
    }
    assert_eq!(rt.state_hash(), hash_before_abort);
    assert_eq!(rt.active_state_name(sm_id), Some("attack"));

    //    (b) ResetToEntryState must reset to 'locomotion' and emit NotifyEndReason::Cancelled for sword_hitbox!
    let report_reset = rt
        .hot_reload(
            &asset_no_attack,
            &clips,
            GraphHotReloadOrphanPolicy::ResetToEntryState,
        )
        .expect("ResetToEntryState must succeed");
    assert_eq!(rt.active_state_name(sm_id), Some("locomotion"));
    assert_eq!(rt.machine_state(sm_id).unwrap().state_time_sec, 0.0);
    assert!(
        report_reset
            .reset_machines
            .iter()
            .any(|i| i == "locomotion_sm")
    );
    assert!(
        report_reset
            .diagnostics
            .iter()
            .any(|d| d.code == W_AG_HOT_RELOAD_ORPHAN_RESET)
    );
    assert!(
        report_reset.cancelled_events.iter().any(|ev| {
            ev.event_id == "sword_hitbox"
                && matches!(
                    ev.phase,
                    AnimNotifyPhase::End {
                        notify_id: 901,
                        reason: NotifyEndReason::Cancelled
                    }
                )
        }),
        "expected NotifyEndReason::Cancelled for lost sword_hitbox notify, got: {:?}",
        report_reset.cancelled_events
    );
    assert!(!rt.is_notify_active("sword_hitbox"));
}
