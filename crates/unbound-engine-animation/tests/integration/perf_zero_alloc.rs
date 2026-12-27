use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec3};
use unbound_engine_animation::{
    AnimStateMachine, AnimStateNode, AnimTransitionRule, AnimatedSkeleton, AnimationClip,
    AnimationEventMarker, AnimationPlayer, AnimationPlugin, BlendSampleWeight, BoneMask, CompareOp,
    Ease, FiredAnimationEvent, Interpolation, Joint, JointChannel, JointTransform, PlaybackMode,
    QuatTrack, Skeleton, TransitionCondition, Tween, TweenLoopMode, TweenPlayer, TweenTarget,
    TweenValue, Vec3Track, animation_runtime_state_hash, animation_world_state_hash_blake3,
    blend_clips_weighted, blend_clips_weighted_into, capture_animation_world_snapshot_blob,
    restore_animation_world_snapshot_blob,
};
use unbound_engine_core::{EngineApp, FixedTimestepClock, PieParticipant, Transform};

fn make_test_skeleton() -> Skeleton {
    let hips_local = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let spine_local = JointTransform::from_trs(Vec3::new(0.0, 0.5, 0.0), Quat::IDENTITY, Vec3::ONE);
    let arm_local = JointTransform::from_trs(Vec3::new(0.4, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);

    let hips_bind = hips_local.to_matrix();
    let spine_bind = hips_bind * spine_local.to_matrix();
    let arm_bind = spine_bind * arm_local.to_matrix();

    Skeleton::new(vec![
        Joint::new("hips", None, hips_local, hips_bind.inverse()),
        Joint::new("spine", Some(0), spine_local, spine_bind.inverse()),
        Joint::new("arm", Some(1), arm_local, arm_bind.inverse()),
    ])
    .expect("valid skeleton")
}

fn make_motion_clip(name: &str, duration: f32, x0: f32, x1: f32, yaw1: f32) -> AnimationClip {
    let mut channels = BTreeMap::new();
    let mut hips_ch = JointChannel::new(0);
    hips_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, duration],
            vec![Vec3::new(x0, 1.0, 0.0), Vec3::new(x1, 1.0, 0.0)],
            Interpolation::Linear,
        )
        .expect("hips translation"),
    );
    hips_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, duration],
            vec![Quat::IDENTITY, Quat::from_rotation_y(yaw1)],
            Interpolation::Linear,
        )
        .expect("hips rotation"),
    );
    channels.insert(0, hips_ch);

    let mut arm_ch = JointChannel::new(2);
    arm_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, duration],
            vec![Vec3::new(0.4, 0.0, 0.0), Vec3::new(0.4, 0.25, 0.1)],
            Interpolation::Linear,
        )
        .expect("arm translation"),
    );
    arm_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, duration],
            vec![Quat::IDENTITY, Quat::from_rotation_z(yaw1 * 0.5)],
            Interpolation::Linear,
        )
        .expect("arm rotation"),
    );
    channels.insert(2, arm_ch);

    let clip_res = AnimationClip::new(name, duration, channels);
    let mut clip = clip_res.expect("valid clip");
    clip.add_event(AnimationEventMarker::new(duration * 0.25, "step_l"));
    clip.add_event(AnimationEventMarker::new(duration * 0.75, "step_r"));
    clip
}

fn assert_poses_bit_exact(a: &[JointTransform], b: &[JointTransform]) {
    assert_eq!(a.len(), b.len());
    for (idx, (lhs, rhs)) in a.iter().zip(b.iter()).enumerate() {
        assert_eq!(
            lhs.translation.to_array().map(f32::to_bits),
            rhs.translation.to_array().map(f32::to_bits),
            "translation bit mismatch at joint {idx}"
        );
        assert_eq!(
            lhs.rotation.to_array().map(f32::to_bits),
            rhs.rotation.to_array().map(f32::to_bits),
            "rotation bit mismatch at joint {idx}"
        );
        assert_eq!(
            lhs.scale.to_array().map(f32::to_bits),
            rhs.scale.to_array().map(f32::to_bits),
            "scale bit mismatch at joint {idx}"
        );
    }
}

#[test]
fn clip_sample_into_and_events_into_match_allocating_paths_bit_exact() {
    let skeleton = make_test_skeleton();
    let clip = make_motion_clip("run", 1.0, 0.0, 2.0, 0.8);

    let mut pose_buf = vec![JointTransform::IDENTITY; skeleton.joint_count()];
    let initial_ptr = pose_buf.as_ptr() as usize;
    let initial_cap = pose_buf.capacity();

    let mut events_buf = Vec::with_capacity(8);
    let ev_ptr = events_buf.as_ptr() as usize;
    let ev_cap = events_buf.capacity();

    for i in 0..40 {
        let t = (i as f32) * 0.05;
        let expected = clip.sample(&skeleton, t, true);
        clip.sample_into(&skeleton, t, true, &mut pose_buf);
        assert_poses_bit_exact(&expected, &pose_buf);

        let prev = t % 1.0;
        let step = 0.35;
        let cur = (prev + step) % 1.0;
        let expected_ev = clip.collect_events_for_step(prev, step, cur, true);
        clip.collect_events_for_step_into(prev, step, cur, true, &mut events_buf);
        assert_eq!(expected_ev, events_buf);
    }

    assert_eq!(pose_buf.as_ptr() as usize, initial_ptr);
    assert_eq!(pose_buf.capacity(), initial_cap);
    assert_eq!(events_buf.as_ptr() as usize, ev_ptr);
    assert_eq!(events_buf.capacity(), ev_cap);
}

#[test]
fn blend_clips_weighted_into_bit_exact_and_reuses_buffers() {
    let skeleton = make_test_skeleton();
    let clips = vec![
        make_motion_clip("idle", 1.0, 0.0, 0.1, 0.1),
        make_motion_clip("walk", 1.0, 0.0, 1.0, 0.5),
        make_motion_clip("run", 1.0, 0.0, 3.0, 1.1),
    ];
    let weights = vec![
        BlendSampleWeight {
            clip_index: 0,
            weight: 0.2,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 1,
            weight: 0.5,
            speed: 1.25,
        },
        BlendSampleWeight {
            clip_index: 2,
            weight: 0.3,
            speed: 1.5,
        },
    ];

    let mut slot_scratch = Vec::new();
    let mut out = Vec::new();

    blend_clips_weighted_into(
        &weights,
        0.1,
        true,
        &skeleton,
        &clips,
        &mut slot_scratch,
        &mut out,
    );
    let slot_ptr = slot_scratch.as_ptr() as usize;
    let slot_cap = slot_scratch.capacity();
    let out_ptr = out.as_ptr() as usize;
    let out_cap = out.capacity();

    for step in 0..60 {
        let t = (step as f32) * (1.0 / 60.0);
        let expected = blend_clips_weighted(&weights, t, true, &skeleton, &clips);
        blend_clips_weighted_into(
            &weights,
            t,
            true,
            &skeleton,
            &clips,
            &mut slot_scratch,
            &mut out,
        );
        assert_poses_bit_exact(&expected, &out);
    }

    assert_eq!(slot_scratch.as_ptr() as usize, slot_ptr);
    assert_eq!(slot_scratch.capacity(), slot_cap);
    assert_eq!(out.as_ptr() as usize, out_ptr);
    assert_eq!(out.capacity(), out_cap);
}

#[test]
fn state_machine_compiled_index_invalidation_and_bit_exact_hash() {
    let mut sm = AnimStateMachine::new().with_min_transition_interval(0.05);
    sm.add_state(AnimStateNode::new("idle", 0).with_duration(1.0))
        .add_state(AnimStateNode::new("run", 1).with_duration(0.8))
        .add_state(AnimStateNode::new("attack", 2).with_duration(0.5))
        .add_rule(
            AnimTransitionRule::new("idle", "run")
                .with_priority(10)
                .with_crossfade(0.15)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.5,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("run", "idle")
                .with_priority(10)
                .with_crossfade(0.15)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::LessOrEqual,
                    0.5,
                )),
        )
        .add_rule(
            AnimTransitionRule::from_any("attack")
                .with_priority(50)
                .with_crossfade(0.08)
                .with_interruptible(true)
                .with_condition(TransitionCondition::bool_equals("attacking", true)),
        );

    sm.set_float("speed", 0.0);
    sm.set_bool("attacking", false);

    for _ in 0..10 {
        assert!(sm.step(1.0 / 60.0).is_none());
    }
    assert_eq!(sm.current_state().map(|s| s.as_str()), Some("idle"));

    sm.set_float("speed", 2.0);
    let t1 = sm.step(0.06).expect("idle -> run");
    assert_eq!(t1.from.as_str(), "idle");
    assert_eq!(t1.to.as_str(), "run");

    sm.set_bool("attacking", true);
    let t2 = sm.step(0.06).expect("run -> attack interrupt");
    assert_eq!(t2.to.as_str(), "attack");
    assert!(t2.interrupted);
    assert_eq!(sm.interrupt_count(), 1);

    sm.remove_param("attacking");
    sm.set_float("speed", 0.0);
    sm.add_state(AnimStateNode::new("recover", 0).with_duration(0.4))
        .add_rule(
            AnimTransitionRule::new("attack", "recover")
                .with_priority(20)
                .with_crossfade(0.1)
                .with_exit_time(0.2),
        );
    let t3 = sm.step(0.15).expect("attack -> recover");
    assert_eq!(t3.to.as_str(), "recover");

    let mut sm_a = AnimStateMachine::new();
    sm_a.add_state(AnimStateNode::new("idle", 0))
        .add_state(AnimStateNode::new("run", 1))
        .add_rule(
            AnimTransitionRule::new("idle", "run")
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.5,
                )),
        );
    sm_a.set_float("speed", 0.0);
    let sm_b = sm_a.clone();
    assert_eq!(sm_a, sm_b);
    let hash_before = sm_a.state_hash();
    sm_a.capture_pie_snapshot();
    sm_a.set_float("speed", 3.0);
    let _ = sm_a.step(0.05);
    assert_ne!(sm_a.state_hash(), hash_before);
    sm_a.reset_pie_state();
    sm_a.restore_pie_snapshot();
    assert_eq!(sm_a.state_hash(), hash_before);
    assert_eq!(sm_a, sm_b);
}

#[test]
fn plugin_fixed_step_and_time_machine_snapshot_zero_drift() {
    let skeleton = make_test_skeleton();
    let clips = vec![
        make_motion_clip("idle", 1.0, 0.0, 0.2, 0.1),
        make_motion_clip("run", 0.8, 0.0, 2.4, 0.9),
    ];

    let mut player = AnimationPlayer::new(clips);
    let mask_res = BoneMask::from_subtree(&skeleton, "spine");
    let upper_mask = mask_res.expect("valid mask");
    let _ = player.add_additive_layer("upper_add", 0.35, Some(upper_mask));
    player.play(0, 0, PlaybackMode::Loop, 1.0).expect("play");
    let r_add = player.play(1, 1, PlaybackMode::Loop, 1.0);
    r_add.expect("play additive");

    let mut sm = AnimStateMachine::new();
    sm.add_state(AnimStateNode::new("idle", 0).with_duration(1.0))
        .add_state(AnimStateNode::new("run", 1).with_duration(0.8))
        .add_rule(
            AnimTransitionRule::new("idle", "run")
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.5,
                )),
        );
    sm.set_float("speed", 0.0);

    let dt = 1.0 / 60.0;
    let mut app = EngineApp::with_clock(FixedTimestepClock::new(dt, 0.25));
    app.add_plugin(AnimationPlugin);
    let mut tween_player = TweenPlayer::new();
    tween_player.add(
        Tween::new(
            TweenTarget::LayerWeight(1),
            TweenValue::Scalar(0.2),
            TweenValue::Scalar(0.6),
            0.5,
            Ease::Linear,
            TweenLoopMode::PingPong {
                max_half_cycles: None,
            },
        )
        .expect("layer weight tween"),
    );
    let entity = app.world_mut().spawn((
        Transform::IDENTITY,
        AnimatedSkeleton::new(skeleton, player).with_state_machine(sm),
        tween_player,
    ));
    app.initialize();

    for _ in 0..10 {
        app.step_frame(dt);
    }

    let snapshot = capture_animation_world_snapshot_blob(app.world());
    let hash_at_snap = animation_world_state_hash_blake3(app.world());
    let runtime_hash_at_snap = animation_runtime_state_hash(app.world());

    for tick in 0..30 {
        if tick == 10
            && let Ok(mut anim) = app.world_mut().get_mut::<AnimatedSkeleton>(entity)
            && let Some(sm_mut) = anim.state_machine_mut()
        {
            sm_mut.set_float("speed", 2.0);
        }
        app.step_frame(dt);
    }
    let hash_after_run1 = animation_world_state_hash_blake3(app.world());
    let runtime_hash_after_run1 = animation_runtime_state_hash(app.world());

    let r_restore = restore_animation_world_snapshot_blob(app.world_mut(), &snapshot);
    r_restore.expect("restore snapshot");
    assert_eq!(animation_world_state_hash_blake3(app.world()), hash_at_snap);
    assert_eq!(
        animation_runtime_state_hash(app.world()),
        runtime_hash_at_snap
    );

    for tick in 0..30 {
        if tick == 10
            && let Ok(mut anim) = app.world_mut().get_mut::<AnimatedSkeleton>(entity)
            && let Some(sm_mut) = anim.state_machine_mut()
        {
            sm_mut.set_float("speed", 2.0);
        }
        app.step_frame(dt);
    }
    assert_eq!(
        animation_world_state_hash_blake3(app.world()),
        hash_after_run1
    );
    assert_eq!(
        animation_runtime_state_hash(app.world()),
        runtime_hash_after_run1
    );

    let mut events_buf: Vec<FiredAnimationEvent> = Vec::with_capacity(8);
    let ev_ptr = events_buf.as_ptr() as usize;
    let ev_cap = events_buf.capacity();
    if let Ok(mut anim) = app.world_mut().get_mut::<AnimatedSkeleton>(entity) {
        let AnimatedSkeleton {
            skeleton,
            player,
            pose,
            ..
        } = &mut *anim;
        let root = Mat4::IDENTITY;
        for _ in 0..20 {
            let r = player.step_fixed_into(dt, skeleton, pose, root, None, &mut events_buf);
            let _ = r.expect("step_fixed_into");
        }
    }
    assert_eq!(events_buf.as_ptr() as usize, ev_ptr);
    assert_eq!(events_buf.capacity(), ev_cap);
}

#[cfg(feature = "gpu-skinning")]
#[test]
fn skinning_batch_extract_from_world_cached_matches_sorted_bit_exact() {
    use unbound_engine_animation::{SkinBoundsConfig, SkinningBatch};

    let skeleton = make_test_skeleton();
    let clips = vec![make_motion_clip("run", 1.0, 0.0, 2.0, 0.7)];
    let dt = 1.0 / 60.0;
    let mut app = EngineApp::with_clock(FixedTimestepClock::new(dt, 0.25));
    app.add_plugin(AnimationPlugin);

    for i in 0..4 {
        let mut player = AnimationPlayer::new(clips.clone());
        let speed = 1.0 + i as f32 * 0.2;
        let r = player.play(0, 0, PlaybackMode::Loop, speed);
        r.expect("play");
        app.world_mut().spawn((
            Transform::from_translation(Vec3::new(i as f32 * 2.0, 0.0, 0.0)),
            AnimatedSkeleton::new(skeleton.clone(), player),
        ));
    }
    app.initialize();

    for _ in 0..15 {
        app.step_frame(dt);
    }

    let default_cfg = SkinBoundsConfig::new();
    let mut batch_sorted = SkinningBatch::new();
    let mut batch_cached = SkinningBatch::new();

    let r_sorted = batch_sorted.extract_from_world(app.world(), &default_cfg);
    let count_sorted = r_sorted.expect("extract_from_world");
    let r_cached = batch_cached.extract_from_world_cached(app.world_mut(), &default_cfg);
    let count_cached = r_cached.expect("extract_from_world_cached");

    assert_eq!(count_sorted, 4);
    assert_eq!(count_cached, count_sorted);
    assert_eq!(batch_cached, batch_sorted);
    assert_eq!(batch_cached.as_ssbo_bytes(), batch_sorted.as_ssbo_bytes());

    let r_cached_2 = batch_cached.extract_from_world_cached(app.world_mut(), &default_cfg);
    let count_cached_2 = r_cached_2.expect("extract_from_world_cached 2");
    assert_eq!(count_cached_2, 4);
    assert_eq!(batch_cached.as_ssbo_bytes(), batch_sorted.as_ssbo_bytes());
}

fn make_four_joint_skeleton() -> Skeleton {
    let hips_local = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let spine_local = JointTransform::from_trs(Vec3::new(0.0, 0.5, 0.0), Quat::IDENTITY, Vec3::ONE);
    let arm_local = JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let hand_local = JointTransform::from_trs(Vec3::new(0.5, 0.0, 0.0), Quat::IDENTITY, Vec3::ONE);

    let hips_bind = hips_local.to_matrix();
    let spine_bind = hips_bind * spine_local.to_matrix();
    let arm_bind = spine_bind * arm_local.to_matrix();
    let hand_bind = arm_bind * hand_local.to_matrix();

    Skeleton::new(vec![
        Joint::new("hips", None, hips_local, hips_bind.inverse()),
        Joint::new("spine", Some(0), spine_local, spine_bind.inverse()),
        Joint::new("arm", Some(1), arm_local, arm_bind.inverse()),
        Joint::new("hand", Some(2), hand_local, hand_bind.inverse()),
    ])
    .expect("valid 4-joint skeleton")
}

fn make_graph_clip(
    name: &str,
    duration: f32,
    hips_end_z: f32,
    arm_end_y: f32,
    yaw_end: f32,
) -> AnimationClip {
    let mut channels = BTreeMap::new();
    let mut hips_ch = JointChannel::new(0);
    hips_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, duration],
            vec![Vec3::new(0.0, 1.0, 0.0), Vec3::new(0.0, 1.0, hips_end_z)],
            Interpolation::Linear,
        )
        .expect("hips translation"),
    );
    hips_ch.rotation = Some(
        QuatTrack::new_linear_or_step(
            vec![0.0, duration],
            vec![Quat::IDENTITY, Quat::from_rotation_y(yaw_end)],
            Interpolation::Linear,
        )
        .expect("hips rotation"),
    );
    channels.insert(0, hips_ch);

    let mut arm_ch = JointChannel::new(2);
    arm_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, duration],
            vec![Vec3::new(0.5, 0.0, 0.0), Vec3::new(0.5, arm_end_y, 0.0)],
            Interpolation::Linear,
        )
        .expect("arm translation"),
    );
    channels.insert(2, arm_ch);

    AnimationClip::new(name, duration, channels).expect("valid graph clip")
}

fn build_hardening_anim_graph() -> unbound_engine_animation::AnimGraphAsset {
    use unbound_engine_animation::{
        AnimEventPayload, AnimGraphAsset, AnimGraphStateDef, AnimParamDef, AnimParamKind,
        AnimParamLiteral, Blend1DSampleDef, Blend2DSampleDef, BlendEventMode, BlendSyncMode,
        BoneMaskDef, GraphTransitionDef, LayerBlendMode, PoseNodeDef, StateEventEmitDef,
        StateMachineDef, TransitionConditionExpr, TwoBoneIkNodeDef,
    };

    let mut asset = AnimGraphAsset::new("hardening_graph", "skeletons/hero.skel", "final_out");
    for key in ["aim_upper", "attack", "idle", "run", "strafe", "walk"] {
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
            default: AnimParamLiteral::Float(1.5),
        },
    );
    asset.parameters.insert(
        "move_dir".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Vec2,
            default: AnimParamLiteral::Vec2([0.35, 0.65]),
        },
    );
    asset.parameters.insert(
        "aim_weight".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(0.45),
        },
    );
    asset.parameters.insert(
        "ik_weight".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Float,
            default: AnimParamLiteral::Float(0.75),
        },
    );
    asset.parameters.insert(
        "combat_mode".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Bool,
            default: AnimParamLiteral::Bool(false),
        },
    );
    asset.parameters.insert(
        "attack_trigger".to_string(),
        AnimParamDef {
            kind: AnimParamKind::Trigger,
            default: AnimParamLiteral::Trigger(false),
        },
    );

    asset.nodes.insert(
        "loco_1d".to_string(),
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
                    speed: 1.2,
                },
            ],
            sync_mode: BlendSyncMode::NormalizedPhase,
            event_mode: BlendEventMode::DominantClipOnly,
        },
    );
    asset.nodes.insert(
        "strafe_2d".to_string(),
        PoseNodeDef::Blend2D {
            param: "move_dir".to_string(),
            samples: vec![
                Blend2DSampleDef {
                    clip_key: "idle".to_string(),
                    position: [0.0, 0.0],
                    speed: 1.0,
                },
                Blend2DSampleDef {
                    clip_key: "walk".to_string(),
                    position: [0.0, 1.0],
                    speed: 1.0,
                },
                Blend2DSampleDef {
                    clip_key: "strafe".to_string(),
                    position: [1.0, 0.0],
                    speed: 1.0,
                },
                Blend2DSampleDef {
                    clip_key: "run".to_string(),
                    position: [1.0, 1.0],
                    speed: 1.1,
                },
            ],
            sync_mode: BlendSyncMode::Independent,
            event_mode: BlendEventMode::AllActiveAboveThreshold(0.25),
        },
    );
    asset.nodes.insert(
        "attack_clip".to_string(),
        PoseNodeDef::ClipPlayer {
            clip_key: "attack".to_string(),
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

    let mut states = BTreeMap::new();
    states.insert(
        "locomotion".to_string(),
        AnimGraphStateDef {
            pose_node: "loco_1d".to_string(),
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
        "strafe".to_string(),
        AnimGraphStateDef {
            pose_node: "strafe_2d".to_string(),
            looping: true,
            speed: 1.0,
            enter_events: vec![StateEventEmitDef {
                event_id: "state.enter_strafe".to_string(),
                payload: AnimEventPayload::int(2),
            }],
            exit_events: vec![StateEventEmitDef {
                event_id: "state.exit_strafe".to_string(),
                payload: AnimEventPayload::None,
            }],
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
                payload: AnimEventPayload::tag("slash"),
            }],
            exit_events: vec![StateEventEmitDef {
                event_id: "state.exit_attack".to_string(),
                payload: AnimEventPayload::None,
            }],
        },
    );

    asset.nodes.insert(
        "main_sm".to_string(),
        PoseNodeDef::StateMachine(StateMachineDef {
            entry_state: "locomotion".to_string(),
            min_transition_interval_sec: 0.05,
            states,
            transitions: vec![
                GraphTransitionDef {
                    rule_id: "any_to_attack".to_string(),
                    from: None,
                    to: "attack".to_string(),
                    priority: 100,
                    crossfade_sec: 0.12,
                    exit_time: None,
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::TriggerFired("attack_trigger".to_string()),
                },
                GraphTransitionDef {
                    rule_id: "loco_to_strafe".to_string(),
                    from: Some("locomotion".to_string()),
                    to: "strafe".to_string(),
                    priority: 50,
                    crossfade_sec: 0.15,
                    exit_time: None,
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::ParamCmp {
                        param: "combat_mode".to_string(),
                        op: CompareOp::Equal,
                        rhs: AnimParamLiteral::Bool(true),
                    },
                },
                GraphTransitionDef {
                    rule_id: "strafe_to_loco".to_string(),
                    from: Some("strafe".to_string()),
                    to: "locomotion".to_string(),
                    priority: 50,
                    crossfade_sec: 0.15,
                    exit_time: None,
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::ParamCmp {
                        param: "combat_mode".to_string(),
                        op: CompareOp::Equal,
                        rhs: AnimParamLiteral::Bool(false),
                    },
                },
                GraphTransitionDef {
                    rule_id: "attack_to_loco".to_string(),
                    from: Some("attack".to_string()),
                    to: "locomotion".to_string(),
                    priority: 10,
                    crossfade_sec: 0.1,
                    exit_time: Some(0.8),
                    interruptible: true,
                    allow_self_transition: false,
                    condition: TransitionConditionExpr::Not(Box::new(
                        TransitionConditionExpr::NotifyActive {
                            notify_name: "attack_window".to_string(),
                        },
                    )),
                },
            ],
        }),
    );
    asset.nodes.insert(
        "upper_override".to_string(),
        PoseNodeDef::LayeredBlendPerBone {
            base: "main_sm".to_string(),
            overlay: "upper_aim".to_string(),
            mask_key: "upper_body".to_string(),
            blend_mode: LayerBlendMode::Override,
            weight_param: Some("aim_weight".to_string()),
            weight_literal: 1.0,
        },
    );
    asset.nodes.insert(
        "upper_additive".to_string(),
        PoseNodeDef::LayeredBlendPerBone {
            base: "upper_override".to_string(),
            overlay: "upper_aim".to_string(),
            mask_key: "upper_body".to_string(),
            blend_mode: LayerBlendMode::Additive,
            weight_param: None,
            weight_literal: 0.2,
        },
    );
    asset.nodes.insert(
        "arm_ik".to_string(),
        PoseNodeDef::TwoBoneIk(TwoBoneIkNodeDef {
            source: "upper_additive".to_string(),
            root_bone: "spine".to_string(),
            mid_bone: "arm".to_string(),
            tip_bone: "hand".to_string(),
            target_pos: [0.85, 1.65, 0.2],
            pole_target: [0.0, 2.4, 1.0],
            max_extension_margin: 0.01,
            weight_param: Some("ik_weight".to_string()),
            weight_literal: 1.0,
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
fn anim_graph_steady_state_step_fixed_into_zero_heap_allocations() {
    use unbound_engine_animation::{
        AnimGraphRuntime, AnimParamLiteral, AnimationNotifyState, EmittedGraphEvent,
        RootMotionConfig,
    };

    let skeleton = make_four_joint_skeleton();
    let asset = build_hardening_anim_graph();

    // Alphabetical clip keys: aim_upper(0), attack(1), idle(2), run(3), strafe(4), walk(5).
    // Include event markers & notify states outside the measured 30-tick window so event cursor
    // scanning & draining runs every tick without emitting owned String event payloads.
    let mut aim_upper = make_graph_clip("aim_upper", 10.0, 0.0, 0.3, 0.2);
    aim_upper.add_event(AnimationEventMarker::new(5.0, "aim.late_event"));
    aim_upper.add_notify_state(AnimationNotifyState::new(77, 5.5, 8.0, "late_aim_window"));
    let clips = vec![
        aim_upper,
        make_graph_clip("attack", 1.0, 0.5, 0.6, 0.4),
        make_graph_clip("idle", 10.0, 0.0, 0.05, 0.05),
        make_graph_clip("run", 10.0, 4.0, 0.35, 0.6),
        make_graph_clip("strafe", 10.0, 2.0, 0.25, 0.3),
        make_graph_clip("walk", 10.0, 2.0, 0.2, 0.25),
    ];

    let mut runtime = AnimGraphRuntime::from_asset(&asset, &skeleton).expect("compile graph");
    runtime.set_notify_active("steady_aim", true);
    let mut ref_runtime = runtime.clone();
    let rm_cfg = Some(RootMotionConfig::new(0));
    let dt = 1.0 / 60.0;

    let mut fired_events: Vec<FiredAnimationEvent> = Vec::with_capacity(16);
    let mut state_events: Vec<EmittedGraphEvent> = Vec::with_capacity(8);

    // Warm up Blend1D, Blend2D, active crossfade, LayeredBlendPerBone, TwoBoneIk, and
    // active notify lookup so all internal scratch buffers reach steady-state capacity.
    runtime.set_param("combat_mode", AnimParamLiteral::Bool(true));
    ref_runtime.set_param("combat_mode", AnimParamLiteral::Bool(true));
    for _ in 0..4 {
        let _ = runtime.step_fixed_into(
            &skeleton,
            &clips,
            dt,
            Mat4::IDENTITY,
            rm_cfg,
            &mut fired_events,
            &mut state_events,
        );
        let _ = ref_runtime.step_fixed(&skeleton, &clips, dt, Mat4::IDENTITY, rm_cfg);
    }
    assert!(runtime.is_notify_active("steady_aim"));

    // Verify 0 heap allocations over 30 steady-state fixed ticks (including active crossfade +
    // Blend1D + Blend2D + LayeredBlendPerBone Override/Additive + TwoBoneIk + RootMotion +
    // active notify retention + event buffer draining).
    let allocs = crate::measure_thread_allocations(|| {
        for tick in 0..30 {
            let speed = 1.0 + (tick as f32) * 0.1;
            let _ = runtime.set_param("speed", AnimParamLiteral::Float(speed));
            let _ = runtime.set_param(
                "move_dir",
                AnimParamLiteral::Vec2([(tick as f32) * 0.02, 0.5 + (tick as f32) * 0.01]),
            );
            let _ = runtime.step_fixed_into(
                &skeleton,
                &clips,
                dt,
                Mat4::IDENTITY,
                rm_cfg,
                &mut fired_events,
                &mut state_events,
            );
        }
    });
    assert_eq!(
        allocs, 0,
        "expected 0 heap allocations in steady-state AnimGraphRuntime::step_fixed_into, got {allocs}"
    );

    // Confirm bit-exact parity against allocating `step_fixed`.
    for tick in 0..30 {
        let speed = 1.0 + (tick as f32) * 0.1;
        let _ = ref_runtime.set_param("speed", AnimParamLiteral::Float(speed));
        let _ = ref_runtime.set_param(
            "move_dir",
            AnimParamLiteral::Vec2([(tick as f32) * 0.02, 0.5 + (tick as f32) * 0.01]),
        );
        let _ = ref_runtime.step_fixed(&skeleton, &clips, dt, Mat4::IDENTITY, rm_cfg);
    }
    assert_eq!(runtime.blake3_state_hash(), ref_runtime.blake3_state_hash());
    assert_poses_bit_exact(
        runtime.pose().local_poses(),
        ref_runtime.pose().local_poses(),
    );
}

#[test]
fn blend_trees_mixer_and_skin_packing_into_zero_heap_allocations() {
    use glam::Vec2;
    use unbound_engine_animation::{
        BlendSample1D, BlendSample2D, BlendSpace1D, BlendTree1D, BlendTree2D, SkeletonPose,
        blend_poses_additive, blend_poses_additive_into, blend_poses_masked,
        blend_poses_masked_into,
    };

    let skeleton = make_test_skeleton();
    let clips = vec![
        make_motion_clip("idle", 1.0, 0.0, 0.1, 0.1),
        make_motion_clip("walk", 1.0, 0.0, 1.0, 0.5),
        make_motion_clip("run", 1.0, 0.0, 3.0, 1.1),
    ];

    let tree_1d = BlendTree1D::from_samples(vec![
        BlendSample1D::new(0, 0.0),
        BlendSample1D::new(1, 2.0),
        BlendSample1D::new(2, 5.0),
    ]);
    let space_1d = BlendSpace1D::from_samples(vec![
        BlendSample1D::new(0, 0.0),
        BlendSample1D::new(1, 2.0),
        BlendSample1D::new(2, 5.0),
    ]);
    let tree_2d = BlendTree2D::from_samples(vec![
        BlendSample2D::new(0, Vec2::new(0.0, 0.0)),
        BlendSample2D::new(1, Vec2::new(1.0, 0.0)),
        BlendSample2D::new(2, Vec2::new(0.0, 1.0)),
        BlendSample2D::new(2, Vec2::new(1.0, 1.0)),
    ]);

    let mut sm = AnimStateMachine::new();
    sm.add_state(AnimStateNode::from_blend_space(
        "loco",
        "speed",
        space_1d.clone(),
    ))
    .add_state(AnimStateNode::new("sprint", 2).with_duration(1.0))
    .add_rule(
        AnimTransitionRule::new("loco", "sprint")
            .with_crossfade(0.25)
            .with_condition(TransitionCondition::float_compare(
                "speed",
                CompareOp::Greater,
                4.5,
            )),
    );
    sm.set_float("speed", 1.25);
    let _ = sm.step(1.0 / 60.0);

    let base_pose = clips[0].sample(&skeleton, 0.3, true);
    let overlay_pose = clips[1].sample(&skeleton, 0.4, true);
    let ref_pose = skeleton.default_local_poses();
    let mask = BoneMask::from_subtree(&skeleton, "spine").expect("valid mask");

    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    pose.commit_fixed_local_poses(&skeleton, &base_pose)
        .expect("commit pose");
    pose.evaluate(&skeleton, Mat4::IDENTITY);

    // Pre-warm all scratch & output buffers.
    let mut w1d = Vec::with_capacity(8);
    let mut ws1d = Vec::with_capacity(8);
    let mut w2d_raw = Vec::with_capacity(8);
    let mut w2d = Vec::with_capacity(8);
    let mut sm_space_scratch = Vec::with_capacity(8);
    let mut sm_raw_scratch = Vec::with_capacity(8);
    let mut sm_merged_scratch = Vec::with_capacity(8);
    let mut sm_weights = Vec::with_capacity(8);
    let mut slot_scratch = Vec::with_capacity(skeleton.joint_count());
    let mut blended_pose = Vec::with_capacity(skeleton.joint_count());
    let mut masked_pose = Vec::with_capacity(skeleton.joint_count());
    let mut additive_pose = Vec::with_capacity(skeleton.joint_count());
    let mut packed_skin = Vec::with_capacity(skeleton.joint_count());

    tree_1d.evaluate_weights_into(1.25, &mut w1d);
    space_1d.evaluate_weights_into(1.25, &mut ws1d);
    tree_2d.evaluate_weights_into(Vec2::new(0.4, 0.7), &mut w2d_raw, &mut w2d);
    sm.evaluate_clip_weights_into(
        &mut sm_space_scratch,
        &mut sm_raw_scratch,
        &mut sm_merged_scratch,
        &mut sm_weights,
    );
    blend_clips_weighted_into(
        &w2d,
        0.2,
        true,
        &skeleton,
        &clips,
        &mut slot_scratch,
        &mut blended_pose,
    );
    blend_poses_masked_into(&base_pose, &overlay_pose, &mask, 0.6, &mut masked_pose);
    blend_poses_additive_into(
        &base_pose,
        &overlay_pose,
        &ref_pose,
        &mask,
        0.4,
        &mut additive_pose,
    );
    pose.pack_skin_matrices_mat3x4_into(&mut packed_skin);

    let allocs = crate::measure_thread_allocations(|| {
        for i in 0..40 {
            let p = (i as f32) * 0.1;
            tree_1d.evaluate_weights_into(p, &mut w1d);
            space_1d.evaluate_weights_into(p, &mut ws1d);
            tree_2d.evaluate_weights_into(
                Vec2::new((i as f32) * 0.02, 1.0 - (i as f32) * 0.02),
                &mut w2d_raw,
                &mut w2d,
            );
            let _ = sm.step(1.0 / 60.0);
            sm.evaluate_clip_weights_into(
                &mut sm_space_scratch,
                &mut sm_raw_scratch,
                &mut sm_merged_scratch,
                &mut sm_weights,
            );
            blend_clips_weighted_into(
                &w2d,
                (i as f32) * (1.0 / 60.0),
                true,
                &skeleton,
                &clips,
                &mut slot_scratch,
                &mut blended_pose,
            );
            blend_poses_masked_into(&base_pose, &overlay_pose, &mask, 0.6, &mut masked_pose);
            blend_poses_additive_into(
                &base_pose,
                &overlay_pose,
                &ref_pose,
                &mask,
                0.4,
                &mut additive_pose,
            );
            pose.pack_skin_matrices_mat3x4_into(&mut packed_skin);
        }
    });
    assert_eq!(
        allocs, 0,
        "expected 0 heap allocations in warmed blend/mixer/skin-pack hot paths, got {allocs}"
    );

    // Verify bit-exact parity with allocating counterparts.
    assert_eq!(w1d, tree_1d.evaluate_weights(3.9));
    assert_eq!(ws1d, space_1d.evaluate_weights(3.9));
    assert_eq!(
        w2d,
        tree_2d.evaluate_weights(Vec2::new(39.0 * 0.02, 1.0 - 39.0 * 0.02))
    );
    assert_eq!(sm_weights, sm.evaluate_clip_weights());
    assert_poses_bit_exact(
        &masked_pose,
        &blend_poses_masked(&base_pose, &overlay_pose, &mask, 0.6),
    );
    assert_poses_bit_exact(
        &additive_pose,
        &blend_poses_additive(&base_pose, &overlay_pose, &ref_pose, &mask, 0.4),
    );
    assert_eq!(packed_skin, pose.pack_skin_matrices_mat3x4());
}

#[test]
fn animation_player_multi_layer_steady_state_zero_heap_allocations() {
    use unbound_engine_animation::{RootMotionConfig, SkeletonPose};

    let skeleton = make_test_skeleton();
    let clips = vec![
        make_graph_clip("idle", 10.0, 0.0, 0.1, 0.1),
        make_graph_clip("walk", 10.0, 2.0, 0.25, 0.4),
        make_graph_clip("aim", 10.0, 0.0, 0.45, 0.2),
    ];

    let mut player = AnimationPlayer::new(clips);
    let upper_mask = BoneMask::from_subtree(&skeleton, "spine").expect("upper mask");
    let _ = player.add_layer("upper_override", 0.5, Some(upper_mask.clone()));
    let _ = player.add_additive_layer("upper_additive", 0.3, Some(upper_mask));
    player
        .play(0, 0, PlaybackMode::Loop, 1.0)
        .expect("play base");
    player
        .play(1, 1, PlaybackMode::Loop, 1.0)
        .expect("play override");
    player
        .play(2, 2, PlaybackMode::Loop, 1.0)
        .expect("play additive");
    player
        .crossfade(0, 1, 0.4, PlaybackMode::Loop, 1.0)
        .expect("crossfade base");

    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    let mut events_buf: Vec<FiredAnimationEvent> = Vec::with_capacity(16);
    let rm_cfg = Some(RootMotionConfig::new(0));
    let dt = 1.0 / 60.0;

    // Warm up internal PoseEvalScratch buffers.
    for _ in 0..2 {
        let _ = player
            .step_fixed_into(
                dt,
                &skeleton,
                &mut pose,
                Mat4::IDENTITY,
                rm_cfg,
                &mut events_buf,
            )
            .expect("warmup step");
    }

    let allocs = crate::measure_thread_allocations(|| {
        for _ in 0..30 {
            let _ = player
                .step_fixed_into(
                    dt,
                    &skeleton,
                    &mut pose,
                    Mat4::IDENTITY,
                    rm_cfg,
                    &mut events_buf,
                )
                .expect("steady step");
        }
    });
    assert_eq!(
        allocs, 0,
        "expected 0 heap allocations in multi-layer AnimationPlayer::step_fixed_into, got {allocs}"
    );
}

#[test]
fn anim_graph_complex_transitions_blends_events_and_rollback_bit_exact_determinism() {
    use unbound_engine_animation::{
        AnimEventPayload, AnimGraphRuntime, AnimParamLiteral, AnimationNotifyState,
        EmittedGraphEvent, RootMotionConfig, RootMotionDelta,
    };
    use unbound_engine_core::time_machine::TimeMachineParticipant;

    let skeleton = make_four_joint_skeleton();
    let asset = build_hardening_anim_graph();

    let mut aim_upper = make_graph_clip("aim_upper", 1.0, 0.0, 0.3, 0.2);
    aim_upper.add_event(AnimationEventMarker::new(0.4, "aim.tick"));

    let mut attack = make_graph_clip("attack", 0.6, 0.5, 0.7, 0.45);
    attack.add_event(
        AnimationEventMarker::new(0.18, "combat.hit").with_payload(AnimEventPayload::tag("blade")),
    );
    attack.add_notify_state(
        AnimationNotifyState::new(501, 0.05, 0.42, "attack_window")
            .with_payload(AnimEventPayload::int(7)),
    );

    let mut idle = make_graph_clip("idle", 1.0, 0.0, 0.05, 0.05);
    idle.add_event(AnimationEventMarker::new(0.5, "idle.breath"));

    let mut run = make_graph_clip("run", 0.8, 4.0, 0.35, 0.7);
    run.add_event(AnimationEventMarker::new(0.25, "run.footstep"));

    let mut strafe = make_graph_clip("strafe", 0.9, 1.8, 0.28, 0.35);
    strafe.add_event(AnimationEventMarker::new(0.3, "strafe.step"));

    let mut walk = make_graph_clip("walk", 1.0, 2.0, 0.2, 0.25);
    walk.add_event(AnimationEventMarker::new(0.25, "walk.footstep"));

    let clips = vec![aim_upper, attack, idle, run, strafe, walk];
    let rm_cfg = Some(RootMotionConfig::new(0));
    let dt = 1.0 / 60.0;

    #[derive(Debug, PartialEq)]
    struct TickTrace {
        state_hash: [u8; 32],
        local_poses: Vec<JointTransform>,
        root_motion_bits: ([u32; 3], u32, [u32; 4]),
        fired_events: Vec<FiredAnimationEvent>,
        state_events: Vec<EmittedGraphEvent>,
        active_state: String,
    }

    fn rm_bits(rm: RootMotionDelta) -> ([u32; 3], u32, [u32; 4]) {
        (
            rm.delta_translation.to_array().map(f32::to_bits),
            rm.delta_yaw.to_bits(),
            rm.delta_rotation.to_array().map(f32::to_bits),
        )
    }

    let apply_inputs = |rt: &mut AnimGraphRuntime, tick: usize| {
        let speed = 0.5 + ((tick % 20) as f32) * 0.28;
        let _ = rt.set_param("speed", AnimParamLiteral::Float(speed));
        let _ = rt.set_param(
            "move_dir",
            AnimParamLiteral::Vec2([((tick as f32) * 0.13).sin(), ((tick as f32) * 0.17).cos()]),
        );
        let _ = rt.set_param(
            "aim_weight",
            AnimParamLiteral::Float(0.2 + ((tick % 10) as f32) * 0.06),
        );
        if tick == 10 {
            let _ = rt.set_param("combat_mode", AnimParamLiteral::Bool(true));
        } else if tick == 22 {
            // Interrupt strafe / crossfade with attack trigger
            let _ = rt.fire_trigger("attack_trigger");
        } else if tick == 55 {
            let _ = rt.set_param("combat_mode", AnimParamLiteral::Bool(false));
        }
    };

    let run_scenario = |capture_tick: Option<usize>| -> (Vec<TickTrace>, Option<Vec<u8>>) {
        let mut rt = AnimGraphRuntime::from_asset(&asset, &skeleton).expect("compile graph");
        let sm_id = rt.machine_id_by_node("main_sm").expect("main_sm id");
        let mut traces = Vec::with_capacity(80);
        let mut captured_blob = None;
        let mut fired_events = Vec::with_capacity(16);
        let mut state_events = Vec::with_capacity(8);

        for tick in 0..80 {
            if capture_tick == Some(tick) {
                captured_blob = Some(rt.encode_snapshot_blob());
            }
            apply_inputs(&mut rt, tick);
            let summary = rt.step_fixed_into(
                &skeleton,
                &clips,
                dt,
                Mat4::IDENTITY,
                rm_cfg,
                &mut fired_events,
                &mut state_events,
            );
            traces.push(TickTrace {
                state_hash: rt.blake3_state_hash(),
                local_poses: rt.pose().local_poses().to_vec(),
                root_motion_bits: rm_bits(summary.root_motion),
                fired_events: fired_events.clone(),
                state_events: state_events.clone(),
                active_state: rt.active_state_name(sm_id).unwrap_or("").to_string(),
            });
        }
        (traces, captured_blob)
    };

    let (run_a, snapshot_at_15) = run_scenario(Some(15));
    let (run_b, _) = run_scenario(None);

    // 1. Cross-run bit-exact determinism across all 80 ticks.
    assert_eq!(run_a.len(), run_b.len());
    for (tick, (lhs, rhs)) in run_a.iter().zip(run_b.iter()).enumerate() {
        assert_eq!(
            lhs.state_hash, rhs.state_hash,
            "state_hash mismatch at tick {tick}"
        );
        assert_poses_bit_exact(&lhs.local_poses, &rhs.local_poses);
        assert_eq!(
            lhs.root_motion_bits, rhs.root_motion_bits,
            "root_motion mismatch at tick {tick}"
        );
        assert_eq!(
            lhs.fired_events, rhs.fired_events,
            "fired_events mismatch at tick {tick}"
        );
        assert_eq!(
            lhs.state_events, rhs.state_events,
            "state_events mismatch at tick {tick}"
        );
        assert_eq!(
            lhs.active_state, rhs.active_state,
            "active_state mismatch at tick {tick}"
        );
    }

    // Sanity-check that transitions, notify states, and events actually exercised during the run.
    assert!(
        run_a.iter().any(|t| t.active_state == "strafe"),
        "expected transition into strafe"
    );
    assert!(
        run_a.iter().any(|t| t.active_state == "attack"),
        "expected transition into attack"
    );
    assert!(
        run_a.iter().any(|t| !t.fired_events.is_empty()),
        "expected clip/state events to fire"
    );
    assert!(
        run_a.iter().any(|t| !t.state_events.is_empty()),
        "expected state enter/exit events to fire"
    );

    // 2. Snapshot capture & rollback replay determinism from tick 15 to tick 80.
    let blob = snapshot_at_15.expect("snapshot captured at tick 15");
    let mut replay_rt = AnimGraphRuntime::from_asset(&asset, &skeleton).expect("compile graph");
    let sm_id = replay_rt.machine_id_by_node("main_sm").expect("main_sm id");
    // Advance replay runtime to an unrelated state first, then restore snapshot at tick 15.
    let _ = replay_rt.fire_trigger("attack_trigger");
    let _ = replay_rt.step_fixed(&skeleton, &clips, dt, Mat4::IDENTITY, rm_cfg);
    replay_rt
        .decode_snapshot_blob(&blob)
        .expect("restore tick 15 snapshot");

    let mut fired_events = Vec::with_capacity(16);
    let mut state_events = Vec::with_capacity(8);
    for (offset, expected) in run_a[15..].iter().enumerate() {
        let tick = 15 + offset;
        apply_inputs(&mut replay_rt, tick);
        let summary = replay_rt.step_fixed_into(
            &skeleton,
            &clips,
            dt,
            Mat4::IDENTITY,
            rm_cfg,
            &mut fired_events,
            &mut state_events,
        );
        assert_eq!(
            replay_rt.blake3_state_hash(),
            expected.state_hash,
            "rollback hash mismatch at tick {tick}"
        );
        assert_poses_bit_exact(replay_rt.pose().local_poses(), &expected.local_poses);
        assert_eq!(
            rm_bits(summary.root_motion),
            expected.root_motion_bits,
            "rollback root_motion mismatch at tick {tick}"
        );
        assert_eq!(
            fired_events, expected.fired_events,
            "rollback fired_events mismatch at tick {tick}"
        );
        assert_eq!(
            state_events, expected.state_events,
            "rollback state_events mismatch at tick {tick}"
        );
        assert_eq!(
            replay_rt.active_state_name(sm_id).unwrap_or(""),
            expected.active_state,
            "rollback active_state mismatch at tick {tick}"
        );
    }
}
