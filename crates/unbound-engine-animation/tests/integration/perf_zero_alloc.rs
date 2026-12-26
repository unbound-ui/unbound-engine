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
