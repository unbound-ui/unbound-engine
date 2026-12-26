use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec2, Vec3};
use unbound_engine_animation::{
    AnimParamValue, AnimStateId, AnimStateMachine, AnimStateNode, AnimTransitionRule,
    AnimationClip, AnimationError, AnimationPlayer, BlendSample1D, BlendSample2D, BlendSpace1D,
    BlendTree1D, BlendTree2D, CompareOp, Interpolation, Joint, JointChannel, JointTransform,
    QuatTrack, Skeleton, SkeletonPose, TransitionCondition, Vec3Track, blend_clips_weighted,
};
use unbound_engine_core::PieParticipant;

fn build_test_skeleton() -> Skeleton {
    let root_local = JointTransform::from_trs(Vec3::ZERO, Quat::IDENTITY, Vec3::ONE);
    let child_local = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let root_bind = root_local.to_matrix();
    let child_bind = root_bind * child_local.to_matrix();

    Skeleton::new(vec![
        Joint::new("root", None, root_local, root_bind.inverse()),
        Joint::new("torso", Some(0), child_local, child_bind.inverse()),
    ])
    .expect("test skeleton should be valid")
}

fn make_pose_clip(name: &str, duration: f32, root_pos: Vec3, torso_yaw_rad: f32) -> AnimationClip {
    let mut channels = BTreeMap::new();

    let t_track = Vec3Track::new_linear_or_step(
        vec![0.0, duration],
        vec![root_pos, root_pos],
        Interpolation::Linear,
    )
    .expect("valid translation track");
    let mut root_ch = JointChannel::new(0);
    root_ch.translation = Some(t_track);
    channels.insert(0, root_ch);

    let rot = Quat::from_rotation_y(torso_yaw_rad);
    let r_track =
        QuatTrack::new_linear_or_step(vec![0.0, duration], vec![rot, rot], Interpolation::Linear)
            .expect("valid rotation track");
    let mut torso_ch = JointChannel::new(1);
    torso_ch.rotation = Some(r_track);
    channels.insert(1, torso_ch);

    AnimationClip::new(name, duration, channels).expect("valid clip")
}

fn build_locomotion_clips() -> Vec<AnimationClip> {
    vec![
        make_pose_clip("idle", 1.0, Vec3::new(0.0, 0.0, 0.0), 0.0),
        make_pose_clip("forward", 1.0, Vec3::new(0.0, 0.0, 4.0), 0.25),
        make_pose_clip("right", 1.0, Vec3::new(4.0, 0.0, 0.0), 0.5),
        make_pose_clip("backward", 1.0, Vec3::new(0.0, 0.0, -4.0), -0.25),
        make_pose_clip("left", 1.0, Vec3::new(-4.0, 0.0, 0.0), -0.5),
    ]
}

fn build_locomotion_player() -> AnimationPlayer {
    AnimationPlayer::new(build_locomotion_clips())
}

#[test]
fn state_machine_high_frequency_switch_debounce_and_crossfade() {
    let skeleton = build_test_skeleton();
    let clips = build_locomotion_clips();
    let mut pose = SkeletonPose::from_skeleton(&skeleton);

    let mut sm = AnimStateMachine::new().with_min_transition_interval(0.25);
    sm.add_state(AnimStateNode::new("idle", 0).with_duration(1.0))
        .add_state(AnimStateNode::new("run", 1).with_duration(1.0))
        .add_state(AnimStateNode::new("strafe", 2).with_duration(1.0))
        .add_rule(
            AnimTransitionRule::new("idle", "run")
                .with_priority(10)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.5,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("run", "idle")
                .with_priority(10)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::LessOrEqual,
                    0.5,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("run", "strafe")
                .with_priority(20)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::bool_equals("strafe_mode", true)),
        )
        .add_rule(
            AnimTransitionRule::new("strafe", "run")
                .with_priority(20)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::bool_equals("strafe_mode", false)),
        );

    let dt = 1.0 / 60.0;

    sm.set_float("speed", 2.0);
    let first = sm.step(dt);
    assert!(first.is_some());
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("run")));
    assert_eq!(sm.transition_count(), 1);
    assert!(sm.active_transition().is_some());

    for tick in 0..14 {
        sm.set_float("speed", if tick % 2 == 0 { 0.0 } else { 3.0 });
        sm.set_bool("strafe_mode", tick % 2 == 0);
        let tr = sm.step(dt);
        assert!(
            tr.is_none(),
            "tick {tick}: transition should be debounced inside min_transition_interval"
        );
        assert_eq!(sm.current_state(), Some(&AnimStateId::new("run")));
    }
    assert_eq!(sm.transition_count(), 1);

    sm.set_bool("strafe_mode", true);
    let rec = sm
        .step(dt)
        .expect("expected transition to strafe after cooldown");
    assert_eq!(rec.from, AnimStateId::new("run"));
    assert_eq!(rec.to, AnimStateId::new("strafe"));
    assert_eq!(rec.priority, 20);
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("strafe")));
    assert_eq!(sm.transition_count(), 2);

    for _ in 0..5 {
        let _ = sm.step(dt);
    }
    let weights = sm.evaluate_clip_weights();
    let local = blend_clips_weighted(&weights, sm.state_time(), true, &skeleton, &clips);
    pose.commit_fixed_local_poses(&skeleton, &local)
        .expect("commit crossfade pose");
    pose.evaluate(&skeleton, Mat4::IDENTITY);
    let mid_pos = pose.local_poses()[0].translation;
    assert!(mid_pos.x > 0.5 && mid_pos.x < 3.5, "mid_pos={mid_pos:?}");
    assert!(mid_pos.z > 0.5 && mid_pos.z < 3.5, "mid_pos={mid_pos:?}");
}

#[test]
fn state_machine_priority_exit_time_and_any_state_guards() {
    let mut sm = AnimStateMachine::new();
    sm.add_state(
        AnimStateNode::new("attack", 1)
            .with_looping(false)
            .with_duration(1.0),
    )
    .add_state(AnimStateNode::new("idle", 0).with_duration(1.0))
    .add_state(AnimStateNode::new("combo", 2).with_duration(1.0))
    .add_state(AnimStateNode::new("stunned", 3).with_duration(1.0))
    .add_rule(
        AnimTransitionRule::new("attack", "idle")
            .with_priority(1)
            .with_exit_time(0.8)
            .with_crossfade(0.1),
    )
    .add_rule(
        AnimTransitionRule::new("attack", "combo")
            .with_priority(10)
            .with_exit_time(0.75)
            .with_crossfade(0.1)
            .with_condition(TransitionCondition::int_compare(
                "combo_step",
                CompareOp::GreaterOrEqual,
                2,
            )),
    )
    .add_rule(
        AnimTransitionRule::from_any("stunned")
            .with_priority(100)
            .with_crossfade(0.05)
            .with_condition(TransitionCondition::bool_equals("is_stunned", true)),
    );

    sm.set_int("combo_step", 2);
    sm.set_bool("is_stunned", false);

    let r1 = sm.step(0.5);
    assert!(r1.is_none());
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("attack")));

    let r2 = sm
        .step(0.3)
        .expect("expected high-priority combo transition");
    assert_eq!(r2.to, AnimStateId::new("combo"));
    assert_eq!(r2.priority, 10);

    sm.set_bool("is_stunned", true);
    let r3 = sm.step(0.05).expect("expected transition to stunned");
    assert_eq!(r3.from, AnimStateId::new("combo"));
    assert_eq!(r3.to, AnimStateId::new("stunned"));

    let r4 = sm.step(0.05);
    assert!(r4.is_none());
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("stunned")));

    assert!(matches!(
        sm.set_initial_state("missing_state"),
        Err(AnimationError::StateNotFound(_))
    ));
}

#[test]
fn blend_tree_1d_and_2d_weight_conservation_and_pose_output() {
    let skeleton = build_test_skeleton();
    let player = build_locomotion_player();
    let mut pose = SkeletonPose::from_skeleton(&skeleton);

    let tree_1d = BlendTree1D::from_samples(vec![
        BlendSample1D::new(2, 2.0),
        BlendSample1D::new(0, 0.0),
        BlendSample1D::new(1, 1.0),
    ]);
    for &p in &[
        -50.0,
        -0.0,
        0.0,
        0.5,
        1.0,
        1.75,
        2.0,
        99.0,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ] {
        let weights = tree_1d.evaluate_weights(p);
        assert!(!weights.is_empty());
        let sum: f32 = weights.iter().map(|w| w.weight).sum();
        assert!((sum - 1.0).abs() <= 1e-5, "1D sum={sum} at param={p}");
        for w in &weights {
            assert!(w.weight.is_finite() && w.weight >= 0.0 && w.weight <= 1.0);
        }
    }
    tree_1d
        .evaluate_into_pose(
            0.5,
            0.2,
            true,
            &skeleton,
            &player,
            &mut pose,
            Mat4::IDENTITY,
        )
        .expect("1D blend into pose");
    assert!((pose.local_poses()[0].translation - Vec3::new(0.0, 0.0, 2.0)).length() < 1e-4);

    let empty_2d = BlendTree2D::new();
    assert!(empty_2d.evaluate_weights(Vec2::new(0.0, 0.0)).is_empty());
    let fallback_pose = empty_2d.evaluate_with_player(Vec2::NAN, 0.0, true, &skeleton, &player);
    assert_eq!(fallback_pose.len(), skeleton.joint_count());

    let mut single_2d = BlendTree2D::new();
    single_2d.add_sample(1, Vec2::new(1.0, 1.0));
    let single_w = single_2d.evaluate_weights(Vec2::new(f32::NAN, f32::INFINITY));
    assert_eq!(single_w.len(), 1);
    assert!((single_w[0].weight - 1.0).abs() <= 1e-6);

    let mut duplicate_2d = BlendTree2D::new();
    duplicate_2d
        .add_sample(0, Vec2::new(0.0, 0.0))
        .add_sample(1, Vec2::new(0.0, 0.0));
    let dup_w = duplicate_2d.evaluate_weights(Vec2::new(0.0, 0.0));
    assert_eq!(dup_w.len(), 2);
    assert!((dup_w[0].weight - 0.5).abs() <= 1e-5);
    assert!((dup_w[1].weight - 0.5).abs() <= 1e-5);

    let tree_2d = BlendTree2D::from_samples(vec![
        BlendSample2D::new(0, Vec2::new(0.0, 0.0)),
        BlendSample2D::new(1, Vec2::new(0.0, 1.0)),
        BlendSample2D::new(2, Vec2::new(1.0, 0.0)),
        BlendSample2D::new(3, Vec2::new(0.0, -1.0)),
        BlendSample2D::new(4, Vec2::new(-1.0, 0.0)),
    ]);

    for ix in -12..=12 {
        for iy in -12..=12 {
            let q = Vec2::new(ix as f32 * 0.25, iy as f32 * 0.25);
            let weights = tree_2d.evaluate_weights(q);
            assert!(!weights.is_empty(), "empty weights at {q:?}");
            let sum: f32 = weights.iter().map(|w| w.weight).sum();
            assert!((sum - 1.0).abs() <= 1e-5, "2D sum={sum} at {q:?}");
            for w in &weights {
                assert!(w.weight.is_finite() && w.weight >= 0.0 && w.weight <= 1.0);
            }
        }
    }

    for q in [
        Vec2::new(f32::NAN, 0.0),
        Vec2::new(0.0, f32::NAN),
        Vec2::new(f32::NAN, f32::NAN),
        Vec2::new(f32::INFINITY, f32::NEG_INFINITY),
        Vec2::new(1e30, -1e30),
        Vec2::new(-1e30, 1e30),
    ] {
        let weights = tree_2d.evaluate_weights(q);
        assert!(!weights.is_empty());
        let sum: f32 = weights.iter().map(|w| w.weight).sum();
        assert!(
            (sum - 1.0).abs() <= 1e-5,
            "2D adversarial sum={sum} at {q:?}"
        );
    }

    let hit_forward = tree_2d.evaluate_weights(Vec2::new(0.0, 1.0));
    assert_eq!(hit_forward.len(), 1);
    assert_eq!(hit_forward[0].clip_index, 1);
    assert!((hit_forward[0].weight - 1.0).abs() <= 1e-6);

    tree_2d
        .evaluate_into_pose(
            Vec2::new(0.5, 0.5),
            0.3,
            true,
            &skeleton,
            &player,
            &mut pose,
            Mat4::IDENTITY,
        )
        .expect("2D blend into pose");
    let p = pose.local_poses()[0].translation;
    assert!(p.is_finite() && p.x > 0.5 && p.z > 0.5, "blended pos={p:?}");
    assert!((pose.local_poses()[1].rotation.length() - 1.0).abs() < 1e-5);
}

fn build_full_state_machine(reverse_registration: bool) -> AnimStateMachine {
    let space_1d = if reverse_registration {
        BlendSpace1D::from_samples(vec![BlendSample1D::new(1, 1.0), BlendSample1D::new(0, 0.0)])
    } else {
        BlendSpace1D::from_samples(vec![BlendSample1D::new(0, 0.0), BlendSample1D::new(1, 1.0)])
    };

    let mut sm = AnimStateMachine::new().with_min_transition_interval(0.15);
    let idle = AnimStateNode::new("idle", 0).with_duration(1.0);
    let walk_1d = AnimStateNode::from_blend_space("walk_1d", "speed", space_1d).with_duration(1.0);
    let strafe = AnimStateNode::new("strafe", 2).with_duration(1.0);

    if reverse_registration {
        sm.add_state(strafe).add_state(walk_1d).add_state(idle);
        sm.set_initial_state("idle").expect("set initial idle");
    } else {
        sm.add_state(idle).add_state(walk_1d).add_state(strafe);
    }

    sm.add_rule(
        AnimTransitionRule::new("idle", "walk_1d")
            .with_priority(10)
            .with_crossfade(0.15)
            .with_condition(TransitionCondition::float_compare(
                "speed",
                CompareOp::Greater,
                0.1,
            )),
    )
    .add_rule(
        AnimTransitionRule::new("walk_1d", "strafe")
            .with_priority(20)
            .with_crossfade(0.15)
            .with_condition(TransitionCondition::bool_equals("locked_on", true)),
    )
    .add_rule(
        AnimTransitionRule::new("strafe", "idle")
            .with_priority(15)
            .with_crossfade(0.15)
            .with_condition(TransitionCondition::bool_equals("locked_on", false))
            .with_condition(TransitionCondition::float_compare(
                "speed",
                CompareOp::LessOrEqual,
                0.1,
            )),
    );

    sm
}

#[test]
fn dual_run_bit_for_bit_determinism_across_240_ticks() {
    let skeleton_a = build_test_skeleton();
    let skeleton_b = build_test_skeleton();
    let clips = build_locomotion_clips();
    let mut pose_a = SkeletonPose::from_skeleton(&skeleton_a);
    let mut pose_b = SkeletonPose::from_skeleton(&skeleton_b);

    let mut sm_a = build_full_state_machine(false);
    let mut sm_b = build_full_state_machine(true);

    assert_eq!(sm_a.state_hash(), sm_b.state_hash());

    let dt = 1.0 / 60.0;
    for tick in 0..240_u32 {
        let phase = tick as f32 * 0.07;
        let speed = if tick == 50 {
            f32::NAN
        } else if tick == 120 {
            f32::INFINITY
        } else if tick % 80 < 60 {
            (phase.sin().abs()) * 1.5
        } else {
            0.0
        };
        let locked_on = (tick / 40) % 2 == 1;

        for sm in [&mut sm_a, &mut sm_b] {
            sm.set_float("speed", speed);
            sm.set_bool("locked_on", locked_on);
        }

        let tr_a = sm_a.step(dt);
        let tr_b = sm_b.step(dt);

        assert_eq!(tr_a, tr_b, "tick {tick}: transition mismatch");
        assert_eq!(
            sm_a.state_hash(),
            sm_b.state_hash(),
            "tick {tick}: state machine hash diverged"
        );

        let w_a = sm_a.evaluate_clip_weights();
        let w_b = sm_b.evaluate_clip_weights();
        let local_a = blend_clips_weighted(&w_a, sm_a.state_time(), true, &skeleton_a, &clips);
        let local_b = blend_clips_weighted(&w_b, sm_b.state_time(), true, &skeleton_b, &clips);
        pose_a
            .commit_fixed_local_poses(&skeleton_a, &local_a)
            .expect("commit pose A");
        pose_a.evaluate(&skeleton_a, Mat4::IDENTITY);
        pose_b
            .commit_fixed_local_poses(&skeleton_b, &local_b)
            .expect("commit pose B");
        pose_b.evaluate(&skeleton_b, Mat4::IDENTITY);

        assert_eq!(
            pose_a.state_hash(),
            pose_b.state_hash(),
            "tick {tick}: skeleton pose hash diverged"
        );
    }

    assert!(sm_a.transition_count() >= 3);
}

#[test]
fn pie_participant_exit_zero_residual_and_snapshot_roundtrip() {
    let mut sm = build_full_state_machine(false);

    sm.set_float("speed", 0.0);
    sm.set_bool("locked_on", false);
    sm.set_int("stance", 1);

    let pre_pie_hash = sm.state_hash();

    for cycle in 0..3 {
        sm.capture_pie_snapshot();

        sm.set_float("speed", 1.2);
        sm.set_bool("locked_on", true);
        sm.set_int("transient_combo", 99);

        for _ in 0..30 {
            let _ = sm.step(1.0 / 60.0);
        }

        assert!(
            sm.transition_count() > 0,
            "cycle {cycle}: expected transitions during PIE"
        );
        assert_ne!(
            sm.state_hash(),
            pre_pie_hash,
            "cycle {cycle}: PIE runtime state must diverge from editing hash"
        );

        sm.reset_pie_state();
        assert!(
            sm.params().is_empty(),
            "cycle {cycle}: params must be cleared on reset"
        );
        assert_eq!(sm.current_state(), Some(&AnimStateId::new("idle")));
        assert_eq!(sm.transition_count(), 0);
        assert!(sm.active_transition().is_none());
        assert_eq!(sm.state_time(), 0.0);
        assert_eq!(sm.time_since_last_transition(), 0.0);

        sm.restore_pie_snapshot();
        assert_eq!(
            sm.state_hash(),
            pre_pie_hash,
            "cycle {cycle}: restored hash must match pre-PIE hash bit-for-bit"
        );
        assert_eq!(sm.param("speed"), Some(AnimParamValue::Float(0.0)));
        assert_eq!(sm.param("locked_on"), Some(AnimParamValue::Bool(false)));
        assert_eq!(sm.param("stance"), Some(AnimParamValue::Int(1)));
        assert_eq!(sm.param("transient_combo"), None);
    }
}
