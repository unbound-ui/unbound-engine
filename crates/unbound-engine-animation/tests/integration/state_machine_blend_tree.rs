//! Wave-5 动画状态机与 1D/2D 混合树纯 CPU 无头集成测试：
//! 覆盖多状态高频切换防抖、优先级与 `exit_time` 守卫、2D 混合树权重守恒、双跑逐比特一致与 PIE 退出零残留。

use std::collections::BTreeMap;

use glam::{Mat4, Quat, Vec2, Vec3};
use unbound_engine_animation::{
    AnimParamValue, AnimationClip, AnimationError, AnimationPlayer, AnimationState,
    AnimationStateMachine, BlendSample1D, BlendSample2D, BlendTree1D, BlendTree2D, CompareOp,
    Interpolation, Joint, JointChannel, JointTransform, PlaybackMode, QuatTrack, Skeleton,
    SkeletonPose, StateTransition, TransitionCondition, Vec3Track,
};
use unbound_engine_core::PieParticipant;

/// 构造双关节测试骨架（根关节 + 子关节），用于验证姿态混合与蒙皮哈希确定性。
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

/// 构造常值平移与旋转测试剪辑，便于精确验证混合权重与 Crossfade 中间态。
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

/// 构造包含 5 个方向/动作剪辑的播放器（0:idle, 1:forward, 2:right, 3:backward, 4:left）。
fn build_locomotion_player() -> AnimationPlayer {
    let clips = vec![
        make_pose_clip("idle", 1.0, Vec3::new(0.0, 0.0, 0.0), 0.0),
        make_pose_clip("forward", 1.0, Vec3::new(0.0, 0.0, 4.0), 0.25),
        make_pose_clip("right", 1.0, Vec3::new(4.0, 0.0, 0.0), 0.5),
        make_pose_clip("backward", 1.0, Vec3::new(0.0, 0.0, -4.0), -0.25),
        make_pose_clip("left", 1.0, Vec3::new(-4.0, 0.0, 0.0), -0.5),
    ];
    AnimationPlayer::new(clips)
}

#[test]
fn state_machine_high_frequency_switch_debounce_and_crossfade() {
    let skeleton = build_test_skeleton();
    let mut player = build_locomotion_player();
    let mut pose = SkeletonPose::from_skeleton(&skeleton);

    let mut sm = AnimationStateMachine::new().with_min_transition_interval(0.25);
    sm.add_state(AnimationState::from_clip("idle", 0))
        .add_state(AnimationState::from_clip("run", 1))
        .add_state(AnimationState::from_clip("strafe", 2))
        .add_transition(
            StateTransition::new("idle", "run")
                .with_priority(10)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.5,
                )),
        )
        .add_transition(
            StateTransition::new("run", "idle")
                .with_priority(10)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::LessOrEqual,
                    0.5,
                )),
        )
        .add_transition(
            StateTransition::new("run", "strafe")
                .with_priority(20)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::bool_equals("strafe_mode", true)),
        )
        .add_transition(
            StateTransition::new("strafe", "run")
                .with_priority(20)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::bool_equals("strafe_mode", false)),
        );

    let dt = 1.0 / 60.0;

    // 首次条件满足立即切入 run，并触发 0.2s 平滑 Crossfade。
    sm.set_float("speed", 2.0);
    let first = sm
        .step_and_evaluate(dt, &skeleton, &mut player, &mut pose, Mat4::IDENTITY)
        .expect("first transition should succeed");
    assert!(first.is_some());
    assert_eq!(sm.current_state(), Some("run"));
    assert_eq!(sm.transition_count(), 1);
    assert_eq!(player.layers()[0].slots().len(), 2);

    // 接下来 14 个 tick（约 0.233s < 0.25s）高频剧烈抖动参数，防抖门禁应完全抑制频繁切换。
    for tick in 0..14 {
        sm.set_float("speed", if tick % 2 == 0 { 0.0 } else { 3.0 });
        sm.set_bool("strafe_mode", tick % 2 == 0);
        let tr = sm
            .step_and_evaluate(dt, &skeleton, &mut player, &mut pose, Mat4::IDENTITY)
            .expect("debounced step should succeed");
        assert!(
            tr.is_none(),
            "tick {tick}: transition should be debounced inside min_transition_interval"
        );
        assert_eq!(sm.current_state(), Some("run"));
    }
    assert_eq!(sm.transition_count(), 1);

    // 跨过 0.25s 防抖冷却后，高优先级 strafe 规则立即触发并进入平滑过渡。
    sm.set_bool("strafe_mode", true);
    let after_cooldown = sm
        .step_and_evaluate(dt, &skeleton, &mut player, &mut pose, Mat4::IDENTITY)
        .expect("post-cooldown transition should succeed");
    let rec = after_cooldown.expect("expected transition to strafe after cooldown");
    assert_eq!(rec.from, "run");
    assert_eq!(rec.to, "strafe");
    assert_eq!(rec.priority, 20);
    assert_eq!(sm.current_state(), Some("strafe"));
    assert_eq!(sm.transition_count(), 2);

    // 推进至 Crossfade 半程（0.1s）验证姿态平滑过渡且无瞬移。
    for _ in 0..5 {
        let _ = sm
            .step_and_evaluate(dt, &skeleton, &mut player, &mut pose, Mat4::IDENTITY)
            .expect("crossfade step");
    }
    let mid_pos = pose.local_poses()[0].translation;
    assert!(mid_pos.x > 0.5 && mid_pos.x < 3.5, "mid_pos={mid_pos:?}");
    assert!(mid_pos.z > 0.5 && mid_pos.z < 3.5, "mid_pos={mid_pos:?}");
}

#[test]
fn state_machine_priority_exit_time_and_any_state_guards() {
    let mut player = build_locomotion_player();
    let mut sm = AnimationStateMachine::new();
    sm.add_state(AnimationState::from_clip("attack", 1).with_mode(PlaybackMode::OnceClamp))
        .add_state(AnimationState::from_clip("idle", 0))
        .add_state(AnimationState::from_clip("combo", 2))
        .add_state(AnimationState::from_clip("stunned", 3))
        // 故意先注册低优先级规则，再注册高优先级规则，验证按 priority 降序求值。
        .add_transition(
            StateTransition::new("attack", "idle")
                .with_priority(1)
                .with_exit_time(0.8)
                .with_crossfade(0.1),
        )
        .add_transition(
            StateTransition::new("attack", "combo")
                .with_priority(10)
                .with_exit_time(0.75)
                .with_crossfade(0.1)
                .with_condition(TransitionCondition::int_compare(
                    "combo_step",
                    CompareOp::GreaterOrEqual,
                    2,
                )),
        )
        .add_transition(
            StateTransition::from_any("stunned")
                .with_priority(100)
                .with_crossfade(0.05)
                .with_condition(TransitionCondition::bool_equals("is_stunned", true)),
        );

    sm.set_int("combo_step", 2);
    sm.set_bool("is_stunned", false);

    // 0.5s < exit_time(0.75)，不得提前切出 attack。
    let r1 = sm.step(0.5, &mut player).expect("step 0.5s");
    assert!(r1.is_none());
    assert_eq!(sm.current_state(), Some("attack"));

    // 再推 0.3s 达到 0.8s >= 0.75 与 0.8，高优先级 combo (priority=10) 必须压过 idle (priority=1)。
    let r2 = sm
        .step(0.3, &mut player)
        .expect("step 0.3s")
        .expect("expected high-priority combo transition");
    assert_eq!(r2.to, "combo");
    assert_eq!(r2.priority, 10);

    // Any-State 规则（priority=100）立即打断 combo 切入 stunned，且不会在 stunned 内无限自转换。
    sm.set_bool("is_stunned", true);
    let r3 = sm
        .step(0.05, &mut player)
        .expect("any-state transition")
        .expect("expected transition to stunned");
    assert_eq!(r3.from, "combo");
    assert_eq!(r3.to, "stunned");

    let r4 = sm.step(0.05, &mut player).expect("no self-transition");
    assert!(r4.is_none());
    assert_eq!(sm.current_state(), Some("stunned"));

    // 非法初始状态返回明确错误而非 panic。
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

    // 1D 混合树：越界、NaN、重合点与线性插值校验。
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
    // 0.5 位于 idle(0,0,0) 与 forward(0,0,4) 正中 -> (0,0,2)。
    assert!((pose.local_poses()[0].translation - Vec3::new(0.0, 0.0, 2.0)).length() < 1e-4);

    // 2D 混合树：空树、单点、重合点、共线与标准十字星形网格全覆盖。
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

    // 网格扫频（含内部、边界、远端越界）验证权重严格守恒为 1.0。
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

    // 极端对抗输入零 panic 且权重守恒。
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

    // 精确命中采样点权重必须为 1.0。
    let hit_forward = tree_2d.evaluate_weights(Vec2::new(0.0, 1.0));
    assert_eq!(hit_forward.len(), 1);
    assert_eq!(hit_forward[0].clip_index, 1);
    assert!((hit_forward[0].weight - 1.0).abs() <= 1e-6);

    // 协同 AnimationPlayer 输出确定性 2D 混合姿态（东北象限 (0.5, 0.5) 兼具 +X 与 +Z）。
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

/// 构造包含单剪辑、1D 与 2D 混合树状态的完整状态机，支持打乱注册顺序以验证确定性无关插入顺序。
fn build_full_state_machine(reverse_registration: bool) -> AnimationStateMachine {
    let mut tree_1d = BlendTree1D::new();
    let mut tree_2d = BlendTree2D::new();

    if reverse_registration {
        tree_1d.add_sample(1, 1.0).add_sample(0, 0.0);
        tree_2d
            .add_sample(4, Vec2::new(-1.0, 0.0))
            .add_sample(3, Vec2::new(0.0, -1.0))
            .add_sample(2, Vec2::new(1.0, 0.0))
            .add_sample(1, Vec2::new(0.0, 1.0))
            .add_sample(0, Vec2::new(0.0, 0.0));
    } else {
        tree_1d.add_sample(0, 0.0).add_sample(1, 1.0);
        tree_2d
            .add_sample(0, Vec2::new(0.0, 0.0))
            .add_sample(1, Vec2::new(0.0, 1.0))
            .add_sample(2, Vec2::new(1.0, 0.0))
            .add_sample(3, Vec2::new(0.0, -1.0))
            .add_sample(4, Vec2::new(-1.0, 0.0));
    }

    let mut sm = AnimationStateMachine::new().with_min_transition_interval(0.15);
    let idle = AnimationState::from_clip("idle", 0);
    let walk_1d = AnimationState::from_blend_tree_1d("walk_1d", "speed", tree_1d);
    let strafe_2d = AnimationState::from_blend_tree_2d("strafe_2d", "move_x", "move_y", tree_2d);

    if reverse_registration {
        sm.add_state(strafe_2d).add_state(walk_1d).add_state(idle);
        sm.set_initial_state("idle").expect("set initial idle");
    } else {
        sm.add_state(idle).add_state(walk_1d).add_state(strafe_2d);
    }

    sm.add_transition(
        StateTransition::new("idle", "walk_1d")
            .with_priority(10)
            .with_crossfade(0.15)
            .with_condition(TransitionCondition::float_compare(
                "speed",
                CompareOp::Greater,
                0.1,
            )),
    )
    .add_transition(
        StateTransition::new("walk_1d", "strafe_2d")
            .with_priority(20)
            .with_crossfade(0.15)
            .with_condition(TransitionCondition::bool_equals("locked_on", true)),
    )
    .add_transition(
        StateTransition::new("strafe_2d", "idle")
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
    let mut player_a = build_locomotion_player();
    let mut player_b = build_locomotion_player();
    let mut pose_a = SkeletonPose::from_skeleton(&skeleton_a);
    let mut pose_b = SkeletonPose::from_skeleton(&skeleton_b);

    let mut sm_a = build_full_state_machine(false);
    let mut sm_b = build_full_state_machine(true);

    // 初始状态即使按相反顺序注册，状态哈希也必须逐比特一致。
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
        let move_x = if tick == 90 {
            f32::NEG_INFINITY
        } else {
            phase.cos()
        };
        let move_y = phase.sin();

        for sm in [&mut sm_a, &mut sm_b] {
            sm.set_float("speed", speed);
            sm.set_bool("locked_on", locked_on);
            sm.set_float("move_x", move_x);
            sm.set_float("move_y", move_y);
        }

        let tr_a = sm_a
            .step_and_evaluate(dt, &skeleton_a, &mut player_a, &mut pose_a, Mat4::IDENTITY)
            .expect("run A step");
        let tr_b = sm_b
            .step_and_evaluate(dt, &skeleton_b, &mut player_b, &mut pose_b, Mat4::IDENTITY)
            .expect("run B step");

        assert_eq!(tr_a, tr_b, "tick {tick}: transition mismatch");
        assert_eq!(
            sm_a.state_hash(),
            sm_b.state_hash(),
            "tick {tick}: state machine hash diverged"
        );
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
    let skeleton = build_test_skeleton();
    let mut player = build_locomotion_player();
    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    let mut sm = build_full_state_machine(false);

    // 预设编辑态默认参数。
    sm.set_float("speed", 0.0);
    sm.set_bool("locked_on", false);
    sm.set_int("stance", 1);

    let pre_pie_hash = sm.state_hash();

    for cycle in 0..3 {
        sm.capture_pie_snapshot();

        // PIE 试玩期间剧烈修改参数并触发多轮状态转换。
        sm.set_float("speed", 1.2);
        sm.set_bool("locked_on", true);
        sm.set_float("move_x", 0.8);
        sm.set_float("move_y", -0.4);
        sm.set_int("transient_combo", 99);

        for _ in 0..30 {
            let _ = sm
                .step_and_evaluate(
                    1.0 / 60.0,
                    &skeleton,
                    &mut player,
                    &mut pose,
                    Mat4::IDENTITY,
                )
                .expect("PIE play step");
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

        // 退出 PIE 第一步：彻底清零运行态（验证零残留）。
        sm.reset_pie_state();
        assert!(
            sm.params().is_empty(),
            "cycle {cycle}: params must be cleared on reset"
        );
        assert_eq!(sm.current_state(), Some("idle"));
        assert_eq!(sm.transition_count(), 0);
        assert!(sm.last_transition().is_none());
        assert_eq!(sm.state_elapsed(), 0.0);

        // 退出 PIE 第二步：精确还原进入前捕获的编辑态快照。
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
