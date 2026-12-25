//! Wave-5 动画状态机（`AnimStateMachine`）与 1D 混合空间（`BlendSpace1D`）纯 CPU 无头集成测试：
//! 覆盖多状态链式过渡与中途打断、1D 混合空间边界与 `NaN`/`±Inf` 清洗、
//! PIE 正常与 panic 回滚零残留，以及双跑逐比特一致断言。

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use glam::{Mat4, Quat, Vec3};
use unbound_engine_animation::{
    AnimParamValue, AnimStateId, AnimStateMachine, AnimStateNode, AnimTransitionRule,
    AnimationClip, AnimationError, AnimationPlayer, BlendSample1D, BlendSampleWeight, BlendSpace1D,
    CompareOp, Interpolation, Joint, JointChannel, JointTransform, QuatTrack, Skeleton,
    SkeletonPose, TransitionCondition, Vec3Track, blend_clips_weighted,
};
use unbound_engine_core::PieParticipant;

/// RAII PIE 作用域守卫：进入时捕获快照，正常退出或 panic 展开时均执行 `reset_pie_state` + `restore_pie_snapshot`。
struct PieScopeGuard<'a, T: PieParticipant> {
    target: &'a mut T,
}

impl<'a, T: PieParticipant> PieScopeGuard<'a, T> {
    fn enter(target: &'a mut T) -> Self {
        target.capture_pie_snapshot();
        Self { target }
    }

    fn get(&self) -> &T {
        self.target
    }

    fn get_mut(&mut self) -> &mut T {
        self.target
    }
}

impl<T: PieParticipant> Drop for PieScopeGuard<'_, T> {
    fn drop(&mut self) {
        self.target.reset_pie_state();
        self.target.restore_pie_snapshot();
    }
}

/// 构造双关节测试骨架，用于验证 `BlendSpace1D` 姿态混合与双跑哈希一致性。
fn make_w5_skeleton() -> Skeleton {
    let root_local = JointTransform::from_trs(Vec3::ZERO, Quat::IDENTITY, Vec3::ONE);
    let upper_local = JointTransform::from_trs(Vec3::new(0.0, 1.0, 0.0), Quat::IDENTITY, Vec3::ONE);
    let root_bind = root_local.to_matrix();
    let upper_bind = root_bind * upper_local.to_matrix();

    Skeleton::new(vec![
        Joint::new("root", None, root_local, root_bind.inverse()),
        Joint::new("upper", Some(0), upper_local, upper_bind.inverse()),
    ])
    .expect("w5 test skeleton should be valid")
}

/// 构造常值平移与旋转测试剪辑。
fn make_w5_clip(name: &str, root_x: f32, upper_yaw: f32) -> AnimationClip {
    let mut channels = BTreeMap::new();

    let mut root_ch = JointChannel::new(0);
    root_ch.translation = Some(
        Vec3Track::new_linear_or_step(
            vec![0.0, 1.0],
            vec![Vec3::new(root_x, 0.0, 0.0), Vec3::new(root_x, 0.0, 0.0)],
            Interpolation::Linear,
        )
        .expect("root translation track"),
    );
    channels.insert(0, root_ch);

    let rot = Quat::from_rotation_y(upper_yaw);
    let mut upper_ch = JointChannel::new(1);
    upper_ch.rotation = Some(
        QuatTrack::new_linear_or_step(vec![0.0, 1.0], vec![rot, rot], Interpolation::Linear)
            .expect("upper rotation track"),
    );
    channels.insert(1, upper_ch);

    AnimationClip::new(name, 1.0, channels).expect("w5 clip")
}

#[test]
fn chained_multi_state_transitions_and_mid_crossfade_interrupt() {
    let mut sm = AnimStateMachine::new();
    sm.add_state(AnimStateNode::new("idle", 0).with_duration(1.0))
        .add_state(AnimStateNode::new("walk", 1).with_duration(1.0))
        .add_state(AnimStateNode::new("run", 2).with_duration(1.0))
        .add_state(
            AnimStateNode::new("jump", 3)
                .with_looping(false)
                .with_duration(0.5),
        )
        .add_state(AnimStateNode::new("dodge", 4).with_duration(0.4))
        // 低优先级规则先注册，验证按 priority 降序求值而非注册顺序。
        .add_rule(
            AnimTransitionRule::new("idle", "walk")
                .with_priority(10)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.2,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("idle", "run")
                .with_priority(20)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::GreaterOrEqual,
                    2.0,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("walk", "run")
                .with_priority(15)
                .with_crossfade(0.25)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::GreaterOrEqual,
                    1.5,
                )),
        )
        // 非可打断规则：在过渡中途不可抢占。
        .add_rule(
            AnimTransitionRule::new("run", "idle")
                .with_priority(5)
                .with_crossfade(0.15)
                .with_interruptible(false)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::LessOrEqual,
                    0.1,
                )),
        )
        // 可打断高优先级规则：允许在 walk -> run 过渡中途打断切入 jump。
        .add_rule(
            AnimTransitionRule::new("run", "jump")
                .with_priority(50)
                .with_crossfade(0.12)
                .with_interruptible(true)
                .with_condition(TransitionCondition::bool_equals("jump", true)),
        )
        // Any-State 最高优先级闪避打断。
        .add_rule(
            AnimTransitionRule::from_any("dodge")
                .with_priority(100)
                .with_crossfade(0.1)
                .with_interruptible(true)
                .with_condition(TransitionCondition::bool_equals("dodge", true)),
        )
        // 带 exit_time 守卫的落地回 idle 规则。
        .add_rule(
            AnimTransitionRule::new("dodge", "idle")
                .with_priority(10)
                .with_exit_time(0.5)
                .with_crossfade(0.1)
                .with_condition(TransitionCondition::bool_equals("dodge", false)),
        );

    // 1. idle -> walk（speed = 0.8 仅命中 walk）
    sm.set_float("speed", 0.8);
    let tr1 = sm.step(0.05).expect("idle -> walk should trigger");
    assert_eq!(tr1.from, AnimStateId::new("idle"));
    assert_eq!(tr1.to, AnimStateId::new("walk"));
    assert!(!tr1.interrupted);
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("walk")));
    assert!(sm.active_transition().is_some());

    // 推进 0.1s（半程）验证交叉淡入淡出权重精确守恒为 1.0。
    assert!(sm.step(0.1).is_none());
    let cf = sm
        .active_transition()
        .expect("crossfade should still be active");
    assert!((cf.progress() - 0.5).abs() < 1e-5);
    assert_eq!(cf.source_weight() + cf.target_weight(), 1.0_f32);
    let active_w = sm.active_blend_weights();
    assert_eq!(active_w.len(), 2);
    assert_eq!(active_w[0].1 + active_w[1].1, 1.0_f32);

    // 再推 0.1s 完成 idle -> walk 过渡。
    assert!(sm.step(0.1).is_none());
    assert!(sm.active_transition().is_none());

    // 2. walk -> run，随后在过渡中途尝试触发不可打断规则（应被忽略），再触发可打断 jump 中途打断。
    sm.set_float("speed", 2.0);
    let tr2 = sm.step(0.05).expect("walk -> run should trigger");
    assert_eq!(tr2.from, AnimStateId::new("walk"));
    assert_eq!(tr2.to, AnimStateId::new("run"));
    assert!(!tr2.interrupted);

    // 推进 0.05s 处于 walk -> run 过渡中，此时 speed=0.0 对应的 run->idle 为 interruptible=false，不得打断。
    sm.set_float("speed", 0.0);
    assert!(sm.step(0.05).is_none());
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("run")));
    assert!(sm.active_transition().is_some());

    // 触发可打断的 run -> jump，中途打断 walk -> run 过渡。
    sm.set_bool("jump", true);
    let tr3 = sm
        .step(0.05)
        .expect("run -> jump should interrupt active crossfade");
    assert_eq!(tr3.from, AnimStateId::new("run"));
    assert_eq!(tr3.to, AnimStateId::new("jump"));
    assert!(tr3.interrupted);
    assert_eq!(sm.interrupt_count(), 1);
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("jump")));

    // 3. 在 jump 过渡中途再被 Any-State dodge (priority=100) 链式打断。
    sm.set_bool("dodge", true);
    let tr4 = sm
        .step(0.04)
        .expect("any-state dodge should interrupt jump crossfade");
    assert_eq!(tr4.from, AnimStateId::new("jump"));
    assert_eq!(tr4.to, AnimStateId::new("dodge"));
    assert!(tr4.interrupted);
    assert_eq!(tr4.priority, 100);
    assert_eq!(sm.interrupt_count(), 2);

    // 4. 清除 dodge 后，需满足 exit_time=0.5（duration=0.4 => 0.2s）才允许回到 idle。
    sm.set_bool("dodge", false);
    assert!(sm.step(0.1).is_none());
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("dodge")));

    let tr5 = sm
        .step(0.15)
        .expect("dodge -> idle should trigger after exit_time");
    assert_eq!(tr5.from, AnimStateId::new("dodge"));
    assert_eq!(tr5.to, AnimStateId::new("idle"));
    assert_eq!(sm.transition_count(), 5);

    // 设置不存在的初始状态应返回明确错误而非 panic。
    assert!(matches!(
        sm.set_initial_state("non_existent_state"),
        Err(AnimationError::StateNotFound(_))
    ));
}

#[test]
fn blend_space_1d_dedup_clamping_and_non_finite_sanitization() {
    // 逆序 + 重复阈值 + NaN/±Inf 阈值与倍速，验证确定性排序、去重与无关插入顺序。
    let space_a = BlendSpace1D::from_samples(vec![
        BlendSample1D::with_speed(3, 3.0, f32::INFINITY),
        BlendSample1D::with_speed(2, 1.0, 1.5),
        BlendSample1D::with_speed(1, 1.0, 1.2),
        BlendSample1D::with_speed(0, 0.0, 1.0),
        BlendSample1D::with_speed(5, f32::NAN, f32::NEG_INFINITY),
        BlendSample1D::with_speed(6, f32::NEG_INFINITY, f32::NAN),
    ]);
    let space_b = BlendSpace1D::from_samples(vec![
        BlendSample1D::with_speed(6, f32::NEG_INFINITY, f32::NAN),
        BlendSample1D::with_speed(0, -0.0, 1.0),
        BlendSample1D::with_speed(5, f32::NAN, f32::NEG_INFINITY),
        BlendSample1D::with_speed(1, 1.0, 1.2),
        BlendSample1D::with_speed(2, 1.0, 1.5),
        BlendSample1D::with_speed(3, 3.0, f32::INFINITY),
    ]);

    assert_eq!(space_a.state_hash(), space_b.state_hash());
    assert_eq!(space_a.len(), 3);
    assert_eq!(space_a.min_threshold(), Some(0.0));
    assert_eq!(space_a.max_threshold(), Some(3.0));
    assert_eq!(space_a.samples()[0].clip_index, 0);
    assert_eq!(space_a.samples()[1].clip_index, 1);
    assert_eq!(space_a.samples()[2].clip_index, 3);
    assert_eq!(space_a.samples()[2].speed, 1.0);

    // 越界钳制 + NaN/±Inf + 稠密内部采样扫频，全部总和必须精确等于 1.0_f32。
    let mut probe_params = vec![
        f32::NEG_INFINITY,
        -1000.0,
        -0.0,
        0.0,
        1.0,
        3.0,
        1000.0,
        f32::INFINITY,
        f32::NAN,
    ];
    for i in 0..=60 {
        probe_params.push(i as f32 * 0.05);
    }

    for &param in &probe_params {
        let weights = space_a.evaluate_weights(param);
        assert!(!weights.is_empty(), "weights empty at param={param}");
        let sum: f32 = weights.iter().map(|w| w.weight).sum();
        assert_eq!(sum, 1.0_f32, "exact unit sum failed at param={param}");
        for entry in &weights {
            assert!(entry.weight.is_finite() && entry.weight > 0.0 && entry.weight <= 1.0);
            assert!(entry.speed.is_finite());
        }
    }

    // 越界钳制精确指向首尾采样点。
    let low_map = space_a.evaluate_weight_map(-50.0);
    assert_eq!(low_map.len(), 1);
    assert_eq!(low_map.get(&0), Some(&1.0_f32));

    let neg_inf_map = space_a.evaluate_weight_map(f32::NEG_INFINITY);
    assert_eq!(neg_inf_map.get(&0), Some(&1.0_f32));

    let high_map = space_a.evaluate_weight_map(99.0);
    assert_eq!(high_map.len(), 1);
    assert_eq!(high_map.get(&3), Some(&1.0_f32));

    let pos_inf_map = space_a.evaluate_weight_map(f32::INFINITY);
    assert_eq!(pos_inf_map.get(&3), Some(&1.0_f32));

    // 外部非有限/负权重列表零 panic 清洗与精确归一化。
    let sanitized = BlendSpace1D::sanitize_and_normalize_weights(&[
        BlendSampleWeight {
            clip_index: 10,
            weight: f32::NAN,
            speed: f32::NAN,
        },
        BlendSampleWeight {
            clip_index: 11,
            weight: f32::INFINITY,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 12,
            weight: -5.0,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 2,
            weight: 1.0,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 1,
            weight: 2.0,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 2,
            weight: 1.0,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 3,
            weight: 4.0,
            speed: f32::NEG_INFINITY,
        },
    ]);
    assert_eq!(sanitized.len(), 3);
    let sanitized_sum: f32 = sanitized.iter().map(|w| w.weight).sum();
    assert_eq!(sanitized_sum, 1.0_f32);
    assert_eq!(sanitized[0].clip_index, 1);
    assert_eq!(sanitized[1].clip_index, 2);
    assert_eq!(sanitized[2].clip_index, 3);
    assert_eq!(sanitized[2].speed, 1.0);

    // 全部非法权重应安全返回空列表且不 panic。
    let all_invalid = BlendSpace1D::sanitize_and_normalize_weights(&[
        BlendSampleWeight {
            clip_index: 0,
            weight: f32::NAN,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 1,
            weight: -1.0,
            speed: 1.0,
        },
        BlendSampleWeight {
            clip_index: 2,
            weight: f32::INFINITY,
            speed: 1.0,
        },
    ]);
    assert!(all_invalid.is_empty());

    // 与 SkeletonPose 协同求值。
    let skeleton = make_w5_skeleton();
    let player = AnimationPlayer::new(vec![
        make_w5_clip("idle", 0.0, 0.0),
        make_w5_clip("walk", 2.0, 0.4),
        make_w5_clip("unused", 0.0, 0.0),
        make_w5_clip("sprint", 6.0, 1.2),
    ]);
    let mut pose = SkeletonPose::from_skeleton(&skeleton);
    space_a
        .evaluate_into_pose(
            0.5,
            0.25,
            true,
            &skeleton,
            &player,
            &mut pose,
            Mat4::IDENTITY,
        )
        .expect("evaluate BlendSpace1D into pose");
    assert!((pose.local_poses()[0].translation.x - 1.0).abs() < 1e-4);
}

#[test]
fn anim_state_machine_pie_normal_and_panic_rollback_zero_residual() {
    let mut sm = AnimStateMachine::new();
    sm.add_state(AnimStateNode::new("idle", 0).with_duration(1.0))
        .add_state(AnimStateNode::new("walk", 1).with_duration(1.0))
        .add_state(AnimStateNode::new("sprint", 2).with_duration(1.0))
        .add_rule(
            AnimTransitionRule::new("idle", "walk")
                .with_priority(10)
                .with_crossfade(0.25)
                .with_condition(TransitionCondition::float_compare(
                    "speed",
                    CompareOp::Greater,
                    0.3,
                )),
        )
        .add_rule(
            AnimTransitionRule::new("walk", "sprint")
                .with_priority(20)
                .with_crossfade(0.2)
                .with_condition(TransitionCondition::bool_equals("sprint", true)),
        );

    sm.set_float("speed", 0.0);
    sm.set_bool("sprint", false);
    let pre_pie_hash = sm.state_hash();

    // 1. 正常 PIE 进入 -> 触发链式过渡与中途打断 -> 退出回滚，连续 3 轮验证零残留。
    for cycle in 0..3 {
        {
            let mut guard = PieScopeGuard::enter(&mut sm);
            guard.get_mut().set_float("speed", 1.5);
            guard.get_mut().set_int("transient_counter", cycle + 1);
            let tr1 = guard.get_mut().step(0.05);
            assert!(tr1.is_some());
            guard.get_mut().set_bool("sprint", true);
            let tr2 = guard.get_mut().step(0.05);
            assert!(tr2.is_some());
            assert_eq!(guard.get().interrupt_count(), 1);
            assert_ne!(guard.get().state_hash(), pre_pie_hash);
        }

        assert_eq!(
            sm.state_hash(),
            pre_pie_hash,
            "cycle {cycle}: hash mismatch"
        );
        assert_eq!(sm.current_state(), Some(&AnimStateId::new("idle")));
        assert!(sm.active_transition().is_none());
        assert_eq!(sm.transition_count(), 0);
        assert_eq!(sm.interrupt_count(), 0);
        assert_eq!(sm.state_time(), 0.0);
        assert_eq!(sm.param("speed"), Some(AnimParamValue::Float(0.0)));
        assert_eq!(sm.param("sprint"), Some(AnimParamValue::Bool(false)));
        assert_eq!(sm.param("transient_counter"), None);
    }

    // 2. PIE 试玩期间发生 panic 异常展开，验证 Drop 路径完整回滚且零残留。
    let unwind = catch_unwind(AssertUnwindSafe(|| {
        let mut guard = PieScopeGuard::enter(&mut sm);
        guard.get_mut().set_float("speed", 3.0);
        guard.get_mut().set_bool("leaked_flag", true);
        let _ = guard.get_mut().step(0.05);
        guard.get_mut().set_bool("sprint", true);
        let _ = guard.get_mut().step(0.05);
        assert!(guard.get().active_transition().is_some());
        panic!("simulated PIE runtime panic during crossfade");
    }));
    assert!(unwind.is_err(), "expected simulated panic");

    assert_eq!(sm.participant_name(), "anim_state_machine");
    assert_eq!(sm.state_hash(), pre_pie_hash);
    assert_eq!(sm.current_state(), Some(&AnimStateId::new("idle")));
    assert!(sm.active_transition().is_none());
    assert_eq!(sm.transition_count(), 0);
    assert_eq!(sm.interrupt_count(), 0);
    assert_eq!(sm.param("leaked_flag"), None);
}

/// 构造包含单剪辑与 `BlendSpace1D` 状态节点的 Wave-5 状态机（支持打乱注册顺序）。
fn build_w5_machine(reverse_order: bool) -> AnimStateMachine {
    let space = if reverse_order {
        BlendSpace1D::from_samples(vec![
            BlendSample1D::new(2, 2.0),
            BlendSample1D::new(1, 1.0),
            BlendSample1D::new(0, 0.0),
        ])
    } else {
        BlendSpace1D::from_samples(vec![
            BlendSample1D::new(0, 0.0),
            BlendSample1D::new(1, 1.0),
            BlendSample1D::new(2, 2.0),
        ])
    };

    let idle = AnimStateNode::new("idle", 0).with_duration(1.0);
    let locomotion =
        AnimStateNode::from_blend_space("locomotion", "speed", space).with_duration(1.0);
    let dash = AnimStateNode::new("dash", 3).with_duration(0.4);

    let mut sm = AnimStateMachine::new();
    if reverse_order {
        sm.add_state(dash).add_state(locomotion).add_state(idle);
        sm.set_initial_state("idle").expect("set initial idle");
    } else {
        sm.add_state(idle).add_state(locomotion).add_state(dash);
    }

    sm.add_rule(
        AnimTransitionRule::new("idle", "locomotion")
            .with_priority(10)
            .with_crossfade(0.2)
            .with_condition(TransitionCondition::float_compare(
                "speed",
                CompareOp::Greater,
                0.1,
            )),
    )
    .add_rule(
        AnimTransitionRule::new("locomotion", "idle")
            .with_priority(10)
            .with_crossfade(0.2)
            .with_condition(TransitionCondition::float_compare(
                "speed",
                CompareOp::LessOrEqual,
                0.1,
            )),
    )
    .add_rule(
        AnimTransitionRule::from_any("dash")
            .with_priority(50)
            .with_crossfade(0.1)
            .with_interruptible(true)
            .with_condition(TransitionCondition::bool_equals("dash", true)),
    )
    .add_rule(
        AnimTransitionRule::new("dash", "locomotion")
            .with_priority(20)
            .with_exit_time(0.5)
            .with_crossfade(0.15)
            .with_condition(TransitionCondition::bool_equals("dash", false)),
    );

    sm
}

#[test]
fn anim_state_machine_and_blend_space_dual_run_bit_determinism() {
    let skeleton_a = make_w5_skeleton();
    let skeleton_b = make_w5_skeleton();
    let clips = vec![
        make_w5_clip("idle", 0.0, 0.0),
        make_w5_clip("walk", 2.0, 0.3),
        make_w5_clip("run", 5.0, 0.7),
        make_w5_clip("dash", 9.0, 1.1),
    ];
    let mut pose_a = SkeletonPose::from_skeleton(&skeleton_a);
    let mut pose_b = SkeletonPose::from_skeleton(&skeleton_b);

    let mut sm_a = build_w5_machine(false);
    let mut sm_b = build_w5_machine(true);
    assert_eq!(sm_a.state_hash(), sm_b.state_hash());

    let dt = 1.0_f32 / 60.0_f32;
    for tick in 0..240_u32 {
        let phase = tick as f32 * 0.08;
        let speed = match tick {
            30 => f32::NAN,
            90 => f32::INFINITY,
            150 => f32::NEG_INFINITY,
            _ if tick % 60 < 45 => phase.sin().abs() * 2.5,
            _ => 0.0,
        };
        let dash = tick % 50 == 12 || tick % 50 == 13;

        for sm in [&mut sm_a, &mut sm_b] {
            sm.set_float("speed", speed);
            sm.set_bool("dash", dash);
        }

        let tr_a = sm_a.step(dt);
        let tr_b = sm_b.step(dt);
        assert_eq!(tr_a, tr_b, "tick {tick}: transition mismatch");
        assert_eq!(
            sm_a.state_hash(),
            sm_b.state_hash(),
            "tick {tick}: state_hash diverged"
        );

        let w_a = sm_a.evaluate_clip_weights();
        let w_b = sm_b.evaluate_clip_weights();
        assert_eq!(w_a.len(), w_b.len(), "tick {tick}: weight len mismatch");
        let sum_a: f32 = w_a.iter().map(|w| w.weight).sum();
        assert_eq!(sum_a, 1.0_f32, "tick {tick}: clip weights must sum to 1.0");
        for (ea, eb) in w_a.iter().zip(w_b.iter()) {
            assert_eq!(ea.clip_index, eb.clip_index);
            assert_eq!(ea.weight.to_bits(), eb.weight.to_bits());
            assert_eq!(ea.speed.to_bits(), eb.speed.to_bits());
        }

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
            "tick {tick}: pose hash diverged"
        );
    }

    assert!(sm_a.transition_count() >= 4);
}
