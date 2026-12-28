use unbound_engine_animation::{
    GetUpPose, RAGDOLL_BLEND_RECOVERY_HASH_DOMAIN, RAGDOLL_WEIGHT_BPS_SCALE,
    RagdollBlendRecoveryGovernor, RagdollGovernorError, RagdollPhase, RagdollRecoveryConfig,
    RagdollStepOutput,
};
use unbound_engine_core::PieParticipant;

#[test]
fn 完整布娃娃倒地静止仰卧与俯卧起身闭环() {
    let cfg = RagdollRecoveryConfig {
        min_ragdoll_ms: 400,
        settle_speed_mm_per_sec: 120,
        settle_hold_ms: 200,
        blend_in_ms: 100,
        recovery_blend_out_ms: 300,
    };

    for (pelvis_facing_up, expected_pose) in
        [(true, GetUpPose::FaceUp), (false, GetUpPose::FaceDown)]
    {
        let mut gov = RagdollBlendRecoveryGovernor::new(cfg).expect("合法配置应成功构造");
        let initial_hash = gov.state_hash();

        // 初始状态保持 Animated，推进步长不改变权重。
        let idle = gov.step(16, 0, pelvis_facing_up);
        assert_eq!(
            idle,
            RagdollStepOutput {
                phase: RagdollPhase::Animated,
                physics_weight_bps: 0,
                get_up_pose: None,
            }
        );

        // 触发受击进入布娃娃并逐步混入权重。
        gov.trigger_ragdoll();
        let w50 = gov.step(50, 400, pelvis_facing_up);
        assert_eq!(w50.phase, RagdollPhase::Ragdoll);
        assert_eq!(w50.physics_weight_bps, 5_000);
        assert_eq!(w50.get_up_pose, None);

        let w100 = gov.step(50, 300, pelvis_facing_up);
        assert_eq!(w100.phase, RagdollPhase::Ragdoll);
        assert_eq!(w100.physics_weight_bps, RAGDOLL_WEIGHT_BPS_SCALE);

        // 倒地继续翻滚至 300ms（仍未达 min_ragdoll_ms=400）。
        let rolling = gov.step(200, 150, pelvis_facing_up);
        assert_eq!(rolling.phase, RagdollPhase::Ragdoll);

        // 开始静止 100ms（累计倒地 400ms，但静止仅 100ms < 200ms）。
        let settling_1 = gov.step(100, 120, pelvis_facing_up);
        assert_eq!(settling_1.phase, RagdollPhase::Ragdoll);

        // 再静止 100ms，双条件同时满足，锁存起身姿态并切入 Recovering。
        let enter_rec = gov.step(100, 80, pelvis_facing_up);
        assert_eq!(
            enter_rec,
            RagdollStepOutput {
                phase: RagdollPhase::Recovering,
                physics_weight_bps: RAGDOLL_WEIGHT_BPS_SCALE,
                get_up_pose: Some(expected_pose),
            }
        );

        // 恢复期即使骨盆朝向输入翻转，已锁存的 get_up_pose 也保持稳定。
        let rec_mid = gov.step(150, 999, !pelvis_facing_up);
        assert_eq!(rec_mid.phase, RagdollPhase::Recovering);
        assert_eq!(rec_mid.physics_weight_bps, 5_000);
        assert_eq!(rec_mid.get_up_pose, Some(expected_pose));

        // 淡出完成后回到 Animated，且哈希与初始态完全一致。
        let finished = gov.step(150, 0, !pelvis_facing_up);
        assert_eq!(
            finished,
            RagdollStepOutput {
                phase: RagdollPhase::Animated,
                physics_weight_bps: 0,
                get_up_pose: None,
            }
        );
        assert_eq!(gov.state_hash(), initial_hash);
    }
}

#[test]
fn 配置边界零恢复时长报错与零混入即时满权重() {
    let bad = RagdollRecoveryConfig {
        recovery_blend_out_ms: 0,
        ..RagdollRecoveryConfig::default()
    };
    assert!(matches!(
        RagdollBlendRecoveryGovernor::new(bad),
        Err(RagdollGovernorError::InvalidConfig(_))
    ));

    let zero_hold_and_in = RagdollRecoveryConfig {
        min_ragdoll_ms: 100,
        settle_speed_mm_per_sec: 50,
        settle_hold_ms: 0,
        blend_in_ms: 0,
        recovery_blend_out_ms: 100,
    };
    let mut gov = RagdollBlendRecoveryGovernor::new(zero_hold_and_in).expect("合法配置");
    gov.trigger_ragdoll();
    assert_eq!(gov.current_output().physics_weight_bps, 10_000);

    // 即使 settle_hold_ms == 0 且已满足 min_ragdoll_ms，速度超阈值时仍不得切入恢复。
    let moving = gov.step(100, 51, true);
    assert_eq!(moving.phase, RagdollPhase::Ragdoll);

    // 速度降至阈值以内后立即切入恢复。
    let stopped = gov.step(1, 50, true);
    assert_eq!(stopped.phase, RagdollPhase::Recovering);
    assert_eq!(stopped.get_up_pose, Some(GetUpPose::FaceUp));
}

#[test]
fn 恢复期二次受击无跳变打断并支持连续打断() {
    let cfg = RagdollRecoveryConfig {
        min_ragdoll_ms: 100,
        settle_speed_mm_per_sec: 100,
        settle_hold_ms: 100,
        blend_in_ms: 100,
        recovery_blend_out_ms: 200,
    };
    let mut gov = RagdollBlendRecoveryGovernor::new(cfg).expect("合法配置");
    gov.trigger_ragdoll();
    gov.step(100, 0, false);
    assert_eq!(gov.current_output().phase, RagdollPhase::Recovering);

    // 淡出 150ms / 200ms -> 剩余 2_500 bps。
    let fading = gov.step(150, 0, false);
    assert_eq!(fading.physics_weight_bps, 2_500);
    assert_eq!(fading.get_up_pose, Some(GetUpPose::FaceDown));

    // 二次受击打断：权重维持 2_500 无跳变，姿态清空。
    gov.trigger_ragdoll();
    let interrupted = gov.current_output();
    assert_eq!(interrupted.phase, RagdollPhase::Ragdoll);
    assert_eq!(interrupted.physics_weight_bps, 2_500);
    assert_eq!(interrupted.get_up_pose, None);

    // 经过 50ms，权重从 2_500 线性过渡至 6_250 bps。
    let rising = gov.step(50, 200, true);
    assert_eq!(rising.phase, RagdollPhase::Ragdoll);
    assert_eq!(rising.physics_weight_bps, 6_250);

    // 再次受击打断：继续从 6_250 无跳变重新混入。
    gov.trigger_ragdoll();
    assert_eq!(gov.current_output().physics_weight_bps, 6_250);
    let final_in = gov.step(100, 200, true);
    assert_eq!(final_in.physics_weight_bps, 10_000);
}

#[test]
fn 双次运行确定性域隔离哈希与零堆分配步进() {
    assert_eq!(
        RAGDOLL_BLEND_RECOVERY_HASH_DOMAIN,
        b"unbound.animation.ragdoll_blend_recovery_governor.v1"
    );

    let cfg = RagdollRecoveryConfig::default();
    let run_trace = || -> (Vec<RagdollStepOutput>, Vec<[u8; 32]>) {
        let mut gov = RagdollBlendRecoveryGovernor::new(cfg).expect("合法配置");
        let mut outputs = Vec::new();
        let mut hashes = Vec::new();

        gov.trigger_ragdoll();
        for tick in 0..80_u32 {
            let speed = if tick < 20 {
                300
            } else if tick == 30 {
                200
            } else {
                80
            };
            let facing_up = tick % 2 == 0;
            if tick == 60 {
                gov.trigger_ragdoll();
            }
            outputs.push(gov.step(16, speed, facing_up));
            hashes.push(gov.state_hash());
        }
        (outputs, hashes)
    };

    let (out_a, hash_a) = run_trace();
    let (out_b, hash_b) = run_trace();
    assert_eq!(out_a, out_b);
    assert_eq!(hash_a, hash_b);

    // 验证配置差异会导致 state_hash 变化。
    let alt_cfg = RagdollRecoveryConfig {
        min_ragdoll_ms: cfg.min_ragdoll_ms + 1,
        ..cfg
    };
    assert_ne!(
        RagdollBlendRecoveryGovernor::new(cfg)
            .expect("cfg")
            .state_hash(),
        RagdollBlendRecoveryGovernor::new(alt_cfg)
            .expect("alt_cfg")
            .state_hash()
    );

    // 验证热路径 step 与 state_hash 零堆分配。
    let mut hot_gov = RagdollBlendRecoveryGovernor::new(cfg).expect("hot_gov");
    hot_gov.trigger_ragdoll();
    let allocs = crate::measure_thread_allocations(|| {
        for _ in 0..64 {
            let _ = hot_gov.step(16, 100, true);
            let _ = hot_gov.state_hash();
        }
    });
    assert_eq!(allocs, 0, "step 与 state_hash 不应触发任何堆分配");
}

#[test]
fn pie_生命周期复位与快照往返零残留() {
    let cfg = RagdollRecoveryConfig::default();
    let mut gov = RagdollBlendRecoveryGovernor::new(cfg).expect("合法配置");
    let baseline = gov.state_hash();

    gov.trigger_ragdoll();
    gov.step(120, 400, true);
    let captured = gov.state_hash();
    assert_ne!(captured, baseline);

    gov.capture_pie_snapshot();
    gov.step(500, 0, false);
    gov.step(100, 0, false);
    assert_ne!(gov.state_hash(), captured);

    // 显式 reset_for_pie 归零。
    gov.reset_for_pie();
    assert_eq!(gov.state_hash(), baseline);
    assert_eq!(
        gov.current_output(),
        RagdollStepOutput {
            phase: RagdollPhase::Animated,
            physics_weight_bps: 0,
            get_up_pose: None,
        }
    );

    // 通过 PieParticipant 恢复快照。
    gov.restore_pie_snapshot();
    assert_eq!(gov.state_hash(), captured);
    assert_eq!(gov.participant_name(), "ragdoll_blend_recovery_governor");

    // 无快照时 restore_pie_snapshot 退化为 reset_for_pie。
    gov.restore_pie_snapshot();
    assert_eq!(gov.state_hash(), baseline);
}
