//! `spring_damper_suspension_equilibrium` 集成测试。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    SPRING_DAMPER_SUSPENSION_EQUILIBRIUM_HASH_DOMAIN, SUSPENSION_BPS_SCALE, SUSPENSION_MILLI_SCALE,
    SpringDamperSuspensionEquilibrium, SuspensionChannelId, SuspensionChannelSpec,
    SuspensionContactState, SuspensionEquilibriumConfig, SuspensionEquilibriumError,
    SuspensionStepInput,
};

fn wheel_spec(
    id: u64,
    rest_length_mm: u32,
    max_compression_mm: u32,
    spring_stiffness_mn_per_mm: u64,
    compression_damping_mn_per_mm_s: u64,
    rebound_damping_mn_per_mm_s: u64,
    preload_force_mn: u64,
) -> SuspensionChannelSpec {
    SuspensionChannelSpec {
        id: SuspensionChannelId(id),
        rest_length_mm,
        max_compression_mm,
        spring_stiffness_mn_per_mm,
        compression_damping_mn_per_mm_s,
        rebound_damping_mn_per_mm_s,
        preload_force_mn,
        bump_stop_stiffness_mn_per_mm: 150_000,
        max_force_mn: 20_000_000,
    }
}

fn build_four_wheel_rig() -> SpringDamperSuspensionEquilibrium {
    let config = SuspensionEquilibriumConfig {
        target_sprung_weight_mn: 16_000_000,
        default_dt_ms: 20,
        equilibrium_load_tolerance_mn: 20_000,
        equilibrium_velocity_tolerance_mm_s: 5,
        max_channels: 16,
    };
    let mut solver = SpringDamperSuspensionEquilibrium::with_config(config).expect("创建四轮悬架");
    for id in 1..=4 {
        solver
            .register_channel(wheel_spec(id, 500, 240, 40_000, 2_000, 3_000, 400_000))
            .expect("注册车轮通道");
    }
    solver
}

#[test]
fn multi_channel_equilibrium_bottom_out_rebound_and_airborne_lifecycle() {
    assert_eq!(
        SPRING_DAMPER_SUSPENSION_EQUILIBRIUM_HASH_DOMAIN,
        b"unbound.physics.spring_damper_suspension_equilibrium.v1"
    );
    assert_eq!(SUSPENSION_MILLI_SCALE, 1_000);
    assert_eq!(SUSPENSION_BPS_SCALE, 10_000);

    let mut solver = build_four_wheel_rig();

    // 每轮分担 4_000_000 mN，预紧 400_000 mN，刚度 40_000 mN/mm => 平衡压缩量 = 90 mm
    for id in 1..=4 {
        let eq_mm = solver
            .solve_static_equilibrium_compression_mm(SuspensionChannelId(id), 4_000_000)
            .expect("求解静平衡压缩量");
        assert_eq!(eq_mm, 90);
        solver
            .set_channel_compression(SuspensionChannelId(id), eq_mm)
            .expect("预置静平衡压缩量");
    }

    // 1. 静态平衡态：地面距离 410mm（压缩 90mm），零速度，总承重恰好匹配目标簧上重量
    let static_input = SuspensionStepInput::new()
        .with_channel_ground_distance(SuspensionChannelId(1), Some(410))
        .with_channel_ground_distance(SuspensionChannelId(2), Some(410))
        .with_channel_ground_distance(SuspensionChannelId(3), Some(410))
        .with_channel_ground_distance(SuspensionChannelId(4), Some(410));
    let eq_report = solver.step(&static_input).expect("静态平衡求解");
    assert_eq!(eq_report.tick, 1);
    assert_eq!(eq_report.dt_ms, 20);
    assert_eq!(eq_report.total_support_force_mn, 16_000_000);
    assert_eq!(eq_report.total_spring_force_mn, 16_000_000);
    assert_eq!(eq_report.total_damping_force_mn, 0);
    assert_eq!(eq_report.net_load_error_mn, 0);
    assert_eq!(eq_report.load_ratio_bps, 10_000);
    assert_eq!(eq_report.grounded_channels, 4);
    assert_eq!(eq_report.airborne_channels, 0);
    assert_eq!(eq_report.bottomed_out_channels, 0);
    assert!(eq_report.is_equilibrium);

    // 2. 飞坡落地瞬间：前轮触底，后左正常压缩，后右离地
    let impact_input = SuspensionStepInput::new()
        .with_channel_ground_distance(SuspensionChannelId(1), Some(240)) // raw=260, max=240, pen=20
        .with_channel_ground_distance(SuspensionChannelId(2), Some(260)) // raw=240 == max => 触底边界
        .with_channel_ground_distance(SuspensionChannelId(3), Some(380)) // raw=120 => 压缩 +30mm
        .with_channel_ground_distance(SuspensionChannelId(4), None); // 离地
    let impact = solver.step(&impact_input).expect("冲击工况求解");
    assert_eq!(impact.grounded_channels, 3);
    assert_eq!(impact.airborne_channels, 1);
    assert_eq!(impact.bottomed_out_channels, 2);
    assert!(!impact.is_equilibrium);
    assert!(impact.total_damping_force_mn > 0);
    assert!(impact.total_support_force_mn > 16_000_000);

    assert_eq!(
        impact.channel_outputs[0].contact_state,
        SuspensionContactState::BottomedOut
    );
    assert!(impact.channel_outputs[0].is_bottomed_out);
    assert_eq!(impact.channel_outputs[0].compression_mm, 240);
    assert_eq!(impact.channel_outputs[0].bump_penetration_mm, 20);
    assert_eq!(impact.channel_outputs[0].bump_stop_force_mn, 3_000_000);

    assert_eq!(
        impact.channel_outputs[1].contact_state,
        SuspensionContactState::BottomedOut
    );
    assert!(impact.channel_outputs[1].is_bottomed_out);
    assert_eq!(impact.channel_outputs[1].bump_penetration_mm, 0);

    assert_eq!(
        impact.channel_outputs[2].contact_state,
        SuspensionContactState::Grounded
    );
    assert_eq!(impact.channel_outputs[2].compression_mm, 120);
    assert_eq!(impact.channel_outputs[2].compression_velocity_mm_s, 1_500);

    assert_eq!(
        impact.channel_outputs[3].contact_state,
        SuspensionContactState::Airborne
    );
    assert!(impact.channel_outputs[3].is_airborne);
    assert_eq!(impact.channel_outputs[3].net_support_force_mn, 0);

    // 3. 动态通道更新与移除
    let stiffer = wheel_spec(3, 500, 200, 60_000, 2_000, 3_000, 400_000);
    solver
        .update_channel_spec(stiffer)
        .expect("更新通道 3 刚度");
    assert_eq!(
        solver
            .channel_spec(SuspensionChannelId(3))
            .map(|s| s.spring_stiffness_mn_per_mm),
        Some(60_000)
    );
    assert!(solver.remove_channel(SuspensionChannelId(4)).is_some());
    assert_eq!(solver.channel_count(), 3);
}

#[test]
fn deterministic_digest_is_identical_across_insert_orders_and_replay_runs() {
    let run_replay = |order: &[u64]| {
        let mut solver = SpringDamperSuspensionEquilibrium::new();
        for &id in order {
            let stiffness = 35_000 + id * 2_500;
            solver
                .register_channel(wheel_spec(id, 520, 260, stiffness, 2_200, 3_100, 250_000))
                .expect("注册通道");
        }

        let mut digests = vec![solver.state_digest()];
        let sequence = [
            SuspensionStepInput::new()
                .with_dt_ms(16)
                .with_channel_ground_distance(SuspensionChannelId(1), Some(420))
                .with_channel_ground_distance(SuspensionChannelId(2), Some(400))
                .with_channel_ground_distance(SuspensionChannelId(3), Some(530))
                .with_channel_ground_distance(SuspensionChannelId(4), Some(240)),
            SuspensionStepInput::new()
                .with_dt_ms(16)
                .with_channel_ground_distance(SuspensionChannelId(1), Some(440))
                .with_channel_ground_distance(SuspensionChannelId(2), Some(380))
                .with_channel_ground_distance(SuspensionChannelId(3), Some(480))
                .with_channel_ground_distance(SuspensionChannelId(4), Some(320)),
            SuspensionStepInput::new()
                .with_dt_ms(16)
                .with_channel_ground_distance(SuspensionChannelId(1), Some(440))
                .with_channel_ground_distance(SuspensionChannelId(2), Some(380))
                .with_channel_ground_distance(SuspensionChannelId(3), Some(480))
                .with_channel_ground_distance(SuspensionChannelId(4), Some(320)),
        ];

        let mut reports = Vec::new();
        for input in &sequence {
            reports.push(solver.step(input).expect("确定性回放步进"));
            digests.push(solver.state_digest());
            assert_eq!(solver.state_digest(), solver.state_hash());
        }
        (reports, digests, solver.state_digest_hex())
    };

    let (reports_a, digests_a, hex_a) = run_replay(&[1, 2, 3, 4]);
    let (reports_b, digests_b, hex_b) = run_replay(&[4, 2, 1, 3]);

    assert_eq!(reports_a, reports_b);
    assert_eq!(digests_a, digests_b);
    assert_eq!(hex_a, hex_b);
    assert_eq!(hex_a.len(), 64);
}

#[test]
fn extreme_integer_inputs_saturate_without_overflow_or_panic() {
    let config = SuspensionEquilibriumConfig {
        target_sprung_weight_mn: u64::MAX / 2,
        default_dt_ms: 1,
        ..SuspensionEquilibriumConfig::default()
    };
    let mut solver =
        SpringDamperSuspensionEquilibrium::with_config(config).expect("超大目标重量配置");
    solver
        .register_channel(SuspensionChannelSpec {
            id: SuspensionChannelId(1),
            rest_length_mm: u32::MAX,
            max_compression_mm: u32::MAX,
            spring_stiffness_mn_per_mm: u64::MAX / 4,
            compression_damping_mn_per_mm_s: u64::MAX / 4,
            rebound_damping_mn_per_mm_s: u64::MAX / 4,
            preload_force_mn: u64::MAX / 2,
            bump_stop_stiffness_mn_per_mm: u64::MAX / 4,
            max_force_mn: u64::MAX,
        })
        .expect("注册极端通道");

    let input = SuspensionStepInput::new()
        .with_dt_ms(1)
        .with_channel_ground_distance(SuspensionChannelId(1), Some(i64::MIN / 4));
    let report = solver.step(&input).expect("极端输入应饱和不 panic");
    assert_eq!(report.tick, 1);
    assert_eq!(report.channel_outputs.len(), 1);
    assert!(report.channel_outputs[0].is_bottomed_out);
    assert_eq!(report.channel_outputs[0].net_support_force_mn, u64::MAX);

    assert_eq!(
        solver.update_channel_spec(wheel_spec(99, 500, 200, 10_000, 100, 100, 0)),
        Err(SuspensionEquilibriumError::UnknownChannel(
            SuspensionChannelId(99)
        ))
    );
}

#[test]
fn pie_normal_and_panic_rollback_guarantee_zero_residue() {
    let mut solver = build_four_wheel_rig();
    for id in 1..=4 {
        solver
            .set_channel_compression(SuspensionChannelId(id), 90)
            .expect("预置静平衡压缩");
    }

    let baseline_digest = solver.state_digest();
    let baseline_hex = solver.state_digest_hex();
    assert_eq!(
        solver.participant_name(),
        "physics.spring_damper_suspension_equilibrium"
    );

    // 1. 正常 PIE 会话：捕获快照 -> 步进与篡改通道 -> 恢复快照
    solver.capture_pie_snapshot();
    let _ = solver
        .step(
            &SuspensionStepInput::new()
                .with_channel_ground_distance(SuspensionChannelId(1), Some(200))
                .with_channel_ground_distance(SuspensionChannelId(2), None),
        )
        .expect("PIE 正常步进");
    let _ = solver.remove_channel(SuspensionChannelId(4));
    assert_ne!(solver.state_digest(), baseline_digest);
    assert_eq!(solver.channel_count(), 3);

    solver.restore_pie_snapshot();
    assert_eq!(solver.state_digest(), baseline_digest);
    assert_eq!(solver.state_digest_hex(), baseline_hex);
    assert_eq!(solver.tick(), 0);
    assert_eq!(solver.channel_count(), 4);
    assert!(solver.last_report().is_none());
    for id in 1..=4 {
        assert_eq!(
            solver.channel_compression_mm(SuspensionChannelId(id)),
            Some(90)
        );
    }

    // 2. PIE 异常 panic 回滚：会话中发生 panic 后仍能完整恢复快照至零残留
    struct PiePanicRollbackGuard<'a> {
        participant: &'a mut SpringDamperSuspensionEquilibrium,
    }
    impl Drop for PiePanicRollbackGuard<'_> {
        fn drop(&mut self) {
            self.participant.restore_pie_snapshot();
        }
    }

    solver.capture_pie_snapshot();
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let guard = PiePanicRollbackGuard {
            participant: &mut solver,
        };
        let _ = guard
            .participant
            .step(
                &SuspensionStepInput::new()
                    .with_channel_ground_distance(SuspensionChannelId(1), Some(180))
                    .with_channel_ground_distance(SuspensionChannelId(2), Some(180)),
            )
            .expect("panic 前步进");
        guard
            .participant
            .register_channel(wheel_spec(99, 400, 150, 50_000, 1_000, 1_000, 0))
            .expect("panic 前新增临时通道");
        panic!("simulated PIE gameplay panic");
    }));
    assert!(panic_res.is_err(), "PIE 模拟 panic 必须被捕获");
    assert_eq!(
        solver.state_digest(),
        baseline_digest,
        "PIE panic 回滚后状态摘要必须与进入前严格一致"
    );
    assert_eq!(solver.tick(), 0);
    assert_eq!(solver.channel_count(), 4);
    assert!(solver.channel_spec(SuspensionChannelId(99)).is_none());
    assert!(solver.last_report().is_none());

    // 3. 显式 PIE 重置：与同配置的全新空求解器哈希完全一致
    solver.reset_pie_state();
    assert_eq!(solver.channel_count(), 0);
    assert_eq!(solver.tick(), 0);
    let fresh = SpringDamperSuspensionEquilibrium::with_config(*solver.config())
        .expect("创建同配置全新实例");
    assert_eq!(solver.state_digest(), fresh.state_digest());
}
