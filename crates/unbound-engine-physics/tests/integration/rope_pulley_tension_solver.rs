//! `rope_pulley_tension_solver` 集成测试。

use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    PulleyNodeId, PulleyNodeSpec, ROPE_PULLEY_BPS_SCALE, ROPE_PULLEY_MILLI_SCALE,
    ROPE_PULLEY_TENSION_SOLVER_HASH_DOMAIN, RopeBreakReason, RopePulleyConfig, RopePulleyError,
    RopePulleyEventKind, RopePulleyStepInput, RopePulleyTensionSolver, RopeSystemExternalInput,
    RopeSystemId, RopeSystemSpec, RopeSystemStatus,
};

fn pulley_spec(
    id: u64,
    friction_loss_bps: u32,
    static_friction_threshold_mn: u64,
    mechanical_advantage: u32,
    max_bearing_load_mn: u64,
) -> PulleyNodeSpec {
    PulleyNodeSpec {
        id: PulleyNodeId(id),
        friction_loss_bps,
        static_friction_threshold_mn,
        mechanical_advantage,
        max_bearing_load_mn,
    }
}

fn build_balanced_block_and_tackle_spec(id: u64) -> RopeSystemSpec {
    // 2:1 机械增益：左端 4_000g 与右端 2_000g 在无外力时精确平衡
    RopeSystemSpec {
        id: RopeSystemId(id),
        left_mass_grams: 4_000,
        right_mass_grams: 2_000,
        total_rope_length_mm: 8_000,
        initial_left_drop_mm: 4_000,
        min_drop_mm: 500,
        max_tension_mn: 80_000,
        linear_damping_mn_per_mm_s: 20,
        pulleys: vec![
            pulley_spec(1, 300, 500, 1, 200_000),
            pulley_spec(2, 200, 500, 2, 200_000),
        ],
    }
}

#[test]
fn balanced_counterweight_and_mechanical_advantage_hold_static_equilibrium() {
    assert_eq!(
        ROPE_PULLEY_TENSION_SOLVER_HASH_DOMAIN,
        b"unbound.physics.rope_pulley_tension_solver.v1"
    );
    assert_eq!(ROPE_PULLEY_MILLI_SCALE, 1_000);
    assert_eq!(ROPE_PULLEY_BPS_SCALE, 10_000);

    let mut solver = RopePulleyTensionSolver::with_config(RopePulleyConfig {
        default_dt_ms: 20,
        ..RopePulleyConfig::default()
    })
    .expect("创建求解器");

    solver
        .register_system(build_balanced_block_and_tackle_spec(1))
        .expect("注册 2:1 平衡滑轮组");

    for tick in 1..=10 {
        let report = solver.step(&RopePulleyStepInput::new()).expect("步进求解");
        assert_eq!(report.tick, tick);
        assert_eq!(report.balanced_systems, 1);
        assert_eq!(report.moving_systems, 0);
        assert_eq!(report.snapped_systems, 0);

        let st = report
            .system_states
            .get(&RopeSystemId(1))
            .expect("系统状态存在");
        assert_eq!(st.status, RopeSystemStatus::Balanced);
        assert_eq!(st.effective_mechanical_advantage, 2);
        assert_eq!(st.acceleration_mm_s2, 0);
        assert_eq!(st.velocity_mm_s, 0);
        assert_eq!(st.left_drop_mm, 4_000);
        assert_eq!(st.right_drop_mm, 4_000);
        // 4_000g * 9_800 / 1_000 = 39_200 mN，经 MA=2 折算为 19_600 mN
        assert_eq!(st.left_tension_mn, 19_600);
        assert_eq!(st.right_tension_mn, 19_600);
        assert_eq!(st.peak_tension_mn, 19_600);
        // 两级滑轮损耗：第一级 19_600 * 300 / 10_000 = 588，剩余 19_012；
        // 第二级 19_012 * 200 / 10_000 = 380；总损耗 968 mN
        assert_eq!(st.pulley_states.len(), 2);
        assert_eq!(st.pulley_states[0].friction_loss_mn, 588);
        assert_eq!(st.pulley_states[1].friction_loss_mn, 380);
        assert_eq!(st.total_friction_loss_mn, 968);
        assert!(!st.snapped);
    }
}

#[test]
fn friction_and_viscous_damping_hold_small_imbalance_and_settle_motion() {
    let mut solver = RopePulleyTensionSolver::with_config(RopePulleyConfig {
        default_dt_ms: 50,
        ..RopePulleyConfig::default()
    })
    .expect("创建求解器");

    // 静摩擦 1_000 mN + 5% 滑轮摩擦损耗 + 粘性阻尼 10 mN/(mm/s)
    solver
        .register_system(RopeSystemSpec {
            id: RopeSystemId(10),
            left_mass_grams: 2_000,
            right_mass_grams: 2_000,
            total_rope_length_mm: 10_000,
            initial_left_drop_mm: 5_000,
            min_drop_mm: 200,
            max_tension_mn: 100_000,
            linear_damping_mn_per_mm_s: 10,
            pulleys: vec![pulley_spec(1, 500, 1_000, 1, 200_000)],
        })
        .expect("注册阻尼滑轮系统");

    // 1. 施加小于总静摩擦阻力（1_000 + 5% * 20_600 ≈ 2_030 mN）的微扰，系统保持静止
    let small_push = RopePulleyStepInput::new().with_system_input(
        RopeSystemId(10),
        RopeSystemExternalInput {
            left_external_force_mn: 1_200,
            ..RopeSystemExternalInput::default()
        },
    );
    let r1 = solver.step(&small_push).expect("微扰步进");
    let s1 = r1.system_states.get(&RopeSystemId(10)).expect("状态存在");
    assert_eq!(s1.status, RopeSystemStatus::Balanced);
    assert_eq!(s1.velocity_mm_s, 0);
    assert_eq!(s1.left_drop_mm, 5_000);

    // 2. 施加显著脉冲拉力使其加速运动
    let strong_pull = RopePulleyStepInput::new().with_system_input(
        RopeSystemId(10),
        RopeSystemExternalInput {
            left_external_force_mn: 12_000,
            ..RopeSystemExternalInput::default()
        },
    );
    for _ in 0..4 {
        solver.step(&strong_pull).expect("强拉力步进");
    }
    let moving_state = solver.system_state(RopeSystemId(10)).expect("状态存在");
    assert_eq!(moving_state.status, RopeSystemStatus::Moving);
    assert!(moving_state.velocity_mm_s > 0);
    assert!(moving_state.left_drop_mm > 5_000);

    // 3. 撤除外力后，在摩擦与粘性阻尼作用下逐步减速并收敛至平衡态
    let mut saw_equilibrium_event = false;
    for _ in 0..40 {
        let rep = solver
            .step(&RopePulleyStepInput::new())
            .expect("自由减速步进");
        if rep.events.iter().any(|e| {
            e.system_id == RopeSystemId(10)
                && matches!(e.kind, RopePulleyEventKind::EquilibriumReached { .. })
        }) {
            saw_equilibrium_event = true;
            break;
        }
    }
    assert!(
        saw_equilibrium_event,
        "撤除外力后应触发 EquilibriumReached 事件"
    );
    let settled = solver.system_state(RopeSystemId(10)).expect("状态存在");
    assert_eq!(settled.status, RopeSystemStatus::Balanced);
    assert_eq!(settled.velocity_mm_s, 0);
}

#[test]
fn overload_triggers_warning_then_rope_snap_and_bearing_overload() {
    let mut solver = RopePulleyTensionSolver::with_config(RopePulleyConfig {
        default_dt_ms: 20,
        ..RopePulleyConfig::default()
    })
    .expect("创建求解器");

    // 系统 1：测试张力预警与绳索过载断裂（max_tension_mn = 25_000）
    solver
        .register_system(RopeSystemSpec {
            id: RopeSystemId(1),
            left_mass_grams: 2_000,
            right_mass_grams: 2_000,
            total_rope_length_mm: 6_000,
            initial_left_drop_mm: 3_000,
            min_drop_mm: 300,
            max_tension_mn: 25_000,
            linear_damping_mn_per_mm_s: 0,
            pulleys: vec![pulley_spec(10, 0, 0, 1, 200_000)],
        })
        .expect("注册系统 1");

    // 系统 2：测试滑轮轴承过载断裂（max_bearing_load_mn = 30_000）
    solver
        .register_system(RopeSystemSpec {
            id: RopeSystemId(2),
            left_mass_grams: 1_000,
            right_mass_grams: 1_000,
            total_rope_length_mm: 6_000,
            initial_left_drop_mm: 3_000,
            min_drop_mm: 300,
            max_tension_mn: 100_000,
            linear_damping_mn_per_mm_s: 0,
            pulleys: vec![pulley_spec(20, 0, 0, 1, 30_000)],
        })
        .expect("注册系统 2");

    // Step 1: 系统 1 张力达到 21_600 mN（86.4% >= 80% 预警线，未超 25_000）
    let warn_input = RopePulleyStepInput::new().with_system_input(
        RopeSystemId(1),
        RopeSystemExternalInput {
            left_external_force_mn: 2_000,
            right_external_force_mn: 2_000,
            ..RopeSystemExternalInput::default()
        },
    );
    let r_warn = solver.step(&warn_input).expect("预警步进");
    assert!(r_warn.events.iter().any(|e| {
        e.system_id == RopeSystemId(1)
            && matches!(e.kind, RopePulleyEventKind::TensionWarning { .. })
    }));
    assert!(!solver.system_state(RopeSystemId(1)).unwrap().snapped);

    // Step 2: 同时过载系统 1（绳索张力 > 25_000）与系统 2（轴承合载荷 > 30_000）
    let snap_input = RopePulleyStepInput::new()
        .with_system_input(
            RopeSystemId(1),
            RopeSystemExternalInput {
                left_external_force_mn: 10_000,
                right_external_force_mn: 10_000,
                ..RopeSystemExternalInput::default()
            },
        )
        .with_system_input(
            RopeSystemId(2),
            RopeSystemExternalInput {
                left_mass_override_grams: Some(2_000),
                right_mass_override_grams: Some(2_000),
                ..RopeSystemExternalInput::default()
            },
        );
    let r_snap = solver.step(&snap_input).expect("过载断裂步进");
    assert_eq!(r_snap.snapped_systems, 2);
    assert_eq!(r_snap.total_peak_tension_mn, 0);

    let st1 = r_snap.system_states.get(&RopeSystemId(1)).unwrap();
    assert_eq!(st1.status, RopeSystemStatus::Snapped);
    assert_eq!(st1.break_reason, Some(RopeBreakReason::RopeTensionOverload));
    assert_eq!(st1.snapped_at_tick, Some(2));
    assert_eq!(st1.peak_tension_mn, 0);

    let st2 = r_snap.system_states.get(&RopeSystemId(2)).unwrap();
    assert_eq!(st2.status, RopeSystemStatus::Snapped);
    assert_eq!(
        st2.break_reason,
        Some(RopeBreakReason::PulleyBearingOverload {
            pulley_id: PulleyNodeId(20)
        })
    );
    assert_eq!(st2.snapped_at_tick, Some(2));

    // Step 3: 断裂后继续步进保持零张力，不重复发送断裂事件
    let r_after = solver.step(&RopePulleyStepInput::new()).expect("断后步进");
    assert!(r_after.events.is_empty());
    assert_eq!(r_after.snapped_systems, 2);
}

#[test]
fn travel_limit_clamps_drop_and_emits_event_once() {
    let mut solver = RopePulleyTensionSolver::with_config(RopePulleyConfig {
        default_dt_ms: 100,
        ..RopePulleyConfig::default()
    })
    .expect("创建求解器");

    solver
        .register_system(RopeSystemSpec {
            id: RopeSystemId(5),
            left_mass_grams: 4_000,
            right_mass_grams: 1_000,
            total_rope_length_mm: 2_000,
            initial_left_drop_mm: 1_600,
            min_drop_mm: 200,
            max_tension_mn: 100_000,
            linear_damping_mn_per_mm_s: 0,
            pulleys: vec![pulley_spec(1, 0, 0, 1, 200_000)],
        })
        .expect("注册行程限位测试系统");

    let mut limit_events = 0usize;
    for _ in 0..10 {
        let rep = solver.step(&RopePulleyStepInput::new()).expect("步进");
        limit_events += rep
            .events
            .iter()
            .filter(|e| matches!(e.kind, RopePulleyEventKind::TravelLimitReached { .. }))
            .count();
    }

    let st = solver.system_state(RopeSystemId(5)).expect("状态存在");
    assert_eq!(st.status, RopeSystemStatus::AtTravelLimit);
    assert_eq!(st.left_drop_mm, 1_800);
    assert_eq!(st.right_drop_mm, 200);
    assert_eq!(st.velocity_mm_s, 0);
    assert_eq!(limit_events, 1, "触限事件仅在首次触限时触发一次");
}

#[test]
fn deterministic_digest_is_identical_across_registration_orders_and_replays() {
    let spec_a = build_balanced_block_and_tackle_spec(1);
    let spec_b = RopeSystemSpec {
        id: RopeSystemId(2),
        left_mass_grams: 3_500,
        right_mass_grams: 1_500,
        total_rope_length_mm: 12_000,
        initial_left_drop_mm: 6_000,
        min_drop_mm: 400,
        max_tension_mn: 90_000,
        linear_damping_mn_per_mm_s: 15,
        pulleys: vec![
            pulley_spec(1, 250, 200, 1, 250_000),
            pulley_spec(2, 150, 100, 1, 250_000),
        ],
    };

    let mut solver_ab = RopePulleyTensionSolver::new();
    solver_ab.register_system(spec_a.clone()).unwrap();
    solver_ab.register_system(spec_b.clone()).unwrap();

    let mut solver_ba = RopePulleyTensionSolver::new();
    solver_ba.register_system(spec_b).unwrap();
    solver_ba.register_system(spec_a).unwrap();

    assert_eq!(solver_ab.state_digest(), solver_ba.state_digest());
    assert_eq!(solver_ab.state_digest_hex(), solver_ba.state_digest_hex());

    for tick in 0..30 {
        let input = RopePulleyStepInput::new().with_system_input(
            RopeSystemId(1),
            RopeSystemExternalInput {
                left_external_force_mn: if tick % 5 == 0 { 1_500 } else { 0 },
                ..RopeSystemExternalInput::default()
            },
        );
        let rep_ab = solver_ab.step(&input).expect("ab 步进");
        let rep_ba = solver_ba.step(&input).expect("ba 步进");
        assert_eq!(rep_ab, rep_ba);
        assert_eq!(solver_ab.state_digest(), solver_ba.state_digest());
    }

    assert!(matches!(
        solver_ab.step(&RopePulleyStepInput::new().with_dt_ms(0)),
        Err(RopePulleyError::InvalidStepInput(_))
    ));
    assert!(matches!(
        solver_ab.step(
            &RopePulleyStepInput::new()
                .with_system_input(RopeSystemId(999), RopeSystemExternalInput::default(),)
        ),
        Err(RopePulleyError::UnknownSystem(RopeSystemId(999)))
    ));
}

#[test]
fn pie_normal_and_panic_rollback_guarantee_zero_residue() {
    let mut solver = RopePulleyTensionSolver::with_config(RopePulleyConfig {
        default_dt_ms: 20,
        ..RopePulleyConfig::default()
    })
    .expect("创建 PIE 测试求解器");

    solver
        .register_system(build_balanced_block_and_tackle_spec(1))
        .expect("注册系统 1");
    solver.step(&RopePulleyStepInput::new()).expect("基线步进");

    assert_eq!(
        solver.participant_name(),
        "physics.rope_pulley_tension_solver"
    );

    let baseline_digest = solver.state_digest();
    let baseline_hex = solver.state_digest_hex();
    assert_eq!(solver.state_hash(), baseline_digest);

    // 1. 捕获 PIE 快照 -> 步进污染 -> 恢复快照 -> 校验零残留
    solver.capture_pie_snapshot();
    let overload_input = RopePulleyStepInput::new().with_system_input(
        RopeSystemId(1),
        RopeSystemExternalInput {
            left_external_force_mn: 200_000,
            right_external_force_mn: 100_000,
            ..RopeSystemExternalInput::default()
        },
    );
    solver.step(&overload_input).expect("PIE 污染步进");
    assert_ne!(solver.state_hash(), baseline_digest);
    assert!(solver.system_state(RopeSystemId(1)).unwrap().snapped);

    solver.restore_pie_snapshot();
    assert_eq!(solver.state_hash(), baseline_digest);
    assert_eq!(solver.state_digest_hex(), baseline_hex);
    assert!(!solver.system_state(RopeSystemId(1)).unwrap().snapped);

    // 2. 模拟 PIE 运行中途 panic -> catch_unwind -> 恢复快照 -> 校验零残留
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        solver.step(&overload_input).expect("PIE panic 前步进");
        panic!("模拟 PIE 会话异常中断");
    }));
    assert!(panic_res.is_err());
    assert_ne!(solver.state_hash(), baseline_digest);

    solver.restore_pie_snapshot();
    assert_eq!(solver.state_hash(), baseline_digest);
    assert_eq!(solver.tick(), 1);

    // 3. reset_pie_state 彻底清空运行时状态
    solver.reset_pie_state();
    assert_eq!(solver.tick(), 0);
    assert_eq!(solver.system_count(), 0);
    assert!(solver.event_log().is_empty());
    assert!(solver.last_report().is_none());
}
