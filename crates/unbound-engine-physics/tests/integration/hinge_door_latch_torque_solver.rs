use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    DoorLatchState, DoorObstructionInput, DoorTickInput, HingeDoorEventKind, HingeDoorId,
    HingeDoorLatchTorqueSolver, HingeDoorSolverConfig, HingeDoorSolverError, HingeDoorSpec,
    HingeDoorStepInput,
};

#[test]
fn multi_door_registration_limits_and_unlatch_open_close_cycle() {
    let mut solver = HingeDoorLatchTorqueSolver::with_config(HingeDoorSolverConfig {
        max_doors: 2,
        max_event_log_len: 128,
    })
    .expect("创建求解器");

    let door_a = HingeDoorSpec::standard(HingeDoorId(10));
    let door_b = HingeDoorSpec {
        max_open_angle_mrad: 1_200,
        latch_min_angle_mrad: 0,
        latch_max_angle_mrad: 60,
        unlock_torque_threshold_u_nm: 120_000,
        spring_stiffness_u_nm_per_mrad: 140,
        damping_u_nm_per_mrad_tick: 5_500,
        ..HingeDoorSpec::standard(HingeDoorId(20))
    };

    solver.register_door(door_a).expect("注册门扇 A");
    solver.register_door(door_b).expect("注册门扇 B");
    assert_eq!(solver.door_count(), 2);

    assert!(matches!(
        solver.register_door(HingeDoorSpec::standard(HingeDoorId(10))),
        Err(HingeDoorSolverError::DuplicateDoor(HingeDoorId(10)))
    ));
    assert!(matches!(
        solver.register_door(HingeDoorSpec::standard(HingeDoorId(30))),
        Err(HingeDoorSolverError::DoorCapacityExceeded { max_doors: 2 })
    ));

    // 施加低于解锁阈值的力矩：保持锁合
    let rep_resist = solver
        .step(&HingeDoorStepInput::new().with_torque(HingeDoorId(10), 80_000))
        .expect("低于阈值推门");
    assert_eq!(
        rep_resist.outcomes[&HingeDoorId(10)].latch_state,
        DoorLatchState::Latched
    );
    assert!(
        rep_resist
            .events
            .iter()
            .any(|e| e.door_id == HingeDoorId(10) && e.kind == HingeDoorEventKind::LatchResisted)
    );

    // 施加充足推门力矩，推动门扇 A 达到最大开角限位
    let mut reached_open_limit = false;
    for _ in 0..40 {
        let rep = solver
            .step(&HingeDoorStepInput::new().with_torque(HingeDoorId(10), 900_000))
            .expect("持续推开");
        if rep.events.iter().any(|e| {
            e.door_id == HingeDoorId(10)
                && e.kind == HingeDoorEventKind::HingeLimitReached
                && e.angle_mrad == door_a.max_open_angle_mrad
        }) {
            reached_open_limit = true;
            break;
        }
    }
    assert!(reached_open_limit, "持续推门应触发最大开角限位");
    assert_eq!(
        solver.door_state(HingeDoorId(10)).unwrap().angle_mrad,
        door_a.max_open_angle_mrad
    );

    // 撤除推力，依赖闭门弹簧与阻尼自动关闭并重新啮合门闩
    let mut relanched = false;
    for _ in 0..400 {
        let rep = solver
            .step(&HingeDoorStepInput::new())
            .expect("自由阻尼闭门");
        if rep
            .events
            .iter()
            .any(|e| e.door_id == HingeDoorId(10) && e.kind == HingeDoorEventKind::LatchEngaged)
        {
            relanched = true;
            break;
        }
    }
    assert!(relanched, "撤除外力后门扇应在弹簧阻尼作用下自动闭合并锁扣");
    let final_a = solver.door_state(HingeDoorId(10)).unwrap();
    assert_eq!(final_a.latch_state, DoorLatchState::Latched);
    assert_eq!(final_a.angular_velocity_mrad_per_tick, 0);
    assert!(final_a.angle_mrad <= door_a.latch_max_angle_mrad);

    let removed = solver.unregister_door(HingeDoorId(20)).expect("注销门扇 B");
    assert_eq!(removed.id, HingeDoorId(20));
    assert_eq!(solver.door_count(), 1);
}

#[test]
fn obstruction_detection_and_safe_rebound_on_closing_and_opening() {
    let mut solver = HingeDoorLatchTorqueSolver::new();
    let spec = HingeDoorSpec {
        initial_angle_mrad: 700,
        initial_angular_velocity_mrad_per_tick: -60,
        initially_latched: false,
        obstruction_reverse_torque_threshold_u_nm: 100_000,
        safe_rebound_min_speed_mrad_per_tick: 30,
        ..HingeDoorSpec::standard(HingeDoorId(1))
    };
    solver.register_door(spec).expect("注册受阻测试门");

    // 1. 闭合过程中撞击 670 mrad 处的障碍物且反推阻力达到阈值 -> 触发 ObstructionDetected + SafeReboundTriggered
    let rep_rebound = solver
        .step(&HingeDoorStepInput::new().with_door_input(
            HingeDoorId(1),
            DoorTickInput {
                applied_torque_u_nm: -50_000,
                obstruction: Some(DoorObstructionInput {
                    contact_angle_mrad: 670,
                    resistance_torque_u_nm: 150_000,
                }),
            },
        ))
        .expect("闭合受阻回弹步进");

    let out = rep_rebound.outcomes[&HingeDoorId(1)];
    assert!(out.obstructed);
    assert!(out.rebounded);
    assert_eq!(out.angle_mrad, 670);
    assert!(
        out.angular_velocity_mrad_per_tick >= 30,
        "闭合受阻后必须向开启方向安全回弹，当前角速度={}",
        out.angular_velocity_mrad_per_tick
    );
    assert!(solver.obstructed_doors().contains(&HingeDoorId(1)));
    assert!(
        rep_rebound
            .events
            .iter()
            .any(|e| e.kind == HingeDoorEventKind::ObstructionDetected)
    );
    assert!(
        rep_rebound
            .events
            .iter()
            .any(|e| e.kind == HingeDoorEventKind::SafeReboundTriggered)
    );
    assert_eq!(solver.door_state(HingeDoorId(1)).unwrap().rebound_count, 1);

    // 撤除障碍物后的下一 tick，门扇应向安全方向脱离障碍位置
    let rep_backoff = solver
        .step(&HingeDoorStepInput::new())
        .expect("安全回弹脱离步进");
    assert!(!rep_backoff.outcomes[&HingeDoorId(1)].obstructed);
    assert!(solver.obstructed_doors().is_empty());
    assert!(rep_backoff.outcomes[&HingeDoorId(1)].angle_mrad > 670);

    // 2. 开启过程中遭遇低于反推阈值的软阻挡 -> 仅检测受阻并停靠，不触发安全回弹
    let mut soft_solver = HingeDoorLatchTorqueSolver::new();
    soft_solver
        .register_door(HingeDoorSpec {
            initial_angle_mrad: 300,
            initial_angular_velocity_mrad_per_tick: 20,
            initially_latched: false,
            spring_stiffness_u_nm_per_mrad: 0,
            damping_u_nm_per_mrad_tick: 0,
            obstruction_reverse_torque_threshold_u_nm: 200_000,
            ..HingeDoorSpec::standard(HingeDoorId(2))
        })
        .expect("注册软阻挡门");

    let rep_soft = soft_solver
        .step(&HingeDoorStepInput::new().with_door_input(
            HingeDoorId(2),
            DoorTickInput {
                applied_torque_u_nm: 50_000,
                obstruction: Some(DoorObstructionInput {
                    contact_angle_mrad: 310,
                    resistance_torque_u_nm: 80_000,
                }),
            },
        ))
        .expect("软阻挡步进");
    let soft_out = rep_soft.outcomes[&HingeDoorId(2)];
    assert!(soft_out.obstructed);
    assert!(!soft_out.rebounded);
    assert_eq!(soft_out.angle_mrad, 310);
    assert_eq!(soft_out.angular_velocity_mrad_per_tick, 0);
}

#[test]
fn deterministic_digest_matches_across_registration_orders_and_invalid_inputs_are_atomic() {
    let spec_1 = HingeDoorSpec::standard(HingeDoorId(1));
    let spec_2 = HingeDoorSpec {
        max_open_angle_mrad: 1_800,
        initial_angle_mrad: 500,
        initially_latched: false,
        ..HingeDoorSpec::standard(HingeDoorId(2))
    };

    let mut solver_12 = HingeDoorLatchTorqueSolver::new();
    solver_12.register_door(spec_1).unwrap();
    solver_12.register_door(spec_2).unwrap();

    let mut solver_21 = HingeDoorLatchTorqueSolver::new();
    solver_21.register_door(spec_2).unwrap();
    solver_21.register_door(spec_1).unwrap();

    assert_eq!(solver_12.state_digest(), solver_21.state_digest());
    assert_eq!(solver_12.state_hash(), solver_21.state_hash());
    assert_eq!(solver_12.state_digest_hex(), solver_21.state_digest_hex());

    for tick in 0..40 {
        let mut input = HingeDoorStepInput::new();
        if tick < 8 {
            input = input.with_torque(HingeDoorId(1), 420_000);
        }
        if tick == 15 {
            input = input.with_door_input(
                HingeDoorId(2),
                DoorTickInput {
                    applied_torque_u_nm: -40_000,
                    obstruction: Some(DoorObstructionInput {
                        contact_angle_mrad: 200,
                        resistance_torque_u_nm: 140_000,
                    }),
                },
            );
        }
        let r12 = solver_12.step(&input).expect("12 步进");
        let r21 = solver_21.step(&input).expect("21 步进");
        assert_eq!(r12, r21);
        assert_eq!(solver_12.state_digest(), solver_21.state_digest());
    }

    // 非法输入不得修改求解器状态或推进 tick
    let pre_err_hash = solver_12.state_digest();
    let pre_err_tick = solver_12.tick();
    assert!(matches!(
        solver_12.step(&HingeDoorStepInput::new().with_torque(HingeDoorId(999), 10_000)),
        Err(HingeDoorSolverError::UnknownDoor(HingeDoorId(999)))
    ));
    assert!(matches!(
        solver_12.step(&HingeDoorStepInput::new().with_door_input(
            HingeDoorId(1),
            DoorTickInput {
                applied_torque_u_nm: 0,
                obstruction: Some(DoorObstructionInput {
                    contact_angle_mrad: -1,
                    resistance_torque_u_nm: 10_000,
                }),
            }
        )),
        Err(HingeDoorSolverError::InvalidStepInput(_))
    ));
    assert_eq!(solver_12.state_digest(), pre_err_hash);
    assert_eq!(solver_12.tick(), pre_err_tick);
}

#[test]
fn pie_normal_and_panic_rollback_guarantee_zero_residue() {
    let mut solver = HingeDoorLatchTorqueSolver::new();
    solver
        .register_door(HingeDoorSpec::standard(HingeDoorId(1)))
        .expect("注册门扇 1");
    solver
        .register_door(HingeDoorSpec {
            initial_angle_mrad: 450,
            initially_latched: false,
            ..HingeDoorSpec::standard(HingeDoorId(2))
        })
        .expect("注册门扇 2");

    solver
        .step(&HingeDoorStepInput::new().with_torque(HingeDoorId(1), 50_000))
        .expect("基线步进");

    assert_eq!(
        solver.participant_name(),
        "physics.hinge_door_latch_torque_solver"
    );

    let baseline_digest = solver.state_digest();
    let baseline_hex = solver.state_digest_hex();
    assert_eq!(PieParticipant::state_hash(&solver), baseline_digest);

    // 1. 捕获 PIE 快照 -> 步进污染 -> 恢复快照 -> 校验零残留
    solver.capture_pie_snapshot();
    let mutate_input = HingeDoorStepInput::new()
        .with_torque(HingeDoorId(1), 500_000)
        .with_door_input(
            HingeDoorId(2),
            DoorTickInput {
                applied_torque_u_nm: -200_000,
                obstruction: Some(DoorObstructionInput {
                    contact_angle_mrad: 400,
                    resistance_torque_u_nm: 250_000,
                }),
            },
        );
    solver.step(&mutate_input).expect("PIE 污染步进");
    assert_ne!(PieParticipant::state_hash(&solver), baseline_digest);
    assert_eq!(
        solver.door_state(HingeDoorId(1)).unwrap().latch_state,
        DoorLatchState::Unlatched
    );

    solver.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&solver), baseline_digest);
    assert_eq!(solver.state_digest_hex(), baseline_hex);
    assert_eq!(
        solver.door_state(HingeDoorId(1)).unwrap().latch_state,
        DoorLatchState::Latched
    );
    assert_eq!(solver.tick(), 1);

    // 2. 模拟 PIE 运行中途 panic -> catch_unwind -> 恢复快照 -> 校验零残留与确定性复现
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        solver.step(&mutate_input).expect("PIE panic 前步进");
        panic!("模拟 PIE 会话异常中断");
    }));
    assert!(panic_res.is_err());
    assert_ne!(PieParticipant::state_hash(&solver), baseline_digest);

    solver.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&solver), baseline_digest);
    assert_eq!(solver.tick(), 1);

    // 校验回滚后重放相同输入可得到完全一致的状态摘要
    let replay_after_restore = solver.step(&mutate_input).expect("回滚后重放");
    solver.restore_pie_snapshot();
    let replay_second = solver.step(&mutate_input).expect("二次重放");
    assert_eq!(replay_after_restore, replay_second);
    assert_eq!(
        replay_after_restore.state_digest,
        replay_second.state_digest
    );

    // 3. reset_pie_state 彻底清空运行时状态
    solver.reset_pie_state();
    assert_eq!(solver.tick(), 0);
    assert_eq!(solver.door_count(), 0);
    assert!(solver.obstructed_doors().is_empty());
    assert!(solver.event_log().is_empty());
    assert!(solver.last_report().is_none());
}
