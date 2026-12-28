//! `buoyant_pontoon_stability_solver` 集成测试。

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    BUOYANT_PONTOON_STABILITY_SOLVER_HASH_DOMAIN, BuoyantPontoonStabilitySolver,
    DEFAULT_CAPSIZING_CONFIRM_TICKS, DEFAULT_SUNK_CONFIRM_TICKS, PONTOON_BPS_SCALE, PontoonId,
    PontoonOffsetMm, PontoonSolverError, PontoonSpec, PontoonStabilityConfig,
    PontoonStabilityState, WaterSurfaceInput,
};

fn pontoon_spec(
    id: u64,
    x_mm: i32,
    y_mm: i32,
    z_mm: i32,
    draft_threshold_mm: u32,
    max_buoyancy_mn: u64,
    flooding_bps: u32,
) -> PontoonSpec {
    PontoonSpec {
        id: PontoonId(id),
        offset_mm: PontoonOffsetMm { x_mm, y_mm, z_mm },
        draft_threshold_mm,
        max_buoyancy_mn,
        flooding_bps,
    }
}

fn build_floating_bridge() -> BuoyantPontoonStabilitySolver {
    let mut solver = BuoyantPontoonStabilitySolver::new();
    let specs = [
        pontoon_spec(1, -2_000, -500, 2_500, 1_000, 20_000, 0),
        pontoon_spec(2, 2_000, -500, 2_500, 1_000, 20_000, 0),
        pontoon_spec(3, -2_000, -500, -2_500, 1_000, 20_000, 0),
        pontoon_spec(4, 2_000, -500, -2_500, 1_000, 20_000, 0),
    ];
    for spec in specs {
        solver.register_pontoon(spec).expect("注册浮桥浮筒");
    }
    solver
}

#[test]
fn floating_bridge_full_lifecycle_stable_listing_capsizing_sunk() {
    assert_eq!(
        BUOYANT_PONTOON_STABILITY_SOLVER_HASH_DOMAIN,
        b"unbound.physics.buoyant_pontoon_stability_solver.v1"
    );
    assert_eq!(PONTOON_BPS_SCALE, 10_000);

    let mut solver = build_floating_bridge();

    // 1. 平静水面下吃水均衡，保持 Stable，无倾覆预警。
    let calm = solver.step(WaterSurfaceInput {
        water_level_mm: 0,
        wave_slope_x_bps: 0,
        wave_slope_z_bps: 0,
        hull_elevation_mm: 0,
    });
    assert_eq!(calm.state, PontoonStabilityState::Stable);
    assert!(!calm.capsize_warning);
    assert_eq!(calm.total_buoyancy_mn, 40_000);
    assert_eq!(calm.net_vertical_force_mn, 0);
    assert_eq!(calm.roll_restoring_torque_mn_mm, 0);
    assert_eq!(calm.pitch_restoring_torque_mn_mm, 0);
    assert_eq!(calm.pontoon_forces.len(), 4);

    // 2. 右舷发生不对称破损进水，进入 Listing 并触发倾覆预警。
    solver
        .set_pontoon_flooding(PontoonId(2), 5_500)
        .expect("右前破损");
    solver
        .set_pontoon_flooding(PontoonId(4), 5_500)
        .expect("右后破损");
    let listing = solver.step(WaterSurfaceInput {
        water_level_mm: 0,
        wave_slope_x_bps: 0,
        wave_slope_z_bps: 0,
        hull_elevation_mm: 0,
    });
    assert_eq!(listing.state, PontoonStabilityState::Listing);
    assert!(listing.capsize_warning);
    assert!(listing.roll_restoring_torque_mn_mm < 0);
    assert!(listing.roll_tilt_bps < 0);

    // 3. 右舷彻底灌水叠加恶劣横浪，连续满足倾覆阈值进入 Capsizing。
    solver
        .apply_pontoon_damage(PontoonId(2), 10_000)
        .expect("右前彻底进水");
    solver
        .apply_pontoon_damage(PontoonId(4), 10_000)
        .expect("右后彻底进水");
    let storm = WaterSurfaceInput {
        water_level_mm: 200,
        wave_slope_x_bps: -2_000,
        wave_slope_z_bps: 0,
        hull_elevation_mm: 0,
    };
    let mut capsizing_report = listing;
    for _ in 0..DEFAULT_CAPSIZING_CONFIRM_TICKS {
        capsizing_report = solver.step(storm);
    }
    assert_eq!(capsizing_report.state, PontoonStabilityState::Capsizing);
    assert!(capsizing_report.capsize_warning);

    // 4. 左舷同样遭受重创导致净浮力跌破沉没底线，连续确认后进入终态 Sunk。
    solver
        .apply_pontoon_damage(PontoonId(1), 9_000)
        .expect("左前重创");
    solver
        .apply_pontoon_damage(PontoonId(3), 9_000)
        .expect("左后重创");
    let mut sunk_report = capsizing_report;
    for _ in 0..DEFAULT_SUNK_CONFIRM_TICKS {
        sunk_report = solver.step(storm);
    }
    assert_eq!(sunk_report.state, PontoonStabilityState::Sunk);
    assert!(sunk_report.capsize_warning);
}

#[test]
fn wave_slope_coupling_and_deterministic_replay_hash_consistency() {
    let run_replay = |insert_order: &[u64]| {
        let mut solver = BuoyantPontoonStabilitySolver::new();
        for &id in insert_order {
            let (x_mm, z_mm) = match id {
                1 => (-2_000, 2_000),
                2 => (2_000, 2_000),
                3 => (-2_000, -2_000),
                _ => (2_000, -2_000),
            };
            solver
                .register_pontoon(pontoon_spec(id, x_mm, -500, z_mm, 1_000, 20_000, 0))
                .expect("注册浮筒");
        }

        let mut hashes = vec![solver.state_hash()];
        let sequence = [
            WaterSurfaceInput {
                water_level_mm: 50,
                wave_slope_x_bps: 400,
                wave_slope_z_bps: -300,
                hull_elevation_mm: 0,
            },
            WaterSurfaceInput {
                water_level_mm: 120,
                wave_slope_x_bps: -600,
                wave_slope_z_bps: 500,
                hull_elevation_mm: 10,
            },
            WaterSurfaceInput {
                water_level_mm: -20,
                wave_slope_x_bps: 200,
                wave_slope_z_bps: 200,
                hull_elevation_mm: -10,
            },
        ];

        let mut reports = Vec::new();
        for input in sequence {
            reports.push(solver.step(input));
            hashes.push(solver.state_hash());
        }
        (reports, hashes)
    };

    let (reports_a, hashes_a) = run_replay(&[1, 2, 3, 4]);
    let (reports_b, hashes_b) = run_replay(&[4, 2, 3, 1]);

    assert_eq!(reports_a, reports_b);
    assert_eq!(hashes_a, hashes_b);
    // 验证波浪坡度确实改变了局部水面高度并产生了对应纵横摇力矩
    assert_ne!(reports_a[0].roll_restoring_torque_mn_mm, 0);
    assert_ne!(reports_a[0].pitch_restoring_torque_mn_mm, 0);
}

#[test]
fn extreme_integer_inputs_saturate_without_overflow_or_panic() {
    let config = PontoonStabilityConfig {
        hull_weight_mn: u64::MAX / 2,
        ..PontoonStabilityConfig::default()
    };
    let mut solver = BuoyantPontoonStabilitySolver::with_config(config).expect("超大重量配置");
    solver
        .register_pontoon(pontoon_spec(
            1,
            i32::MAX / 2,
            0,
            i32::MIN / 2,
            1,
            u64::MAX / 2,
            0,
        ))
        .expect("注册极端浮筒");

    let report = solver.step(WaterSurfaceInput {
        water_level_mm: i64::MAX / 4,
        wave_slope_x_bps: i32::MAX / 4,
        wave_slope_z_bps: i32::MIN / 4,
        hull_elevation_mm: i64::MIN / 4,
    });
    assert_eq!(report.tick, 1);
    assert_eq!(report.pontoon_forces.len(), 1);

    // 验证饱和损坏叠加不会越过 10_000
    let clamped = solver
        .apply_pontoon_damage(PontoonId(1), u32::MAX)
        .expect("饱和进水");
    assert_eq!(clamped, PONTOON_BPS_SCALE);
    assert_eq!(
        solver.set_pontoon_flooding(PontoonId(1), PONTOON_BPS_SCALE + 1),
        Err(PontoonSolverError::InvalidSpec(
            "flooding_bps 必须在 0..=10_000 范围内"
        ))
    );
}

#[test]
fn pie_rollback_and_reset_guarantee_zero_residue() {
    let mut solver = build_floating_bridge();
    let baseline_hash = solver.state_hash();
    let baseline_hex = solver.state_hash_hex();
    assert_eq!(
        solver.participant_name(),
        "physics.buoyant_pontoon_stability_solver"
    );

    // 进入 PIE 前捕获快照
    solver.capture_pie_snapshot();

    // PIE 期间执行破损、推进多 tick 甚至触发沉没
    solver
        .apply_pontoon_damage(PontoonId(1), 10_000)
        .expect("PIE 破损 1");
    solver
        .apply_pontoon_damage(PontoonId(2), 10_000)
        .expect("PIE 破损 2");
    solver
        .apply_pontoon_damage(PontoonId(3), 10_000)
        .expect("PIE 破损 3");
    solver
        .apply_pontoon_damage(PontoonId(4), 10_000)
        .expect("PIE 破损 4");
    for _ in 0..DEFAULT_SUNK_CONFIRM_TICKS {
        let _ = solver.step(WaterSurfaceInput {
            water_level_mm: 0,
            wave_slope_x_bps: 1_500,
            wave_slope_z_bps: -1_500,
            hull_elevation_mm: 0,
        });
    }
    assert_eq!(solver.stability_state(), PontoonStabilityState::Sunk);
    assert_ne!(solver.state_hash(), baseline_hash);

    // 退出 PIE 恢复快照：状态、tick、倾角、浮筒破损与哈希必须与进入前严格一致（零残留）
    solver.restore_pie_snapshot();
    assert_eq!(solver.state_hash(), baseline_hash);
    assert_eq!(solver.state_hash_hex(), baseline_hex);
    assert_eq!(solver.tick(), 0);
    assert_eq!(solver.stability_state(), PontoonStabilityState::Stable);
    assert_eq!(solver.roll_tilt_bps(), 0);
    assert_eq!(solver.pitch_tilt_bps(), 0);
    assert!(solver.last_report().is_none());
    assert_eq!(solver.pontoon_count(), 4);
    for id in 1..=4 {
        assert_eq!(
            solver.pontoon(PontoonId(id)).map(|p| p.flooding_bps),
            Some(0)
        );
    }

    // 显式 PIE 清空重置：哈希必须与全新默认实例严格一致
    solver.reset_pie_state();
    assert_eq!(solver.pontoon_count(), 0);
    assert_eq!(solver.tick(), 0);
    assert_eq!(solver.stability_state(), PontoonStabilityState::Stable);
    assert_eq!(
        solver.state_hash(),
        BuoyantPontoonStabilitySolver::new().state_hash()
    );
}
