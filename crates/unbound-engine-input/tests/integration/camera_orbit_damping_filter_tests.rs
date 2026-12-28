//! `camera_orbit_damping_filter` 集成测试：验证加速斜坡、释放阻尼、
//! 偏航 360_000 mdeg 环绕、俯仰硬限位、反转开关、极值零溢出、双机同态重放
//! 与 PIE 参与者快照/重置/回滚零残留。

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_input::{
    CAMERA_ORBIT_DAMPING_FILTER_HASH_DOMAIN, CAMERA_ORBIT_FULL_TURN_MDEG, CameraOrbitConfig,
    CameraOrbitDampingFilter, CameraOrbitError,
};

fn default_test_config() -> CameraOrbitConfig {
    CameraOrbitConfig {
        max_yaw_speed_mdeg_per_sec: 180_000,
        max_pitch_speed_mdeg_per_sec: 120_000,
        accel_mdeg_per_sec2: 600_000,
        damping_mdeg_per_sec2: 900_000,
        min_pitch_mdeg: -80_000,
        max_pitch_mdeg: 80_000,
        invert_pitch: false,
    }
}

#[test]
fn accel_ramp_reaches_target_speed_and_damping_decays_to_zero() {
    let mut filter = CameraOrbitDampingFilter::new(default_test_config())
        .unwrap_or_else(|err| panic!("合法配置构造失败: {err}"));

    // 100ms 满偏航输入：accel_step = 600_000 * 100 / 1_000 = 60_000 mdeg/s
    let s1 = filter.step(10_000, 0, 100);
    assert_eq!(s1.yaw_vel_mdeg_per_sec, 60_000);
    assert_eq!(s1.yaw_mdeg, 6_000);

    // 再推进 200ms 达到满速 180_000 mdeg/s（60_000 + 120_000）
    let s2 = filter.step(10_000, 0, 200);
    assert_eq!(s2.yaw_vel_mdeg_per_sec, 180_000);
    assert_eq!(s2.yaw_mdeg, 42_000);

    // 额外推进 100ms 速度不超过最大速度
    let s3 = filter.step(10_000, 0, 100);
    assert_eq!(s3.yaw_vel_mdeg_per_sec, 180_000);
    assert_eq!(s3.yaw_mdeg, 60_000);

    // 松手后按 damping_mdeg_per_sec2 = 900_000 衰减：100ms 衰减 90_000
    let s4 = filter.step(0, 0, 100);
    assert_eq!(s4.yaw_vel_mdeg_per_sec, 90_000);
    assert_eq!(s4.yaw_mdeg, 69_000);

    // 再 100ms 恰好归零且不反向过冲
    let s5 = filter.step(0, 0, 100);
    assert_eq!(s5.yaw_vel_mdeg_per_sec, 0);
    assert_eq!(s5.yaw_mdeg, 69_000);

    // 继续空转保持完全静止
    let s6 = filter.step(0, 0, 100);
    assert_eq!(s6, s5);
}

#[test]
fn input_clamping_and_invert_pitch_toggle() {
    let mut normal = CameraOrbitDampingFilter::new(default_test_config())
        .unwrap_or_else(|err| panic!("合法配置构造失败: {err}"));
    let mut inverted = CameraOrbitDampingFilter::new(CameraOrbitConfig {
        invert_pitch: true,
        ..default_test_config()
    })
    .unwrap_or_else(|err| panic!("合法配置构造失败: {err}"));

    // 超范围输入（i16::MAX / i16::MIN）必须等效于 ±10_000
    let clamped_out = normal.step(i16::MAX, i16::MAX, 100);
    let mut exact = CameraOrbitDampingFilter::new(default_test_config())
        .unwrap_or_else(|err| panic!("合法配置构造失败: {err}"));
    let exact_out = exact.step(10_000, 10_000, 100);
    assert_eq!(clamped_out, exact_out);

    let inv_out = inverted.step(10_000, 10_000, 100);
    assert_eq!(inv_out.yaw_mdeg, exact_out.yaw_mdeg);
    assert_eq!(inv_out.yaw_vel_mdeg_per_sec, exact_out.yaw_vel_mdeg_per_sec);
    assert_eq!(
        inv_out.pitch_vel_mdeg_per_sec,
        -exact_out.pitch_vel_mdeg_per_sec
    );
    assert_eq!(inv_out.pitch_mdeg, -exact_out.pitch_mdeg);
}

#[test]
fn yaw_wraps_both_directions_and_pitch_clamps_hard_bounds() {
    let mut filter = CameraOrbitDampingFilter::new(default_test_config())
        .unwrap_or_else(|err| panic!("合法配置构造失败: {err}"));

    // 负向偏航跨越 0° 应正确环绕到 [0, 360_000)
    filter.set_angles(5_000, 0);
    let neg_step = filter.step(-10_000, 0, 100);
    assert_eq!(neg_step.yaw_vel_mdeg_per_sec, -60_000);
    assert_eq!(neg_step.yaw_mdeg, CAMERA_ORBIT_FULL_TURN_MDEG - 1_000);

    // 正向偏航跨越 360° 应正确环绕回低角度区
    filter.set_angles(358_000, 0);
    filter.reset_for_pie();
    filter.set_angles(358_000, 78_000);
    let pos_step = filter.step(10_000, 10_000, 100);
    assert_eq!(pos_step.yaw_mdeg, 4_000);
    assert_eq!(pos_step.pitch_mdeg, 80_000);
    assert_eq!(pos_step.pitch_vel_mdeg_per_sec, 0);

    // 向下压杆时应立即脱离上边界
    let down_step = filter.step(0, -10_000, 100);
    assert!(down_step.pitch_mdeg < 80_000);
    assert!(down_step.pitch_vel_mdeg_per_sec < 0);

    // 触底时俯仰角钳制在 min_pitch_mdeg 且负向速度归零
    filter.set_angles(0, -79_000);
    let bottom_step = filter.step(0, -10_000, 200);
    assert_eq!(bottom_step.pitch_mdeg, -80_000);
    assert_eq!(bottom_step.pitch_vel_mdeg_per_sec, 0);
}

#[test]
fn extreme_values_and_large_dt_never_overflow_or_panic() {
    let extreme_cfg = CameraOrbitConfig {
        max_yaw_speed_mdeg_per_sec: u32::MAX,
        max_pitch_speed_mdeg_per_sec: u32::MAX,
        accel_mdeg_per_sec2: u32::MAX,
        damping_mdeg_per_sec2: u32::MAX,
        min_pitch_mdeg: -90_000,
        max_pitch_mdeg: 90_000,
        invert_pitch: true,
    };
    let mut filter = CameraOrbitDampingFilter::new(extreme_cfg)
        .unwrap_or_else(|err| panic!("极值合法配置构造失败: {err}"));

    filter.set_angles(i64::MIN, i32::MIN);
    assert!(filter.current_sample().yaw_mdeg < CAMERA_ORBIT_FULL_TURN_MDEG);
    assert_eq!(filter.current_sample().pitch_mdeg, -90_000);

    let s1 = filter.step(i16::MAX, i16::MIN, u32::MAX);
    assert!(s1.yaw_mdeg < CAMERA_ORBIT_FULL_TURN_MDEG);
    assert!((-90_000..=90_000).contains(&s1.pitch_mdeg));

    let s2 = filter.step(i16::MIN, i16::MAX, u32::MAX);
    assert!(s2.yaw_mdeg < CAMERA_ORBIT_FULL_TURN_MDEG);
    assert!((-90_000..=90_000).contains(&s2.pitch_mdeg));

    let s3 = filter.step(0, 0, u32::MAX);
    assert_eq!(s3.yaw_vel_mdeg_per_sec, 0);
    assert_eq!(s3.pitch_vel_mdeg_per_sec, 0);
}

#[test]
fn deterministic_replay_state_hash_and_pie_participant_rollback() {
    assert_eq!(
        CAMERA_ORBIT_DAMPING_FILTER_HASH_DOMAIN,
        b"unbound.input.camera_orbit_damping_filter.v1"
    );

    let cfg = default_test_config();
    let mut run_a =
        CameraOrbitDampingFilter::new(cfg).unwrap_or_else(|err| panic!("构造失败: {err}"));
    let mut run_b =
        CameraOrbitDampingFilter::new(cfg).unwrap_or_else(|err| panic!("构造失败: {err}"));

    let script: &[(i16, i16, u32)] = &[
        (7_500, 3_200, 16),
        (10_000, 6_000, 16),
        (10_000, -4_000, 33),
        (0, 0, 0),
        (0, 0, 50),
        (-9_000, -10_000, 100),
        (0, 0, 200),
    ];

    for &(ix, iy, dt) in script {
        let a = run_a.step(ix, iy, dt);
        let b = run_b.step(ix, iy, dt);
        assert_eq!(a, b);
        assert_eq!(run_a.state_hash(), run_b.state_hash());
    }

    // 通过 PieParticipant trait 验证完整捕获 -> 污染 -> 重置 -> 恢复闭环
    let mut filter =
        CameraOrbitDampingFilter::new(cfg).unwrap_or_else(|err| panic!("构造失败: {err}"));
    filter.set_angles(123_456, -22_000);
    let pre_pie_hash = filter.state_hash();
    let pre_pie_sample = filter.current_sample();

    {
        let participant: &mut dyn PieParticipant = &mut filter;
        assert_eq!(
            participant.participant_name(),
            "camera_orbit_damping_filter"
        );
        participant.capture_pie_snapshot();
    }

    let _ = filter.step(9_000, 9_000, 120);
    assert_ne!(filter.state_hash(), pre_pie_hash);

    {
        let participant: &mut dyn PieParticipant = &mut filter;
        participant.reset_pie_state();
        assert_eq!(
            participant.state_hash(),
            CameraOrbitDampingFilter::new(cfg).unwrap().state_hash()
        );
        participant.restore_pie_snapshot();
        assert_eq!(participant.state_hash(), pre_pie_hash);
    }

    assert_eq!(filter.current_sample(), pre_pie_sample);

    // 验证错误类型 Display 与 Error 契约
    let invalid = CameraOrbitDampingFilter::new(CameraOrbitConfig {
        accel_mdeg_per_sec2: 0,
        ..cfg
    });
    assert!(matches!(invalid, Err(CameraOrbitError::InvalidConfig(_))));
    if let Err(err) = invalid {
        assert!(!err.to_string().is_empty());
    }
}
