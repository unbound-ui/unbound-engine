use std::panic::{AssertUnwindSafe, catch_unwind};

use unbound_engine_core::PieParticipant;
use unbound_engine_input::analog_deadzone_calibrator::{
    ANALOG_DEADZONE_CALIBRATOR_HASH_DOMAIN, AnalogDeadzoneCalibrator, BPS_SCALE,
    CalibratedStickOutput, DEFAULT_AXIS_FULL_SCALE, DeadzoneShape, DriftWindow,
    MAX_CALIBRATED_STICKS, MAX_CURVE_KNOTS, MAX_DRIFT_SAMPLES, ResponseCurve,
    StickCalibrationError, StickCalibrationProfile, isqrt_u64,
};

#[test]
fn isqrt_u64_exact_floor_values_and_max_boundary() {
    assert_eq!(isqrt_u64(0), 0);
    assert_eq!(isqrt_u64(1), 1);
    assert_eq!(isqrt_u64(2), 1);
    assert_eq!(isqrt_u64(3), 1);
    assert_eq!(isqrt_u64(4), 2);
    assert_eq!(isqrt_u64(9), 3);
    assert_eq!(isqrt_u64(15), 3);
    assert_eq!(isqrt_u64(16), 4);
    assert_eq!(isqrt_u64(10_000), 100);
    assert_eq!(isqrt_u64(100_000_000), 10_000);
    assert_eq!(isqrt_u64(200_000_000), 14_142);
    assert_eq!(isqrt_u64(u64::MAX), u64::from(u32::MAX));
}

#[test]
fn scaled_radial_deadzone_smooth_remap_and_diagonal_normalization() {
    let mut cal = AnalogDeadzoneCalibrator::new();
    let profile = StickCalibrationProfile {
        inner_deadzone_bps: 2_000,
        outer_deadzone_bps: 9_000,
        axial_snap_bps: 0,
        center_offset_x: 0,
        center_offset_y: 0,
        invert_x: false,
        invert_y: false,
        shape: DeadzoneShape::ScaledRadial,
        curve: ResponseCurve::Linear,
    };
    assert_eq!(cal.register_stick(1, 0, profile), Ok(()));

    let zero = cal.calibrate_raw(1, 0, 0, 0, 10_000).unwrap_or_default();
    assert_eq!(
        zero,
        CalibratedStickOutput {
            x_bps: 0,
            y_bps: 0,
            magnitude_bps: 0,
            in_deadzone: true,
            drift_corrected: false,
        }
    );

    let inside = cal
        .calibrate_raw(1, 0, 1_400, 1_400, 10_000)
        .unwrap_or_default();
    assert!(inside.in_deadzone);
    assert_eq!(inside.x_bps, 0);
    assert_eq!(inside.y_bps, 0);
    assert_eq!(inside.magnitude_bps, 0);

    let mid = cal
        .calibrate_raw(1, 0, 5_500, 0, 10_000)
        .unwrap_or_default();
    assert!(!mid.in_deadzone);
    assert_eq!(mid.x_bps, 5_000);
    assert_eq!(mid.y_bps, 0);
    assert_eq!(mid.magnitude_bps, 5_000);

    let outer = cal
        .calibrate_raw(1, 0, -9_500, 0, 10_000)
        .unwrap_or_default();
    assert!(!outer.in_deadzone);
    assert_eq!(outer.x_bps, -10_000);
    assert_eq!(outer.y_bps, 0);
    assert_eq!(outer.magnitude_bps, 10_000);

    let diag = cal
        .calibrate_raw(1, 0, 10_000, 10_000, 10_000)
        .unwrap_or_default();
    assert!(!diag.in_deadzone);
    assert_eq!(diag.magnitude_bps, 10_000);
    assert_eq!(diag.x_bps, diag.y_bps);
    assert!((7_070..=7_072).contains(&diag.x_bps));
}

#[test]
fn radial_deadzone_hard_cutoff_and_axial_snap_crosstalk_suppression() {
    let mut cal = AnalogDeadzoneCalibrator::new();
    let profile = StickCalibrationProfile {
        inner_deadzone_bps: 2_000,
        outer_deadzone_bps: 10_000,
        axial_snap_bps: 600,
        center_offset_x: 0,
        center_offset_y: 0,
        invert_x: false,
        invert_y: false,
        shape: DeadzoneShape::Radial,
        curve: ResponseCurve::Linear,
    };
    assert_eq!(cal.register_stick(2, 0, profile), Ok(()));

    let inside = cal
        .calibrate_raw(2, 0, 2_000, 0, 10_000)
        .unwrap_or_default();
    assert!(inside.in_deadzone);

    let outside = cal
        .calibrate_raw(2, 0, 2_500, 0, 10_000)
        .unwrap_or_default();
    assert!(!outside.in_deadzone);
    assert_eq!(outside.x_bps, 2_500);
    assert_eq!(outside.magnitude_bps, 2_500);

    let snapped = cal
        .calibrate_raw(2, 0, 7_000, 500, 10_000)
        .unwrap_or_default();
    assert!(!snapped.in_deadzone);
    assert_eq!(snapped.x_bps, 7_000);
    assert_eq!(snapped.y_bps, 0);
    assert_eq!(snapped.magnitude_bps, 7_000);
}

#[test]
fn axial_deadzone_independent_axes_and_diagonal_unit_clamp() {
    let mut cal = AnalogDeadzoneCalibrator::new();
    let profile = StickCalibrationProfile {
        inner_deadzone_bps: 1_500,
        outer_deadzone_bps: 9_500,
        axial_snap_bps: 0,
        center_offset_x: 0,
        center_offset_y: 0,
        invert_x: false,
        invert_y: false,
        shape: DeadzoneShape::Axial,
        curve: ResponseCurve::Linear,
    };
    assert_eq!(cal.register_stick(3, 1, profile), Ok(()));

    let cross = cal
        .calibrate_raw(3, 1, 5_500, 1_200, 10_000)
        .unwrap_or_default();
    assert!(!cross.in_deadzone);
    assert_eq!(cross.x_bps, 5_000);
    assert_eq!(cross.y_bps, 0);
    assert_eq!(cross.magnitude_bps, 5_000);

    let corner = cal
        .calibrate_raw(3, 1, 10_000, -10_000, 10_000)
        .unwrap_or_default();
    assert!(!corner.in_deadzone);
    assert!(corner.magnitude_bps <= BPS_SCALE);
    assert!((7_070..=7_072).contains(&corner.x_bps));
    assert!((-7_072..=-7_070).contains(&corner.y_bps));
}

#[test]
fn response_curves_monotonic_and_piecewise_linear_interpolation() {
    assert_eq!(ResponseCurve::Linear.evaluate_bps(5_000), 5_000);
    assert_eq!(ResponseCurve::Quadratic.evaluate_bps(5_000), 2_500);
    assert_eq!(ResponseCurve::Cubic.evaluate_bps(5_000), 1_250);
    assert_eq!(ResponseCurve::Quadratic.evaluate_bps(10_000), 10_000);
    assert_eq!(ResponseCurve::Cubic.evaluate_bps(10_000), 10_000);

    let pw = ResponseCurve::PiecewiseLinear {
        knots: vec![(2_000, 1_000), (6_000, 7_000), (8_000, 9_000)],
    };
    assert_eq!(pw.validate(), Ok(()));
    assert_eq!(pw.evaluate_bps(0), 0);
    assert_eq!(pw.evaluate_bps(1_000), 500);
    assert_eq!(pw.evaluate_bps(2_000), 1_000);
    assert_eq!(pw.evaluate_bps(4_000), 4_000);
    assert_eq!(pw.evaluate_bps(6_000), 7_000);
    assert_eq!(pw.evaluate_bps(7_000), 8_000);
    assert_eq!(pw.evaluate_bps(9_000), 9_500);
    assert_eq!(pw.evaluate_bps(10_000), 10_000);

    let mut prev = 0_u16;
    for step in (0..=10_000).step_by(250) {
        let val = pw.evaluate_bps(step as u16);
        assert!(val >= prev);
        assert!(val <= BPS_SCALE);
        prev = val;
    }

    let empty_pw = ResponseCurve::PiecewiseLinear { knots: Vec::new() };
    assert_eq!(empty_pw.evaluate_bps(4_200), 4_200);
    let dup_pw = ResponseCurve::PiecewiseLinear {
        knots: vec![(5_000, 3_000), (5_000, 6_000)],
    };
    assert!(dup_pw.evaluate_bps(5_000) <= BPS_SCALE);
}

#[test]
fn validation_rejects_invalid_profiles_curves_drift_and_capacity_overflow() {
    let mut cal = AnalogDeadzoneCalibrator::new();

    let bad_bounds = StickCalibrationProfile {
        inner_deadzone_bps: 5_000,
        outer_deadzone_bps: 5_000,
        ..StickCalibrationProfile::default()
    };
    assert_eq!(
        cal.register_stick(0, 0, bad_bounds),
        Err(StickCalibrationError::InvalidDeadzoneBounds {
            inner_bps: 5_000,
            outer_bps: 5_000,
        })
    );

    let over_outer = StickCalibrationProfile {
        inner_deadzone_bps: 1_000,
        outer_deadzone_bps: 10_001,
        ..StickCalibrationProfile::default()
    };
    assert!(matches!(
        cal.register_stick(0, 0, over_outer),
        Err(StickCalibrationError::InvalidDeadzoneBounds { .. })
    ));

    let bad_snap = StickCalibrationProfile {
        axial_snap_bps: 10_001,
        ..StickCalibrationProfile::default()
    };
    assert!(matches!(
        cal.register_stick(0, 0, bad_snap),
        Err(StickCalibrationError::AxialSnapOutOfRange { .. })
    ));

    let empty_curve = StickCalibrationProfile {
        curve: ResponseCurve::PiecewiseLinear { knots: Vec::new() },
        ..StickCalibrationProfile::default()
    };
    assert_eq!(
        cal.register_stick(0, 0, empty_curve),
        Err(StickCalibrationError::EmptyCurveKnots)
    );

    let too_many_knots = StickCalibrationProfile {
        curve: ResponseCurve::PiecewiseLinear {
            knots: (1..=(MAX_CURVE_KNOTS + 1))
                .map(|i| ((i * 500) as u16, (i * 500) as u16))
                .collect(),
        },
        ..StickCalibrationProfile::default()
    };
    assert_eq!(
        cal.register_stick(0, 0, too_many_knots),
        Err(StickCalibrationError::TooManyCurveKnots {
            count: MAX_CURVE_KNOTS + 1,
            max: MAX_CURVE_KNOTS,
        })
    );

    let unsorted_knots = StickCalibrationProfile {
        curve: ResponseCurve::PiecewiseLinear {
            knots: vec![(5_000, 5_000), (3_000, 6_000)],
        },
        ..StickCalibrationProfile::default()
    };
    assert!(matches!(
        cal.register_stick(0, 0, unsorted_knots),
        Err(StickCalibrationError::NonMonotonicCurveKnots { .. })
    ));

    let duplicate_x_knots = StickCalibrationProfile {
        curve: ResponseCurve::PiecewiseLinear {
            knots: vec![(4_000, 2_000), (4_000, 5_000)],
        },
        ..StickCalibrationProfile::default()
    };
    assert!(matches!(
        cal.register_stick(0, 0, duplicate_x_knots),
        Err(StickCalibrationError::NonMonotonicCurveKnots { .. })
    ));

    let decreasing_y_knots = StickCalibrationProfile {
        curve: ResponseCurve::PiecewiseLinear {
            knots: vec![(3_000, 6_000), (6_000, 4_000)],
        },
        ..StickCalibrationProfile::default()
    };
    assert!(matches!(
        cal.register_stick(0, 0, decreasing_y_knots),
        Err(StickCalibrationError::NonMonotonicCurveKnots { .. })
    ));

    assert!(matches!(
        DriftWindow::new(0, 1, 100),
        Err(StickCalibrationError::InvalidDriftWindowConfig { .. })
    ));
    assert!(matches!(
        DriftWindow::new(MAX_DRIFT_SAMPLES + 1, 1, 100),
        Err(StickCalibrationError::InvalidDriftWindowConfig { .. })
    ));
    assert!(matches!(
        DriftWindow::new(8, 9, 100),
        Err(StickCalibrationError::InvalidDriftWindowConfig { .. })
    ));
    assert!(matches!(
        DriftWindow::new(8, 4, -1),
        Err(StickCalibrationError::InvalidDriftWindowConfig { .. })
    ));

    for idx in 0..MAX_CALIBRATED_STICKS {
        assert_eq!(
            cal.register_stick(idx as u32, 0, StickCalibrationProfile::default()),
            Ok(())
        );
    }
    assert_eq!(cal.stick_count(), MAX_CALIBRATED_STICKS);
    assert_eq!(
        cal.register_stick(
            MAX_CALIBRATED_STICKS as u32,
            0,
            StickCalibrationProfile::default()
        ),
        Err(StickCalibrationError::StickCapacityExceeded {
            max: MAX_CALIBRATED_STICKS,
        })
    );
    assert_eq!(
        cal.register_stick(0, 0, StickCalibrationProfile::default()),
        Ok(())
    );
    assert_eq!(
        cal.calibrate_raw(0, 0, 0, 0, 0),
        Err(StickCalibrationError::InvalidFullScale { full_scale: 0 })
    );
    assert_eq!(
        cal.calibrate_raw(999, 1, 0, 0, 10_000),
        Err(StickCalibrationError::StickNotRegistered {
            device_id: 999,
            stick_id: 1,
        })
    );
}

#[test]
fn drift_window_bounded_median_compensation_and_outlier_rejection() {
    let mut cal = AnalogDeadzoneCalibrator::new();
    let profile = StickCalibrationProfile {
        inner_deadzone_bps: 1_000,
        outer_deadzone_bps: 9_000,
        axial_snap_bps: 0,
        center_offset_x: 0,
        center_offset_y: 0,
        invert_x: false,
        invert_y: false,
        shape: DeadzoneShape::ScaledRadial,
        curve: ResponseCurve::Linear,
    };
    assert_eq!(cal.register_stick(7, 0, profile), Ok(()));
    let drift = DriftWindow::new(MAX_DRIFT_SAMPLES, 8, 5_000)
        .unwrap_or_else(|err| panic!("unexpected drift config error: {err}"));
    assert_eq!(cal.configure_drift_window(7, 0, drift, true), Ok(()));

    for i in 0..200_i32 {
        let jitter = (i % 5) - 2;
        assert_eq!(
            cal.record_drift_sample(7, 0, 4_200 + jitter, -2_400 + jitter),
            Ok(true)
        );
    }
    assert_eq!(cal.record_drift_sample(7, 0, 25_000, -25_000), Ok(false));

    let window = cal
        .drift_window(7, 0)
        .unwrap_or_else(|| panic!("missing drift window"));
    assert_eq!(window.len(), MAX_DRIFT_SAMPLES);
    assert!(window.is_ready());
    assert_eq!(window.estimated_offset(), (4_200, -2_400));

    let centered = cal.calibrate_i16(7, 0, 4_200, -2_400).unwrap_or_default();
    assert!(centered.in_deadzone);
    assert!(centered.drift_corrected);
    assert_eq!(centered.x_bps, 0);
    assert_eq!(centered.y_bps, 0);

    assert_eq!(cal.set_drift_compensation_enabled(7, 0, false), Ok(()));
    let uncompensated = cal.calibrate_i16(7, 0, 4_200, -2_400).unwrap_or_default();
    assert!(!uncompensated.drift_corrected);
    assert!(!uncompensated.in_deadzone);
    assert!(uncompensated.x_bps > 0);
    assert!(uncompensated.y_bps < 0);
}

#[test]
fn extreme_i32_boundaries_invert_and_center_offset_zero_panic() {
    let mut cal = AnalogDeadzoneCalibrator::new();
    let profile = StickCalibrationProfile {
        inner_deadzone_bps: 1_000,
        outer_deadzone_bps: 9_000,
        axial_snap_bps: 200,
        center_offset_x: i32::MAX,
        center_offset_y: i32::MIN,
        invert_x: true,
        invert_y: true,
        shape: DeadzoneShape::ScaledRadial,
        curve: ResponseCurve::Cubic,
    };
    assert_eq!(cal.register_stick(10, 0, profile), Ok(()));

    let extremes = [
        (i32::MIN, i32::MAX, 1),
        (i32::MAX, i32::MIN, 1),
        (i32::MIN, i32::MIN, i32::MAX),
        (i32::MAX, i32::MAX, DEFAULT_AXIS_FULL_SCALE),
        (0, 0, DEFAULT_AXIS_FULL_SCALE),
    ];

    for &(rx, ry, scale) in &extremes {
        let out = cal
            .calibrate_raw(10, 0, rx, ry, scale)
            .unwrap_or_else(|err| panic!("unexpected error on extreme input: {err}"));
        assert!((-i32::from(BPS_SCALE)..=i32::from(BPS_SCALE)).contains(&out.x_bps));
        assert!((-i32::from(BPS_SCALE)..=i32::from(BPS_SCALE)).contains(&out.y_bps));
        assert!(out.magnitude_bps <= BPS_SCALE);
    }

    let axial_profile = StickCalibrationProfile {
        shape: DeadzoneShape::Axial,
        center_offset_x: i32::MIN,
        center_offset_y: i32::MAX,
        invert_x: true,
        invert_y: false,
        ..StickCalibrationProfile::default()
    };
    assert_eq!(cal.register_stick(10, 1, axial_profile), Ok(()));
    for &(rx, ry, scale) in &extremes {
        let out = cal
            .calibrate_raw(10, 1, rx, ry, scale)
            .unwrap_or_else(|err| panic!("unexpected axial error: {err}"));
        assert!((-i32::from(BPS_SCALE)..=i32::from(BPS_SCALE)).contains(&out.x_bps));
        assert!((-i32::from(BPS_SCALE)..=i32::from(BPS_SCALE)).contains(&out.y_bps));
        assert!(out.magnitude_bps <= BPS_SCALE);
    }
}

#[test]
fn deterministic_state_hash_and_pie_participant_zero_residue_rollback() {
    assert_eq!(
        ANALOG_DEADZONE_CALIBRATOR_HASH_DOMAIN,
        "unbound.input.analog_deadzone_calibrator.v1"
    );

    let p1 = StickCalibrationProfile {
        inner_deadzone_bps: 1_200,
        outer_deadzone_bps: 9_600,
        axial_snap_bps: 300,
        center_offset_x: 120,
        center_offset_y: -80,
        invert_x: false,
        invert_y: true,
        shape: DeadzoneShape::ScaledRadial,
        curve: ResponseCurve::Quadratic,
    };
    let p2 = StickCalibrationProfile {
        inner_deadzone_bps: 1_500,
        outer_deadzone_bps: 9_500,
        axial_snap_bps: 0,
        center_offset_x: 0,
        center_offset_y: 0,
        invert_x: true,
        invert_y: false,
        shape: DeadzoneShape::Axial,
        curve: ResponseCurve::PiecewiseLinear {
            knots: vec![(3_000, 1_500), (7_000, 8_000)],
        },
    };

    let mut cal_a = AnalogDeadzoneCalibrator::new();
    assert_eq!(cal_a.register_stick(1, 0, p1.clone()), Ok(()));
    assert_eq!(cal_a.register_stick(2, 1, p2.clone()), Ok(()));

    let mut cal_b = AnalogDeadzoneCalibrator::new();
    assert_eq!(cal_b.register_stick(2, 1, p2), Ok(()));
    assert_eq!(cal_b.register_stick(1, 0, p1), Ok(()));

    assert_eq!(cal_a.state_hash(), cal_b.state_hash());

    let baseline_hash = cal_a.state_hash();
    for _ in 0..12 {
        assert_eq!(cal_a.record_drift_sample(1, 0, 200, -150), Ok(true));
    }
    assert_ne!(cal_a.state_hash(), baseline_hash);
    cal_a.reset_for_pie();
    assert_eq!(cal_a.state_hash(), baseline_hash);

    assert_eq!(cal_a.participant_name(), "analog_deadzone_calibrator");
    cal_a.capture_pie_snapshot();
    assert_eq!(
        cal_a.register_stick(99, 0, StickCalibrationProfile::default()),
        Ok(())
    );
    assert_eq!(cal_a.push_stationary_drift_sample(1, 0, 300, 400), Ok(()));
    assert_ne!(cal_a.state_hash(), baseline_hash);

    cal_a.reset_pie_state();
    cal_a.restore_pie_snapshot();
    assert_eq!(cal_a.stick_count(), 2);
    assert!(!cal_a.contains_stick(99, 0));
    assert_eq!(cal_a.state_hash(), baseline_hash);

    cal_a.capture_pie_snapshot();
    let panic_res = catch_unwind(AssertUnwindSafe(|| {
        let _ = cal_a.register_stick(42, 0, StickCalibrationProfile::default());
        let _ = cal_a.push_stationary_drift_sample(1, 0, 500, -500);
        panic!("simulated pie panic");
    }));
    assert!(panic_res.is_err());
    cal_a.reset_pie_state();
    cal_a.restore_pie_snapshot();
    assert_eq!(cal_a.state_hash(), baseline_hash);
}
