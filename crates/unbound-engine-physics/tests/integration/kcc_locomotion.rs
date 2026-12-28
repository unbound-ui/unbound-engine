use glam::Vec3;
use unbound_engine_physics::{
    KccLocomotionConfig, KccLocomotionInput, KccLocomotionSolver, KccLocomotionStepResult,
    MovingPlatformCarry, SlopeClassification, StepProbe, det_cos, det_sin,
};

const FIXED_DT: f32 = 1.0 / 60.0;

fn slope_normal_for_degrees(degrees: f32) -> Vec3 {
    let rad = degrees.to_radians();
    Vec3::new(det_sin(rad), det_cos(rad), 0.0)
}

fn assert_result_finite(result: &KccLocomotionStepResult) {
    assert!(result.next_position.is_finite());
    assert!(result.effective_displacement.is_finite());
    assert!(result.horizontal_velocity.is_finite());
    assert!(result.vertical_velocity.is_finite());
    assert!(result.yaw_delta_rad.is_finite());
    assert!(result.step_up_delta.is_finite());
    assert!(result.step_down_delta.is_finite());
    assert!(result.slope_angle_rad.is_finite());
    assert!(result.platform_carry.translation_delta.is_finite());
    assert!(result.platform_carry.rotational_delta.is_finite());
    assert!(result.platform_carry.total_delta.is_finite());
    assert!(result.platform_carry.yaw_delta_rad.is_finite());
    assert!(result.platform_carry.inherited_velocity.is_finite());
}

#[test]
fn kcc_locomotion_step_up_and_step_down_snap_boundaries() {
    let config = KccLocomotionConfig::default()
        .with_step_heights(0.35, 0.35)
        .with_step_smoothing(0.5, 0.75);
    let mut solver = KccLocomotionSolver::new(config);

    let step_up_ok = solver.step(&KccLocomotionInput {
        position: Vec3::new(0.0, 1.0, 0.0),
        desired_horizontal_velocity: Vec3::new(4.0, 0.0, 0.0),
        vertical_velocity: 0.0,
        jump_pressed: false,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: Some(Vec3::Y),
            ground_distance: Some(0.0),
            step_up_height: Some(0.30),
            step_up_clearance_ok: true,
            step_up_surface_normal: Some(Vec3::Y),
        },
        moving_platform: None,
    });
    assert!(step_up_ok.stepped_up);
    assert!(step_up_ok.grounded);
    assert!((step_up_ok.step_up_delta - 0.15).abs() < 1.0e-5);
    assert!((step_up_ok.next_position.y - 1.15).abs() < 1.0e-5);

    let step_up_too_high = solver.step(&KccLocomotionInput {
        position: step_up_ok.next_position,
        desired_horizontal_velocity: Vec3::new(4.0, 0.0, 0.0),
        vertical_velocity: 0.0,
        jump_pressed: false,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: Some(Vec3::Y),
            ground_distance: Some(0.0),
            step_up_height: Some(0.42),
            step_up_clearance_ok: true,
            step_up_surface_normal: Some(Vec3::Y),
        },
        moving_platform: None,
    });
    assert!(!step_up_too_high.stepped_up);
    assert_eq!(step_up_too_high.step_up_delta, 0.0);

    let step_up_blocked_clearance = solver.step(&KccLocomotionInput {
        position: step_up_too_high.next_position,
        desired_horizontal_velocity: Vec3::new(4.0, 0.0, 0.0),
        vertical_velocity: 0.0,
        jump_pressed: false,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: Some(Vec3::Y),
            ground_distance: Some(0.0),
            step_up_height: Some(0.25),
            step_up_clearance_ok: false,
            step_up_surface_normal: Some(Vec3::Y),
        },
        moving_platform: None,
    });
    assert!(!step_up_blocked_clearance.stepped_up);
    assert_eq!(step_up_blocked_clearance.step_up_delta, 0.0);

    let step_down_ok = solver.step(&KccLocomotionInput {
        position: Vec3::new(1.0, 1.15, 0.0),
        desired_horizontal_velocity: Vec3::new(4.0, 0.0, 0.0),
        vertical_velocity: 0.0,
        jump_pressed: false,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: None,
            ground_distance: Some(0.28),
            step_up_height: None,
            step_up_clearance_ok: false,
            step_up_surface_normal: None,
        },
        moving_platform: None,
    });
    assert!(step_down_ok.snapped_down);
    assert!(step_down_ok.grounded);
    assert!((step_down_ok.step_down_delta - 0.21).abs() < 1.0e-5);
    assert!((step_down_ok.next_position.y - 0.94).abs() < 1.0e-5);

    let step_down_too_far = solver.step(&KccLocomotionInput {
        position: step_down_ok.next_position,
        desired_horizontal_velocity: Vec3::new(4.0, 0.0, 0.0),
        vertical_velocity: 0.0,
        jump_pressed: false,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: None,
            ground_distance: Some(0.50),
            step_up_height: None,
            step_up_clearance_ok: false,
            step_up_surface_normal: None,
        },
        moving_platform: None,
    });
    assert!(!step_down_too_far.snapped_down);
    assert!(!step_down_too_far.grounded);
    assert_eq!(step_down_too_far.step_down_delta, 0.0);
}

#[test]
fn kcc_locomotion_slope_threshold_walkable_vs_forced_slide() {
    let config = KccLocomotionConfig::default().with_max_slope_angle_rad(45.0_f32.to_radians());
    let mut solver = KccLocomotionSolver::new(config);

    let walkable_normal = slope_normal_for_degrees(44.0);
    let walkable_step = solver.step(&KccLocomotionInput {
        position: Vec3::ZERO,
        desired_horizontal_velocity: Vec3::new(-5.0, 0.0, 0.0),
        vertical_velocity: 0.0,
        jump_pressed: false,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: Some(walkable_normal),
            ground_distance: Some(0.0),
            ..StepProbe::default()
        },
        moving_platform: None,
    });
    assert_eq!(
        walkable_step.slope_classification,
        SlopeClassification::Walkable
    );
    assert!(walkable_step.grounded);
    assert!(!walkable_step.is_sliding_down_slope);
    assert!(walkable_step.vertical_velocity > 0.0);

    let steep_normal = slope_normal_for_degrees(46.0);
    let mut pos = walkable_step.next_position;
    let mut last_slide = walkable_step;
    for _ in 0..10 {
        last_slide = solver.step(&KccLocomotionInput {
            position: pos,
            desired_horizontal_velocity: Vec3::new(-6.0, 0.0, 0.0),
            vertical_velocity: 0.0,
            jump_pressed: false,
            dt: FIXED_DT,
            probe: StepProbe {
                ground_normal: Some(steep_normal),
                ground_distance: Some(0.0),
                ..StepProbe::default()
            },
            moving_platform: None,
        });
        pos = last_slide.next_position;
        assert_eq!(
            last_slide.slope_classification,
            SlopeClassification::TooSteep
        );
        assert!(!last_slide.grounded);
        assert!(last_slide.is_sliding_down_slope);
    }
    assert!(last_slide.horizontal_velocity.x > 0.0);
    assert!(last_slide.vertical_velocity < 0.0);
    assert!(solver.slide_velocity().length() <= config.max_slide_speed + 1.0e-4);
}

#[test]
fn kcc_locomotion_moving_platform_translation_rotation_and_leave_carry() {
    let config = KccLocomotionConfig::default();
    let mut solver = KccLocomotionSolver::new(config);

    let yaw_delta = 0.05_f32;
    let linear_delta = Vec3::new(0.12, 0.02, -0.04);
    let pivot = Vec3::new(1.0, 0.0, 0.0);
    let start_pos = Vec3::new(3.0, 0.0, 0.0);

    let on_platform = solver.step(&KccLocomotionInput {
        position: start_pos,
        desired_horizontal_velocity: Vec3::ZERO,
        vertical_velocity: 0.0,
        jump_pressed: false,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: Some(Vec3::Y),
            ground_distance: Some(0.0),
            ..StepProbe::default()
        },
        moving_platform: Some(MovingPlatformCarry::new(42, pivot, linear_delta, yaw_delta)),
    });

    assert!(on_platform.grounded);
    assert!((on_platform.yaw_delta_rad - yaw_delta).abs() < 1.0e-6);
    assert!((on_platform.platform_carry.translation_delta - linear_delta).length() < 1.0e-6);

    let radius = 2.0_f32;
    let expected_rot_x = radius * (det_cos(yaw_delta) - 1.0);
    let expected_rot_z = -radius * det_sin(yaw_delta);
    assert!((on_platform.platform_carry.rotational_delta.x - expected_rot_x).abs() < 1.0e-5);
    assert!((on_platform.platform_carry.rotational_delta.z - expected_rot_z).abs() < 1.0e-5);
    assert!(on_platform.platform_carry.inherited_velocity.length() > 1.0);

    let left_platform = solver.step(&KccLocomotionInput {
        position: on_platform.next_position,
        desired_horizontal_velocity: Vec3::ZERO,
        vertical_velocity: 0.0,
        jump_pressed: true,
        dt: FIXED_DT,
        probe: StepProbe {
            ground_normal: None,
            ground_distance: None,
            ..StepProbe::default()
        },
        moving_platform: None,
    });
    assert!(left_platform.jumped);
    assert!(!left_platform.grounded);
    assert!(left_platform.horizontal_velocity.length() > 1.0);
    assert!(
        (left_platform.horizontal_velocity.x - on_platform.platform_carry.inherited_velocity.x)
            .abs()
            < 1.0e-3
    );
}

#[test]
fn kcc_locomotion_coyote_time_and_jump_buffer_exact_integer_boundaries() {
    let config = KccLocomotionConfig::default()
        .with_coyote_ticks(6)
        .with_jump_buffer_ticks(8);

    let grounded_probe = StepProbe {
        ground_normal: Some(Vec3::Y),
        ground_distance: Some(0.0),
        ..StepProbe::default()
    };
    let air_probe = StepProbe::default();

    let mut coyote_ok = KccLocomotionSolver::new(config);
    let _ = coyote_ok.step(&KccLocomotionInput {
        dt: FIXED_DT,
        probe: grounded_probe,
        ..KccLocomotionInput::default()
    });
    for _ in 0..5 {
        let step = coyote_ok.step(&KccLocomotionInput {
            dt: FIXED_DT,
            probe: air_probe,
            ..KccLocomotionInput::default()
        });
        assert!(!step.jumped);
    }
    let jump_on_6th = coyote_ok.step(&KccLocomotionInput {
        dt: FIXED_DT,
        jump_pressed: true,
        probe: air_probe,
        ..KccLocomotionInput::default()
    });
    assert!(jump_on_6th.jumped);
    assert_eq!(jump_on_6th.coyote_ticks_remaining, 0);
    assert_eq!(jump_on_6th.jump_buffer_ticks_remaining, 0);

    let mut coyote_late = KccLocomotionSolver::new(config);
    let _ = coyote_late.step(&KccLocomotionInput {
        dt: FIXED_DT,
        probe: grounded_probe,
        ..KccLocomotionInput::default()
    });
    for _ in 0..6 {
        let step = coyote_late.step(&KccLocomotionInput {
            dt: FIXED_DT,
            probe: air_probe,
            ..KccLocomotionInput::default()
        });
        assert!(!step.jumped);
    }
    let jump_on_7th = coyote_late.step(&KccLocomotionInput {
        dt: FIXED_DT,
        jump_pressed: true,
        probe: air_probe,
        ..KccLocomotionInput::default()
    });
    assert!(!jump_on_7th.jumped);

    let mut buffer_ok = KccLocomotionSolver::new(config);
    let first_press = buffer_ok.step(&KccLocomotionInput {
        dt: FIXED_DT,
        jump_pressed: true,
        probe: air_probe,
        ..KccLocomotionInput::default()
    });
    assert!(!first_press.jumped);
    for _ in 0..6 {
        let mid = buffer_ok.step(&KccLocomotionInput {
            dt: FIXED_DT,
            probe: air_probe,
            ..KccLocomotionInput::default()
        });
        assert!(!mid.jumped);
    }
    let land_on_7th = buffer_ok.step(&KccLocomotionInput {
        dt: FIXED_DT,
        probe: grounded_probe,
        ..KccLocomotionInput::default()
    });
    assert!(land_on_7th.jumped);

    let mut buffer_late = KccLocomotionSolver::new(config);
    let _ = buffer_late.step(&KccLocomotionInput {
        dt: FIXED_DT,
        jump_pressed: true,
        probe: air_probe,
        ..KccLocomotionInput::default()
    });
    for _ in 0..7 {
        let mid = buffer_late.step(&KccLocomotionInput {
            dt: FIXED_DT,
            probe: air_probe,
            ..KccLocomotionInput::default()
        });
        assert!(!mid.jumped);
    }
    let land_on_8th = buffer_late.step(&KccLocomotionInput {
        dt: FIXED_DT,
        probe: grounded_probe,
        ..KccLocomotionInput::default()
    });
    assert!(!land_on_8th.jumped);
}

#[test]
fn kcc_locomotion_sanitizes_non_finite_extreme_inputs() {
    let bad_config = KccLocomotionConfig {
        up: Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
        max_step_height: f32::NAN,
        step_up_smooth_factor: f32::INFINITY,
        step_down_snap: f32::NEG_INFINITY,
        step_down_smooth_factor: f32::NAN,
        max_slope_angle_rad: f32::NAN,
        slide_gravity: f32::INFINITY,
        slide_friction: f32::NAN,
        max_slide_speed: f32::NEG_INFINITY,
        coyote_ticks: 4,
        jump_buffer_ticks: 4,
        suppress_snap_on_jump_ticks: 2,
        jump_speed: f32::NAN,
        inherit_platform_velocity_on_leave: true,
        max_carried_speed: f32::INFINITY,
    };
    let mut solver = KccLocomotionSolver::new(bad_config);
    assert!(solver.config().up.is_finite());

    let result = solver.step(&KccLocomotionInput {
        position: Vec3::new(f32::NAN, f32::INFINITY, -f32::INFINITY),
        desired_horizontal_velocity: Vec3::new(f32::INFINITY, f32::NAN, 3.0),
        vertical_velocity: f32::NAN,
        jump_pressed: true,
        dt: f32::NAN,
        probe: StepProbe {
            ground_normal: Some(Vec3::new(f32::NAN, 1.0, 0.0)),
            ground_distance: Some(f32::NAN),
            step_up_height: Some(f32::INFINITY),
            step_up_clearance_ok: true,
            step_up_surface_normal: Some(Vec3::new(f32::INFINITY, 0.0, 0.0)),
        },
        moving_platform: Some(MovingPlatformCarry::new(
            7,
            Vec3::splat(f32::NAN),
            Vec3::splat(f32::INFINITY),
            f32::NEG_INFINITY,
        )),
    });
    assert_result_finite(&result);
}

fn run_deterministic_locomotion_trace() -> Vec<[u32; 16]> {
    let config = KccLocomotionConfig::default();
    let mut solver = KccLocomotionSolver::new(config);
    let mut pos = Vec3::new(0.0, 0.0, 0.0);
    let mut vertical_vel = 0.0_f32;
    let mut trace = Vec::with_capacity(120);

    for tick in 0_u32..120 {
        let (probe, platform, desired_vel, jump_pressed) = match tick {
            0..=19 => (
                StepProbe {
                    ground_normal: Some(Vec3::Y),
                    ground_distance: Some(0.0),
                    step_up_height: (tick == 10).then_some(0.24),
                    step_up_clearance_ok: tick == 10,
                    step_up_surface_normal: Some(Vec3::Y),
                },
                None,
                Vec3::new(4.5, 0.0, 1.2),
                false,
            ),
            20..=39 => (
                StepProbe {
                    ground_normal: Some(slope_normal_for_degrees(30.0)),
                    ground_distance: Some(0.0),
                    ..StepProbe::default()
                },
                None,
                Vec3::new(-3.0, 0.0, 0.5),
                false,
            ),
            40..=59 => (
                StepProbe {
                    ground_normal: Some(slope_normal_for_degrees(55.0)),
                    ground_distance: Some(0.0),
                    ..StepProbe::default()
                },
                None,
                Vec3::new(-2.0, 0.0, 0.0),
                false,
            ),
            60..=84 => (
                StepProbe {
                    ground_normal: Some(Vec3::Y),
                    ground_distance: Some(0.0),
                    ..StepProbe::default()
                },
                Some(MovingPlatformCarry::new(
                    99,
                    Vec3::new(2.0, 0.0, 1.0),
                    Vec3::new(0.08, 0.01, -0.03),
                    0.025,
                )),
                Vec3::new(1.5, 0.0, -0.8),
                false,
            ),
            85..=87 => (
                StepProbe::default(),
                None,
                Vec3::new(2.0, 0.0, 0.0),
                tick == 87,
            ),
            88..=104 => (
                StepProbe::default(),
                None,
                Vec3::new(2.0, 0.0, 0.0),
                tick == 102,
            ),
            _ => (
                StepProbe {
                    ground_normal: if tick == 105 { None } else { Some(Vec3::Y) },
                    ground_distance: Some(if tick == 105 { 0.20 } else { 0.0 }),
                    ..StepProbe::default()
                },
                None,
                Vec3::new(3.0, 0.0, 0.0),
                false,
            ),
        };

        let result = solver.step(&KccLocomotionInput {
            position: pos,
            desired_horizontal_velocity: desired_vel,
            vertical_velocity: vertical_vel,
            jump_pressed,
            dt: FIXED_DT,
            probe,
            moving_platform: platform,
        });
        assert_result_finite(&result);
        pos = result.next_position;
        vertical_vel = if result.grounded {
            0.0
        } else {
            result.vertical_velocity - 20.0 * FIXED_DT
        };

        let flags = u32::from(result.grounded)
            | (u32::from(result.jumped) << 1)
            | (u32::from(result.stepped_up) << 2)
            | (u32::from(result.snapped_down) << 3)
            | (u32::from(result.is_sliding_down_slope) << 4)
            | (u32::from(result.coyote_ticks_remaining) << 8)
            | (u32::from(result.jump_buffer_ticks_remaining) << 16);

        trace.push([
            result.next_position.x.to_bits(),
            result.next_position.y.to_bits(),
            result.next_position.z.to_bits(),
            result.effective_displacement.x.to_bits(),
            result.effective_displacement.y.to_bits(),
            result.effective_displacement.z.to_bits(),
            result.horizontal_velocity.x.to_bits(),
            result.horizontal_velocity.y.to_bits(),
            result.horizontal_velocity.z.to_bits(),
            result.vertical_velocity.to_bits(),
            result.yaw_delta_rad.to_bits(),
            result.step_up_delta.to_bits(),
            result.step_down_delta.to_bits(),
            result.slope_angle_rad.to_bits(),
            result.platform_carry.inherited_velocity.x.to_bits(),
            flags,
        ]);
    }

    trace
}

#[test]
fn kcc_locomotion_dual_run_bit_identical_determinism() {
    let run_a = run_deterministic_locomotion_trace();
    let run_b = run_deterministic_locomotion_trace();
    assert_eq!(run_a.len(), 120);
    assert_eq!(run_a, run_b);
}
