use std::collections::BTreeMap;

use glam::Quat;
use unbound_engine_core::PieParticipant;
use unbound_engine_physics::{
    VEHICLE_RAYCAST_SUSPENSION_HASH_DOMAIN, VehicleControlInput, VehicleRaycastSuspensionSolver,
    VehicleSuspensionConfig, WheelConfig, WheelContactSample, WheelSide, det_sqrt,
};

fn four_wheel_setup() -> (VehicleSuspensionConfig, Vec<WheelConfig>) {
    let mut anti_roll = BTreeMap::new();
    anti_roll.insert(0, 10_000.0);
    anti_roll.insert(1, 8_000.0);

    let config = VehicleSuspensionConfig {
        chassis_mass: 1_400.0,
        anti_roll_stiffness_by_axle: anti_roll,
        max_steer_angle_rad: 0.5,
        low_speed_damping_threshold: 0.5,
        max_total_force: 150_000.0,
        ..VehicleSuspensionConfig::default()
    };

    let wheels = vec![
        WheelConfig {
            wheel_id: 0,
            axle_id: 0,
            side: WheelSide::Left,
            hardpoint_local: [-0.85, -0.2, 1.35],
            rest_length: 0.45,
            wheel_radius: 0.35,
            spring_stiffness: 36_000.0,
            rebound_damping: 4_800.0,
            compression_damping: 3_000.0,
            max_suspension_force: 28_000.0,
            friction_coeff: 1.15,
            steerable: true,
            driven: false,
        },
        WheelConfig {
            wheel_id: 1,
            axle_id: 0,
            side: WheelSide::Right,
            hardpoint_local: [0.85, -0.2, 1.35],
            rest_length: 0.45,
            wheel_radius: 0.35,
            spring_stiffness: 36_000.0,
            rebound_damping: 4_800.0,
            compression_damping: 3_000.0,
            max_suspension_force: 28_000.0,
            friction_coeff: 1.15,
            steerable: true,
            driven: false,
        },
        WheelConfig {
            wheel_id: 2,
            axle_id: 1,
            side: WheelSide::Left,
            hardpoint_local: [-0.85, -0.2, -1.35],
            rest_length: 0.45,
            wheel_radius: 0.35,
            spring_stiffness: 34_000.0,
            rebound_damping: 4_500.0,
            compression_damping: 2_800.0,
            max_suspension_force: 28_000.0,
            friction_coeff: 1.2,
            steerable: false,
            driven: true,
        },
        WheelConfig {
            wheel_id: 3,
            axle_id: 1,
            side: WheelSide::Right,
            hardpoint_local: [0.85, -0.2, -1.35],
            rest_length: 0.45,
            wheel_radius: 0.35,
            spring_stiffness: 34_000.0,
            rebound_damping: 4_500.0,
            compression_damping: 2_800.0,
            max_suspension_force: 28_000.0,
            friction_coeff: 1.2,
            steerable: false,
            driven: true,
        },
    ];

    (config, wheels)
}

fn flat_samples(hit_distances: [f32; 4], vel_world: [f32; 3]) -> Vec<WheelContactSample> {
    (0..4_u16)
        .map(|id| WheelContactSample {
            wheel_id: id,
            grounded: true,
            hit_distance: hit_distances[usize::from(id)],
            surface_normal: [0.0, 1.0, 0.0],
            surface_friction_scale: 1.0,
            wheel_velocity_world: vel_world,
        })
        .collect()
}

#[test]
fn airborne_to_landing_compression_and_asymmetric_rebound_damping() {
    let (mut config, wheels) = four_wheel_setup();
    config.anti_roll_stiffness_by_axle.clear();
    let mut solver = VehicleRaycastSuspensionSolver::new(config, wheels);
    let dt = 1.0 / 60.0;

    // Step 1: all wheels airborne -> zero force and zero compression.
    let airborne: Vec<WheelContactSample> = (0..4_u16)
        .map(|id| WheelContactSample {
            wheel_id: id,
            grounded: false,
            hit_distance: 2.0,
            surface_normal: [0.0, 1.0, 0.0],
            surface_friction_scale: 1.0,
            wheel_velocity_world: [0.0, -4.0, 0.0],
        })
        .collect();
    let out_air = solver.step(&airborne, VehicleControlInput::default(), dt);
    assert_eq!(out_air.grounded_wheel_count, 0);
    assert_eq!(out_air.total_force, [0.0, 0.0, 0.0]);
    for w in &out_air.wheels {
        assert!(!w.grounded);
        assert_eq!(w.normal_force, 0.0);
        assert_eq!(w.compression, 0.0);
    }

    // Step 2: touch down with hit_distance = 0.65 => compression = 0.45 - (0.65 - 0.35) = 0.15 m.
    // Compression velocity = 0.15 / dt = 9.0 m/s -> uses compression_damping (3000.0 on front).
    // Raw front force = 36000 * 0.15 + 3000 * 9.0 = 5400 + 27000 = 32400 -> clamped to 28000.
    let land_samples = flat_samples([0.65, 0.65, 0.65, 0.65], [0.0, 0.0, 0.0]);
    let out_land = solver.step(&land_samples, VehicleControlInput::default(), dt);
    assert_eq!(out_land.grounded_wheel_count, 4);
    assert!((out_land.wheels[0].compression - 0.15).abs() < 1.0e-5);
    assert!((out_land.wheels[0].compression_ratio - (0.15 / 0.45)).abs() < 1.0e-5);
    assert!(out_land.wheels[0].compression_velocity > 8.9);
    assert!((out_land.wheels[0].normal_force - 28_000.0).abs() < 1.0e-3);

    // Step 3: rebound to compression = 0.14 m (hit_distance = 0.66).
    // Compression velocity = -0.01 / dt = -0.6 m/s -> uses rebound_damping (4800.0 on front).
    // Expected front normal force = 36000 * 0.14 + 4800 * (-0.6) = 5040 - 2880 = 2160 N.
    let rebound_samples = flat_samples([0.66, 0.66, 0.66, 0.66], [0.0, 0.0, 0.0]);
    let out_rebound = solver.step(&rebound_samples, VehicleControlInput::default(), dt);
    assert!(out_rebound.wheels[0].compression_velocity < 0.0);
    assert!(
        (out_rebound.wheels[0].normal_force - 2_160.0).abs() < 1.0,
        "expected rebound normal force ~2160 N, got {}",
        out_rebound.wheels[0].normal_force
    );

    // Step 4: aggressive rebound to compression = 0.01 m -> raw force negative, must clamp to 0.0.
    let fast_rebound = flat_samples([0.79, 0.79, 0.79, 0.79], [0.0, 0.0, 0.0]);
    let out_zero = solver.step(&fast_rebound, VehicleControlInput::default(), dt);
    for w in &out_zero.wheels {
        assert!(w.normal_force >= 0.0);
    }
    assert_eq!(out_zero.wheels[0].normal_force, 0.0);
}

#[test]
fn anti_roll_bar_transfers_load_deterministically_across_multiple_axles() {
    let mut anti_roll = BTreeMap::new();
    anti_roll.insert(0, 12_000.0);
    anti_roll.insert(1, 9_000.0);
    anti_roll.insert(2, 6_000.0);

    let config = VehicleSuspensionConfig {
        anti_roll_stiffness_by_axle: anti_roll,
        ..VehicleSuspensionConfig::default()
    };

    // 6-wheel (3-axle) vehicle inserted in scrambled order to verify BTreeMap determinism.
    let mut wheels = Vec::new();
    for axle in (0..3_u8).rev() {
        for &(side, offset) in &[(WheelSide::Right, 1_u16), (WheelSide::Left, 0_u16)] {
            wheels.push(WheelConfig {
                wheel_id: u16::from(axle) * 2 + offset,
                axle_id: axle,
                side,
                hardpoint_local: [
                    if side == WheelSide::Left { -0.9 } else { 0.9 },
                    -0.2,
                    1.5 - f32::from(axle) * 1.5,
                ],
                rest_length: 0.5,
                wheel_radius: 0.35,
                spring_stiffness: 30_000.0,
                rebound_damping: 0.0,
                compression_damping: 0.0,
                max_suspension_force: 40_000.0,
                friction_coeff: 1.0,
                steerable: axle == 0,
                driven: axle > 0,
            });
        }
    }

    let mut solver = VehicleRaycastSuspensionSolver::new(config, wheels);
    // Left wheels compressed more (0.30 m) than right wheels (0.10 m) -> delta = 0.20 m.
    // hit_distance = rest_length + wheel_radius - compression = 0.85 - compression.
    let samples: Vec<WheelContactSample> = (0..6_u16)
        .rev()
        .map(|id| {
            let is_left = id % 2 == 0;
            let comp = if is_left { 0.30 } else { 0.10 };
            WheelContactSample {
                wheel_id: id,
                grounded: true,
                hit_distance: 0.85 - comp,
                surface_normal: [0.0, 1.0, 0.0],
                surface_friction_scale: 1.0,
                wheel_velocity_world: [0.0, 0.0, 5.0],
            }
        })
        .collect();

    let out = solver.step(&samples, VehicleControlInput::default(), 1.0 / 60.0);
    assert_eq!(out.wheels.len(), 6);

    // Axle 0: transfer = 12000 * 0.20 = 2400 N.
    assert!((out.wheels[0].anti_roll_transfer_force - 2_400.0).abs() < 1.0e-2);
    assert!((out.wheels[1].anti_roll_transfer_force + 2_400.0).abs() < 1.0e-2);
    assert!(out.wheels[0].normal_force > out.wheels[1].normal_force);

    // Axle 1: transfer = 9000 * 0.20 = 1800 N.
    assert!((out.wheels[2].anti_roll_transfer_force - 1_800.0).abs() < 1.0e-2);
    assert!((out.wheels[3].anti_roll_transfer_force + 1_800.0).abs() < 1.0e-2);

    // Axle 2: transfer = 6000 * 0.20 = 1200 N.
    assert!((out.wheels[4].anti_roll_transfer_force - 1_200.0).abs() < 1.0e-2);
    assert!((out.wheels[5].anti_roll_transfer_force + 1_200.0).abs() < 1.0e-2);

    for w in &out.wheels {
        assert!(w.normal_force >= 0.0);
    }
}

#[test]
fn friction_circle_clamps_combined_longitudinal_and_lateral_forces() {
    let (config, wheels) = four_wheel_setup();
    let mut solver = VehicleRaycastSuspensionSolver::new(config, wheels);
    let dt = 1.0 / 60.0;

    // Settle compression first so damping velocity is zero.
    let settle = flat_samples([0.65, 0.65, 0.65, 0.65], [0.0, 0.0, 15.0]);
    let _ = solver.step(&settle, VehicleControlInput::default(), dt);

    // Full throttle + high lateral velocity + hard steering -> triggers friction circle clamp on driven rear wheels.
    let drift_samples = flat_samples([0.65, 0.65, 0.65, 0.65], [10.0, 0.0, 15.0]);
    let input = VehicleControlInput {
        throttle: 1.0,
        brake: 0.0,
        steer: 0.8,
        handbrake: false,
    };
    let out = solver.step(&drift_samples, input, dt);

    let mut any_clamped = false;
    for (idx, w) in out.wheels.iter().enumerate() {
        let mu = if idx < 2 { 1.15 } else { 1.2 };
        let limit = mu * w.normal_force;
        let combined = det_sqrt(
            w.longitudinal_force * w.longitudinal_force + w.lateral_force * w.lateral_force,
        );
        assert!(
            combined <= limit + 1.0e-2,
            "wheel {} exceeded friction circle: combined={combined}, limit={limit}",
            w.wheel_id
        );
        assert!(w.longitudinal_force.is_finite() && w.lateral_force.is_finite());
        if w.friction_circle_clamped {
            any_clamped = true;
        }
    }
    assert!(
        any_clamped,
        "full throttle + heavy lateral slip must engage friction-circle clamping"
    );
}

#[test]
fn handbrake_reduces_rear_lateral_grip_for_drift_while_preserving_front_steer() {
    let (config, wheels) = four_wheel_setup();
    let mut solver_normal = VehicleRaycastSuspensionSolver::new(config.clone(), wheels.clone());
    let mut solver_handbrake = VehicleRaycastSuspensionSolver::new(config, wheels);
    let dt = 1.0 / 60.0;

    let samples = flat_samples([0.62, 0.62, 0.62, 0.62], [4.5, 0.0, 14.0]);
    // Settle both solvers identically.
    let _ = solver_normal.step(&samples, VehicleControlInput::default(), dt);
    let _ = solver_handbrake.step(&samples, VehicleControlInput::default(), dt);

    let out_normal = solver_normal.step(
        &samples,
        VehicleControlInput {
            throttle: 0.0,
            brake: 0.0,
            steer: 0.4,
            handbrake: false,
        },
        dt,
    );
    let out_hb = solver_handbrake.step(
        &samples,
        VehicleControlInput {
            throttle: 0.0,
            brake: 0.0,
            steer: 0.4,
            handbrake: true,
        },
        dt,
    );

    // Rear wheels (ids 2, 3) lose lateral grip and experience strong braking under handbrake.
    assert!(
        out_hb.wheels[2].lateral_force.abs() < out_normal.wheels[2].lateral_force.abs() * 0.5,
        "rear left lateral grip must drop sharply under handbrake: hb={}, normal={}",
        out_hb.wheels[2].lateral_force,
        out_normal.wheels[2].lateral_force
    );
    assert!(
        out_hb.wheels[2].longitudinal_force < out_normal.wheels[2].longitudinal_force,
        "handbrake must apply rearward braking force on rear wheels"
    );

    // Front steerable wheels (ids 0, 1) keep their lateral steering response unchanged.
    assert!((out_hb.wheels[0].lateral_force - out_normal.wheels[0].lateral_force).abs() < 1.0e-3);
}

#[test]
fn extreme_invalid_inputs_zero_panic_and_finite_outputs() {
    // 1. Empty wheel list + zero mass + dt = 0.0.
    let bad_cfg = VehicleSuspensionConfig {
        chassis_mass: 0.0,
        max_steer_angle_rad: f32::NAN,
        low_speed_damping_threshold: -5.0,
        max_total_force: f32::INFINITY,
        ..VehicleSuspensionConfig::default()
    };
    let mut empty_solver = VehicleRaycastSuspensionSolver::new(bad_cfg, Vec::new());
    let out_empty = empty_solver.step(&[], VehicleControlInput::default(), 0.0);
    assert!(out_empty.wheels.is_empty());
    assert_eq!(out_empty.total_force, [0.0, 0.0, 0.0]);
    assert!(out_empty.sanitized_input_count > 0);

    // 2. NaN/Inf/zero-normal/rest_length<=0 across wheels and inputs.
    let mut anti_roll = BTreeMap::new();
    anti_roll.insert(0, f32::NAN);
    let cfg = VehicleSuspensionConfig {
        chassis_mass: -10.0,
        anti_roll_stiffness_by_axle: anti_roll,
        ..VehicleSuspensionConfig::default()
    };
    let wheels = vec![
        WheelConfig {
            wheel_id: 0,
            axle_id: 0,
            side: WheelSide::Left,
            hardpoint_local: [f32::NAN, f32::INFINITY, -f32::INFINITY],
            rest_length: 0.0,
            wheel_radius: f32::NAN,
            spring_stiffness: f32::INFINITY,
            rebound_damping: f32::NAN,
            compression_damping: -100.0,
            max_suspension_force: f32::NAN,
            friction_coeff: f32::NEG_INFINITY,
            steerable: true,
            driven: true,
        },
        WheelConfig {
            wheel_id: 1,
            axle_id: 0,
            side: WheelSide::Right,
            hardpoint_local: [0.8, -0.2, 1.0],
            rest_length: -0.4,
            wheel_radius: 0.35,
            spring_stiffness: 30_000.0,
            rebound_damping: 3_000.0,
            compression_damping: 2_500.0,
            max_suspension_force: 20_000.0,
            friction_coeff: 1.0,
            steerable: true,
            driven: true,
        },
    ];
    let mut solver = VehicleRaycastSuspensionSolver::new(cfg, wheels);

    let bad_samples = vec![
        WheelContactSample {
            wheel_id: 0,
            grounded: true,
            hit_distance: f32::NAN,
            surface_normal: [0.0, 0.0, 0.0],
            surface_friction_scale: f32::INFINITY,
            wheel_velocity_world: [f32::NAN, f32::NEG_INFINITY, 10.0],
        },
        WheelContactSample {
            wheel_id: 1,
            grounded: true,
            hit_distance: f32::INFINITY,
            surface_normal: [f32::NAN, 0.0, 0.0],
            surface_friction_scale: -2.0,
            wheel_velocity_world: [5.0, 0.0, f32::INFINITY],
        },
    ];
    let bad_input = VehicleControlInput {
        throttle: f32::NAN,
        brake: f32::INFINITY,
        steer: f32::NEG_INFINITY,
        handbrake: true,
    };

    for &dt in &[0.0_f32, -1.0 / 60.0, f32::NAN, f32::INFINITY, 1.0 / 60.0] {
        let out = solver.step_with_orientation(
            Quat::from_xyzw(f32::NAN, 0.0, 0.0, 0.0),
            &bad_samples,
            bad_input,
            dt,
        );
        assert!(out.sanitized_input_count > 0);
        assert!(out.total_force.iter().all(|v| v.is_finite()));
        assert!(out.total_torque.iter().all(|v| v.is_finite()));
        for w in &out.wheels {
            assert!(w.compression.is_finite());
            assert!(w.compression_ratio.is_finite());
            assert!(w.compression_velocity.is_finite());
            assert!(w.normal_force.is_finite());
            assert!(w.anti_roll_transfer_force.is_finite());
            assert!(w.longitudinal_force.is_finite());
            assert!(w.lateral_force.is_finite());
            assert!(w.longitudinal_slip.is_finite());
            assert!(w.lateral_slip.is_finite());
            assert!(w.world_force.iter().all(|v| v.is_finite()));
            assert!(w.world_torque.iter().all(|v| v.is_finite()));
        }
    }
}

#[test]
fn deterministic_replay_bit_exact_and_pie_zero_residue() {
    assert_eq!(
        VEHICLE_RAYCAST_SUSPENSION_HASH_DOMAIN,
        b"unbound.physics.vehicle_raycast_suspension.v1"
    );

    let (config, wheels) = four_wheel_setup();
    let fresh = VehicleRaycastSuspensionSolver::new(config.clone(), wheels.clone());
    let fresh_hash = fresh.state_hash();

    let mut run_a = VehicleRaycastSuspensionSolver::new(config.clone(), wheels.clone());
    let mut run_b = VehicleRaycastSuspensionSolver::new(config, wheels);
    let dt = 1.0 / 60.0;

    let mut hashes_a = Vec::new();
    let mut hashes_b = Vec::new();
    let mut mid_hash = [0_u8; 32];

    for tick in 0..120_u32 {
        let t = tick as f32;
        let hit_l = 0.62 + 0.05 * ((t * 0.13).sin());
        let hit_r = 0.66 - 0.04 * ((t * 0.17).cos());
        let samples_a = flat_samples([hit_l, hit_r, hit_l + 0.01, hit_r - 0.01], [2.5, 0.0, 12.0]);
        // Pass samples in reversed order to run_b to prove order independence.
        let mut samples_b = samples_a.clone();
        samples_b.reverse();

        let input = VehicleControlInput {
            throttle: if tick < 80 { 0.75 } else { 0.0 },
            brake: if tick >= 80 { 0.6 } else { 0.0 },
            steer: if tick % 40 < 20 { 0.35 } else { -0.35 },
            handbrake: (90..105).contains(&tick),
        };

        if tick == 40 {
            run_a.capture_pie_snapshot();
            mid_hash = run_a.state_hash();
        }

        let out_a = run_a.step(&samples_a, input, dt);
        let out_b = run_b.step(&samples_b, input, dt);
        assert_eq!(out_a, out_b, "outputs diverged at tick {tick}");
        hashes_a.push(out_a.state_hash);
        hashes_b.push(out_b.state_hash);
    }

    assert_eq!(hashes_a, hashes_b);
    assert_ne!(run_a.state_hash(), fresh_hash);

    // PIE snapshot restore must reproduce exact mid-run hash.
    assert_eq!(
        run_a.participant_name(),
        "physics.vehicle_raycast_suspension_solver"
    );
    run_a.restore_pie_snapshot();
    assert_eq!(run_a.state_hash(), mid_hash);

    // PIE zero-residue reset must match a brand-new solver's state_hash bit-for-bit.
    run_a.reset_pie_state();
    assert_eq!(run_a.step_count(), 0);
    assert_eq!(run_a.total_sanitized_inputs(), 0);
    assert_eq!(run_a.state_hash(), fresh_hash);
    assert_eq!(run_a.state_hash_hex(), fresh.state_hash_hex());

    // Replaying the first 10 steps after PIE reset must match fresh replay bit-for-bit.
    let mut fresh_replay = fresh;
    for tick in 0..10_u32 {
        let samples = flat_samples([0.63, 0.67, 0.64, 0.66], [1.5, 0.0, 10.0]);
        let input = VehicleControlInput {
            throttle: 0.6,
            brake: 0.0,
            steer: 0.2,
            handbrake: false,
        };
        let post_reset_out = run_a.step(&samples, input, dt);
        let fresh_out = fresh_replay.step(&samples, input, dt);
        assert_eq!(
            post_reset_out, fresh_out,
            "post-PIE-reset replay diverged at tick {tick}"
        );
    }
}
