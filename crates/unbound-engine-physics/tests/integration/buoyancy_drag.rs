use glam::{Quat, Vec3};
use unbound_engine_core::{PieParticipant, World};
use unbound_engine_physics::{
    EnvironmentBodyId, EnvironmentBodySample, EnvironmentForceConfig, EnvironmentForceSolver,
    EnvironmentZoneId, FluidVolume, MAX_NET_FORCE, MAX_NET_TORQUE, SubmersionEventKind,
    SubmersionState, VolumeShape, WindFalloff, WindForceField, ZoneBlendMode,
    det_quat_from_axis_angle, digest_step_outputs, quantize_force_magnitude,
    quantize_submersion_ratio,
};

#[test]
fn fluid_volumes_shapes_buoyancy_torque_and_nonlinear_drag() {
    let mut solver = EnvironmentForceSolver::default();

    // AABB water basin
    solver.upsert_fluid_volume(
        FluidVolume::new(
            EnvironmentZoneId(10),
            VolumeShape::aabb(Vec3::new(0.0, -5.0, 0.0), Vec3::new(10.0, 5.0, 10.0)),
            0.0,
        )
        .with_density(1_000.0)
        .with_drag(4.0, 0.5, 2.0)
        .with_flow_velocity(Vec3::new(2.0, 0.0, 0.0)),
    );

    // Sphere viscous pocket
    solver.upsert_fluid_volume(
        FluidVolume::new(
            EnvironmentZoneId(20),
            VolumeShape::sphere(Vec3::new(30.0, 0.0, 0.0), 5.0),
            5.0,
        )
        .with_density(1_250.0)
        .with_drag(10.0, 1.0, 3.0),
    );

    // Oriented box canal
    solver.upsert_fluid_volume(
        FluidVolume::new(
            EnvironmentZoneId(30),
            VolumeShape::oriented_box(
                Vec3::new(-30.0, -2.0, 0.0),
                Vec3::new(6.0, 4.0, 4.0),
                det_quat_from_axis_angle(Vec3::Y, 0.5),
            ),
            2.0,
        )
        .with_density(900.0)
        .with_drag(2.0, 0.4, 1.0),
    );

    let mut world = World::new();
    let entity_boat = world.spawn(());
    let boat_id = EnvironmentBodyId::from_entity(entity_boat);

    // Asymmetric custom sample points so buoyancy center is offset in +X, producing torque about Z.
    let boat =
        EnvironmentBodySample::new(boat_id, Vec3::new(0.0, 0.0, 0.0), Vec3::new(2.0, 0.5, 1.0))
            .with_volume(2.0)
            .with_cross_sectional_area(1.5)
            .with_linear_velocity(Vec3::new(6.0, -1.0, 0.0))
            .with_angular_velocity(Vec3::new(0.0, 1.5, 0.0))
            .with_local_sample_points(vec![
                Vec3::new(1.0, -0.5, 0.0),
                Vec3::new(0.5, -0.25, 0.0),
                Vec3::new(-1.0, 0.5, 0.0),
                Vec3::new(-0.5, 0.5, 0.0),
            ]);

    let sphere_body = EnvironmentBodySample::new(
        EnvironmentBodyId(200),
        Vec3::new(30.0, 0.0, 0.0),
        Vec3::splat(0.5),
    )
    .with_linear_velocity(Vec3::new(0.0, -3.0, 0.0));

    let obb_body = EnvironmentBodySample::new(
        EnvironmentBodyId(300),
        Vec3::new(-30.0, 0.0, 0.0),
        Vec3::splat(0.5),
    );

    let report = solver.step(&[boat, sphere_body, obb_body]);

    let boat_force = report.force_for(boat_id).expect("boat force");
    assert!((boat_force.submersion_ratio - 0.5).abs() < 1.0e-5);
    assert!(boat_force.buoyancy_force.y > 9_000.0);
    // Relative X velocity is 6.0 - 2.0 = +4.0, so drag opposes +X.
    assert!(boat_force.drag_force.x < 0.0);
    // Buoyancy center has +X offset and +Y buoyancy -> +Z torque; angular velocity +Y -> -Y damping.
    assert!(boat_force.net_torque.z > 0.0);
    assert!(boat_force.net_torque.y < 0.0);

    let sphere_force = report
        .force_for(EnvironmentBodyId(200))
        .expect("sphere body force");
    assert!((sphere_force.submersion_ratio - 1.0).abs() < 1.0e-5);
    assert!(sphere_force.buoyancy_force.y > 12_000.0);
    assert!(sphere_force.drag_force.y > 0.0);

    let obb_force = report
        .force_for(EnvironmentBodyId(300))
        .expect("obb body force");
    assert!((obb_force.submersion_ratio - 1.0).abs() < 1.0e-5);
    assert!(obb_force.buoyancy_force.y > 8_000.0);
    assert_eq!(
        quantize_submersion_ratio(obb_force.submersion_ratio),
        1_000_000
    );
    assert!(quantize_force_magnitude(obb_force.net_force.length()) > 0);
}

#[test]
fn wind_fields_directional_radial_falloffs_and_priority_blending() {
    let mut solver = EnvironmentForceSolver::default();

    // Base directional wind across large sphere
    solver.upsert_wind_field(
        WindForceField::directional(
            EnvironmentZoneId(1),
            VolumeShape::sphere(Vec3::ZERO, 20.0),
            Vec3::X,
            100.0,
        )
        .with_priority(1)
        .with_blend_mode(ZoneBlendMode::Additive)
        .with_falloff(WindFalloff::Constant),
    );

    // Radial attract well with linear falloff
    solver.upsert_wind_field(
        WindForceField::radial_attract(
            EnvironmentZoneId(2),
            VolumeShape::sphere(Vec3::ZERO, 20.0),
            80.0,
        )
        .with_priority(2)
        .with_blend_mode(ZoneBlendMode::Additive)
        .with_falloff(WindFalloff::Linear),
    );

    // Body at (10, 0, 0): distance = 10, max_radius = 20 -> linear attenuation = 0.5
    // Directional: +100 X; Attract toward origin: -80 * 0.5 = -40 X -> Net = +60 X
    let body = EnvironmentBodySample::new(
        EnvironmentBodyId(1),
        Vec3::new(10.0, 0.0, 0.0),
        Vec3::splat(0.5),
    );
    let r1 = solver.step(std::slice::from_ref(&body));
    let f1 = r1.force_for(EnvironmentBodyId(1)).expect("force");
    assert!((f1.wind_force.x - 60.0).abs() < 1.0e-3);
    assert_eq!(
        f1.active_wind_zones,
        vec![EnvironmentZoneId(1), EnvironmentZoneId(2)]
    );

    // High-priority Override radial repel with quadratic falloff:
    // At dist=10, radius=20 -> (1 - 0.5)^2 = 0.25 -> +200 * 0.25 = +50 X
    solver.upsert_wind_field(
        WindForceField::radial_repel(
            EnvironmentZoneId(3),
            VolumeShape::sphere(Vec3::ZERO, 20.0),
            200.0,
        )
        .with_priority(10)
        .with_blend_mode(ZoneBlendMode::Override)
        .with_falloff(WindFalloff::Quadratic),
    );
    let r2 = solver.step(std::slice::from_ref(&body));
    let f2 = r2.force_for(EnvironmentBodyId(1)).expect("force");
    assert!((f2.wind_force.x - 50.0).abs() < 1.0e-3);
    assert_eq!(f2.active_wind_zones, vec![EnvironmentZoneId(3)]);

    // Even higher-priority Additive InverseSquare field:
    // ref_dist = 10.0 at dist = 10.0 -> 1 / (1 + 1^2) = 0.5 -> +40 * 0.5 = +20 Y
    solver.upsert_wind_field(
        WindForceField::directional(
            EnvironmentZoneId(4),
            VolumeShape::sphere(Vec3::ZERO, 20.0),
            Vec3::Y,
            40.0,
        )
        .with_priority(20)
        .with_blend_mode(ZoneBlendMode::Additive)
        .with_falloff(WindFalloff::InverseSquare {
            reference_distance: 10.0,
        }),
    );
    let r3 = solver.step(&[body]);
    let f3 = r3.force_for(EnvironmentBodyId(1)).expect("force");
    assert!((f3.wind_force.x - 50.0).abs() < 1.0e-3);
    assert!((f3.wind_force.y - 20.0).abs() < 1.0e-3);
    assert_eq!(
        f3.active_wind_zones,
        vec![EnvironmentZoneId(3), EnvironmentZoneId(4)]
    );
}

#[test]
fn submersion_events_and_dynamic_disable_emit_exit_cleanly() {
    let mut solver = EnvironmentForceSolver::default();
    let zone = EnvironmentZoneId(7);
    let body_id = EnvironmentBodyId(42);
    solver.upsert_fluid_volume(FluidVolume::new(
        zone,
        VolumeShape::aabb(Vec3::new(0.0, -5.0, 0.0), Vec3::new(10.0, 5.0, 10.0)),
        0.0,
    ));

    // Tick 1: partial entry
    let r1 = solver.step(&[EnvironmentBodySample::new(
        body_id,
        Vec3::new(0.0, 0.1, 0.0),
        Vec3::splat(0.5),
    )]);
    assert_eq!(r1.events.len(), 1);
    assert_eq!(r1.events[0].kind, SubmersionEventKind::EnteredFluid);
    assert_eq!(
        solver.submersion_state(body_id, zone),
        SubmersionState::PartiallySubmerged
    );

    // Tick 2: fully submerged
    let r2 = solver.step(&[EnvironmentBodySample::new(
        body_id,
        Vec3::new(0.0, -2.0, 0.0),
        Vec3::splat(0.5),
    )]);
    assert_eq!(r2.events.len(), 1);
    assert_eq!(r2.events[0].kind, SubmersionEventKind::Submerged);
    assert_eq!(
        solver.submersion_state(body_id, zone),
        SubmersionState::FullySubmerged
    );

    // Tick 3: disable fluid volume -> emits ExitedFluid and clears tracked state
    assert!(solver.set_fluid_enabled(zone, false));
    let r3 = solver.step(&[EnvironmentBodySample::new(
        body_id,
        Vec3::new(0.0, -2.0, 0.0),
        Vec3::splat(0.5),
    )]);
    assert_eq!(r3.events.len(), 1);
    assert_eq!(r3.events[0].kind, SubmersionEventKind::ExitedFluid);
    assert_eq!(solver.submersion_state(body_id, zone), SubmersionState::Dry);
}

#[test]
fn determinism_out_of_order_registration_and_dual_500_tick_run_bit_identical() {
    let fluids = vec![
        FluidVolume::new(
            EnvironmentZoneId(30),
            VolumeShape::aabb(Vec3::new(0.0, -4.0, 0.0), Vec3::new(20.0, 4.0, 20.0)),
            0.0,
        )
        .with_priority(1)
        .with_density(1_000.0)
        .with_drag(1.5, 0.45, 0.8)
        .with_flow_velocity(Vec3::new(1.2, 0.0, -0.4)),
        FluidVolume::new(
            EnvironmentZoneId(10),
            VolumeShape::sphere(Vec3::new(2.0, -1.0, 1.0), 8.0),
            0.5,
        )
        .with_priority(5)
        .with_blend_mode(ZoneBlendMode::Additive)
        .with_density(1_150.0)
        .with_drag(3.0, 0.6, 1.2),
        FluidVolume::new(
            EnvironmentZoneId(20),
            VolumeShape::oriented_box(
                Vec3::new(-3.0, -1.0, -1.0),
                Vec3::new(5.0, 3.0, 5.0),
                det_quat_from_axis_angle(Vec3::Y, 0.35),
            ),
            0.25,
        )
        .with_priority(2)
        .with_density(950.0)
        .with_drag(2.0, 0.3, 0.5),
    ];

    let winds = vec![
        WindForceField::directional(
            EnvironmentZoneId(103),
            VolumeShape::aabb(Vec3::ZERO, Vec3::splat(25.0)),
            Vec3::new(1.0, 0.2, -0.5),
            45.0,
        )
        .with_priority(0)
        .with_falloff(WindFalloff::Constant),
        WindForceField::radial_attract(
            EnvironmentZoneId(101),
            VolumeShape::sphere(Vec3::new(1.0, 1.0, 0.0), 15.0),
            35.0,
        )
        .with_priority(4)
        .with_falloff(WindFalloff::Linear)
        .with_turbulence_torque(Vec3::new(0.2, 0.5, -0.1)),
        WindForceField::radial_repel(
            EnvironmentZoneId(102),
            VolumeShape::sphere(Vec3::new(-4.0, 0.0, 2.0), 12.0),
            60.0,
        )
        .with_priority(2)
        .with_falloff(WindFalloff::InverseSquare {
            reference_distance: 4.0,
        }),
    ];

    let run_sim = |reverse_registration: bool| -> ([u8; 32], [u8; 32], [u8; 32], Vec<[u8; 32]>) {
        let mut solver = EnvironmentForceSolver::new(EnvironmentForceConfig::default());
        if reverse_registration {
            for &f in fluids.iter().rev() {
                solver.upsert_fluid_volume(f);
            }
            for &w in winds.iter().rev() {
                solver.upsert_wind_field(w);
            }
        } else {
            for &f in &fluids {
                solver.upsert_fluid_volume(f);
            }
            for &w in &winds {
                solver.upsert_wind_field(w);
            }
        }

        let mut checkpoints = Vec::new();
        let mut positions = [
            Vec3::new(-2.0, 1.5, 0.0),
            Vec3::new(1.5, -0.2, 1.0),
            Vec3::new(4.0, 2.0, -2.0),
            Vec3::new(-5.0, -1.5, 2.5),
        ];
        let mut velocities = [
            Vec3::new(0.8, -0.5, 0.2),
            Vec3::new(-0.4, 0.3, -0.6),
            Vec3::new(-1.0, -0.8, 0.5),
            Vec3::new(0.6, 0.4, -0.3),
        ];
        let dt = 1.0_f32 / 60.0_f32;

        for tick in 0..500_u64 {
            let mut batch: Vec<EnvironmentBodySample> = (0..4)
                .map(|i| {
                    EnvironmentBodySample::new(
                        EnvironmentBodyId((i as u64) + 1),
                        positions[i],
                        Vec3::new(0.5, 0.4 + 0.05 * (i as f32), 0.5),
                    )
                    .with_rotation(det_quat_from_axis_angle(
                        Vec3::new(0.2, 1.0, 0.3),
                        0.02 * (tick as f32) + (i as f32) * 0.25,
                    ))
                    .with_linear_velocity(velocities[i])
                    .with_angular_velocity(Vec3::new(0.1, -0.2, 0.15))
                })
                .collect();

            if reverse_registration {
                batch.reverse();
            }

            let report = solver.step(&batch);
            assert_eq!(
                report.step_hash,
                digest_step_outputs(report.tick, &report.body_forces, &report.events)
            );

            // Simple deterministic semi-implicit Euler feedback loop
            for i in 0..4 {
                let id = EnvironmentBodyId((i as u64) + 1);
                let f = report.force_for(id).expect("body force present");
                assert!(f.net_force.is_finite());
                assert!(f.net_torque.is_finite());
                let accel = (f.net_force / 500.0) + Vec3::new(0.0, -9.81, 0.0);
                velocities[i] =
                    (velocities[i] + accel * dt).clamp(Vec3::splat(-50.0), Vec3::splat(50.0));
                positions[i] = (positions[i] + velocities[i] * dt)
                    .clamp(Vec3::new(-15.0, -6.0, -15.0), Vec3::new(15.0, 6.0, 15.0));
            }

            if tick % 100 == 99 {
                checkpoints.push(report.step_hash);
            }
        }

        (
            solver.state_hash(),
            solver.step_hash(),
            solver.cumulative_digest(),
            checkpoints,
        )
    };

    let (state_a, step_a, cum_a, ckpt_a) = run_sim(false);
    let (state_b, step_b, cum_b, ckpt_b) = run_sim(true);

    assert_eq!(
        state_a, state_b,
        "500-tick solver state_hash must be bit-identical"
    );
    assert_eq!(
        step_a, step_b,
        "500-tick solver step_hash must be bit-identical"
    );
    assert_eq!(
        cum_a, cum_b,
        "500-tick cumulative digest must be bit-identical"
    );
    assert_eq!(
        ckpt_a, ckpt_b,
        "periodic step_hash checkpoints must match bit-for-bit"
    );
}

#[test]
fn pie_participant_snapshot_restore_and_reset_zero_residue() {
    let mut solver = EnvironmentForceSolver::new(EnvironmentForceConfig::default());
    let fluid_id = EnvironmentZoneId(1);
    let wind_id = EnvironmentZoneId(2);
    let body_id = EnvironmentBodyId(99);

    solver.upsert_fluid_volume(
        FluidVolume::new(
            fluid_id,
            VolumeShape::aabb(Vec3::new(0.0, -5.0, 0.0), Vec3::new(10.0, 5.0, 10.0)),
            0.0,
        )
        .with_density(1_000.0),
    );
    solver.upsert_wind_field(WindForceField::directional(
        wind_id,
        VolumeShape::sphere(Vec3::ZERO, 20.0),
        Vec3::X,
        50.0,
    ));

    // Pre-PIE authored state hash
    assert_eq!(
        solver.participant_name(),
        "physics.environment_force_solver"
    );
    solver.capture_pie_snapshot();
    let pre_pie_state_hash = PieParticipant::state_hash(&solver);
    let pre_pie_step_hash = solver.step_hash();
    assert_eq!(solver.current_tick(), 0);
    assert_eq!(solver.total_events_emitted(), 0);
    assert_eq!(solver.total_accumulated_force_magnitude(), 0.0);

    // Mutate heavily during PIE session: toggle zones, add transient zone, submerge body, accumulate telemetry
    assert!(solver.set_wind_enabled(wind_id, false));
    solver.upsert_fluid_volume(
        FluidVolume::new(
            EnvironmentZoneId(999),
            VolumeShape::sphere(Vec3::ZERO, 15.0),
            5.0,
        )
        .with_density(2_000.0),
    );
    for tick in 0..25 {
        let body = EnvironmentBodySample::new(
            body_id,
            Vec3::new(0.0, -1.0 - 0.05 * (tick as f32), 0.0),
            Vec3::splat(0.5),
        )
        .with_linear_velocity(Vec3::new(2.0, -1.0, 0.0));
        let _ = solver.step(&[body]);
    }

    assert_ne!(PieParticipant::state_hash(&solver), pre_pie_state_hash);
    assert!(solver.total_events_emitted() > 0);
    assert!(solver.total_accumulated_force_magnitude() > 0.0);
    assert_eq!(
        solver.submersion_state(body_id, fluid_id),
        SubmersionState::FullySubmerged
    );
    assert!(solver.fluid_volumes().contains_key(&EnvironmentZoneId(999)));
    assert!(!solver.wind_fields().get(&wind_id).expect("wind").enabled);

    // Exit PIE -> restore snapshot -> verify zero residue
    solver.restore_pie_snapshot();
    assert_eq!(PieParticipant::state_hash(&solver), pre_pie_state_hash);
    assert_eq!(solver.step_hash(), pre_pie_step_hash);
    assert_eq!(solver.current_tick(), 0);
    assert_eq!(solver.total_events_emitted(), 0);
    assert_eq!(solver.total_sanitized_inputs(), 0);
    assert_eq!(solver.total_accumulated_force_magnitude(), 0.0);
    assert_eq!(
        solver.submersion_state(body_id, fluid_id),
        SubmersionState::Dry
    );
    assert!(!solver.fluid_volumes().contains_key(&EnvironmentZoneId(999)));
    assert!(solver.wind_fields().get(&wind_id).expect("wind").enabled);

    // Also verify reset_pie_state clears transient runtime state cleanly
    let _ = solver.step(&[EnvironmentBodySample::new(
        body_id,
        Vec3::new(0.0, -2.0, 0.0),
        Vec3::splat(0.5),
    )]);
    assert!(solver.total_events_emitted() > 0);
    solver.reset_pie_state();
    assert_eq!(solver.current_tick(), 0);
    assert_eq!(solver.total_events_emitted(), 0);
    assert_eq!(solver.total_accumulated_force_magnitude(), 0.0);
    assert_eq!(
        solver.submersion_state(body_id, fluid_id),
        SubmersionState::Dry
    );
    assert_eq!(PieParticipant::state_hash(&solver), pre_pie_state_hash);
}

#[test]
fn extreme_invalid_inputs_zero_panic_and_strict_clamping() {
    let mut solver = EnvironmentForceSolver::new(EnvironmentForceConfig {
        gravity: Vec3::new(f32::NAN, f32::NEG_INFINITY, f32::INFINITY),
        submersion_enter_threshold: f32::NAN,
        full_submersion_threshold: -1.0,
        max_net_force: f32::INFINITY,
        max_net_torque: f32::NAN,
    });

    solver.upsert_fluid_volume(
        FluidVolume::new(
            EnvironmentZoneId(1),
            VolumeShape::aabb(Vec3::ZERO, Vec3::splat(100.0)),
            10.0,
        )
        .with_density(1.0e30)
        .with_drag(1.0e20, 1.0e20, 1.0e20),
    );
    solver.upsert_wind_field(
        WindForceField::directional(
            EnvironmentZoneId(2),
            VolumeShape::sphere(Vec3::ZERO, 100.0),
            Vec3::new(f32::NAN, 0.0, 0.0),
            f32::INFINITY,
        )
        .with_turbulence_torque(Vec3::splat(f32::INFINITY)),
    );

    let bad_body = EnvironmentBodySample::new(
        EnvironmentBodyId(1),
        Vec3::new(0.0, 0.0, 0.0),
        Vec3::new(f32::NAN, -1.0, f32::INFINITY),
    )
    .with_rotation(Quat::from_xyzw(f32::NAN, f32::INFINITY, 0.0, 0.0))
    .with_volume(f32::INFINITY)
    .with_cross_sectional_area(f32::NEG_INFINITY)
    .with_linear_velocity(Vec3::splat(1.0e30))
    .with_angular_velocity(Vec3::splat(-1.0e30));

    let report = solver.step(&[bad_body]);
    let f = report.force_for(EnvironmentBodyId(1)).expect("force");
    assert!(f.net_force.is_finite());
    assert!(f.net_torque.is_finite());
    assert!(f.net_force.length() <= MAX_NET_FORCE + 1.0);
    assert!(f.net_torque.length() <= MAX_NET_TORQUE + 1.0);
    assert!(report.sanitized_count > 0);
}
