use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    CONVEYOR_BELT_SURFACE_SOLVER_HASH_DOMAIN, ConveyorBeltSurfaceSolver, ConveyorSolverConfig,
    ConveyorSolverError, ConveyorSurfaceId, ConveyorSurfaceSpec, RiderBodyId, SurfaceContactSample,
    Vec3MmPerSec,
};

fn test_config() -> ConveyorSolverConfig {
    ConveyorSolverConfig {
        max_surfaces: 4,
        max_riders: 4,
        max_traction_delta_mm_s: 1_500,
        detach_carryover_bps: 7_500,
    }
}

#[test]
fn conveyor_ramp_accel_traction_cap_and_detach_carryover() {
    let mut solver = ConveyorBeltSurfaceSolver::new(test_config()).expect("valid config");
    assert_eq!(
        CONVEYOR_BELT_SURFACE_SOLVER_HASH_DOMAIN,
        b"unbound.physics.conveyor_belt_surface_solver.v1"
    );

    solver
        .upsert_surface(ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(1),
            target_velocity: Vec3MmPerSec::new(4_000, 0, -2_000),
            ramp_accel_mm_s2: 4_000,
            traction_bps: 10_000,
            enabled: true,
        })
        .expect("upsert belt 1");

    // Step 1 second -> surface reaches full target velocity (4000, 0, -2000)
    solver.step_surfaces(1_000);
    assert_eq!(
        solver.surface_velocity(ConveyorSurfaceId(1)),
        Some(Vec3MmPerSec::new(4_000, 0, -2_000))
    );

    let contacts = [SurfaceContactSample {
        surface_id: ConveyorSurfaceId(1),
        contact_weight_bps: 10_000,
    }];

    // Frame 1: capped by max_traction_delta_mm_s = 1_500 per axis
    let r1 = solver
        .solve_rider(RiderBodyId(42), &contacts, 16)
        .expect("solve frame 1");
    assert_eq!(r1.rider_id, RiderBodyId(42));
    assert_eq!(r1.applied_velocity, Vec3MmPerSec::new(1_500, 0, -1_500));
    assert_eq!(r1.carryover_velocity, Vec3MmPerSec::new(1_500, 0, -1_500));
    assert_eq!(r1.active_surface_count, 1);

    // Frame 2: advances another 1_500 on X and finishes reaching -2_000 on Z
    let r2 = solver
        .solve_rider(RiderBodyId(42), &contacts, 16)
        .expect("solve frame 2");
    assert_eq!(r2.applied_velocity, Vec3MmPerSec::new(3_000, 0, -2_000));

    // Frame 3: reaches full surface velocity (4_000, 0, -2_000)
    let r3 = solver
        .solve_rider(RiderBodyId(42), &contacts, 16)
        .expect("solve frame 3");
    assert_eq!(r3.applied_velocity, Vec3MmPerSec::new(4_000, 0, -2_000));

    // Detach -> decays by 75% (7_500 bps) -> (3_000, 0, -1_500)
    let r_air = solver
        .solve_rider(RiderBodyId(42), &[], 16)
        .expect("solve detached");
    assert_eq!(r_air.applied_velocity, Vec3MmPerSec::new(3_000, 0, -1_500));
    assert_eq!(
        r_air.carryover_velocity,
        Vec3MmPerSec::new(3_000, 0, -1_500)
    );
    assert_eq!(r_air.active_surface_count, 0);
}

#[test]
fn conveyor_multi_contact_order_independence_and_traction_weighting() {
    let cfg = ConveyorSolverConfig {
        max_surfaces: 8,
        max_riders: 8,
        max_traction_delta_mm_s: 100_000,
        detach_carryover_bps: 8_000,
    };
    let mut solver_a = ConveyorBeltSurfaceSolver::new(cfg.clone()).expect("solver a");
    let mut solver_b = ConveyorBeltSurfaceSolver::new(cfg).expect("solver b");

    let specs_a = [
        ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(20),
            target_velocity: Vec3MmPerSec::new(0, 0, 4_000),
            ramp_accel_mm_s2: 10_000,
            traction_bps: 5_000, // effective (0, 0, 2_000)
            enabled: true,
        },
        ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(10),
            target_velocity: Vec3MmPerSec::new(6_000, 0, 0),
            ramp_accel_mm_s2: 10_000,
            traction_bps: 10_000, // effective (6_000, 0, 0)
            enabled: true,
        },
    ];
    let specs_b = [specs_a[1].clone(), specs_a[0].clone()];

    for spec in specs_a {
        solver_a.upsert_surface(spec).expect("upsert a");
    }
    for spec in specs_b {
        solver_b.upsert_surface(spec).expect("upsert b");
    }

    solver_a.step_surfaces(1_000);
    solver_b.step_surfaces(1_000);
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());

    // Different contact ordering and split samples for the same surface must yield bit-identical outputs
    let contacts_a = [
        SurfaceContactSample {
            surface_id: ConveyorSurfaceId(20),
            contact_weight_bps: 1_000,
        },
        SurfaceContactSample {
            surface_id: ConveyorSurfaceId(10),
            contact_weight_bps: 3_000,
        },
        SurfaceContactSample {
            surface_id: ConveyorSurfaceId(20),
            contact_weight_bps: 2_000,
        },
    ];
    let contacts_b = [
        SurfaceContactSample {
            surface_id: ConveyorSurfaceId(10),
            contact_weight_bps: 3_000,
        },
        SurfaceContactSample {
            surface_id: ConveyorSurfaceId(20),
            contact_weight_bps: 3_000,
        },
    ];

    let out_a = solver_a
        .solve_rider(RiderBodyId(1), &contacts_a, 16)
        .expect("solve a");
    let out_b = solver_b
        .solve_rider(RiderBodyId(1), &contacts_b, 16)
        .expect("solve b");

    assert_eq!(out_a, out_b);
    // Equal total weights (3000 vs 3000): average of (6000, 0, 0) and (0, 0, 2000) = (3000, 0, 1000)
    assert_eq!(out_a.applied_velocity, Vec3MmPerSec::new(3_000, 0, 1_000));
    assert_eq!(out_a.active_surface_count, 2);
    assert_eq!(solver_a.state_hash(), solver_b.state_hash());
}

#[test]
fn conveyor_capacity_limits_and_unknown_surface_errors() {
    let mut solver = ConveyorBeltSurfaceSolver::new(ConveyorSolverConfig {
        max_surfaces: 1,
        max_riders: 1,
        max_traction_delta_mm_s: 5_000,
        detach_carryover_bps: 5_000,
    })
    .expect("valid config");

    solver
        .upsert_surface(ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(1),
            target_velocity: Vec3MmPerSec::new(1_000, 0, 0),
            ramp_accel_mm_s2: 5_000,
            traction_bps: 10_000,
            enabled: true,
        })
        .expect("first surface");

    // Updating existing surface succeeds even at capacity
    solver
        .upsert_surface(ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(1),
            target_velocity: Vec3MmPerSec::new(2_000, 0, 0),
            ramp_accel_mm_s2: 5_000,
            traction_bps: 10_000,
            enabled: true,
        })
        .expect("update existing surface");

    // Adding a second distinct surface fails with CapacityExceeded
    assert_eq!(
        solver.upsert_surface(ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(2),
            target_velocity: Vec3MmPerSec::ZERO,
            ramp_accel_mm_s2: 1_000,
            traction_bps: 10_000,
            enabled: true,
        }),
        Err(ConveyorSolverError::CapacityExceeded)
    );

    // Unknown surface in contact sample returns SurfaceNotFound without polluting rider table
    assert_eq!(
        solver.solve_rider(
            RiderBodyId(1),
            &[SurfaceContactSample {
                surface_id: ConveyorSurfaceId(99),
                contact_weight_bps: 5_000,
            }],
            16,
        ),
        Err(ConveyorSolverError::SurfaceNotFound(ConveyorSurfaceId(99)))
    );
    assert_eq!(solver.rider_count(), 0);

    solver
        .solve_rider(RiderBodyId(1), &[], 16)
        .expect("first rider");
    assert_eq!(
        solver.solve_rider(RiderBodyId(2), &[], 16),
        Err(ConveyorSolverError::CapacityExceeded)
    );
}

#[test]
fn conveyor_pie_participant_snapshot_reset_and_restore_zero_residue() {
    let cfg = test_config();
    let fresh_hash = ConveyorBeltSurfaceSolver::new(cfg.clone())
        .expect("fresh")
        .state_hash();

    let mut solver = ConveyorBeltSurfaceSolver::new(cfg).expect("solver");
    assert_eq!(
        solver.participant_name(),
        "physics.conveyor_belt_surface_solver"
    );

    solver
        .upsert_surface(ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(1),
            target_velocity: Vec3MmPerSec::new(3_000, 0, 0),
            ramp_accel_mm_s2: 3_000,
            traction_bps: 10_000,
            enabled: true,
        })
        .expect("upsert 1");
    solver.step_surfaces(500);
    let _ = solver
        .solve_rider(
            RiderBodyId(10),
            &[SurfaceContactSample {
                surface_id: ConveyorSurfaceId(1),
                contact_weight_bps: 10_000,
            }],
            16,
        )
        .expect("pre-pie solve");

    let pre_pie_hash = PieParticipant::state_hash(&solver);
    assert_ne!(pre_pie_hash, fresh_hash);

    // Capture PIE snapshot, mutate heavily during PIE play
    solver.capture_pie_snapshot();
    solver
        .upsert_surface(ConveyorSurfaceSpec {
            id: ConveyorSurfaceId(2),
            target_velocity: Vec3MmPerSec::new(0, 500, 2_000),
            ramp_accel_mm_s2: 5_000,
            traction_bps: 8_000,
            enabled: true,
        })
        .expect("upsert 2");
    solver
        .set_surface_enabled(ConveyorSurfaceId(1), false)
        .expect("disable 1");
    solver.step_surfaces(1_000);
    let _ = solver
        .solve_rider(
            RiderBodyId(20),
            &[SurfaceContactSample {
                surface_id: ConveyorSurfaceId(2),
                contact_weight_bps: 10_000,
            }],
            16,
        )
        .expect("pie solve");
    assert_ne!(solver.state_hash(), pre_pie_hash);

    // Reset PIE state -> bit-identical to brand new solver
    solver.reset_pie_state();
    assert_eq!(solver.surface_count(), 0);
    assert_eq!(solver.rider_count(), 0);
    assert_eq!(solver.state_hash(), fresh_hash);

    // Restore PIE snapshot -> bit-identical to pre-PIE state
    solver.restore_pie_snapshot();
    assert_eq!(solver.surface_count(), 1);
    assert_eq!(solver.rider_count(), 1);
    assert_eq!(
        solver.surface_velocity(ConveyorSurfaceId(1)),
        Some(Vec3MmPerSec::new(1_500, 0, 0))
    );
    assert_eq!(solver.surface_velocity(ConveyorSurfaceId(2)), None);
    assert_eq!(
        solver.rider_carryover(RiderBodyId(10)),
        Some(Vec3MmPerSec::new(1_500, 0, 0))
    );
    assert_eq!(solver.state_hash(), pre_pie_hash);
}
