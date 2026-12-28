use std::collections::BTreeMap;

use unbound_engine_core::pie::PieParticipant;
use unbound_engine_physics::{
    BALLISTICS_MAX_BPS, BallisticsConfig, BallisticsEvent, ProjectileBallisticsStepper,
    ProjectileId, ProjectileSpec, StopReason, SurfaceImpact, Vec3Milli,
};

fn default_spec(position: Vec3Milli, velocity: Vec3Milli) -> ProjectileSpec {
    ProjectileSpec {
        position_milli: position,
        velocity_milli: velocity,
        drag_bps: 0,
        max_lifetime_ms: 5_000,
        max_bounces: 3,
        restitution_bps: 8_000,
        max_ricochet_normal_cos_bps: BALLISTICS_MAX_BPS,
    }
}

#[test]
fn free_flight_gravity_drag_and_trajectory_prediction_match_bit_exact() {
    let config = BallisticsConfig {
        gravity_mm_s2: -9_810,
        max_projectiles: 16,
        min_speed_sq: 10_000,
    };
    let mut stepper = ProjectileBallisticsStepper::new(config);
    let spec = ProjectileSpec {
        position_milli: Vec3Milli::new(0, 10_000, 0),
        velocity_milli: Vec3Milli::new(20_000, 5_000, -3_000),
        drag_bps: 500,
        max_lifetime_ms: 2_000,
        max_bounces: 2,
        restitution_bps: 7_500,
        max_ricochet_normal_cos_bps: 10_000,
    };

    let predicted = stepper.predict_trajectory(&spec, 50, 20);
    assert_eq!(predicted.len(), 20);

    let id = stepper
        .spawn(spec)
        .expect("spawn within capacity must succeed");
    let empty_impacts = BTreeMap::new();
    let mut simulated = Vec::with_capacity(20);
    for _ in 0..20 {
        let events = stepper.step_with_impacts(50, &empty_impacts);
        assert_eq!(events.len(), 1);
        match events[0] {
            BallisticsEvent::Moved {
                id: ev_id,
                position_milli,
                ..
            } => {
                assert_eq!(ev_id, id);
                simulated.push(position_milli);
            }
            other => panic!("expected Moved event, got {other:?}"),
        }
    }

    assert_eq!(simulated, predicted);
    let final_state = stepper.get(id).expect("projectile must remain active");
    assert!(final_state.velocity_milli.x < 20_000);
    assert!(final_state.velocity_milli.y < 5_000);
}

#[test]
fn multi_bounce_ricochet_restitution_override_and_max_bounces_stop() {
    let config = BallisticsConfig {
        gravity_mm_s2: 0,
        max_projectiles: 8,
        min_speed_sq: 10_000,
    };
    let mut stepper = ProjectileBallisticsStepper::new(config);
    let spec = ProjectileSpec {
        position_milli: Vec3Milli::new(0, 1_000, 0),
        velocity_milli: Vec3Milli::new(10_000, -10_000, 0),
        drag_bps: 0,
        max_lifetime_ms: 10_000,
        max_bounces: 2,
        restitution_bps: 8_000,
        max_ricochet_normal_cos_bps: 10_000,
    };
    let id = stepper.spawn(spec).expect("spawn must succeed");

    let mut impacts_1 = BTreeMap::new();
    impacts_1.insert(
        id,
        SurfaceImpact {
            toi_bps: 5_000,
            normal_milli: Vec3Milli::new(0, 2_500, 0),
            restitution_override_bps: None,
        },
    );
    let ev1 = stepper.step_with_impacts(100, &impacts_1);
    assert_eq!(ev1.len(), 2);
    assert_eq!(
        ev1[0],
        BallisticsEvent::Ricocheted {
            id,
            bounce_count: 1,
            post_vel: Vec3Milli::new(8_000, 8_000, 0),
        }
    );
    assert!(matches!(ev1[1], BallisticsEvent::Moved { id: ev_id, .. } if ev_id == id));

    let mut impacts_2 = BTreeMap::new();
    impacts_2.insert(
        id,
        SurfaceImpact {
            toi_bps: 5_000,
            normal_milli: Vec3Milli::new(0, -1_000, 0),
            restitution_override_bps: Some(5_000),
        },
    );
    let ev2 = stepper.step_with_impacts(100, &impacts_2);
    assert_eq!(ev2.len(), 2);
    assert_eq!(
        ev2[0],
        BallisticsEvent::Ricocheted {
            id,
            bounce_count: 2,
            post_vel: Vec3Milli::new(4_000, -4_000, 0),
        }
    );

    let mut impacts_3 = BTreeMap::new();
    impacts_3.insert(
        id,
        SurfaceImpact {
            toi_bps: 2_500,
            normal_milli: Vec3Milli::new(0, 1_000, 0),
            restitution_override_bps: None,
        },
    );
    let ev3 = stepper.step_with_impacts(100, &impacts_3);
    assert_eq!(
        ev3,
        vec![BallisticsEvent::Stopped {
            id,
            reason: StopReason::MaxBouncesReached,
        }]
    );
    assert!(stepper.is_empty());
}

#[test]
fn incidence_angle_threshold_allows_grazing_and_stops_steep_impact() {
    let config = BallisticsConfig {
        gravity_mm_s2: 0,
        max_projectiles: 8,
        min_speed_sq: 100,
    };
    let mut stepper = ProjectileBallisticsStepper::new(config);

    let grazing = stepper
        .spawn(ProjectileSpec {
            position_milli: Vec3Milli::ZERO,
            velocity_milli: Vec3Milli::new(10_000, -1_000, 0),
            drag_bps: 0,
            max_lifetime_ms: 5_000,
            max_bounces: 3,
            restitution_bps: 10_000,
            max_ricochet_normal_cos_bps: 5_000,
        })
        .expect("grazing spawn must succeed");

    let steep = stepper
        .spawn(ProjectileSpec {
            position_milli: Vec3Milli::ZERO,
            velocity_milli: Vec3Milli::new(1_000, -10_000, 0),
            drag_bps: 0,
            max_lifetime_ms: 5_000,
            max_bounces: 3,
            restitution_bps: 10_000,
            max_ricochet_normal_cos_bps: 5_000,
        })
        .expect("steep spawn must succeed");

    let mut impacts = BTreeMap::new();
    let floor_hit = SurfaceImpact {
        toi_bps: 5_000,
        normal_milli: Vec3Milli::new(0, 1_000, 0),
        restitution_override_bps: None,
    };
    impacts.insert(grazing, floor_hit);
    impacts.insert(steep, floor_hit);

    let events = stepper.step_with_impacts(100, &impacts);
    assert!(events.iter().any(|e| matches!(
        e,
        BallisticsEvent::Ricocheted {
            id,
            bounce_count: 1,
            ..
        } if *id == grazing
    )));
    assert!(events.contains(&BallisticsEvent::Stopped {
        id: steep,
        reason: StopReason::IncidenceAngleExceeded,
    }));
    assert!(stepper.get(grazing).is_some());
    assert!(stepper.get(steep).is_none());
}

#[test]
fn low_speed_after_bounce_and_lifetime_expiration_terminate_cleanly() {
    let config = BallisticsConfig {
        gravity_mm_s2: 0,
        max_projectiles: 8,
        min_speed_sq: 1_000_000,
    };
    let mut stepper = ProjectileBallisticsStepper::new(config);

    let slow_id = stepper
        .spawn(ProjectileSpec {
            position_milli: Vec3Milli::ZERO,
            velocity_milli: Vec3Milli::new(2_000, -2_000, 0),
            drag_bps: 0,
            max_lifetime_ms: 5_000,
            max_bounces: 5,
            restitution_bps: 2_000,
            max_ricochet_normal_cos_bps: 10_000,
        })
        .expect("slow spawn must succeed");

    let short_lived_id = stepper
        .spawn(ProjectileSpec {
            position_milli: Vec3Milli::ZERO,
            velocity_milli: Vec3Milli::new(5_000, 0, 0),
            drag_bps: 0,
            max_lifetime_ms: 100,
            max_bounces: 2,
            restitution_bps: 8_000,
            max_ricochet_normal_cos_bps: 10_000,
        })
        .expect("short lived spawn must succeed");

    let mut impacts = BTreeMap::new();
    impacts.insert(
        slow_id,
        SurfaceImpact {
            toi_bps: 5_000,
            normal_milli: Vec3Milli::new(0, 1_000, 0),
            restitution_override_bps: None,
        },
    );

    let events = stepper.step_with_impacts(100, &impacts);
    assert_eq!(
        events,
        vec![
            BallisticsEvent::Stopped {
                id: slow_id,
                reason: StopReason::LowSpeed,
            },
            BallisticsEvent::Expired { id: short_lived_id },
        ]
    );
    assert!(stepper.is_empty());
}

#[test]
fn zero_panic_guards_clamp_invalid_inputs_and_enforce_capacity() {
    let config = BallisticsConfig {
        gravity_mm_s2: -9_810,
        max_projectiles: 2,
        min_speed_sq: -500,
    };
    let mut stepper = ProjectileBallisticsStepper::new(config);

    let id1 = stepper
        .spawn(ProjectileSpec {
            position_milli: Vec3Milli::new(i64::MAX - 10, 0, 0),
            velocity_milli: Vec3Milli::new(10_000, -10_000, 0),
            drag_bps: u16::MAX,
            max_lifetime_ms: 10_000,
            max_bounces: 3,
            restitution_bps: u16::MAX,
            max_ricochet_normal_cos_bps: u16::MAX,
        })
        .expect("first spawn must succeed");
    let id2 = stepper
        .spawn(default_spec(Vec3Milli::ZERO, Vec3Milli::new(5_000, 0, 0)))
        .expect("second spawn must succeed");
    assert_eq!(
        stepper.spawn(default_spec(Vec3Milli::ZERO, Vec3Milli::new(1_000, 0, 0))),
        None
    );
    assert_eq!(stepper.len(), 2);

    let state1 = stepper.get(id1).expect("id1 must exist");
    assert_eq!(state1.drag_bps, BALLISTICS_MAX_BPS);
    assert_eq!(state1.restitution_bps, BALLISTICS_MAX_BPS);
    assert_eq!(state1.max_ricochet_normal_cos_bps, BALLISTICS_MAX_BPS);

    let hash_before_zero_dt = stepper.state_hash();
    assert!(stepper.step_with_impacts(0, &BTreeMap::new()).is_empty());
    assert_eq!(stepper.state_hash(), hash_before_zero_dt);
    assert!(
        stepper
            .predict_trajectory(&default_spec(Vec3Milli::ZERO, Vec3Milli::ZERO), 0, 10)
            .is_empty()
    );

    let mut impacts = BTreeMap::new();
    impacts.insert(
        id1,
        SurfaceImpact {
            toi_bps: u16::MAX,
            normal_milli: Vec3Milli::ZERO,
            restitution_override_bps: Some(u16::MAX),
        },
    );
    impacts.insert(
        id2,
        SurfaceImpact {
            toi_bps: u16::MAX,
            normal_milli: Vec3Milli::new(0, 10_000, 0),
            restitution_override_bps: Some(u16::MAX),
        },
    );

    let events = stepper.step_with_impacts(50, &impacts);
    assert!(events.contains(&BallisticsEvent::Stopped {
        id: id1,
        reason: StopReason::InvalidImpactNormal,
    }));
    assert!(stepper.get(id1).is_none());
    assert!(stepper.get(id2).is_some());
    assert!(stepper.despawn(id2));
    assert!(!stepper.despawn(id2));
    assert!(!stepper.despawn(ProjectileId(999)));
}

#[test]
fn deterministic_ordering_state_hash_and_pie_reset_zero_residual() {
    let config = BallisticsConfig::default();
    let fresh_hash = ProjectileBallisticsStepper::new(config).state_hash();

    let run_scenario = || {
        let mut stepper = ProjectileBallisticsStepper::new(config);
        let a = stepper
            .spawn(default_spec(
                Vec3Milli::new(0, 5_000, 0),
                Vec3Milli::new(12_000, 3_000, 4_000),
            ))
            .expect("spawn a");
        let b = stepper
            .spawn(default_spec(
                Vec3Milli::new(1_000, 2_000, -500),
                Vec3Milli::new(-8_000, -4_000, 2_000),
            ))
            .expect("spawn b");

        let mut impacts = BTreeMap::new();
        impacts.insert(
            b,
            SurfaceImpact {
                toi_bps: 4_000,
                normal_milli: Vec3Milli::new(0, 1_000, 0),
                restitution_override_bps: Some(7_000),
            },
        );
        let events_1 = stepper.step_with_impacts(33, &impacts);
        let events_2 = stepper.step_with_impacts(33, &BTreeMap::new());
        let mid_hash = stepper.state_hash();

        stepper.capture_pie_snapshot();
        let _ = stepper.step_with_impacts(33, &BTreeMap::new());
        assert_ne!(stepper.state_hash(), mid_hash);

        stepper.restore_pie_snapshot();
        assert_eq!(stepper.state_hash(), mid_hash);

        stepper.reset_for_pie();
        assert!(stepper.is_empty());
        assert_eq!(stepper.next_projectile_id(), 1);
        assert_eq!(stepper.state_hash(), fresh_hash);

        (a, b, events_1, events_2, mid_hash)
    };

    let run_1 = run_scenario();
    let run_2 = run_scenario();
    assert_eq!(run_1, run_2);
    assert_eq!(run_1.0, ProjectileId(1));
    assert_eq!(run_1.1, ProjectileId(2));
}
