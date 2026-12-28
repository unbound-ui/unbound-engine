use glam::Vec3;
use unbound_engine_core::{PieParticipant, World};
use unbound_engine_physics::{
    ContactImpulseRouter, ContactImpulseRouterConfig, ContactMotionKind, ContactPairKey,
    ContactPhase, ContactSeverity, MaterialPairKey, MaterialPairRule, PhysicsMaterialId,
    RawContactSample, digest_routed_contact_events, digest_routed_contact_events_hex,
    quantize_impulse, quantize_speed,
};

#[test]
fn contact_impulse_router_enter_stay_exit_and_material_rules() {
    let mut router = ContactImpulseRouter::new(ContactImpulseRouterConfig {
        cooldown_ticks: 0,
        max_events_per_tick: 16,
        ..ContactImpulseRouterConfig::default()
    });

    router.set_material_pair_rule(
        PhysicsMaterialId::METAL,
        PhysicsMaterialId::STONE,
        MaterialPairRule {
            enabled: true,
            min_impact_impulse: 2.0,
            min_scrape_speed: 1.0,
            min_roll_speed: 0.4,
            moderate_impulse_threshold: 6.0,
            heavy_impulse_threshold: 14.0,
            critical_impulse_threshold: 30.0,
            cooldown_ticks_override: Some(2),
            emit_exit_events: true,
            route_tag: 101,
        },
    );
    router.set_material_pair_rule(
        PhysicsMaterialId::ICE,
        PhysicsMaterialId::RUBBER,
        MaterialPairRule {
            enabled: false,
            route_tag: 999,
            ..MaterialPairRule::default()
        },
    );

    let mut world = World::new();
    let e_a = world.spawn(());
    let e_b = world.spawn(());
    let e_c = world.spawn(());

    let tick1 = router.process_tick(&[
        RawContactSample::from_entities(
            e_b,
            e_a,
            PhysicsMaterialId::STONE,
            PhysicsMaterialId::METAL,
        )
        .with_normal_impulse(16.0)
        .with_contact_point(Vec3::new(2.0, 0.5, -1.0))
        .with_contact_normal(Vec3::NEG_Y),
        RawContactSample::from_entities(
            e_a,
            e_c,
            PhysicsMaterialId::ICE,
            PhysicsMaterialId::RUBBER,
        )
        .with_normal_impulse(50.0),
    ]);

    assert_eq!(tick1.tick, 1);
    assert_eq!(tick1.filtered_by_material_rule_count, 1);
    assert_eq!(tick1.events.len(), 1);
    assert_eq!(
        tick1.events[0].pair_key,
        ContactPairKey::from_entities(e_a, e_b)
    );
    assert_eq!(
        tick1.events[0].material_pair,
        MaterialPairKey::new(PhysicsMaterialId::METAL, PhysicsMaterialId::STONE)
    );
    assert_eq!(tick1.events[0].phase, ContactPhase::Enter);
    assert_eq!(tick1.events[0].motion_kind, ContactMotionKind::Impact);
    assert_eq!(tick1.events[0].severity, ContactSeverity::Heavy);
    assert_eq!(tick1.events[0].route_tag, 101);
    assert_eq!(tick1.events[0].contact_normal, Vec3::Y);

    let tick2 = router.process_tick(&[RawContactSample::from_entities(
        e_a,
        e_b,
        PhysicsMaterialId::METAL,
        PhysicsMaterialId::STONE,
    )
    .with_tangent_slip_speed(3.0)]);
    assert_eq!(tick2.tick, 2);
    assert_eq!(tick2.suppressed_by_cooldown_count, 1);
    assert!(tick2.events.is_empty());

    let tick3 = router.process_tick(&[RawContactSample::from_entities(
        e_a,
        e_b,
        PhysicsMaterialId::METAL,
        PhysicsMaterialId::STONE,
    )
    .with_tangent_slip_speed(3.0)]);
    assert_eq!(tick3.tick, 3);
    assert_eq!(tick3.suppressed_by_cooldown_count, 0);
    assert_eq!(tick3.events.len(), 1);
    assert_eq!(tick3.events[0].phase, ContactPhase::Stay);
    assert_eq!(tick3.events[0].motion_kind, ContactMotionKind::Scrape);

    let tick4 = router.process_tick(&[]);
    assert_eq!(tick4.tick, 4);
    assert_eq!(tick4.events.len(), 1);
    assert_eq!(tick4.events[0].phase, ContactPhase::Exit);
    assert_eq!(tick4.events[0].motion_kind, ContactMotionKind::Scrape);
    assert_eq!(router.active_contact_count(), 0);
}

#[test]
fn contact_impulse_router_budget_tiebreak_order_and_drop_accounting() {
    let mut router = ContactImpulseRouter::new(ContactImpulseRouterConfig {
        cooldown_ticks: 0,
        max_events_per_tick: 3,
        ..ContactImpulseRouterConfig::default()
    });

    let samples = vec![
        RawContactSample::new(
            10,
            20,
            PhysicsMaterialId::DEFAULT,
            PhysicsMaterialId::DEFAULT,
        )
        .with_normal_impulse(10.0),
        RawContactSample::new(3, 4, PhysicsMaterialId::DEFAULT, PhysicsMaterialId::DEFAULT)
            .with_normal_impulse(10.0),
        RawContactSample::new(7, 8, PhysicsMaterialId::DEFAULT, PhysicsMaterialId::DEFAULT)
            .with_normal_impulse(20.0),
        RawContactSample::new(1, 2, PhysicsMaterialId::DEFAULT, PhysicsMaterialId::DEFAULT)
            .with_normal_impulse(45.0),
        RawContactSample::new(5, 6, PhysicsMaterialId::DEFAULT, PhysicsMaterialId::DEFAULT)
            .with_normal_impulse(1.5),
    ];

    let report = router.process_tick(&samples);
    assert_eq!(report.events.len(), 3);
    assert_eq!(report.dropped_by_budget_count, 2);
    assert_eq!(router.total_dropped_by_budget(), 2);

    assert_eq!(report.events[0].pair_key, ContactPairKey::new(1, 2));
    assert_eq!(report.events[0].severity, ContactSeverity::Critical);
    assert_eq!(report.events[1].pair_key, ContactPairKey::new(7, 8));
    assert_eq!(report.events[1].severity, ContactSeverity::Heavy);
    assert_eq!(report.events[2].pair_key, ContactPairKey::new(3, 4));
    assert_eq!(report.events[2].severity, ContactSeverity::Moderate);
}

#[test]
fn contact_impulse_router_order_independence_and_manifold_merging() {
    let s1 = RawContactSample::new(50, 10, PhysicsMaterialId::WOOD, PhysicsMaterialId::METAL)
        .with_normal_impulse(4.0)
        .with_tangent_slip_speed(2.0)
        .with_contact_point(Vec3::new(1.0, 0.0, 0.0))
        .with_contact_normal(Vec3::new(0.0, -1.0, 0.0));
    let s2 = RawContactSample::new(10, 50, PhysicsMaterialId::METAL, PhysicsMaterialId::WOOD)
        .with_normal_impulse(12.0)
        .with_roll_speed(0.8)
        .with_contact_point(Vec3::new(2.0, 0.0, 0.0))
        .with_contact_normal(Vec3::new(0.0, 1.0, 0.0));
    let s3 = RawContactSample::new(9, 2, PhysicsMaterialId::STONE, PhysicsMaterialId::ICE)
        .with_tangent_slip_speed(3.5)
        .with_contact_point(Vec3::new(-1.0, 3.0, 4.0))
        .with_contact_normal(Vec3::X);
    let s4 = RawContactSample::new(77, 12, PhysicsMaterialId::RUBBER, PhysicsMaterialId::STONE)
        .with_roll_speed(1.4);

    let mut router_forward = ContactImpulseRouter::new(ContactImpulseRouterConfig {
        cooldown_ticks: 2,
        max_events_per_tick: 4,
        ..ContactImpulseRouterConfig::default()
    });
    let mut router_reversed = router_forward.clone();

    let rep_f1 = router_forward.process_tick(&[s1, s2, s3, s4]);
    let rep_r1 = router_reversed.process_tick(&[s4, s3, s2, s1]);

    assert_eq!(rep_f1.events, rep_r1.events);
    assert_eq!(rep_f1.batch_digest, rep_r1.batch_digest);
    assert_eq!(rep_f1.state_hash, rep_r1.state_hash);
    assert_eq!(
        digest_routed_contact_events(&rep_f1.events),
        rep_f1.batch_digest
    );
    assert_eq!(
        digest_routed_contact_events_hex(&rep_f1.events),
        rep_f1.batch_digest_hex()
    );

    let rep_f2 = router_forward.process_tick(&[s3]);
    let rep_r2 = router_reversed.process_tick(&[s3]);
    assert_eq!(rep_f2.events, rep_r2.events);
    assert_eq!(rep_f2.batch_digest, rep_r2.batch_digest);
    assert_eq!(rep_f2.state_hash, rep_r2.state_hash);
    assert_eq!(router_forward.state_hash(), router_reversed.state_hash());
}

#[test]
fn contact_impulse_router_sanitizes_non_finite_negative_and_self_contacts() {
    let mut router = ContactImpulseRouter::default();

    let report = router.process_tick(&[
        RawContactSample::new(5, 5, PhysicsMaterialId::METAL, PhysicsMaterialId::METAL)
            .with_normal_impulse(100.0),
        RawContactSample::new(1, 2, PhysicsMaterialId::STONE, PhysicsMaterialId::WOOD)
            .with_normal_impulse(f32::NAN)
            .with_tangent_slip_speed(f32::INFINITY)
            .with_roll_speed(-3.0)
            .with_contact_point(Vec3::new(f32::NAN, f32::NEG_INFINITY, 1.0))
            .with_contact_normal(Vec3::new(f32::NAN, 0.0, 0.0)),
        RawContactSample::new(3, 4, PhysicsMaterialId::STONE, PhysicsMaterialId::WOOD)
            .with_normal_impulse(-42.0)
            .with_roll_speed(2.0),
    ]);

    assert_eq!(report.ignored_self_contact_count, 1);
    assert_eq!(report.sanitized_sample_count, 2);
    assert_eq!(report.events.len(), 1);
    assert_eq!(report.events[0].pair_key, ContactPairKey::new(3, 4));
    assert_eq!(report.events[0].motion_kind, ContactMotionKind::Roll);
    assert_eq!(report.events[0].normal_impulse, 0.0);
    assert_eq!(report.events[0].impulse_quantized, 0);
    assert_eq!(quantize_impulse(f32::INFINITY), 0);
    assert_eq!(quantize_speed(f32::NEG_INFINITY), 0);
}

#[test]
fn contact_impulse_router_pie_participant_capture_reset_and_restore_zero_residual() {
    let mut router = ContactImpulseRouter::new(ContactImpulseRouterConfig {
        cooldown_ticks: 5,
        max_events_per_tick: 8,
        ..ContactImpulseRouterConfig::default()
    });
    router.set_material_pair_rule(
        PhysicsMaterialId::WOOD,
        PhysicsMaterialId::STONE,
        MaterialPairRule {
            route_tag: 303,
            ..MaterialPairRule::default()
        },
    );

    let baseline_hash = router.state_hash();
    router.capture_pie_snapshot();

    for step in 0..4_u64 {
        let _ = router.process_tick(&[RawContactSample::new(
            1 + step,
            10 + step,
            PhysicsMaterialId::WOOD,
            PhysicsMaterialId::STONE,
        )
        .with_normal_impulse(12.0 + step as f32)]);
    }
    assert_ne!(router.state_hash(), baseline_hash);
    assert!(router.active_contact_count() > 0);
    assert!(router.active_cooldown_count() > 0);
    assert!(!router.pending_events().is_empty());

    router.reset_pie_state();
    assert_eq!(router.active_contact_count(), 0);
    assert_eq!(router.active_cooldown_count(), 0);
    assert!(router.pending_events().is_empty());
    assert_eq!(router.current_tick(), 0);

    router.restore_pie_snapshot();
    assert_eq!(router.participant_name(), "physics.contact_impulse_router");
    assert_eq!(router.state_hash(), baseline_hash);
    assert_eq!(router.active_contact_count(), 0);
    assert_eq!(router.active_cooldown_count(), 0);
    assert!(router.pending_events().is_empty());
    assert_eq!(
        router
            .rule_for_materials(PhysicsMaterialId::WOOD, PhysicsMaterialId::STONE)
            .route_tag,
        303
    );

    let post_restore = router.process_tick(&[RawContactSample::new(
        1,
        2,
        PhysicsMaterialId::WOOD,
        PhysicsMaterialId::STONE,
    )
    .with_normal_impulse(8.0)]);
    assert_eq!(post_restore.tick, 1);
    assert_eq!(post_restore.events.len(), 1);
    assert_eq!(post_restore.events[0].phase, ContactPhase::Enter);
    assert_eq!(router.drain_pending_events().len(), 1);
    assert!(router.pending_events().is_empty());
}
