use unbound_engine_audio::{
    AUDIO_REVERB_ZONE_BLEND_ROUTER_HASH_DOMAIN, AudioReverbZoneBlendRouter, REVERB_BLEND_BPS_SCALE,
    ReverbBlendZoneId, ReverbBusId, ReverbEnvironmentKind, ReverbListenerPositionMm,
    ReverbZoneBlendConfig, ReverbZoneBlendError, ReverbZoneBlendSpec, ReverbZoneVolume,
};
use unbound_engine_core::PieParticipant;

fn sphere_zone(
    zone_id: u32,
    bus_id: u32,
    priority: u16,
    center: (i64, i64, i64),
    radii_mm: (u32, u32),
    dry_wet_bps: (u16, u16),
) -> ReverbZoneBlendSpec {
    ReverbZoneBlendSpec::new(
        ReverbBlendZoneId(zone_id),
        ReverbBusId(bus_id),
        priority,
        ReverbZoneVolume::Sphere {
            center_mm: ReverbListenerPositionMm::new(center.0, center.1, center.2),
            inner_radius_mm: radii_mm.0,
            outer_radius_mm: radii_mm.1,
        },
    )
    .with_dry_wet_bps(dry_wet_bps.0, dry_wet_bps.1)
}

fn aabb_zone(
    zone_id: u32,
    bus_id: u32,
    priority: u16,
    center: (i64, i64, i64),
    half_extents_mm: [u32; 3],
    fade_distance_mm: u32,
    dry_wet_bps: (u16, u16),
) -> ReverbZoneBlendSpec {
    ReverbZoneBlendSpec::new(
        ReverbBlendZoneId(zone_id),
        ReverbBusId(bus_id),
        priority,
        ReverbZoneVolume::Aabb {
            center_mm: ReverbListenerPositionMm::new(center.0, center.1, center.2),
            half_extents_mm,
            fade_distance_mm,
        },
    )
    .with_dry_wet_bps(dry_wet_bps.0, dry_wet_bps.1)
}

#[test]
fn single_zone_sphere_and_aabb_distance_attenuation_and_exit() {
    let config = ReverbZoneBlendConfig {
        wet_attack_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        wet_release_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        dry_slew_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        ..ReverbZoneBlendConfig::default()
    };
    let mut router = AudioReverbZoneBlendRouter::new(config).expect("valid config");
    router
        .upsert_zone(
            sphere_zone(1, 10, 5, (0, 0, 0), (2_000, 10_000), (8_000, 6_000))
                .with_environment(ReverbEnvironmentKind::Cavern),
        )
        .expect("register sphere zone");

    // Inside inner radius -> 100% zone weight.
    let inside = router.step_at(ReverbListenerPositionMm::new(1_500, 0, 0));
    assert_eq!(inside.dominant_zone_id, Some(ReverbBlendZoneId(1)));
    assert_eq!(inside.dry_gain_bps, 8_000);
    assert_eq!(inside.wet_gain_bps, 6_000);
    assert_eq!(
        inside
            .active_bus_sends
            .get(&ReverbBusId(10))
            .map(|s| s.weight_bps),
        Some(10_000)
    );

    // Midpoint of transition (d = 6_000, span = 8_000 -> 50% weight = 5_000 bps).
    // Dry = 50% * 8_000 + 50% * 10_000 = 9_000; Wet = 50% * 6_000 + 50% * 0 = 3_000.
    let mid = router.step_at(ReverbListenerPositionMm::new(6_000, 0, 0));
    assert_eq!(
        mid.active_zone_weights_bps.get(&ReverbBlendZoneId(1)),
        Some(&5_000)
    );
    assert_eq!(mid.dry_gain_bps, 9_000);
    assert_eq!(mid.wet_gain_bps, 3_000);
    assert_eq!(
        mid.active_bus_sends
            .get(&ReverbBusId(10))
            .map(|s| s.weight_bps),
        Some(5_000)
    );

    // Outside outer radius -> returns cleanly to fallback dry/wet and no active buses.
    let outside = router.step_at(ReverbListenerPositionMm::new(10_000, 0, 0));
    assert_eq!(outside.dominant_zone_id, None);
    assert_eq!(outside.dry_gain_bps, REVERB_BLEND_BPS_SCALE);
    assert_eq!(outside.wet_gain_bps, 0);
    assert!(outside.active_bus_sends.is_empty());

    // Verify AABB fade attenuation across exterior fade_distance_mm.
    router
        .upsert_zone(
            aabb_zone(
                2,
                20,
                8,
                (50_000, 0, 0),
                [5_000, 5_000, 5_000],
                4_000,
                (7_000, 8_000),
            )
            .with_environment(ReverbEnvironmentKind::Hall),
        )
        .expect("register aabb zone");

    let box_inside = router.step_at(ReverbListenerPositionMm::new(53_000, 2_000, -1_000));
    assert_eq!(box_inside.dominant_zone_id, Some(ReverbBlendZoneId(2)));
    assert_eq!(box_inside.dry_gain_bps, 7_000);
    assert_eq!(box_inside.wet_gain_bps, 8_000);

    // 1_000 mm outside X face (fade = 4_000 -> 75% weight = 7_500 bps).
    let box_fade = router.step_at(ReverbListenerPositionMm::new(56_000, 0, 0));
    assert_eq!(
        box_fade.active_zone_weights_bps.get(&ReverbBlendZoneId(2)),
        Some(&7_500)
    );
    assert_eq!(box_fade.wet_gain_bps, 6_000);
}

#[test]
fn overlapping_zones_priority_blending_and_exclusive_suppression() {
    let config = ReverbZoneBlendConfig {
        wet_attack_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        wet_release_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        dry_slew_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        ..ReverbZoneBlendConfig::default()
    };
    let mut router = AudioReverbZoneBlendRouter::new(config).expect("valid config");

    // Large outdoor/hall low-priority zone (prio 10) covering everything near origin.
    router
        .upsert_zone(
            aabb_zone(
                1,
                100,
                10,
                (0, 0, 0),
                [20_000, 10_000, 20_000],
                5_000,
                (9_000, 2_000),
            )
            .with_environment(ReverbEnvironmentKind::Hall),
        )
        .expect("register low prio hall");

    // Higher-priority indoor room (prio 20) overlapping at origin with inner=2_000, outer=12_000.
    router
        .upsert_zone(
            sphere_zone(2, 200, 20, (0, 0, 0), (2_000, 12_000), (6_000, 8_000))
                .with_environment(ReverbEnvironmentKind::IndoorRoom),
        )
        .expect("register high prio room");

    // Inside high-priority core -> high-priority zone takes 100%, low-priority yields 0%.
    let core = router.step_at(ReverbListenerPositionMm::new(1_000, 0, 0));
    assert_eq!(core.dominant_zone_id, Some(ReverbBlendZoneId(2)));
    assert_eq!(core.dry_gain_bps, 6_000);
    assert_eq!(core.wet_gain_bps, 8_000);
    assert_eq!(core.active_bus_sends.len(), 1);
    assert_eq!(
        core.active_bus_sends
            .get(&ReverbBusId(200))
            .map(|s| s.weight_bps),
        Some(10_000)
    );

    // At d=7_000: high-priority zone is at 50% (5_000 bps), low-priority fills remaining 50% (5_000 bps).
    // Blended dry = (5000*6000 + 5000*9000)/10000 = 7_500; wet = (5000*8000 + 5000*2000)/10000 = 5_000.
    let boundary = router.step_at(ReverbListenerPositionMm::new(7_000, 0, 0));
    assert_eq!(
        boundary.active_zone_weights_bps.get(&ReverbBlendZoneId(2)),
        Some(&5_000)
    );
    assert_eq!(
        boundary.active_zone_weights_bps.get(&ReverbBlendZoneId(1)),
        Some(&5_000)
    );
    assert_eq!(boundary.dry_gain_bps, 7_500);
    assert_eq!(boundary.wet_gain_bps, 5_000);
    assert_eq!(boundary.active_bus_sends.len(), 2);

    // Enable exclusive on high-priority zone: even at 50% boundary, low-priority zone is suppressed!
    router
        .upsert_zone(
            sphere_zone(2, 200, 20, (0, 0, 0), (2_000, 12_000), (6_000, 8_000))
                .with_exclusive(true),
        )
        .expect("update room to exclusive");
    let excl = router.step_at(ReverbListenerPositionMm::new(7_000, 0, 0));
    assert!(
        !excl
            .active_zone_weights_bps
            .contains_key(&ReverbBlendZoneId(1))
    );
    assert_eq!(
        excl.active_zone_weights_bps.get(&ReverbBlendZoneId(2)),
        Some(&5_000)
    );
    assert_eq!(excl.active_bus_sends.len(), 1);
    assert!(excl.active_bus_sends.contains_key(&ReverbBusId(200)));
}

#[test]
fn asymmetric_slew_rate_limiting_clamps_attack_and_release_slopes() {
    let config = ReverbZoneBlendConfig {
        max_active_buses: 4,
        wet_attack_step_bps_per_tick: 1_000,
        wet_release_step_bps_per_tick: 400,
        dry_slew_step_bps_per_tick: 500,
        ..ReverbZoneBlendConfig::default()
    };
    let mut router = AudioReverbZoneBlendRouter::new(config).expect("valid config");
    router
        .upsert_zone(sphere_zone(
            1,
            10,
            10,
            (0, 0, 0),
            (5_000, 10_000),
            (7_000, 5_000),
        ))
        .expect("register zone");

    // Step 1 inside zone: dry moves 10_000 -> 9_500 (-500), wet moves 0 -> 1_000 (+1000), bus moves 0 -> 1_000 (+1000).
    let s1 = router.step_at(ReverbListenerPositionMm::zero());
    assert!(!s1.is_settled);
    assert_eq!(s1.dry_gain_bps, 9_500);
    assert_eq!(s1.wet_gain_bps, 1_000);
    assert_eq!(
        s1.active_bus_sends
            .get(&ReverbBusId(10))
            .map(|b| b.weight_bps),
        Some(1_000)
    );

    // Step until settled (10 ticks for bus to reach 10_000).
    let mut last = s1;
    for _ in 0..10 {
        last = router.step();
    }
    assert!(last.is_settled);
    assert_eq!(last.dry_gain_bps, 7_000);
    assert_eq!(last.wet_gain_bps, 5_000);
    assert_eq!(
        last.active_bus_sends
            .get(&ReverbBusId(10))
            .map(|b| b.weight_bps),
        Some(10_000)
    );

    // Jump outside zone: release slope must be clamped at 400 bps/tick for wet & bus, 500 for dry.
    let r1 = router.step_at(ReverbListenerPositionMm::new(50_000, 0, 0));
    assert!(!r1.is_settled);
    assert_eq!(r1.dry_gain_bps, 7_500);
    assert_eq!(r1.wet_gain_bps, 4_600);
    assert_eq!(
        r1.active_bus_sends
            .get(&ReverbBusId(10))
            .map(|b| b.weight_bps),
        Some(9_600)
    );

    // Run 30 more ticks -> fully settled back to fallback with zero residual buses.
    let mut r_end = r1;
    for _ in 0..30 {
        r_end = router.step();
    }
    assert!(r_end.is_settled);
    assert_eq!(r_end.dry_gain_bps, REVERB_BLEND_BPS_SCALE);
    assert_eq!(r_end.wet_gain_bps, 0);
    assert!(r_end.active_bus_sends.is_empty());
}

#[test]
fn max_active_reverb_bus_quota_prunes_deterministically_and_handles_zero_quota() {
    let config = ReverbZoneBlendConfig {
        max_active_buses: 2,
        wet_attack_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        wet_release_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        dry_slew_step_bps_per_tick: REVERB_BLEND_BPS_SCALE,
        ..ReverbZoneBlendConfig::default()
    };
    let mut router = AudioReverbZoneBlendRouter::new(config).expect("valid config");

    // 4 overlapping equal-priority zones feeding 4 distinct buses.
    for idx in 1..=4_u32 {
        router
            .upsert_zone(sphere_zone(
                idx,
                idx * 10,
                15,
                (0, 0, 0),
                (5_000, 10_000),
                (8_000, 4_000),
            ))
            .expect("register equal-prio zone");
    }

    let out = router.step_at(ReverbListenerPositionMm::zero());
    assert_eq!(out.active_bus_sends.len(), 2);
    assert_eq!(out.pruned_bus_count, 2);
    // All equal priority & equal weight (2_500 bps each), so smallest bus IDs (10 and 20) win.
    assert!(out.active_bus_sends.contains_key(&ReverbBusId(10)));
    assert!(out.active_bus_sends.contains_key(&ReverbBusId(20)));

    // Zero quota prunes all active buses safely.
    let zero_cfg = ReverbZoneBlendConfig {
        max_active_buses: 0,
        ..config
    };
    let mut zero_router = AudioReverbZoneBlendRouter::new(zero_cfg).expect("zero quota valid");
    zero_router
        .upsert_zone(sphere_zone(
            1,
            10,
            10,
            (0, 0, 0),
            (5_000, 10_000),
            (8_000, 4_000),
        ))
        .expect("register zone");
    let zero_out = zero_router.step_at(ReverbListenerPositionMm::zero());
    assert!(zero_out.active_bus_sends.is_empty());
    assert_eq!(zero_out.pruned_bus_count, 1);
}

#[test]
fn deterministic_state_digest_and_registration_order_independence() {
    assert_eq!(
        AUDIO_REVERB_ZONE_BLEND_ROUTER_HASH_DOMAIN,
        b"unbound.audio.audio_reverb_zone_blend_router.v1"
    );

    let specs = [
        sphere_zone(1, 10, 10, (0, 0, 0), (3_000, 12_000), (8_500, 3_500)),
        aabb_zone(
            2,
            20,
            20,
            (5_000, 0, 0),
            [4_000, 4_000, 4_000],
            3_000,
            (6_500, 7_000),
        ),
        sphere_zone(3, 30, 20, (7_000, 0, 0), (2_000, 9_000), (7_000, 6_000)),
    ];

    let mut a = AudioReverbZoneBlendRouter::default();
    let mut b = AudioReverbZoneBlendRouter::default();

    for spec in specs {
        a.upsert_zone(spec).expect("upsert a");
    }
    for spec in specs.into_iter().rev() {
        b.upsert_zone(spec).expect("upsert b");
    }

    assert_eq!(a.state_digest(), b.state_digest());

    for step in 0..25_i64 {
        let pos = ReverbListenerPositionMm::new(step * 450, (step % 3) * 200, -step * 100);
        let out_a = a.step_at(pos);
        let out_b = b.step_at(pos);
        assert_eq!(out_a, out_b);
        assert_eq!(a.state_digest(), b.state_digest());
        assert_eq!(a.state_digest(), PieParticipant::state_hash(&a));
    }
}

#[test]
fn pie_participant_five_methods_snapshot_mutate_reset_and_rollback_zero_residue() {
    let mut router = AudioReverbZoneBlendRouter::default();
    assert_eq!(router.participant_name(), "audio_reverb_zone_blend_router");

    router
        .upsert_zone(sphere_zone(
            1,
            10,
            10,
            (0, 0, 0),
            (4_000, 10_000),
            (8_000, 5_000),
        ))
        .expect("register baseline zone");
    let baseline_digest = router.state_digest();
    assert_eq!(baseline_digest, PieParticipant::state_hash(&router));

    // Capture PIE snapshot before runtime mutations.
    router.capture_pie_snapshot();

    // Mutate runtime and static zones heavily during PIE session.
    router
        .upsert_zone(
            aabb_zone(
                2,
                20,
                30,
                (2_000, 0, 0),
                [3_000, 3_000, 3_000],
                2_000,
                (5_000, 9_000),
            )
            .with_exclusive(true),
        )
        .expect("add transient PIE zone");
    router
        .set_zone_enabled(ReverbBlendZoneId(1), false)
        .expect("disable zone during PIE");

    for step in 0..12_i64 {
        let _ = router.step_at(ReverbListenerPositionMm::new(step * 250, 0, 0));
    }
    assert_ne!(router.state_digest(), baseline_digest);
    assert_eq!(router.zone_count(), 2);
    assert_eq!(router.tick(), 12);

    // Restore PIE snapshot -> exact bit-for-bit restoration of baseline digest and zones.
    router.restore_pie_snapshot();
    assert_eq!(router.state_digest(), baseline_digest);
    assert_eq!(PieParticipant::state_hash(&router), baseline_digest);
    assert_eq!(router.zone_count(), 1);
    assert_eq!(router.tick(), 0);
    assert!(
        router
            .zone_spec(ReverbBlendZoneId(1))
            .is_some_and(|spec| spec.enabled)
    );

    // Advance runtime again, then verify reset_pie_state clears dynamic state with zero residue.
    let _ = router.step_at(ReverbListenerPositionMm::new(1_000, 0, 0));
    assert_ne!(router.state_digest(), baseline_digest);
    router.reset_pie_state();
    assert_eq!(router.state_digest(), baseline_digest);
    assert_eq!(router.tick(), 0);
    assert_eq!(router.dominant_zone_id(), None);
    assert_eq!(router.current_dry_gain_bps(), REVERB_BLEND_BPS_SCALE);
    assert_eq!(router.current_wet_gain_bps(), 0);

    // Calling restore_pie_snapshot with no pending snapshot falls back cleanly to reset_pie_state.
    let _ = router.step_at(ReverbListenerPositionMm::new(500, 0, 0));
    router.restore_pie_snapshot();
    assert_eq!(router.state_digest(), baseline_digest);

    // Boundary error checks for unknown zone removal / toggle.
    assert_eq!(
        router.remove_zone(ReverbBlendZoneId(999)),
        Err(ReverbZoneBlendError::UnknownZone(ReverbBlendZoneId(999)))
    );
    assert_eq!(
        router.set_zone_enabled(ReverbBlendZoneId(999), true),
        Err(ReverbZoneBlendError::UnknownZone(ReverbBlendZoneId(999)))
    );
}
