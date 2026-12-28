use unbound_engine_audio::{
    AMBIENT_ZONE_CROSSFADER_HASH_DOMAIN, AmbientLayerId, AmbientZoneCrossfader, AmbientZoneId,
    AmbientZoneSpec, MAX_AMBIENT_GAIN_BPS, ZoneSample,
};
use unbound_engine_core::PieParticipant;

fn spec(
    id: u32,
    priority: u16,
    hysteresis_ms: u32,
    fade_in_ms: u32,
    fade_out_ms: u32,
    exclusive: bool,
) -> AmbientZoneSpec {
    AmbientZoneSpec {
        zone_id: AmbientZoneId(id),
        priority,
        hysteresis_ms,
        fade_in_ms,
        fade_out_ms,
        exclusive,
    }
}

fn sample(id: u32, proximity_bps: u16) -> ZoneSample {
    ZoneSample {
        zone_id: AmbientZoneId(id),
        proximity_bps,
    }
}

#[test]
fn zone_fade_in_and_fade_out_converge_precisely_across_small_ticks() {
    let mut fader = AmbientZoneCrossfader::new(4);
    fader.register_zone(spec(1, 10, 0, 3_000, 1_500, false));
    fader.update_listener_zones(&[sample(1, 10_000)]);

    for _ in 0..1_500 {
        let _ = fader.tick(1);
    }
    let half = fader.tick(0);
    assert_eq!(half.zone_gains_bps.get(&AmbientZoneId(1)), Some(&5_000));

    for _ in 0..1_500 {
        let _ = fader.tick(1);
    }
    let full = fader.tick(0);
    assert_eq!(
        full.zone_gains_bps.get(&AmbientZoneId(1)),
        Some(&MAX_AMBIENT_GAIN_BPS)
    );
    assert_eq!(full.active_primary_zone, Some(AmbientZoneId(1)));

    // Leave zone and verify smooth fade-out over 1_500 ms.
    fader.update_listener_zones(&[]);
    for _ in 0..750 {
        let _ = fader.tick(1);
    }
    let mid_out = fader.tick(0);
    assert_eq!(mid_out.zone_gains_bps.get(&AmbientZoneId(1)), Some(&5_000));

    for _ in 0..750 {
        let _ = fader.tick(1);
    }
    let silent = fader.tick(0);
    assert!(silent.zone_gains_bps.is_empty());
    assert_eq!(silent.active_primary_zone, None);
}

#[test]
fn zero_fade_times_and_overflow_clamping_never_panic() {
    let mut fader = AmbientZoneCrossfader::new(2);
    fader.register_zone(spec(1, 5, 0, 0, 0, false));
    fader.update_listener_zones(&[
        sample(1, 65_000),
        sample(999, 10_000), // Unregistered zone must be ignored safely.
    ]);
    fader.set_layer_target(AmbientLayerId(1), 50_000, 0);

    let out = fader.tick(0);
    assert_eq!(
        out.zone_gains_bps.get(&AmbientZoneId(1)),
        Some(&MAX_AMBIENT_GAIN_BPS)
    );
    assert_eq!(
        out.layer_gains_bps.get(&AmbientLayerId(1)),
        Some(&MAX_AMBIENT_GAIN_BPS)
    );
    assert_eq!(out.active_primary_zone, Some(AmbientZoneId(1)));

    fader.update_listener_zones(&[]);
    let out_gone = fader.tick(0);
    assert!(out_gone.zone_gains_bps.is_empty());
    assert_eq!(out_gone.active_primary_zone, None);

    // Extreme dt_ms must saturate cleanly without overflow.
    fader.set_layer_target(AmbientLayerId(1), 0, u32::MAX);
    let out_extreme = fader.tick(u32::MAX);
    assert!(out_extreme.layer_gains_bps.is_empty());
}

#[test]
fn exclusive_zone_suppresses_lower_priority_zones_with_smooth_fade_out() {
    let mut fader = AmbientZoneCrossfader::new(4);
    let forest = AmbientZoneId(1);
    let cave_indoor = AmbientZoneId(2);
    let boss_room = AmbientZoneId(3);

    fader.register_zone(spec(1, 10, 0, 0, 1_000, false));
    fader.register_zone(spec(2, 20, 0, 500, 500, true));
    fader.register_zone(spec(3, 20, 0, 0, 500, false));

    // Start in forest at full gain.
    fader.update_listener_zones(&[sample(1, 10_000)]);
    let t0 = fader.tick(16);
    assert_eq!(t0.zone_gains_bps.get(&forest), Some(&10_000));

    // Enter exclusive cave (priority 20) while still overlapping forest (priority 10)
    // and equal-priority boss_room (priority 20).
    fader.update_listener_zones(&[sample(1, 10_000), sample(2, 10_000), sample(3, 5_000)]);

    // After 250ms: cave ramped to 5_000, forest faded out to 7_500 (target 0, fade_out 1000ms),
    // boss_room (equal priority 20) is NOT suppressed and sits at 5_000.
    // Raw sum = 17_500 > 10_000 -> normalized deterministically.
    let t1 = fader.tick(250);
    assert!(t1.zone_gains_bps.contains_key(&forest));
    assert!(t1.zone_gains_bps.contains_key(&cave_indoor));
    assert!(t1.zone_gains_bps.contains_key(&boss_room));
    let sum1: u32 = t1.zone_gains_bps.values().map(|&g| u32::from(g)).sum();
    assert_eq!(sum1, u32::from(MAX_AMBIENT_GAIN_BPS));

    // After another 750ms (total 1_000ms): forest has fully faded out to 0;
    // cave (10_000) and boss_room (5_000) remain and normalize to 6_667 / 3_333.
    let t2 = fader.tick(750);
    assert!(!t2.zone_gains_bps.contains_key(&forest));
    assert_eq!(t2.zone_gains_bps.get(&cave_indoor), Some(&6_667));
    assert_eq!(t2.zone_gains_bps.get(&boss_room), Some(&3_333));
}

#[test]
fn hysteresis_prevents_boundary_chatter_and_switches_after_hold_duration() {
    let mut fader = AmbientZoneCrossfader::new(4);
    let forest = AmbientZoneId(10);
    let town = AmbientZoneId(20);

    fader.register_zone(spec(10, 10, 500, 0, 0, false));
    fader.register_zone(spec(20, 10, 500, 0, 0, false));

    // Initial entry into forest establishes primary immediately.
    fader.update_listener_zones(&[sample(10, 8_000), sample(20, 2_000)]);
    let o0 = fader.tick(16);
    assert_eq!(o0.active_primary_zone, Some(forest));

    // Brief boundary chatter where town dominates for 300ms (< 500ms) then dips back.
    fader.update_listener_zones(&[sample(10, 4_000), sample(20, 6_000)]);
    let o1 = fader.tick(300);
    assert_eq!(o1.active_primary_zone, Some(forest));

    fader.update_listener_zones(&[sample(10, 6_000), sample(20, 4_000)]);
    let o2 = fader.tick(100);
    assert_eq!(o2.active_primary_zone, Some(forest));

    // Town dominates again: timer must have reset so 300ms is still not enough.
    fader.update_listener_zones(&[sample(10, 3_000), sample(20, 7_000)]);
    let o3 = fader.tick(300);
    assert_eq!(o3.active_primary_zone, Some(forest));

    // Additional 199ms -> total 499ms < 500ms: still forest.
    let o4 = fader.tick(199);
    assert_eq!(o4.active_primary_zone, Some(forest));

    // Final 1ms -> total 500ms >= 500ms: formally switches to town.
    let o5 = fader.tick(1);
    assert_eq!(o5.active_primary_zone, Some(town));
}

#[test]
fn max_active_zones_limit_and_zero_capacity_are_enforced() {
    let mut zero_fader = AmbientZoneCrossfader::new(0);
    zero_fader.register_zone(spec(1, 100, 0, 0, 0, false));
    zero_fader.update_listener_zones(&[sample(1, 10_000)]);
    let zero_out = zero_fader.tick(16);
    assert!(zero_out.zone_gains_bps.is_empty());
    assert_eq!(zero_out.active_primary_zone, None);

    let mut fader = AmbientZoneCrossfader::new(2);
    fader.register_zone(spec(1, 5, 0, 0, 0, false));
    fader.register_zone(spec(2, 20, 0, 0, 0, false));
    fader.register_zone(spec(3, 15, 0, 0, 0, false));
    fader.register_zone(spec(4, 20, 0, 0, 0, false));

    fader.update_listener_zones(&[
        sample(1, 10_000),
        sample(2, 6_000),
        sample(3, 9_000),
        sample(4, 6_000),
    ]);
    let out = fader.tick(16);
    assert_eq!(out.zone_gains_bps.len(), 2);
    assert!(out.zone_gains_bps.contains_key(&AmbientZoneId(2)));
    assert!(out.zone_gains_bps.contains_key(&AmbientZoneId(4)));
    assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(2)), Some(&5_000));
    assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(4)), Some(&5_000));
}

#[test]
fn normalization_remainder_follows_priority_desc_then_zone_id_asc() {
    let mut fader = AmbientZoneCrossfader::new(4);
    // Higher priority gets remainder before lower priority even if ID is larger.
    fader.register_zone(spec(1, 10, 0, 0, 0, false));
    fader.register_zone(spec(5, 30, 0, 0, 0, false));
    fader.register_zone(spec(2, 30, 0, 0, 0, false));

    fader.update_listener_zones(&[sample(1, 10_000), sample(5, 10_000), sample(2, 10_000)]);
    let out = fader.tick(16);
    // 3 equal weights summing to 30_000 -> base 3_333 each, remainder = 1.
    // Winner of remainder: priority 30, smallest id -> AmbientZoneId(2).
    assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(2)), Some(&3_334));
    assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(5)), Some(&3_333));
    assert_eq!(out.zone_gains_bps.get(&AmbientZoneId(1)), Some(&3_333));
    let sum: u32 = out.zone_gains_bps.values().map(|&g| u32::from(g)).sum();
    assert_eq!(sum, u32::from(MAX_AMBIENT_GAIN_BPS));
}

#[test]
fn day_night_and_weather_layers_crossfade_independently_and_idempotently() {
    let mut fader = AmbientZoneCrossfader::new(2);
    let day = AmbientLayerId(1);
    let night = AmbientLayerId(2);
    let rain = AmbientLayerId(3);

    fader.set_layer_target(day, 10_000, 0);
    fader.set_layer_target(night, 0, 0);
    let o0 = fader.tick(0);
    assert_eq!(o0.layer_gains_bps.get(&day), Some(&10_000));
    assert!(!o0.layer_gains_bps.contains_key(&night));

    // Crossfade day -> night over 1_000ms and fade in rain to 6_000 over 2_000ms.
    fader.set_layer_target(day, 0, 1_000);
    fader.set_layer_target(night, 10_000, 1_000);
    fader.set_layer_target(rain, 6_000, 2_000);

    let o_mid = fader.tick(500);
    assert_eq!(o_mid.layer_gains_bps.get(&day), Some(&5_000));
    assert_eq!(o_mid.layer_gains_bps.get(&night), Some(&5_000));
    assert_eq!(o_mid.layer_gains_bps.get(&rain), Some(&1_500));

    // Re-issuing identical target/fade_ms must not reset ramp progress.
    fader.set_layer_target(rain, 6_000, 2_000);
    let o_next = fader.tick(500);
    assert!(!o_next.layer_gains_bps.contains_key(&day));
    assert_eq!(o_next.layer_gains_bps.get(&night), Some(&10_000));
    assert_eq!(o_next.layer_gains_bps.get(&rain), Some(&3_000));

    let o_end = fader.tick(1_000);
    assert_eq!(o_end.layer_gains_bps.get(&night), Some(&10_000));
    assert_eq!(o_end.layer_gains_bps.get(&rain), Some(&6_000));
}

#[test]
fn deterministic_replay_is_order_independent_and_pie_reset_has_zero_residue() {
    assert_eq!(
        AMBIENT_ZONE_CROSSFADER_HASH_DOMAIN,
        b"unbound.audio.ambient_zone_crossfader.v1"
    );

    let mut a = AmbientZoneCrossfader::new(3);
    let mut b = AmbientZoneCrossfader::new(3);

    let specs = [
        spec(1, 10, 250, 400, 600, false),
        spec(2, 20, 300, 500, 500, false),
        spec(3, 30, 200, 250, 350, true),
    ];
    for s in specs {
        a.register_zone(s);
    }
    for s in specs.into_iter().rev() {
        b.register_zone(s);
    }

    let baseline_a = a.state_hash();
    let baseline_b = b.state_hash();
    assert_eq!(baseline_a, baseline_b);

    a.capture_pie_snapshot();

    a.set_layer_target(AmbientLayerId(10), 7_500, 800);
    b.set_layer_target(AmbientLayerId(10), 7_500, 800);

    // Feed identical samples in opposite order and with duplicate entries.
    a.update_listener_zones(&[sample(1, 6_000), sample(2, 8_000), sample(1, 4_000)]);
    b.update_listener_zones(&[sample(2, 8_000), sample(1, 4_000), sample(1, 6_000)]);

    for step in 0..20 {
        let dt = 33 + (step % 3) * 17;
        let out_a = a.tick(dt);
        let out_b = b.tick(dt);
        assert_eq!(out_a, out_b);
        assert_eq!(a.state_hash(), b.state_hash());
    }

    assert_ne!(a.state_hash(), baseline_a);

    a.reset_for_pie();
    assert_eq!(a.state_hash(), baseline_a);
    let after_reset = a.tick(16);
    assert!(after_reset.zone_gains_bps.is_empty());
    assert!(after_reset.layer_gains_bps.is_empty());
    assert_eq!(after_reset.active_primary_zone, None);
    assert_eq!(a.state_hash(), baseline_a);

    a.restore_pie_snapshot();
    assert_eq!(a.state_hash(), baseline_a);
}
