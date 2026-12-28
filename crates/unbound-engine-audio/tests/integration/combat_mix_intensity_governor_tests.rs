use std::collections::BTreeMap;

use unbound_engine_audio::{
    COMBAT_MIX_INTENSITY_GOVERNOR_HASH_DOMAIN, CombatMixError, CombatMixGovernorConfig,
    CombatMixIntensityGovernor, CombatMixTier, MAX_INTENSITY_BPS, MixBusRole,
};
use unbound_engine_core::PieParticipant;

fn combat_config() -> CombatMixGovernorConfig {
    let mut climax_bus_offset_mdb = BTreeMap::new();
    climax_bus_offset_mdb.insert(MixBusRole::Music, 2_500);
    climax_bus_offset_mdb.insert(MixBusRole::CombatSfx, 1_000);
    climax_bus_offset_mdb.insert(MixBusRole::Ambient, -9_000);
    climax_bus_offset_mdb.insert(MixBusRole::Dialogue, -3_000);

    CombatMixGovernorConfig {
        alert_threshold_bps: 2_000,
        skirmish_threshold_bps: 5_000,
        climax_threshold_bps: 8_000,
        tier_hysteresis_bps: 500,
        attack_bps_per_sec: 4_000,
        release_bps_per_sec: 1_000,
        raw_decay_bps_per_sec: 2_000,
        hold_peak_ms: 1_000,
        climax_bus_offset_mdb,
    }
}

#[test]
fn combat_mix_intensity_governor_config_validation_rejects_invalid_bounds() {
    let base = combat_config();

    assert!(matches!(
        CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            alert_threshold_bps: 0,
            ..base.clone()
        }),
        Err(CombatMixError::InvalidConfig(_))
    ));
    assert!(matches!(
        CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            alert_threshold_bps: 5_000,
            skirmish_threshold_bps: 4_000,
            ..base.clone()
        }),
        Err(CombatMixError::InvalidConfig(_))
    ));
    assert!(matches!(
        CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            skirmish_threshold_bps: 8_000,
            climax_threshold_bps: 8_000,
            ..base.clone()
        }),
        Err(CombatMixError::InvalidConfig(_))
    ));
    assert!(matches!(
        CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            climax_threshold_bps: 10_001,
            ..base.clone()
        }),
        Err(CombatMixError::InvalidConfig(_))
    ));
    assert!(matches!(
        CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            tier_hysteresis_bps: 2_000,
            ..base.clone()
        }),
        Err(CombatMixError::InvalidConfig(_))
    ));
    assert!(matches!(
        CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            attack_bps_per_sec: 0,
            ..base.clone()
        }),
        Err(CombatMixError::InvalidConfig(_))
    ));
    assert!(matches!(
        CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            release_bps_per_sec: 0,
            ..base
        }),
        Err(CombatMixError::InvalidConfig(_))
    ));
}

#[test]
fn combat_mix_intensity_governor_full_battle_lifecycle_and_hysteresis() {
    let mut gov = CombatMixIntensityGovernor::new(combat_config()).expect("valid config");

    // Initial calm state with zeroed bus offsets.
    let init = gov.current_output();
    assert_eq!(init.raw_intensity_bps, 0);
    assert_eq!(init.smoothed_intensity_bps, 0);
    assert_eq!(init.active_tier, CombatMixTier::Calm);
    assert_eq!(init.bus_offsets_mdb.get(&MixBusRole::Ambient), Some(&0));

    // Step 1: Combat starts with a heavy burst -> clamps at 10_000 and holds peak for 1_000ms.
    gov.inject_impulse(6_500);
    gov.inject_impulse(5_000);
    assert_eq!(gov.current_output().raw_intensity_bps, MAX_INTENSITY_BPS);
    assert_eq!(gov.remaining_hold_peak_ms(), 1_000);

    // 500ms: smoothed climbs 0 -> 2_000 (Alert), raw remains 10_000.
    let s1 = gov.step(500);
    assert_eq!(s1.raw_intensity_bps, 10_000);
    assert_eq!(s1.smoothed_intensity_bps, 2_000);
    assert_eq!(s1.active_tier, CombatMixTier::Alert);
    assert_eq!(s1.bus_offsets_mdb.get(&MixBusRole::Ambient), Some(&-1_800));
    assert_eq!(s1.bus_offsets_mdb.get(&MixBusRole::Music), Some(&500));

    // Refresh hold timer with another combat hit before hold expires.
    gov.inject_impulse(1_000);
    assert_eq!(gov.remaining_hold_peak_ms(), 1_000);

    // 1_000ms: still within refreshed hold window; smoothed climbs 2_000 -> 6_000 (Skirmish).
    let s2 = gov.step(1_000);
    assert_eq!(s2.raw_intensity_bps, 10_000);
    assert_eq!(s2.smoothed_intensity_bps, 6_000);
    assert_eq!(s2.active_tier, CombatMixTier::Skirmish);
    assert_eq!(s2.bus_offsets_mdb.get(&MixBusRole::Ambient), Some(&-5_400));

    // 500ms: hold expired, raw decays 10_000 -> 9_000, smoothed climbs 6_000 -> 8_000 (Climax).
    let s3 = gov.step(500);
    assert_eq!(s3.raw_intensity_bps, 9_000);
    assert_eq!(s3.smoothed_intensity_bps, 8_000);
    assert_eq!(s3.active_tier, CombatMixTier::Climax);
    assert_eq!(s3.bus_offsets_mdb.get(&MixBusRole::Ambient), Some(&-7_200));

    // Combat lulls: raw decays rapidly to 0 while smoothed releases slowly.
    // Over 500ms: raw 9_000 -> 8_000, smoothed stays at 8_000 (target == smoothed).
    let s4 = gov.step(500);
    assert_eq!(s4.raw_intensity_bps, 8_000);
    assert_eq!(s4.smoothed_intensity_bps, 8_000);
    assert_eq!(s4.active_tier, CombatMixTier::Climax);

    // Over 500ms: raw 8_000 -> 7_000, smoothed releases 8_000 -> 7_500 (exact hysteresis floor).
    let s5 = gov.step(500);
    assert_eq!(s5.raw_intensity_bps, 7_000);
    assert_eq!(s5.smoothed_intensity_bps, 7_500);
    assert_eq!(s5.active_tier, CombatMixTier::Climax);

    // Over 100ms: raw 7_000 -> 6_800, smoothed 7_500 -> 7_400 (< 7_500) => drops to Skirmish.
    let s6 = gov.step(100);
    assert_eq!(s6.smoothed_intensity_bps, 7_400);
    assert_eq!(s6.active_tier, CombatMixTier::Skirmish);

    // Release down to 4_500 (exact Skirmish hysteresis floor): stays Skirmish.
    let s7 = gov.step(2_900);
    assert_eq!(s7.smoothed_intensity_bps, 4_500);
    assert_eq!(s7.active_tier, CombatMixTier::Skirmish);

    // Release 100ms more to 4_400: drops to Alert.
    let s8 = gov.step(100);
    assert_eq!(s8.smoothed_intensity_bps, 4_400);
    assert_eq!(s8.active_tier, CombatMixTier::Alert);

    // Release down to 1_500 (exact Alert hysteresis floor): stays Alert.
    let s9 = gov.step(2_900);
    assert_eq!(s9.smoothed_intensity_bps, 1_500);
    assert_eq!(s9.active_tier, CombatMixTier::Alert);

    // Release 100ms more to 1_400: drops to Calm.
    let s10 = gov.step(100);
    assert_eq!(s10.smoothed_intensity_bps, 1_400);
    assert_eq!(s10.active_tier, CombatMixTier::Calm);

    // Full cool-down to zero.
    let s11 = gov.step(2_000);
    assert_eq!(s11.raw_intensity_bps, 0);
    assert_eq!(s11.smoothed_intensity_bps, 0);
    assert_eq!(s11.active_tier, CombatMixTier::Calm);
    assert!(s11.bus_offsets_mdb.values().all(|&v| v == 0));
}

#[test]
fn combat_mix_intensity_governor_bit_exact_determinism_and_pie_rollback() {
    assert_eq!(
        COMBAT_MIX_INTENSITY_GOVERNOR_HASH_DOMAIN,
        b"unbound.audio.combat_mix_intensity_governor.v1"
    );

    let mut gov_a = CombatMixIntensityGovernor::new(combat_config()).expect("valid config");
    let mut gov_b = CombatMixIntensityGovernor::new(combat_config()).expect("valid config");
    let baseline_hash = gov_a.state_hash();
    assert_eq!(baseline_hash, gov_b.state_hash());

    gov_a.capture_pie_snapshot();

    let script = [
        (3_500_u16, 250_u32),
        (0, 250),
        (4_200, 300),
        (2_800, 400),
        (0, 1_200),
        (1_500, 150),
        (0, 800),
    ];

    for (impulse, dt) in script {
        gov_a.inject_impulse(impulse);
        gov_b.inject_impulse(impulse);
        let out_a = gov_a.step(dt);
        let out_b = gov_b.step(dt);
        assert_eq!(out_a, out_b);
        assert_eq!(gov_a.state_hash(), gov_b.state_hash());
    }
    assert_ne!(gov_a.state_hash(), baseline_hash);

    // Direct PIE reset zeroes dynamic state while preserving config.
    gov_a.reset_for_pie();
    assert_eq!(gov_a.state_hash(), baseline_hash);
    assert_eq!(gov_a.config(), &combat_config());

    // Mutate again and verify PieParticipant::restore_pie_snapshot restores exact baseline hash.
    gov_a.inject_impulse(9_500);
    let _ = gov_a.step(600);
    assert_ne!(gov_a.state_hash(), baseline_hash);

    gov_a.restore_pie_snapshot();
    assert_eq!(gov_a.state_hash(), baseline_hash);
    assert_eq!(gov_a.participant_name(), "combat_mix_intensity_governor");

    // Calling reset_pie_state through trait also restores clean baseline.
    gov_a.inject_impulse(4_000);
    let _ = gov_a.step(200);
    assert_ne!(gov_a.state_hash(), baseline_hash);
    gov_a.reset_pie_state();
    assert_eq!(gov_a.state_hash(), baseline_hash);
}
