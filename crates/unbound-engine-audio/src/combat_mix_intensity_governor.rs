use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const COMBAT_MIX_INTENSITY_GOVERNOR_HASH_DOMAIN: &[u8] =
    b"unbound.audio.combat_mix_intensity_governor.v1";

pub const MAX_INTENSITY_BPS: u16 = 10_000;
pub const DEFAULT_ALERT_THRESHOLD_BPS: u16 = 2_000;
pub const DEFAULT_SKIRMISH_THRESHOLD_BPS: u16 = 5_000;
pub const DEFAULT_CLIMAX_THRESHOLD_BPS: u16 = 8_000;
pub const DEFAULT_TIER_HYSTERESIS_BPS: u16 = 500;
pub const DEFAULT_ATTACK_BPS_PER_SEC: u32 = 4_000;
pub const DEFAULT_RELEASE_BPS_PER_SEC: u32 = 1_500;
pub const DEFAULT_RAW_DECAY_BPS_PER_SEC: u32 = 1_200;
pub const DEFAULT_HOLD_PEAK_MS: u32 = 1_500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MixBusRole {
    Music,
    CombatSfx,
    Ambient,
    Dialogue,
}

impl MixBusRole {
    pub const ALL: [Self; 4] = [Self::Music, Self::CombatSfx, Self::Ambient, Self::Dialogue];

    #[must_use]
    const fn discriminant_u8(self) -> u8 {
        match self {
            Self::Music => 0,
            Self::CombatSfx => 1,
            Self::Ambient => 2,
            Self::Dialogue => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum CombatMixTier {
    #[default]
    Calm,
    Alert,
    Skirmish,
    Climax,
}

impl CombatMixTier {
    #[must_use]
    const fn discriminant_u8(self) -> u8 {
        match self {
            Self::Calm => 0,
            Self::Alert => 1,
            Self::Skirmish => 2,
            Self::Climax => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombatMixGovernorConfig {
    pub alert_threshold_bps: u16,
    pub skirmish_threshold_bps: u16,
    pub climax_threshold_bps: u16,
    pub tier_hysteresis_bps: u16,
    pub attack_bps_per_sec: u32,
    pub release_bps_per_sec: u32,
    pub raw_decay_bps_per_sec: u32,
    pub hold_peak_ms: u32,
    /// 各总线在 Climax 满强度下的目标增益偏移（mdb，如 Ambient = -9000 mdb）
    pub climax_bus_offset_mdb: BTreeMap<MixBusRole, i32>,
}

impl Default for CombatMixGovernorConfig {
    fn default() -> Self {
        let mut climax_bus_offset_mdb = BTreeMap::new();
        climax_bus_offset_mdb.insert(MixBusRole::Music, 2_000);
        climax_bus_offset_mdb.insert(MixBusRole::CombatSfx, 1_500);
        climax_bus_offset_mdb.insert(MixBusRole::Ambient, -9_000);
        climax_bus_offset_mdb.insert(MixBusRole::Dialogue, -3_000);

        Self {
            alert_threshold_bps: DEFAULT_ALERT_THRESHOLD_BPS,
            skirmish_threshold_bps: DEFAULT_SKIRMISH_THRESHOLD_BPS,
            climax_threshold_bps: DEFAULT_CLIMAX_THRESHOLD_BPS,
            tier_hysteresis_bps: DEFAULT_TIER_HYSTERESIS_BPS,
            attack_bps_per_sec: DEFAULT_ATTACK_BPS_PER_SEC,
            release_bps_per_sec: DEFAULT_RELEASE_BPS_PER_SEC,
            raw_decay_bps_per_sec: DEFAULT_RAW_DECAY_BPS_PER_SEC,
            hold_peak_ms: DEFAULT_HOLD_PEAK_MS,
            climax_bus_offset_mdb,
        }
    }
}

impl CombatMixGovernorConfig {
    pub fn validate(&self) -> Result<(), CombatMixError> {
        if self.alert_threshold_bps == 0 {
            return Err(CombatMixError::InvalidConfig(
                "alert_threshold_bps must be > 0",
            ));
        }
        if self.alert_threshold_bps >= self.skirmish_threshold_bps {
            return Err(CombatMixError::InvalidConfig(
                "alert_threshold_bps must be < skirmish_threshold_bps",
            ));
        }
        if self.skirmish_threshold_bps >= self.climax_threshold_bps {
            return Err(CombatMixError::InvalidConfig(
                "skirmish_threshold_bps must be < climax_threshold_bps",
            ));
        }
        if self.climax_threshold_bps > MAX_INTENSITY_BPS {
            return Err(CombatMixError::InvalidConfig(
                "climax_threshold_bps must be <= 10_000",
            ));
        }
        if self.tier_hysteresis_bps >= self.alert_threshold_bps {
            return Err(CombatMixError::InvalidConfig(
                "tier_hysteresis_bps must be < alert_threshold_bps",
            ));
        }
        if self.attack_bps_per_sec == 0 {
            return Err(CombatMixError::InvalidConfig(
                "attack_bps_per_sec must be > 0",
            ));
        }
        if self.release_bps_per_sec == 0 {
            return Err(CombatMixError::InvalidConfig(
                "release_bps_per_sec must be > 0",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombatMixOutput {
    pub raw_intensity_bps: u16,
    pub smoothed_intensity_bps: u16,
    pub active_tier: CombatMixTier,
    pub bus_offsets_mdb: BTreeMap<MixBusRole, i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CombatMixError {
    InvalidConfig(&'static str),
}

impl fmt::Display for CombatMixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => {
                write!(f, "invalid combat mix governor config: {reason}")
            }
        }
    }
}

impl std::error::Error for CombatMixError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CombatMixPieSnapshot {
    config: CombatMixGovernorConfig,
    raw_intensity_bps: u16,
    smoothed_intensity_bps: u16,
    remaining_hold_peak_ms: u32,
    active_tier: CombatMixTier,
    bus_offsets_mdb: BTreeMap<MixBusRole, i32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombatMixIntensityGovernor {
    config: CombatMixGovernorConfig,
    raw_intensity_bps: u16,
    smoothed_intensity_bps: u16,
    remaining_hold_peak_ms: u32,
    active_tier: CombatMixTier,
    bus_offsets_mdb: BTreeMap<MixBusRole, i32>,
    pie_snapshot: Option<CombatMixPieSnapshot>,
}

impl Default for CombatMixIntensityGovernor {
    fn default() -> Self {
        let config = CombatMixGovernorConfig::default();
        let bus_offsets_mdb = compute_bus_offsets(&config.climax_bus_offset_mdb, 0);
        Self {
            config,
            raw_intensity_bps: 0,
            smoothed_intensity_bps: 0,
            remaining_hold_peak_ms: 0,
            active_tier: CombatMixTier::Calm,
            bus_offsets_mdb,
            pie_snapshot: None,
        }
    }
}

impl CombatMixIntensityGovernor {
    pub fn new(config: CombatMixGovernorConfig) -> Result<Self, CombatMixError> {
        config.validate()?;
        let bus_offsets_mdb = compute_bus_offsets(&config.climax_bus_offset_mdb, 0);
        Ok(Self {
            config,
            raw_intensity_bps: 0,
            smoothed_intensity_bps: 0,
            remaining_hold_peak_ms: 0,
            active_tier: CombatMixTier::Calm,
            bus_offsets_mdb,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &CombatMixGovernorConfig {
        &self.config
    }

    #[must_use]
    pub const fn remaining_hold_peak_ms(&self) -> u32 {
        self.remaining_hold_peak_ms
    }

    pub fn inject_impulse(&mut self, impulse_bps: u16) {
        if impulse_bps == 0 {
            return;
        }
        self.raw_intensity_bps = self
            .raw_intensity_bps
            .saturating_add(impulse_bps)
            .min(MAX_INTENSITY_BPS);
        self.remaining_hold_peak_ms = self.config.hold_peak_ms;
    }

    pub fn step(&mut self, dt_ms: u32) -> CombatMixOutput {
        if dt_ms > 0 {
            let decay_dt_ms = if self.remaining_hold_peak_ms >= dt_ms {
                self.remaining_hold_peak_ms -= dt_ms;
                0
            } else {
                let remaining = dt_ms - self.remaining_hold_peak_ms;
                self.remaining_hold_peak_ms = 0;
                remaining
            };

            if decay_dt_ms > 0 && self.raw_intensity_bps > 0 {
                let raw_decay =
                    scaled_rate_delta_bps(self.config.raw_decay_bps_per_sec, decay_dt_ms);
                self.raw_intensity_bps = self.raw_intensity_bps.saturating_sub(raw_decay);
            }

            let target = self.raw_intensity_bps;
            if self.smoothed_intensity_bps < target {
                let attack_delta = scaled_rate_delta_bps(self.config.attack_bps_per_sec, dt_ms);
                self.smoothed_intensity_bps = self
                    .smoothed_intensity_bps
                    .saturating_add(attack_delta)
                    .min(target);
            } else if self.smoothed_intensity_bps > target {
                let release_delta = scaled_rate_delta_bps(self.config.release_bps_per_sec, dt_ms);
                self.smoothed_intensity_bps = self
                    .smoothed_intensity_bps
                    .saturating_sub(release_delta)
                    .max(target);
            }
        }

        self.active_tier =
            evaluate_hysteresis_tier(self.active_tier, self.smoothed_intensity_bps, &self.config);
        self.bus_offsets_mdb = compute_bus_offsets(
            &self.config.climax_bus_offset_mdb,
            self.smoothed_intensity_bps,
        );

        self.current_output()
    }

    #[must_use]
    pub fn current_output(&self) -> CombatMixOutput {
        CombatMixOutput {
            raw_intensity_bps: self.raw_intensity_bps,
            smoothed_intensity_bps: self.smoothed_intensity_bps,
            active_tier: self.active_tier,
            bus_offsets_mdb: self.bus_offsets_mdb.clone(),
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(COMBAT_MIX_INTENSITY_GOVERNOR_HASH_DOMAIN);

        hasher.write_u32(u32::from(self.config.alert_threshold_bps));
        hasher.write_u32(u32::from(self.config.skirmish_threshold_bps));
        hasher.write_u32(u32::from(self.config.climax_threshold_bps));
        hasher.write_u32(u32::from(self.config.tier_hysteresis_bps));
        hasher.write_u32(self.config.attack_bps_per_sec);
        hasher.write_u32(self.config.release_bps_per_sec);
        hasher.write_u32(self.config.raw_decay_bps_per_sec);
        hasher.write_u32(self.config.hold_peak_ms);

        hasher.write_u64(self.config.climax_bus_offset_mdb.len() as u64);
        for (&role, &offset_mdb) in &self.config.climax_bus_offset_mdb {
            hasher.write_u32(u32::from(role.discriminant_u8()));
            hasher.write_i32(offset_mdb);
        }

        hasher.write_u32(u32::from(self.raw_intensity_bps));
        hasher.write_u32(u32::from(self.smoothed_intensity_bps));
        hasher.write_u32(self.remaining_hold_peak_ms);
        hasher.write_u32(u32::from(self.active_tier.discriminant_u8()));

        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.raw_intensity_bps = 0;
        self.smoothed_intensity_bps = 0;
        self.remaining_hold_peak_ms = 0;
        self.active_tier = CombatMixTier::Calm;
        self.bus_offsets_mdb = compute_bus_offsets(&self.config.climax_bus_offset_mdb, 0);
    }
}

impl PieParticipant for CombatMixIntensityGovernor {
    fn participant_name(&self) -> &'static str {
        "combat_mix_intensity_governor"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CombatMixPieSnapshot {
            config: self.config.clone(),
            raw_intensity_bps: self.raw_intensity_bps,
            smoothed_intensity_bps: self.smoothed_intensity_bps,
            remaining_hold_peak_ms: self.remaining_hold_peak_ms,
            active_tier: self.active_tier,
            bus_offsets_mdb: self.bus_offsets_mdb.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.raw_intensity_bps = snapshot.raw_intensity_bps;
            self.smoothed_intensity_bps = snapshot.smoothed_intensity_bps;
            self.remaining_hold_peak_ms = snapshot.remaining_hold_peak_ms;
            self.active_tier = snapshot.active_tier;
            self.bus_offsets_mdb = snapshot.bus_offsets_mdb;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
fn scaled_rate_delta_bps(rate_bps_per_sec: u32, dt_ms: u32) -> u16 {
    let delta = (u128::from(rate_bps_per_sec) * u128::from(dt_ms)) / 1_000;
    delta.min(u128::from(MAX_INTENSITY_BPS)) as u16
}

#[must_use]
fn compute_bus_offsets(
    climax_bus_offset_mdb: &BTreeMap<MixBusRole, i32>,
    smoothed_intensity_bps: u16,
) -> BTreeMap<MixBusRole, i32> {
    let mut offsets = BTreeMap::new();
    let intensity = i128::from(smoothed_intensity_bps);
    let denom = i128::from(MAX_INTENSITY_BPS);
    for (&role, &climax_mdb) in climax_bus_offset_mdb {
        let scaled = (i128::from(climax_mdb) * intensity) / denom;
        let clamped = scaled.clamp(i128::from(i32::MIN), i128::from(i32::MAX)) as i32;
        offsets.insert(role, clamped);
    }
    offsets
}

#[must_use]
fn evaluate_hysteresis_tier(
    current: CombatMixTier,
    smoothed_bps: u16,
    config: &CombatMixGovernorConfig,
) -> CombatMixTier {
    let alert_down = config
        .alert_threshold_bps
        .saturating_sub(config.tier_hysteresis_bps);
    let skirmish_down = config
        .skirmish_threshold_bps
        .saturating_sub(config.tier_hysteresis_bps);
    let climax_down = config
        .climax_threshold_bps
        .saturating_sub(config.tier_hysteresis_bps);

    match current {
        CombatMixTier::Calm => {
            if smoothed_bps >= config.climax_threshold_bps {
                CombatMixTier::Climax
            } else if smoothed_bps >= config.skirmish_threshold_bps {
                CombatMixTier::Skirmish
            } else if smoothed_bps >= config.alert_threshold_bps {
                CombatMixTier::Alert
            } else {
                CombatMixTier::Calm
            }
        }
        CombatMixTier::Alert => {
            if smoothed_bps >= config.climax_threshold_bps {
                CombatMixTier::Climax
            } else if smoothed_bps >= config.skirmish_threshold_bps {
                CombatMixTier::Skirmish
            } else if smoothed_bps < alert_down {
                CombatMixTier::Calm
            } else {
                CombatMixTier::Alert
            }
        }
        CombatMixTier::Skirmish => {
            if smoothed_bps >= config.climax_threshold_bps {
                CombatMixTier::Climax
            } else if smoothed_bps < alert_down {
                CombatMixTier::Calm
            } else if smoothed_bps < skirmish_down {
                CombatMixTier::Alert
            } else {
                CombatMixTier::Skirmish
            }
        }
        CombatMixTier::Climax => {
            if smoothed_bps < alert_down {
                CombatMixTier::Calm
            } else if smoothed_bps < skirmish_down {
                CombatMixTier::Alert
            } else if smoothed_bps < climax_down {
                CombatMixTier::Skirmish
            } else {
                CombatMixTier::Climax
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        CombatMixError, CombatMixGovernorConfig, CombatMixIntensityGovernor, CombatMixTier,
        MAX_INTENSITY_BPS, MixBusRole,
    };
    use unbound_engine_core::PieParticipant;

    #[test]
    fn invalid_configs_return_error_without_panicking() {
        let base = CombatMixGovernorConfig::default();

        let zero_alert = CombatMixGovernorConfig {
            alert_threshold_bps: 0,
            ..base.clone()
        };
        assert!(matches!(
            CombatMixIntensityGovernor::new(zero_alert),
            Err(CombatMixError::InvalidConfig(_))
        ));

        let non_monotonic_skirmish = CombatMixGovernorConfig {
            alert_threshold_bps: 5_000,
            skirmish_threshold_bps: 5_000,
            ..base.clone()
        };
        assert!(matches!(
            CombatMixIntensityGovernor::new(non_monotonic_skirmish),
            Err(CombatMixError::InvalidConfig(_))
        ));

        let non_monotonic_climax = CombatMixGovernorConfig {
            skirmish_threshold_bps: 8_000,
            climax_threshold_bps: 7_500,
            ..base.clone()
        };
        assert!(matches!(
            CombatMixIntensityGovernor::new(non_monotonic_climax),
            Err(CombatMixError::InvalidConfig(_))
        ));

        let over_max_climax = CombatMixGovernorConfig {
            climax_threshold_bps: MAX_INTENSITY_BPS + 1,
            ..base.clone()
        };
        assert!(matches!(
            CombatMixIntensityGovernor::new(over_max_climax),
            Err(CombatMixError::InvalidConfig(_))
        ));

        let hysteresis_ge_alert = CombatMixGovernorConfig {
            alert_threshold_bps: 2_000,
            tier_hysteresis_bps: 2_000,
            ..base.clone()
        };
        assert!(matches!(
            CombatMixIntensityGovernor::new(hysteresis_ge_alert),
            Err(CombatMixError::InvalidConfig(_))
        ));

        let zero_attack = CombatMixGovernorConfig {
            attack_bps_per_sec: 0,
            ..base.clone()
        };
        assert!(matches!(
            CombatMixIntensityGovernor::new(zero_attack),
            Err(CombatMixError::InvalidConfig(_))
        ));

        let zero_release = CombatMixGovernorConfig {
            release_bps_per_sec: 0,
            ..base
        };
        assert!(matches!(
            CombatMixIntensityGovernor::new(zero_release),
            Err(CombatMixError::InvalidConfig(_))
        ));
    }

    #[test]
    fn impulse_saturation_hold_peak_and_asymmetric_ramps() {
        let config = CombatMixGovernorConfig {
            alert_threshold_bps: 2_000,
            skirmish_threshold_bps: 5_000,
            climax_threshold_bps: 8_000,
            tier_hysteresis_bps: 500,
            attack_bps_per_sec: 4_000,
            release_bps_per_sec: 1_000,
            raw_decay_bps_per_sec: 2_000,
            hold_peak_ms: 1_000,
            ..CombatMixGovernorConfig::default()
        };
        let mut gov = CombatMixIntensityGovernor::new(config).expect("valid config");

        // Zero impulse must not arm hold_peak_ms.
        gov.inject_impulse(0);
        assert_eq!(gov.remaining_hold_peak_ms(), 0);
        assert_eq!(gov.current_output().raw_intensity_bps, 0);

        // Saturated addition clamps to 10_000 and arms hold_peak_ms.
        gov.inject_impulse(6_000);
        gov.inject_impulse(7_000);
        assert_eq!(gov.current_output().raw_intensity_bps, MAX_INTENSITY_BPS);
        assert_eq!(gov.remaining_hold_peak_ms(), 1_000);

        // During hold window (500ms), raw does not decay; smoothed ramps up by 2_000.
        let out_1 = gov.step(500);
        assert_eq!(out_1.raw_intensity_bps, 10_000);
        assert_eq!(out_1.smoothed_intensity_bps, 2_000);
        assert_eq!(out_1.active_tier, CombatMixTier::Alert);
        assert_eq!(gov.remaining_hold_peak_ms(), 500);

        // Crossing hold boundary (1_000ms = 500ms hold + 500ms decay):
        // raw decays by 1_000 to 9_000; smoothed attacks by 4_000 from 2_000 to 6_000.
        let out_2 = gov.step(1_000);
        assert_eq!(out_2.raw_intensity_bps, 9_000);
        assert_eq!(out_2.smoothed_intensity_bps, 6_000);
        assert_eq!(out_2.active_tier, CombatMixTier::Skirmish);
        assert_eq!(gov.remaining_hold_peak_ms(), 0);

        // Attack never overshoots raw target.
        let out_3 = gov.step(1_000);
        assert_eq!(out_3.raw_intensity_bps, 7_000);
        assert_eq!(out_3.smoothed_intensity_bps, 7_000);
        assert_eq!(out_3.active_tier, CombatMixTier::Skirmish);

        // Release ramps down slower (1_000 bps/s) than raw decay (2_000 bps/s).
        let out_4 = gov.step(1_000);
        assert_eq!(out_4.raw_intensity_bps, 5_000);
        assert_eq!(out_4.smoothed_intensity_bps, 6_000);
        assert_eq!(out_4.active_tier, CombatMixTier::Skirmish);
    }

    #[test]
    fn hysteresis_prevents_tier_pumping_and_bus_offsets_use_i128() {
        let mut climax_offsets = BTreeMap::new();
        climax_offsets.insert(MixBusRole::Ambient, -9_000);
        climax_offsets.insert(MixBusRole::Dialogue, i32::MIN);
        climax_offsets.insert(MixBusRole::CombatSfx, i32::MAX);

        let config = CombatMixGovernorConfig {
            alert_threshold_bps: 2_000,
            skirmish_threshold_bps: 5_000,
            climax_threshold_bps: 8_000,
            tier_hysteresis_bps: 500,
            attack_bps_per_sec: 10_000,
            release_bps_per_sec: 1_000,
            raw_decay_bps_per_sec: 10_000,
            hold_peak_ms: 0,
            climax_bus_offset_mdb: climax_offsets,
        };
        let mut gov = CombatMixIntensityGovernor::new(config).expect("valid config");

        gov.inject_impulse(8_000);
        let at_climax = gov.step(1_000);
        // Raw decays immediately to 0 (no hold), so let's instead test exact smoothed level:
        // Wait: step(1_000) decays raw to 0 BEFORE smoothed ramps!
        assert_eq!(at_climax.raw_intensity_bps, 0);
        assert_eq!(at_climax.smoothed_intensity_bps, 0);

        // Re-configure with hold_peak_ms = 1_000 so smoothed reaches 8_000 cleanly.
        let mut gov2 = CombatMixIntensityGovernor::new(CombatMixGovernorConfig {
            hold_peak_ms: 1_000,
            ..gov.config().clone()
        })
        .expect("valid config");

        gov2.inject_impulse(8_000);
        let peak = gov2.step(1_000);
        assert_eq!(peak.smoothed_intensity_bps, 8_000);
        assert_eq!(peak.active_tier, CombatMixTier::Climax);
        assert_eq!(
            peak.bus_offsets_mdb.get(&MixBusRole::Ambient),
            Some(&-7_200)
        );
        assert!(peak.bus_offsets_mdb.contains_key(&MixBusRole::Dialogue));
        assert!(peak.bus_offsets_mdb.contains_key(&MixBusRole::CombatSfx));

        // Drop smoothed by 500 to 7_500 (== climax_threshold - hysteresis): must stay Climax.
        let boundary = gov2.step(500);
        assert_eq!(boundary.smoothed_intensity_bps, 7_500);
        assert_eq!(boundary.active_tier, CombatMixTier::Climax);

        // Drop smoothed by 100 to 7_400 (< 7_500): must transition down to Skirmish.
        let dropped = gov2.step(100);
        assert_eq!(dropped.smoothed_intensity_bps, 7_400);
        assert_eq!(dropped.active_tier, CombatMixTier::Skirmish);
    }

    #[test]
    fn extreme_u32_dt_and_rates_never_overflow_or_panic() {
        let config = CombatMixGovernorConfig {
            attack_bps_per_sec: u32::MAX,
            release_bps_per_sec: u32::MAX,
            raw_decay_bps_per_sec: u32::MAX,
            hold_peak_ms: u32::MAX,
            ..CombatMixGovernorConfig::default()
        };
        let mut gov = CombatMixIntensityGovernor::new(config).expect("valid config");
        gov.inject_impulse(u16::MAX);
        let out = gov.step(u32::MAX);
        assert_eq!(out.raw_intensity_bps, MAX_INTENSITY_BPS);
        assert_eq!(out.smoothed_intensity_bps, MAX_INTENSITY_BPS);
        assert_eq!(out.active_tier, CombatMixTier::Climax);

        let out_after = gov.step(u32::MAX);
        assert_eq!(out_after.raw_intensity_bps, 0);
        assert_eq!(out_after.smoothed_intensity_bps, 0);
        assert_eq!(out_after.active_tier, CombatMixTier::Calm);
    }

    #[test]
    fn state_hash_determinism_and_pie_zero_residue() {
        let mut a = CombatMixIntensityGovernor::default();
        let mut b = CombatMixIntensityGovernor::default();
        let baseline = a.state_hash();
        assert_eq!(baseline, b.state_hash());

        a.capture_pie_snapshot();
        a.inject_impulse(9_000);
        b.inject_impulse(9_000);
        let out_a = a.step(750);
        let out_b = b.step(750);
        assert_eq!(out_a, out_b);
        assert_eq!(a.state_hash(), b.state_hash());
        assert_ne!(a.state_hash(), baseline);

        a.reset_for_pie();
        assert_eq!(a.state_hash(), baseline);
        assert_eq!(a.current_output().raw_intensity_bps, 0);
        assert_eq!(a.current_output().smoothed_intensity_bps, 0);
        assert_eq!(a.current_output().active_tier, CombatMixTier::Calm);
        assert_eq!(a.remaining_hold_peak_ms(), 0);
        assert!(a.current_output().bus_offsets_mdb.values().all(|&v| v == 0));

        a.inject_impulse(5_000);
        let _ = a.step(400);
        assert_ne!(a.state_hash(), baseline);

        a.restore_pie_snapshot();
        assert_eq!(a.state_hash(), baseline);
        assert_eq!(a.participant_name(), "combat_mix_intensity_governor");
    }
}
