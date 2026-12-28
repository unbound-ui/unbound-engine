use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// Domain separator for [`SegmentedHealthShieldBarAnimator::state_hash`].
pub const SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.segmented_health_shield_bar_animator.v1";

/// PIE participant name for [`SegmentedHealthShieldBarAnimator`].
pub const SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_PIE_PARTICIPANT_NAME: &str =
    "ui_segmented_health_shield_bar_animator";

/// Maximum fill ratio in basis points (`100.00%`).
pub const BAR_FILL_MAX_BPS: u16 = 10_000;

/// Default HP represented by one full health bar segment.
pub const DEFAULT_SEGMENT_UNIT_HP: u64 = 250;

/// Default delay in milliseconds before the trailing damage ghost bar starts draining.
pub const DEFAULT_GHOST_HOLD_MS: u32 = 300;

/// Default ghost bar drain speed in basis points per second (`40.00% / s`).
pub const DEFAULT_GHOST_DRAIN_BPS_PER_SEC: u32 = 4_000;

/// Default low-health danger threshold in basis points (`25.00%`).
pub const DEFAULT_LOW_HEALTH_THRESHOLD_BPS: u16 = 2_500;

/// Default full triangle-wave danger pulse period in milliseconds.
pub const DEFAULT_DANGER_PULSE_PERIOD_MS: u32 = 1_000;

/// Default duration in milliseconds of the shield-break flash indicator.
pub const DEFAULT_SHIELD_BREAK_FLASH_MS: u32 = 400;

/// Default maximum number of units tracked concurrently.
pub const DEFAULT_MAX_BAR_UNITS: usize = 128;

/// Stable identifier for a unit whose health and shield bar is animated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BarUnitId(pub u64);

/// Static configuration for [`SegmentedHealthShieldBarAnimator`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BarAnimatorConfig {
    /// HP value represented by one full segment (`> 0`).
    pub segment_unit_hp: u64,
    /// Hold duration in milliseconds after damage before the ghost bar begins draining.
    pub ghost_hold_ms: u32,
    /// Ghost bar drain speed in basis points per second (`> 0`).
    pub ghost_drain_bps_per_sec: u32,
    /// Low-health danger threshold in basis points (`0..=10_000`).
    pub low_health_threshold_bps: u16,
    /// Full triangle-wave pulse period in milliseconds (`> 0`).
    pub danger_pulse_period_ms: u32,
    /// Shield-break flash duration in milliseconds triggered when shield drops from `> 0` to `0`.
    pub shield_break_flash_ms: u32,
    /// Maximum number of tracked units (`> 0`).
    pub max_units: usize,
}

impl Default for BarAnimatorConfig {
    fn default() -> Self {
        Self {
            segment_unit_hp: DEFAULT_SEGMENT_UNIT_HP,
            ghost_hold_ms: DEFAULT_GHOST_HOLD_MS,
            ghost_drain_bps_per_sec: DEFAULT_GHOST_DRAIN_BPS_PER_SEC,
            low_health_threshold_bps: DEFAULT_LOW_HEALTH_THRESHOLD_BPS,
            danger_pulse_period_ms: DEFAULT_DANGER_PULSE_PERIOD_MS,
            shield_break_flash_ms: DEFAULT_SHIELD_BREAK_FLASH_MS,
            max_units: DEFAULT_MAX_BAR_UNITS,
        }
    }
}

impl BarAnimatorConfig {
    /// Validates all configuration invariants.
    pub fn validate(&self) -> Result<(), BarAnimatorError> {
        if self.segment_unit_hp == 0 {
            return Err(BarAnimatorError::InvalidConfig(
                "segment_unit_hp must be > 0",
            ));
        }
        if self.ghost_drain_bps_per_sec == 0 {
            return Err(BarAnimatorError::InvalidConfig(
                "ghost_drain_bps_per_sec must be > 0",
            ));
        }
        if self.danger_pulse_period_ms == 0 {
            return Err(BarAnimatorError::InvalidConfig(
                "danger_pulse_period_ms must be > 0",
            ));
        }
        if self.low_health_threshold_bps > BAR_FILL_MAX_BPS {
            return Err(BarAnimatorError::InvalidConfig(
                "low_health_threshold_bps must be <= 10_000",
            ));
        }
        if self.max_units == 0 {
            return Err(BarAnimatorError::InvalidConfig("max_units must be > 0"));
        }
        Ok(())
    }
}

/// Authoritative vital sample pushed into [`SegmentedHealthShieldBarAnimator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BarVitalSample {
    /// Current health points (clamped to `max_hp` when computing fill ratio and segments).
    pub hp: u64,
    /// Maximum health points (`> 0`).
    pub max_hp: u64,
    /// Current shield points (clamped to `max_shield` when `max_shield > 0`).
    pub shield: u64,
    /// Maximum shield points (`0` means unit has no shield capacity).
    pub max_shield: u64,
}

impl BarVitalSample {
    /// Constructs a [`BarVitalSample`].
    #[must_use]
    pub const fn new(hp: u64, max_hp: u64, shield: u64, max_shield: u64) -> Self {
        Self {
            hp,
            max_hp,
            shield,
            max_shield,
        }
    }
}

/// Deterministic render-ready snapshot of a single unit's segmented health and shield bar.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HealthShieldBarSnapshot {
    /// Unit identifier.
    pub unit_id: BarUnitId,
    /// Current health fill ratio in basis points (`0..=10_000`).
    pub hp_fill_bps: u16,
    /// Trailing damage ghost fill ratio in basis points (`hp_fill_bps..=10_000`).
    pub ghost_fill_bps: u16,
    /// Current shield fill ratio in basis points (`0..=10_000`).
    pub shield_fill_bps: u16,
    /// Number of completely filled HP segments (`floor(clamped_hp / segment_unit_hp)`).
    pub full_segments: u32,
    /// Total number of HP segments (`ceil(max_hp / segment_unit_hp)`).
    pub total_segments: u32,
    /// Low-health danger triangle-wave pulse intensity in basis points (`0..=10_000`).
    pub danger_pulse_bps: u16,
    /// Whether the shield-break transient flash is currently active.
    pub shield_break_flash_active: bool,
}

/// Error returned by [`SegmentedHealthShieldBarAnimator`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BarAnimatorError {
    /// Configuration violated domain invariants.
    InvalidConfig(&'static str),
    /// Adding a new unit would exceed [`BarAnimatorConfig::max_units`].
    CapacityExceeded,
    /// Vital sample violated domain invariants (e.g. `max_hp == 0`).
    InvalidVitalSample(&'static str),
}

impl fmt::Display for BarAnimatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid bar animator config: {msg}"),
            Self::CapacityExceeded => f.write_str("bar animator unit capacity exceeded"),
            Self::InvalidVitalSample(msg) => write!(f, "invalid bar vital sample: {msg}"),
        }
    }
}

impl std::error::Error for BarAnimatorError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UnitBarState {
    hp: u64,
    max_hp: u64,
    shield: u64,
    max_shield: u64,
    hp_fill_bps: u16,
    ghost_fill_bps: u16,
    shield_fill_bps: u16,
    ghost_hold_remaining_ms: u32,
    danger_pulse_elapsed_ms: u32,
    shield_break_flash_remaining_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BarAnimatorPieSnapshot {
    config: BarAnimatorConfig,
    units: BTreeMap<BarUnitId, UnitBarState>,
}

/// Deterministic pure-integer segmented health & shield bar animator with delayed damage ghost
/// trails, heal snap-up, low-health triangle-wave danger pulse, and shield-break flash timers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentedHealthShieldBarAnimator {
    config: BarAnimatorConfig,
    units: BTreeMap<BarUnitId, UnitBarState>,
    pie_snapshot: Option<BarAnimatorPieSnapshot>,
}

impl SegmentedHealthShieldBarAnimator {
    /// Creates a new animator after validating [`BarAnimatorConfig`].
    pub fn new(config: BarAnimatorConfig) -> Result<Self, BarAnimatorError> {
        config.validate()?;
        Ok(Self {
            config,
            units: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable animator configuration.
    #[must_use]
    pub const fn config(&self) -> &BarAnimatorConfig {
        &self.config
    }

    /// Returns the number of currently tracked units.
    #[must_use]
    pub fn unit_count(&self) -> usize {
        self.units.len()
    }

    /// Removes a unit from tracking, returning `true` if it existed.
    pub fn remove_unit(&mut self, unit_id: BarUnitId) -> bool {
        self.units.remove(&unit_id).is_some()
    }

    /// Pushes an authoritative vital sample for `unit_id`.
    ///
    /// - Rejects `sample.max_hp == 0` with [`BarAnimatorError::InvalidVitalSample`].
    /// - Rejects inserting a new unit when at [`BarAnimatorConfig::max_units`] with
    ///   [`BarAnimatorError::CapacityExceeded`].
    /// - On HP drop (`hp_fill_bps < prev_hp_fill_bps`), preserves the higher trailing ghost fill
    ///   and refreshes `ghost_hold_ms`.
    /// - On healing above or up to `ghost_fill_bps`, snaps `ghost_fill_bps` up to `hp_fill_bps`
    ///   and clears any remaining hold timer.
    /// - On shield drop from `> 0` to `0`, triggers `shield_break_flash_ms`.
    pub fn push_sample(
        &mut self,
        unit_id: BarUnitId,
        sample: BarVitalSample,
    ) -> Result<(), BarAnimatorError> {
        if sample.max_hp == 0 {
            return Err(BarAnimatorError::InvalidVitalSample("max_hp must be > 0"));
        }

        let hp_clamped = sample.hp.min(sample.max_hp);
        let hp_fill_bps = compute_fill_bps(hp_clamped, sample.max_hp);
        let (shield_clamped, shield_fill_bps) = if sample.max_shield == 0 {
            (0u64, 0u16)
        } else {
            let clamped = sample.shield.min(sample.max_shield);
            (clamped, compute_fill_bps(clamped, sample.max_shield))
        };

        if let Some(entry) = self.units.get_mut(&unit_id) {
            let prev_hp_fill_bps = entry.hp_fill_bps;
            let prev_shield = entry.shield;

            entry.hp = hp_clamped;
            entry.max_hp = sample.max_hp;
            entry.shield = shield_clamped;
            entry.max_shield = sample.max_shield;
            entry.hp_fill_bps = hp_fill_bps;
            entry.shield_fill_bps = shield_fill_bps;

            if hp_fill_bps < prev_hp_fill_bps {
                entry.ghost_fill_bps = entry.ghost_fill_bps.max(prev_hp_fill_bps);
                entry.ghost_hold_remaining_ms = self.config.ghost_hold_ms;
            } else if hp_fill_bps >= entry.ghost_fill_bps {
                entry.ghost_fill_bps = hp_fill_bps;
                entry.ghost_hold_remaining_ms = 0;
            }

            if prev_shield > 0 && shield_clamped == 0 {
                entry.shield_break_flash_remaining_ms = self.config.shield_break_flash_ms;
            }

            if !is_low_health(hp_fill_bps, self.config.low_health_threshold_bps) {
                entry.danger_pulse_elapsed_ms = 0;
            }

            return Ok(());
        }

        if self.units.len() >= self.config.max_units {
            return Err(BarAnimatorError::CapacityExceeded);
        }

        self.units.insert(
            unit_id,
            UnitBarState {
                hp: hp_clamped,
                max_hp: sample.max_hp,
                shield: shield_clamped,
                max_shield: sample.max_shield,
                hp_fill_bps,
                ghost_fill_bps: hp_fill_bps,
                shield_fill_bps,
                ghost_hold_remaining_ms: 0,
                danger_pulse_elapsed_ms: 0,
                shield_break_flash_remaining_ms: 0,
            },
        );

        Ok(())
    }

    /// Advances all tracked bar animations by `dt_ms` milliseconds and returns deterministic
    /// snapshots ordered strictly by ascending [`BarUnitId`].
    pub fn advance(&mut self, dt_ms: u32) -> Vec<HealthShieldBarSnapshot> {
        let low_threshold = self.config.low_health_threshold_bps;
        let pulse_period = self.config.danger_pulse_period_ms;
        let drain_rate = self.config.ghost_drain_bps_per_sec;
        let segment_unit_hp = self.config.segment_unit_hp;

        let mut snapshots = Vec::with_capacity(self.units.len());

        for (&unit_id, entry) in &mut self.units {
            if entry.ghost_fill_bps > entry.hp_fill_bps {
                if dt_ms <= entry.ghost_hold_remaining_ms {
                    entry.ghost_hold_remaining_ms -= dt_ms;
                } else {
                    let drain_ms = dt_ms - entry.ghost_hold_remaining_ms;
                    entry.ghost_hold_remaining_ms = 0;
                    let drain_bps = ((u128::from(drain_rate) * u128::from(drain_ms)) / 1_000)
                        .min(u128::from(BAR_FILL_MAX_BPS))
                        as u16;
                    entry.ghost_fill_bps = entry
                        .ghost_fill_bps
                        .saturating_sub(drain_bps)
                        .max(entry.hp_fill_bps);
                }
            } else {
                entry.ghost_fill_bps = entry.hp_fill_bps;
                entry.ghost_hold_remaining_ms = 0;
            }

            entry.shield_break_flash_remaining_ms =
                entry.shield_break_flash_remaining_ms.saturating_sub(dt_ms);

            if entry.hp_fill_bps > 0 && entry.hp_fill_bps <= low_threshold {
                let next_phase = (u64::from(entry.danger_pulse_elapsed_ms) + u64::from(dt_ms))
                    % u64::from(pulse_period);
                entry.danger_pulse_elapsed_ms = next_phase as u32;
            } else {
                entry.danger_pulse_elapsed_ms = 0;
            }

            snapshots.push(build_snapshot(
                unit_id,
                *entry,
                segment_unit_hp,
                low_threshold,
                pulse_period,
            ));
        }

        snapshots
    }

    /// Returns the current [`HealthShieldBarSnapshot`] for `unit_id`, if tracked.
    #[must_use]
    pub fn snapshot(&self, unit_id: BarUnitId) -> Option<HealthShieldBarSnapshot> {
        self.units.get(&unit_id).map(|&entry| {
            build_snapshot(
                unit_id,
                entry,
                self.config.segment_unit_hp,
                self.config.low_health_threshold_bps,
                self.config.danger_pulse_period_ms,
            )
        })
    }

    /// Computes a domain-separated deterministic BLAKE3 digest over configuration and all unit
    /// states in ascending [`BarUnitId`] order.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_STATE_HASH_DOMAIN);

        hasher.write_u64(self.config.segment_unit_hp);
        hasher.write_u32(self.config.ghost_hold_ms);
        hasher.write_u32(self.config.ghost_drain_bps_per_sec);
        hasher.write_u32(u32::from(self.config.low_health_threshold_bps));
        hasher.write_u32(self.config.danger_pulse_period_ms);
        hasher.write_u32(self.config.shield_break_flash_ms);
        hasher.write_u64(self.config.max_units as u64);

        hasher.write_u64(self.units.len() as u64);
        for (&unit_id, entry) in &self.units {
            hasher.write_u64(unit_id.0);
            hasher.write_u64(entry.hp);
            hasher.write_u64(entry.max_hp);
            hasher.write_u64(entry.shield);
            hasher.write_u64(entry.max_shield);
            hasher.write_u32(u32::from(entry.hp_fill_bps));
            hasher.write_u32(u32::from(entry.ghost_fill_bps));
            hasher.write_u32(u32::from(entry.shield_fill_bps));
            hasher.write_u32(entry.ghost_hold_remaining_ms);
            hasher.write_u32(entry.danger_pulse_elapsed_ms);
            hasher.write_u32(entry.shield_break_flash_remaining_ms);
        }

        hasher.finalize()
    }

    /// Returns [`Self::state_hash`] formatted as lowercase hexadecimal.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    /// Clears all tracked unit bar states while preserving the immutable [`BarAnimatorConfig`].
    pub fn reset_for_pie(&mut self) {
        self.units.clear();
    }
}

#[inline]
const fn is_low_health(hp_fill_bps: u16, threshold_bps: u16) -> bool {
    hp_fill_bps > 0 && hp_fill_bps <= threshold_bps
}

impl PieParticipant for SegmentedHealthShieldBarAnimator {
    fn participant_name(&self) -> &'static str {
        SEGMENTED_HEALTH_SHIELD_BAR_ANIMATOR_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(BarAnimatorPieSnapshot {
            config: self.config.clone(),
            units: self.units.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.units = snapshot.units;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[inline]
fn compute_fill_bps(current: u64, max: u64) -> u16 {
    if max == 0 {
        return 0;
    }
    let clamped = current.min(max);
    ((u128::from(clamped) * u128::from(BAR_FILL_MAX_BPS)) / u128::from(max)) as u16
}

#[inline]
fn compute_triangle_pulse_bps(elapsed_ms: u32, period_ms: u32) -> u16 {
    if period_ms == 0 {
        return 0;
    }
    let phase = u128::from(elapsed_ms % period_ms);
    let period = u128::from(period_ms);
    let twice_max = 2 * u128::from(BAR_FILL_MAX_BPS);
    let value = if phase * 2 <= period {
        (phase * twice_max) / period
    } else {
        ((period - phase) * twice_max) / period
    };
    value.min(u128::from(BAR_FILL_MAX_BPS)) as u16
}

#[inline]
fn build_snapshot(
    unit_id: BarUnitId,
    entry: UnitBarState,
    segment_unit_hp: u64,
    low_health_threshold_bps: u16,
    danger_pulse_period_ms: u32,
) -> HealthShieldBarSnapshot {
    let full_segments = (entry.hp / segment_unit_hp).min(u64::from(u32::MAX)) as u32;
    let total_segments = entry
        .max_hp
        .div_ceil(segment_unit_hp)
        .min(u64::from(u32::MAX)) as u32;
    let danger_pulse_bps = if entry.hp_fill_bps > 0 && entry.hp_fill_bps <= low_health_threshold_bps
    {
        compute_triangle_pulse_bps(entry.danger_pulse_elapsed_ms, danger_pulse_period_ms)
    } else {
        0
    };

    HealthShieldBarSnapshot {
        unit_id,
        hp_fill_bps: entry.hp_fill_bps,
        ghost_fill_bps: entry.ghost_fill_bps,
        shield_fill_bps: entry.shield_fill_bps,
        full_segments,
        total_segments,
        danger_pulse_bps,
        shield_break_flash_active: entry.shield_break_flash_remaining_ms > 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_invalid_parameters() {
        let cfg = BarAnimatorConfig {
            segment_unit_hp: 0,
            ..BarAnimatorConfig::default()
        };
        assert!(matches!(
            SegmentedHealthShieldBarAnimator::new(cfg),
            Err(BarAnimatorError::InvalidConfig(_))
        ));

        let cfg = BarAnimatorConfig {
            ghost_drain_bps_per_sec: 0,
            ..BarAnimatorConfig::default()
        };
        assert!(matches!(
            SegmentedHealthShieldBarAnimator::new(cfg),
            Err(BarAnimatorError::InvalidConfig(_))
        ));

        let cfg = BarAnimatorConfig {
            danger_pulse_period_ms: 0,
            ..BarAnimatorConfig::default()
        };
        assert!(matches!(
            SegmentedHealthShieldBarAnimator::new(cfg),
            Err(BarAnimatorError::InvalidConfig(_))
        ));

        let cfg = BarAnimatorConfig {
            low_health_threshold_bps: 10_001,
            ..BarAnimatorConfig::default()
        };
        assert!(matches!(
            SegmentedHealthShieldBarAnimator::new(cfg),
            Err(BarAnimatorError::InvalidConfig(_))
        ));

        let cfg = BarAnimatorConfig {
            max_units: 0,
            ..BarAnimatorConfig::default()
        };
        assert!(matches!(
            SegmentedHealthShieldBarAnimator::new(cfg),
            Err(BarAnimatorError::InvalidConfig(_))
        ));
    }

    #[test]
    fn u64_max_vitals_and_zero_max_shield_never_overflow_or_div_zero() {
        let cfg = BarAnimatorConfig::default();
        let mut animator = SegmentedHealthShieldBarAnimator::new(cfg).expect("valid config");

        assert!(matches!(
            animator.push_sample(BarUnitId(1), BarVitalSample::new(0, 0, 0, 0)),
            Err(BarAnimatorError::InvalidVitalSample(_))
        ));

        animator
            .push_sample(
                BarUnitId(1),
                BarVitalSample::new(u64::MAX, u64::MAX, 500, 0),
            )
            .expect("valid sample");

        let snap = animator.snapshot(BarUnitId(1)).expect("unit snapshot");
        assert_eq!(snap.hp_fill_bps, BAR_FILL_MAX_BPS);
        assert_eq!(snap.ghost_fill_bps, BAR_FILL_MAX_BPS);
        assert_eq!(snap.shield_fill_bps, 0);
        assert_eq!(snap.full_segments, u32::MAX);
        assert_eq!(snap.total_segments, u32::MAX);

        // Drop HP to half of u64::MAX and verify no overflow.
        animator
            .push_sample(
                BarUnitId(1),
                BarVitalSample::new(u64::MAX / 2, u64::MAX, 0, 0),
            )
            .expect("valid sample");
        let after_hit = animator.snapshot(BarUnitId(1)).expect("unit snapshot");
        assert_eq!(after_hit.hp_fill_bps, 4_999);
        assert_eq!(after_hit.ghost_fill_bps, BAR_FILL_MAX_BPS);
    }

    #[test]
    fn triangle_wave_pulse_peaks_at_half_period_and_returns_to_zero() {
        assert_eq!(compute_triangle_pulse_bps(0, 1_000), 0);
        assert_eq!(compute_triangle_pulse_bps(250, 1_000), 5_000);
        assert_eq!(compute_triangle_pulse_bps(500, 1_000), 10_000);
        assert_eq!(compute_triangle_pulse_bps(750, 1_000), 5_000);
        assert_eq!(compute_triangle_pulse_bps(1_000, 1_000), 0);
    }

    #[test]
    fn unit_pie_reset_restores_initial_state_hash() {
        let cfg = BarAnimatorConfig::default();
        let fresh = SegmentedHealthShieldBarAnimator::new(cfg.clone()).expect("valid config");
        let mut animator = SegmentedHealthShieldBarAnimator::new(cfg).expect("valid config");

        animator
            .push_sample(BarUnitId(7), BarVitalSample::new(1_000, 1_000, 200, 200))
            .expect("insert");
        animator
            .push_sample(BarUnitId(7), BarVitalSample::new(200, 1_000, 0, 200))
            .expect("damage");
        let _ = animator.advance(150);
        assert_ne!(animator.state_hash(), fresh.state_hash());

        animator.reset_for_pie();
        assert_eq!(animator.unit_count(), 0);
        assert!(animator.snapshot(BarUnitId(7)).is_none());
        assert_eq!(animator.state_hash(), fresh.state_hash());
    }
}
