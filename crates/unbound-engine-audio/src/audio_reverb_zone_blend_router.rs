//! Deterministic reverb zone transition & blend router using pure integer/fixed-point (bps)
//! arithmetic and ordered collections (`BTreeMap`/`BTreeSet`).
//!
//! When a listener traverses overlapping outdoor, indoor room, hall, or cavern acoustic zones,
//! [`AudioReverbZoneBlendRouter`] computes deterministic dry/wet gain ratios and normalized
//! per-bus reverb send weights with:
//! - Pure integer millimeter spatial distance attenuation (sphere and axis-aligned box volumes),
//! - Priority-ordered multi-zone overlap blending with optional exclusive lower-priority suppression,
//! - Asymmetric per-tick slew-rate limiting (attack/release slope clamping),
//! - Deterministic maximum active reverb bus quota pruning,
//! - Cross-step `blake3` [`AudioReverbZoneBlendRouter::state_digest`] verification, and
//! - Full zero-residue [`PieParticipant`] snapshot/reset/restore lifecycle.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for deterministic `blake3` state digests.
pub const AUDIO_REVERB_ZONE_BLEND_ROUTER_HASH_DOMAIN: &[u8] =
    b"unbound.audio.audio_reverb_zone_blend_router.v1";

/// Basis-point full-scale constant representing 100.00% (`10,000 bps`).
pub const REVERB_BLEND_BPS_SCALE: u16 = 10_000;

/// Default maximum number of concurrently active reverb send buses.
pub const DEFAULT_MAX_ACTIVE_REVERB_BUSES: usize = 4;

/// Default maximum upward slew step per tick for wet send weights (`bps/tick`).
pub const DEFAULT_REVERB_WET_ATTACK_STEP_BPS: u16 = 500;

/// Default maximum downward slew step per tick for wet send weights (`bps/tick`).
pub const DEFAULT_REVERB_WET_RELEASE_STEP_BPS: u16 = 250;

/// Default maximum slew step per tick for dry gain (`bps/tick`).
pub const DEFAULT_REVERB_DRY_SLEW_STEP_BPS: u16 = 500;

/// Default fallback dry gain when the listener is outside all active reverb zones (`100%`).
pub const DEFAULT_REVERB_FALLBACK_DRY_GAIN_BPS: u16 = REVERB_BLEND_BPS_SCALE;

/// Default fallback wet gain when the listener is outside all active reverb zones (`0%`).
pub const DEFAULT_REVERB_FALLBACK_WET_GAIN_BPS: u16 = 0;

/// Default minimum weight threshold (bps) required for a zone or bus to be considered active.
pub const DEFAULT_REVERB_MIN_ACTIVE_WEIGHT_BPS: u16 = 1;

/// Unique identifier for a registered acoustic reverb zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ReverbBlendZoneId(pub u32);

/// Unique identifier for a destination reverb auxiliary bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ReverbBusId(pub u32);

/// Listener or zone reference position quantized to integer millimeters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ReverbListenerPositionMm {
    pub x_mm: i64,
    pub y_mm: i64,
    pub z_mm: i64,
}

impl ReverbListenerPositionMm {
    /// Creates a new integer millimeter position.
    #[must_use]
    pub const fn new(x_mm: i64, y_mm: i64, z_mm: i64) -> Self {
        Self { x_mm, y_mm, z_mm }
    }

    /// Origin position `(0, 0, 0)`.
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            x_mm: 0,
            y_mm: 0,
            z_mm: 0,
        }
    }

    /// Computes exact integer Euclidean distance (floored to millimeters) to `other`
    /// without floating-point arithmetic.
    #[must_use]
    pub fn distance_mm_to(self, other: Self) -> u64 {
        let dx = i128::from(self.x_mm) - i128::from(other.x_mm);
        let dy = i128::from(self.y_mm) - i128::from(other.y_mm);
        let dz = i128::from(self.z_mm) - i128::from(other.z_mm);
        let dist_sq = dx
            .unsigned_abs()
            .saturating_mul(dx.unsigned_abs())
            .saturating_add(dy.unsigned_abs().saturating_mul(dy.unsigned_abs()))
            .saturating_add(dz.unsigned_abs().saturating_mul(dz.unsigned_abs()));
        let root = isqrt_u128(dist_sq);
        u64::try_from(root).unwrap_or(u64::MAX)
    }
}

/// Semantic acoustic environment category for a reverb zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ReverbEnvironmentKind {
    #[default]
    Outdoor,
    IndoorRoom,
    Hall,
    Cavern,
    Tunnel,
    Custom(u16),
}

impl ReverbEnvironmentKind {
    #[must_use]
    const fn discriminant_and_payload(self) -> (u8, u16) {
        match self {
            Self::Outdoor => (0, 0),
            Self::IndoorRoom => (1, 0),
            Self::Hall => (2, 0),
            Self::Cavern => (3, 0),
            Self::Tunnel => (4, 0),
            Self::Custom(code) => (5, code),
        }
    }
}

/// Pure integer millimeter spatial volume defining a reverb zone's distance attenuation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverbZoneVolume {
    /// Spherical volume with full weight inside `inner_radius_mm` and linear falloff to
    /// `outer_radius_mm`.
    Sphere {
        center_mm: ReverbListenerPositionMm,
        inner_radius_mm: u32,
        outer_radius_mm: u32,
    },
    /// Axis-aligned bounding box with full weight inside the box and linear falloff across
    /// `fade_distance_mm` outside the box surface.
    Aabb {
        center_mm: ReverbListenerPositionMm,
        half_extents_mm: [u32; 3],
        fade_distance_mm: u32,
    },
}

impl ReverbZoneVolume {
    /// Evaluates pure fixed-point spatial proximity weight in basis points (`0..=10_000`).
    #[must_use]
    pub fn evaluate_weight_bps(&self, listener_mm: ReverbListenerPositionMm) -> u16 {
        match *self {
            Self::Sphere {
                center_mm,
                inner_radius_mm,
                outer_radius_mm,
            } => {
                let dist = listener_mm.distance_mm_to(center_mm);
                let inner = u64::from(inner_radius_mm);
                let outer = u64::from(outer_radius_mm);
                if dist <= inner {
                    return REVERB_BLEND_BPS_SCALE;
                }
                if outer <= inner || dist >= outer {
                    return 0;
                }
                let span = u128::from(outer - inner);
                let remaining = u128::from(outer - dist);
                let weight = remaining.saturating_mul(u128::from(REVERB_BLEND_BPS_SCALE)) / span;
                u16::try_from(weight).unwrap_or(REVERB_BLEND_BPS_SCALE)
            }
            Self::Aabb {
                center_mm,
                half_extents_mm,
                fade_distance_mm,
            } => {
                let dx = axis_outside_mm(listener_mm.x_mm, center_mm.x_mm, half_extents_mm[0]);
                let dy = axis_outside_mm(listener_mm.y_mm, center_mm.y_mm, half_extents_mm[1]);
                let dz = axis_outside_mm(listener_mm.z_mm, center_mm.z_mm, half_extents_mm[2]);
                if dx == 0 && dy == 0 && dz == 0 {
                    return REVERB_BLEND_BPS_SCALE;
                }
                if fade_distance_mm == 0 {
                    return 0;
                }
                let dist_sq = dx
                    .saturating_mul(dx)
                    .saturating_add(dy.saturating_mul(dy))
                    .saturating_add(dz.saturating_mul(dz));
                let outside_dist = isqrt_u128(dist_sq);
                let fade = u128::from(fade_distance_mm);
                if outside_dist >= fade {
                    return 0;
                }
                let remaining = fade - outside_dist;
                let weight = remaining.saturating_mul(u128::from(REVERB_BLEND_BPS_SCALE)) / fade;
                u16::try_from(weight).unwrap_or(REVERB_BLEND_BPS_SCALE)
            }
        }
    }

    fn validate(&self) -> Result<(), ReverbZoneBlendError> {
        match *self {
            Self::Sphere {
                inner_radius_mm,
                outer_radius_mm,
                ..
            } => {
                if inner_radius_mm > outer_radius_mm {
                    return Err(ReverbZoneBlendError::InvalidZoneSpec(
                        "sphere inner_radius_mm must be <= outer_radius_mm",
                    ));
                }
                Ok(())
            }
            Self::Aabb { .. } => Ok(()),
        }
    }
}

/// Acoustic specification for a single registered reverb zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReverbZoneBlendSpec {
    pub zone_id: ReverbBlendZoneId,
    pub bus_id: ReverbBusId,
    pub environment: ReverbEnvironmentKind,
    /// Higher value indicates higher priority during overlapping zone blending.
    pub priority: u16,
    pub volume: ReverbZoneVolume,
    /// Target wet send ratio when fully inside this zone (`0..=10_000 bps`).
    pub target_wet_bps: u16,
    /// Target dry gain ratio when fully inside this zone (`0..=10_000 bps`).
    pub target_dry_bps: u16,
    /// When `true` and active, suppresses all zones with strictly lower priority.
    pub exclusive: bool,
    /// Inactive zones are ignored during evaluation without removing their registration.
    pub enabled: bool,
}

impl ReverbZoneBlendSpec {
    /// Creates a new enabled, non-exclusive reverb zone specification with sensible defaults.
    #[must_use]
    pub const fn new(
        zone_id: ReverbBlendZoneId,
        bus_id: ReverbBusId,
        priority: u16,
        volume: ReverbZoneVolume,
    ) -> Self {
        Self {
            zone_id,
            bus_id,
            environment: ReverbEnvironmentKind::IndoorRoom,
            priority,
            volume,
            target_wet_bps: 4_000,
            target_dry_bps: REVERB_BLEND_BPS_SCALE,
            exclusive: false,
            enabled: true,
        }
    }

    /// Sets the acoustic environment kind.
    #[must_use]
    pub const fn with_environment(mut self, environment: ReverbEnvironmentKind) -> Self {
        self.environment = environment;
        self
    }

    /// Sets target dry and wet ratios in basis points (`0..=10_000`).
    #[must_use]
    pub const fn with_dry_wet_bps(mut self, target_dry_bps: u16, target_wet_bps: u16) -> Self {
        self.target_dry_bps = target_dry_bps;
        self.target_wet_bps = target_wet_bps;
        self
    }

    /// Sets whether this zone suppresses strictly lower-priority zones while active.
    #[must_use]
    pub const fn with_exclusive(mut self, exclusive: bool) -> Self {
        self.exclusive = exclusive;
        self
    }

    /// Sets whether this zone is initially enabled.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    fn validate(&self) -> Result<(), ReverbZoneBlendError> {
        self.volume.validate()?;
        if self.target_wet_bps > REVERB_BLEND_BPS_SCALE {
            return Err(ReverbZoneBlendError::InvalidZoneSpec(
                "target_wet_bps must be <= REVERB_BLEND_BPS_SCALE",
            ));
        }
        if self.target_dry_bps > REVERB_BLEND_BPS_SCALE {
            return Err(ReverbZoneBlendError::InvalidZoneSpec(
                "target_dry_bps must be <= REVERB_BLEND_BPS_SCALE",
            ));
        }
        Ok(())
    }
}

/// Configuration for [`AudioReverbZoneBlendRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReverbZoneBlendConfig {
    /// Maximum number of concurrently active reverb buses emitted per tick.
    pub max_active_buses: usize,
    /// Maximum upward change per tick for wet send weights and wet gain (`bps/tick`).
    pub wet_attack_step_bps_per_tick: u16,
    /// Maximum downward change per tick for wet send weights and wet gain (`bps/tick`).
    pub wet_release_step_bps_per_tick: u16,
    /// Maximum change per tick for dry gain (`bps/tick`).
    pub dry_slew_step_bps_per_tick: u16,
    /// Dry gain fallback when outside all active reverb zones (`0..=10_000 bps`).
    pub fallback_dry_gain_bps: u16,
    /// Wet gain fallback when outside all active reverb zones (`0..=10_000 bps`).
    pub fallback_wet_gain_bps: u16,
    /// Minimum weight threshold (`0..=10_000 bps`) to keep a zone/bus active.
    pub min_active_weight_bps: u16,
}

impl Default for ReverbZoneBlendConfig {
    fn default() -> Self {
        Self {
            max_active_buses: DEFAULT_MAX_ACTIVE_REVERB_BUSES,
            wet_attack_step_bps_per_tick: DEFAULT_REVERB_WET_ATTACK_STEP_BPS,
            wet_release_step_bps_per_tick: DEFAULT_REVERB_WET_RELEASE_STEP_BPS,
            dry_slew_step_bps_per_tick: DEFAULT_REVERB_DRY_SLEW_STEP_BPS,
            fallback_dry_gain_bps: DEFAULT_REVERB_FALLBACK_DRY_GAIN_BPS,
            fallback_wet_gain_bps: DEFAULT_REVERB_FALLBACK_WET_GAIN_BPS,
            min_active_weight_bps: DEFAULT_REVERB_MIN_ACTIVE_WEIGHT_BPS,
        }
    }
}

impl ReverbZoneBlendConfig {
    fn validate(&self) -> Result<(), ReverbZoneBlendError> {
        if self.wet_attack_step_bps_per_tick == 0 {
            return Err(ReverbZoneBlendError::InvalidConfig(
                "wet_attack_step_bps_per_tick must be > 0",
            ));
        }
        if self.wet_release_step_bps_per_tick == 0 {
            return Err(ReverbZoneBlendError::InvalidConfig(
                "wet_release_step_bps_per_tick must be > 0",
            ));
        }
        if self.dry_slew_step_bps_per_tick == 0 {
            return Err(ReverbZoneBlendError::InvalidConfig(
                "dry_slew_step_bps_per_tick must be > 0",
            ));
        }
        if self.fallback_dry_gain_bps > REVERB_BLEND_BPS_SCALE {
            return Err(ReverbZoneBlendError::InvalidConfig(
                "fallback_dry_gain_bps must be <= REVERB_BLEND_BPS_SCALE",
            ));
        }
        if self.fallback_wet_gain_bps > REVERB_BLEND_BPS_SCALE {
            return Err(ReverbZoneBlendError::InvalidConfig(
                "fallback_wet_gain_bps must be <= REVERB_BLEND_BPS_SCALE",
            ));
        }
        if self.min_active_weight_bps > REVERB_BLEND_BPS_SCALE {
            return Err(ReverbZoneBlendError::InvalidConfig(
                "min_active_weight_bps must be <= REVERB_BLEND_BPS_SCALE",
            ));
        }
        Ok(())
    }
}

/// Errors returned by [`AudioReverbZoneBlendRouter`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverbZoneBlendError {
    InvalidConfig(&'static str),
    InvalidZoneSpec(&'static str),
    UnknownZone(ReverbBlendZoneId),
}

impl fmt::Display for ReverbZoneBlendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid reverb zone blend config: {msg}"),
            Self::InvalidZoneSpec(msg) => write!(f, "invalid reverb zone spec: {msg}"),
            Self::UnknownZone(zone_id) => write!(f, "unknown reverb zone id: {}", zone_id.0),
        }
    }
}

impl std::error::Error for ReverbZoneBlendError {}

/// Resolved reverb send weight for a single active auxiliary bus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverbBusSendWeight {
    pub bus_id: ReverbBusId,
    /// Normalized send weight in basis points (`0..=10_000`).
    pub weight_bps: u16,
    /// Highest priority among zones currently feeding this bus.
    pub highest_priority: u16,
    /// Ordered set of zones contributing to this bus on the current tick.
    pub contributing_zones: BTreeSet<ReverbBlendZoneId>,
}

/// Deterministic routing output emitted on every simulation step.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReverbZoneBlendOutput {
    pub tick: u64,
    pub listener_position_mm: ReverbListenerPositionMm,
    pub dry_gain_bps: u16,
    pub wet_gain_bps: u16,
    pub target_dry_gain_bps: u16,
    pub target_wet_gain_bps: u16,
    pub dominant_zone_id: Option<ReverbBlendZoneId>,
    pub active_bus_sends: BTreeMap<ReverbBusId, ReverbBusSendWeight>,
    pub active_zone_weights_bps: BTreeMap<ReverbBlendZoneId, u16>,
    pub pruned_bus_count: usize,
    pub is_settled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BusRuntimeState {
    target_weight_bps: u16,
    current_weight_bps: u16,
    highest_priority: u16,
    contributing_zones: BTreeSet<ReverbBlendZoneId>,
}

#[derive(Debug, Clone)]
struct RouterPieSnapshot {
    config: ReverbZoneBlendConfig,
    tick: u64,
    listener_position_mm: ReverbListenerPositionMm,
    zones: BTreeMap<ReverbBlendZoneId, ReverbZoneBlendSpec>,
    buses: BTreeMap<ReverbBusId, BusRuntimeState>,
    active_zone_weights_bps: BTreeMap<ReverbBlendZoneId, u16>,
    current_dry_gain_bps: u16,
    current_wet_gain_bps: u16,
    target_dry_gain_bps: u16,
    target_wet_gain_bps: u16,
    dominant_zone_id: Option<ReverbBlendZoneId>,
    last_pruned_bus_count: usize,
}

/// Deterministic multi-zone reverb transition & blend router.
#[derive(Debug, Clone)]
pub struct AudioReverbZoneBlendRouter {
    config: ReverbZoneBlendConfig,
    tick: u64,
    listener_position_mm: ReverbListenerPositionMm,
    zones: BTreeMap<ReverbBlendZoneId, ReverbZoneBlendSpec>,
    buses: BTreeMap<ReverbBusId, BusRuntimeState>,
    active_zone_weights_bps: BTreeMap<ReverbBlendZoneId, u16>,
    current_dry_gain_bps: u16,
    current_wet_gain_bps: u16,
    target_dry_gain_bps: u16,
    target_wet_gain_bps: u16,
    dominant_zone_id: Option<ReverbBlendZoneId>,
    last_pruned_bus_count: usize,
    pie_snapshot: Option<RouterPieSnapshot>,
}

impl Default for AudioReverbZoneBlendRouter {
    fn default() -> Self {
        Self::new(ReverbZoneBlendConfig::default())
            .expect("default ReverbZoneBlendConfig must always be valid")
    }
}

impl AudioReverbZoneBlendRouter {
    /// Creates a new router with validated configuration.
    pub fn new(config: ReverbZoneBlendConfig) -> Result<Self, ReverbZoneBlendError> {
        config.validate()?;
        Ok(Self {
            config,
            tick: 0,
            listener_position_mm: ReverbListenerPositionMm::zero(),
            zones: BTreeMap::new(),
            buses: BTreeMap::new(),
            active_zone_weights_bps: BTreeMap::new(),
            current_dry_gain_bps: config.fallback_dry_gain_bps,
            current_wet_gain_bps: config.fallback_wet_gain_bps,
            target_dry_gain_bps: config.fallback_dry_gain_bps,
            target_wet_gain_bps: config.fallback_wet_gain_bps,
            dominant_zone_id: None,
            last_pruned_bus_count: 0,
            pie_snapshot: None,
        })
    }

    /// Returns the active router configuration.
    #[must_use]
    pub const fn config(&self) -> ReverbZoneBlendConfig {
        self.config
    }

    /// Returns the current simulation tick counter.
    #[must_use]
    pub const fn tick(&self) -> u64 {
        self.tick
    }

    /// Returns the current listener position in millimeters.
    #[must_use]
    pub const fn listener_position_mm(&self) -> ReverbListenerPositionMm {
        self.listener_position_mm
    }

    /// Returns the number of registered zones.
    #[must_use]
    pub fn zone_count(&self) -> usize {
        self.zones.len()
    }

    /// Returns a registered zone specification by ID.
    #[must_use]
    pub fn zone_spec(&self, zone_id: ReverbBlendZoneId) -> Option<ReverbZoneBlendSpec> {
        self.zones.get(&zone_id).copied()
    }

    /// Returns the currently dominant reverb zone ID, if any.
    #[must_use]
    pub const fn dominant_zone_id(&self) -> Option<ReverbBlendZoneId> {
        self.dominant_zone_id
    }

    /// Returns the current smoothed dry gain in basis points.
    #[must_use]
    pub const fn current_dry_gain_bps(&self) -> u16 {
        self.current_dry_gain_bps
    }

    /// Returns the current smoothed wet gain in basis points.
    #[must_use]
    pub const fn current_wet_gain_bps(&self) -> u16 {
        self.current_wet_gain_bps
    }

    /// Registers or updates a reverb zone specification.
    pub fn upsert_zone(&mut self, spec: ReverbZoneBlendSpec) -> Result<(), ReverbZoneBlendError> {
        spec.validate()?;
        self.zones.insert(spec.zone_id, spec);
        Ok(())
    }

    /// Removes a registered reverb zone.
    pub fn remove_zone(
        &mut self,
        zone_id: ReverbBlendZoneId,
    ) -> Result<ReverbZoneBlendSpec, ReverbZoneBlendError> {
        self.zones
            .remove(&zone_id)
            .ok_or(ReverbZoneBlendError::UnknownZone(zone_id))
    }

    /// Enables or disables an existing registered reverb zone.
    pub fn set_zone_enabled(
        &mut self,
        zone_id: ReverbBlendZoneId,
        enabled: bool,
    ) -> Result<(), ReverbZoneBlendError> {
        let zone = self
            .zones
            .get_mut(&zone_id)
            .ok_or(ReverbZoneBlendError::UnknownZone(zone_id))?;
        zone.enabled = enabled;
        Ok(())
    }

    /// Updates the listener position in integer millimeters.
    pub fn set_listener_position_mm(&mut self, position_mm: ReverbListenerPositionMm) {
        self.listener_position_mm = position_mm;
    }

    /// Advances the router by one deterministic simulation tick at the current listener position.
    #[must_use]
    pub fn step(&mut self) -> ReverbZoneBlendOutput {
        self.step_at(self.listener_position_mm)
    }

    /// Updates the listener position and advances the router by one deterministic simulation tick.
    #[must_use]
    pub fn step_at(
        &mut self,
        listener_position_mm: ReverbListenerPositionMm,
    ) -> ReverbZoneBlendOutput {
        self.listener_position_mm = listener_position_mm;
        self.tick = self.tick.saturating_add(1);

        // 1. Evaluate raw spatial proximity weights for all enabled zones.
        let mut raw_weights: BTreeMap<ReverbBlendZoneId, u16> = BTreeMap::new();
        let mut max_exclusive_priority: Option<u16> = None;

        for (&zone_id, spec) in &self.zones {
            if !spec.enabled {
                continue;
            }
            let raw_w = spec.volume.evaluate_weight_bps(listener_position_mm);
            if raw_w >= self.config.min_active_weight_bps && raw_w > 0 {
                raw_weights.insert(zone_id, raw_w);
                if spec.exclusive {
                    max_exclusive_priority = Some(
                        max_exclusive_priority
                            .map_or(spec.priority, |prev| prev.max(spec.priority)),
                    );
                }
            }
        }

        // 2. Apply exclusive suppression for strictly lower-priority zones.
        if let Some(excl_prio) = max_exclusive_priority {
            raw_weights.retain(|zone_id, _| {
                self.zones
                    .get(zone_id)
                    .is_some_and(|spec| spec.priority >= excl_prio)
            });
        }

        // 3. Priority-layered deterministic budget allocation across overlapping zones.
        let mut by_priority: BTreeMap<Reverse<u16>, Vec<(ReverbBlendZoneId, u16)>> =
            BTreeMap::new();
        for (&zone_id, &raw_w) in &raw_weights {
            if let Some(spec) = self.zones.get(&zone_id) {
                by_priority
                    .entry(Reverse(spec.priority))
                    .or_default()
                    .push((zone_id, raw_w));
            }
        }

        let mut remaining_budget_bps: u16 = REVERB_BLEND_BPS_SCALE;
        let mut allocated_zone_weights: BTreeMap<ReverbBlendZoneId, u16> = BTreeMap::new();

        for group in by_priority.values() {
            if remaining_budget_bps == 0 {
                break;
            }
            let group_coverage = group
                .iter()
                .map(|&(_, w)| w)
                .max()
                .unwrap_or(0)
                .min(REVERB_BLEND_BPS_SCALE);
            if group_coverage == 0 {
                continue;
            }

            let group_take = u16::try_from(
                u128::from(remaining_budget_bps).saturating_mul(u128::from(group_coverage))
                    / u128::from(REVERB_BLEND_BPS_SCALE),
            )
            .unwrap_or(remaining_budget_bps)
            .min(remaining_budget_bps);

            if group_take == 0 {
                continue;
            }

            let group_raw_sum: u128 = group.iter().map(|&(_, w)| u128::from(w)).sum();
            if group_raw_sum == 0 {
                continue;
            }

            let mut assigned_sum: u16 = 0;
            let mut shares: Vec<(ReverbBlendZoneId, u16)> = Vec::with_capacity(group.len());
            for &(zone_id, raw_w) in group {
                let share = u16::try_from(
                    u128::from(group_take).saturating_mul(u128::from(raw_w)) / group_raw_sum,
                )
                .unwrap_or(group_take);
                assigned_sum = assigned_sum.saturating_add(share);
                shares.push((zone_id, share));
            }

            // Distribute integer rounding remainder deterministically by zone_id ascending
            // (group is already ordered by zone_id ascending because raw_weights is a BTreeMap).
            let mut rem = group_take.saturating_sub(assigned_sum);
            for &mut (_, ref mut share) in &mut shares {
                if rem == 0 {
                    break;
                }
                *share = share.saturating_add(1);
                rem -= 1;
            }

            for (zone_id, share) in shares {
                if share > 0 {
                    allocated_zone_weights.insert(zone_id, share);
                }
            }

            remaining_budget_bps = remaining_budget_bps.saturating_sub(group_take);
        }

        // 4. Compute blended target dry/wet gains and per-bus target weights.
        let mut dry_num: u128 = u128::from(remaining_budget_bps)
            .saturating_mul(u128::from(self.config.fallback_dry_gain_bps));
        let mut wet_num: u128 = u128::from(remaining_budget_bps)
            .saturating_mul(u128::from(self.config.fallback_wet_gain_bps));

        let mut bus_targets: BTreeMap<ReverbBusId, (u16, u16, BTreeSet<ReverbBlendZoneId>)> =
            BTreeMap::new();

        for (&zone_id, &alloc_w) in &allocated_zone_weights {
            if let Some(spec) = self.zones.get(&zone_id) {
                dry_num = dry_num.saturating_add(
                    u128::from(alloc_w).saturating_mul(u128::from(spec.target_dry_bps)),
                );
                wet_num = wet_num.saturating_add(
                    u128::from(alloc_w).saturating_mul(u128::from(spec.target_wet_bps)),
                );

                let entry = bus_targets
                    .entry(spec.bus_id)
                    .or_insert_with(|| (0, 0, BTreeSet::new()));
                entry.0 = entry.0.saturating_add(alloc_w).min(REVERB_BLEND_BPS_SCALE);
                entry.1 = entry.1.max(spec.priority);
                entry.2.insert(zone_id);
            }
        }

        let scale = u128::from(REVERB_BLEND_BPS_SCALE);
        self.target_dry_gain_bps = u16::try_from(dry_num / scale)
            .unwrap_or(REVERB_BLEND_BPS_SCALE)
            .min(REVERB_BLEND_BPS_SCALE);
        self.target_wet_gain_bps = u16::try_from(wet_num / scale)
            .unwrap_or(REVERB_BLEND_BPS_SCALE)
            .min(REVERB_BLEND_BPS_SCALE);

        // Determine dominant zone deterministically: highest allocated weight, then priority, then smallest zone_id.
        self.dominant_zone_id = allocated_zone_weights
            .iter()
            .filter_map(|(&zone_id, &alloc_w)| {
                self.zones
                    .get(&zone_id)
                    .map(|spec| (zone_id, alloc_w, spec.priority))
            })
            .min_by_key(|&(zone_id, alloc_w, priority)| {
                (Reverse(alloc_w), Reverse(priority), zone_id)
            })
            .map(|(zone_id, _, _)| zone_id);

        self.active_zone_weights_bps = allocated_zone_weights;

        // 5. Slew-rate limit dry/wet gains and per-bus weights.
        self.current_dry_gain_bps = slew_towards(
            self.current_dry_gain_bps,
            self.target_dry_gain_bps,
            self.config.dry_slew_step_bps_per_tick,
            self.config.dry_slew_step_bps_per_tick,
        );
        self.current_wet_gain_bps = slew_towards(
            self.current_wet_gain_bps,
            self.target_wet_gain_bps,
            self.config.wet_attack_step_bps_per_tick,
            self.config.wet_release_step_bps_per_tick,
        );

        let mut all_bus_ids: BTreeSet<ReverbBusId> = BTreeSet::new();
        for &bus_id in self.buses.keys() {
            all_bus_ids.insert(bus_id);
        }
        for &bus_id in bus_targets.keys() {
            all_bus_ids.insert(bus_id);
        }

        for bus_id in all_bus_ids {
            match bus_targets.remove(&bus_id) {
                Some((target_w, highest_prio, contributors)) => {
                    let entry = self.buses.entry(bus_id).or_insert_with(|| BusRuntimeState {
                        target_weight_bps: 0,
                        current_weight_bps: 0,
                        highest_priority: highest_prio,
                        contributing_zones: BTreeSet::new(),
                    });
                    entry.target_weight_bps = target_w;
                    entry.highest_priority = highest_prio;
                    entry.contributing_zones = contributors;
                    entry.current_weight_bps = slew_towards(
                        entry.current_weight_bps,
                        entry.target_weight_bps,
                        self.config.wet_attack_step_bps_per_tick,
                        self.config.wet_release_step_bps_per_tick,
                    );
                }
                None => {
                    if let Some(entry) = self.buses.get_mut(&bus_id) {
                        entry.target_weight_bps = 0;
                        entry.contributing_zones.clear();
                        entry.current_weight_bps = slew_towards(
                            entry.current_weight_bps,
                            0,
                            self.config.wet_attack_step_bps_per_tick,
                            self.config.wet_release_step_bps_per_tick,
                        );
                    }
                }
            }
        }

        self.buses
            .retain(|_, state| state.current_weight_bps > 0 || state.target_weight_bps > 0);

        // 6. Enforce maximum active reverb bus quota and normalize active bus send weights.
        let (active_bus_sends, pruned_bus_count) = self.build_pruned_normalized_bus_sends();
        self.last_pruned_bus_count = pruned_bus_count;

        let is_settled = self.current_dry_gain_bps == self.target_dry_gain_bps
            && self.current_wet_gain_bps == self.target_wet_gain_bps
            && self
                .buses
                .values()
                .all(|b| b.current_weight_bps == b.target_weight_bps);

        ReverbZoneBlendOutput {
            tick: self.tick,
            listener_position_mm: self.listener_position_mm,
            dry_gain_bps: self.current_dry_gain_bps,
            wet_gain_bps: self.current_wet_gain_bps,
            target_dry_gain_bps: self.target_dry_gain_bps,
            target_wet_gain_bps: self.target_wet_gain_bps,
            dominant_zone_id: self.dominant_zone_id,
            active_bus_sends,
            active_zone_weights_bps: self.active_zone_weights_bps.clone(),
            pruned_bus_count,
            is_settled,
        }
    }

    /// Resets dynamic runtime routing state for Play-In-Editor (PIE) while keeping registered
    /// static zone definitions and configuration intact.
    pub fn reset_for_pie(&mut self) {
        self.tick = 0;
        self.listener_position_mm = ReverbListenerPositionMm::zero();
        self.buses.clear();
        self.active_zone_weights_bps.clear();
        self.current_dry_gain_bps = self.config.fallback_dry_gain_bps;
        self.current_wet_gain_bps = self.config.fallback_wet_gain_bps;
        self.target_dry_gain_bps = self.config.fallback_dry_gain_bps;
        self.target_wet_gain_bps = self.config.fallback_wet_gain_bps;
        self.dominant_zone_id = None;
        self.last_pruned_bus_count = 0;
    }

    /// Computes a deterministic `blake3` digest over configuration, tick, listener position,
    /// registered zones, and smoothed bus/gain states.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(AUDIO_REVERB_ZONE_BLEND_ROUTER_HASH_DOMAIN);

        // Config
        hasher.write_u64(self.config.max_active_buses as u64);
        hasher.write_u32(u32::from(self.config.wet_attack_step_bps_per_tick));
        hasher.write_u32(u32::from(self.config.wet_release_step_bps_per_tick));
        hasher.write_u32(u32::from(self.config.dry_slew_step_bps_per_tick));
        hasher.write_u32(u32::from(self.config.fallback_dry_gain_bps));
        hasher.write_u32(u32::from(self.config.fallback_wet_gain_bps));
        hasher.write_u32(u32::from(self.config.min_active_weight_bps));

        // Dynamic scalar state
        hasher.write_u64(self.tick);
        write_position(&mut hasher, self.listener_position_mm);
        hasher.write_u32(u32::from(self.current_dry_gain_bps));
        hasher.write_u32(u32::from(self.current_wet_gain_bps));
        hasher.write_u32(u32::from(self.target_dry_gain_bps));
        hasher.write_u32(u32::from(self.target_wet_gain_bps));
        write_opt_zone_id(&mut hasher, self.dominant_zone_id);
        hasher.write_u64(self.last_pruned_bus_count as u64);

        // Registered zones (BTreeMap ordered by zone_id)
        hasher.write_u64(self.zones.len() as u64);
        for (&zone_id, spec) in &self.zones {
            hasher.write_u32(zone_id.0);
            hasher.write_u32(spec.bus_id.0);
            let (env_disc, env_payload) = spec.environment.discriminant_and_payload();
            hasher.write_u32(u32::from(env_disc));
            hasher.write_u32(u32::from(env_payload));
            hasher.write_u32(u32::from(spec.priority));
            write_volume(&mut hasher, spec.volume);
            hasher.write_u32(u32::from(spec.target_wet_bps));
            hasher.write_u32(u32::from(spec.target_dry_bps));
            hasher.write_bool(spec.exclusive);
            hasher.write_bool(spec.enabled);
        }

        // Active zone allocated weights
        hasher.write_u64(self.active_zone_weights_bps.len() as u64);
        for (&zone_id, &weight_bps) in &self.active_zone_weights_bps {
            hasher.write_u32(zone_id.0);
            hasher.write_u32(u32::from(weight_bps));
        }

        // Bus runtime states (BTreeMap ordered by bus_id)
        hasher.write_u64(self.buses.len() as u64);
        for (&bus_id, bus) in &self.buses {
            hasher.write_u32(bus_id.0);
            hasher.write_u32(u32::from(bus.target_weight_bps));
            hasher.write_u32(u32::from(bus.current_weight_bps));
            hasher.write_u32(u32::from(bus.highest_priority));
            hasher.write_u64(bus.contributing_zones.len() as u64);
            for &contributor in &bus.contributing_zones {
                hasher.write_u32(contributor.0);
            }
        }

        hasher.finalize()
    }

    /// Alias for [`Self::state_digest`] matching `PieParticipant::state_hash`.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    #[must_use]
    fn build_pruned_normalized_bus_sends(
        &self,
    ) -> (BTreeMap<ReverbBusId, ReverbBusSendWeight>, usize) {
        let mut candidates: Vec<(ReverbBusId, u16, u16, BTreeSet<ReverbBlendZoneId>)> = self
            .buses
            .iter()
            .filter(|(_, state)| {
                state.current_weight_bps > 0
                    && state.current_weight_bps >= self.config.min_active_weight_bps
            })
            .map(|(&bus_id, state)| {
                (
                    bus_id,
                    state.highest_priority,
                    state.current_weight_bps,
                    state.contributing_zones.clone(),
                )
            })
            .collect();

        if candidates.is_empty() {
            return (BTreeMap::new(), 0);
        }

        if self.config.max_active_buses == 0 {
            return (BTreeMap::new(), candidates.len());
        }

        // Deterministic priority ordering: highest_priority desc, weight desc, bus_id asc.
        candidates
            .sort_by_key(|&(bus_id, prio, weight, _)| (Reverse(prio), Reverse(weight), bus_id));

        let total_candidates = candidates.len();
        candidates.truncate(self.config.max_active_buses);
        let pruned_count = total_candidates.saturating_sub(candidates.len());

        let sum: u128 = candidates.iter().map(|&(_, _, w, _)| u128::from(w)).sum();
        let max_scale = u128::from(REVERB_BLEND_BPS_SCALE);

        if sum <= max_scale {
            let mut out = BTreeMap::new();
            for (bus_id, highest_priority, weight_bps, contributing_zones) in candidates {
                out.insert(
                    bus_id,
                    ReverbBusSendWeight {
                        bus_id,
                        weight_bps,
                        highest_priority,
                        contributing_zones,
                    },
                );
            }
            return (out, pruned_count);
        }

        // Normalize to exact REVERB_BLEND_BPS_SCALE (10_000) when sum exceeds 10_000.
        let mut normalized: Vec<(ReverbBusId, u16, u16, BTreeSet<ReverbBlendZoneId>)> =
            Vec::with_capacity(candidates.len());
        let mut base_sum: u128 = 0;
        for (bus_id, highest_priority, raw_w, contributing_zones) in candidates {
            let scaled = u16::try_from(u128::from(raw_w).saturating_mul(max_scale) / sum)
                .unwrap_or(REVERB_BLEND_BPS_SCALE);
            base_sum = base_sum.saturating_add(u128::from(scaled));
            normalized.push((bus_id, highest_priority, scaled, contributing_zones));
        }

        // Deterministic remainder allocation: highest_priority desc, bus_id asc.
        normalized.sort_by_key(|&(bus_id, prio, _, _)| (Reverse(prio), bus_id));
        let mut remainder = max_scale.saturating_sub(base_sum);
        for item in &mut normalized {
            if remainder == 0 {
                break;
            }
            if item.2 < REVERB_BLEND_BPS_SCALE {
                item.2 = item.2.saturating_add(1);
                remainder -= 1;
            }
        }

        let mut out = BTreeMap::new();
        for (bus_id, highest_priority, weight_bps, contributing_zones) in normalized {
            if weight_bps > 0 {
                out.insert(
                    bus_id,
                    ReverbBusSendWeight {
                        bus_id,
                        weight_bps,
                        highest_priority,
                        contributing_zones,
                    },
                );
            }
        }
        (out, pruned_count)
    }
}

impl PieParticipant for AudioReverbZoneBlendRouter {
    fn participant_name(&self) -> &'static str {
        "audio_reverb_zone_blend_router"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RouterPieSnapshot {
            config: self.config,
            tick: self.tick,
            listener_position_mm: self.listener_position_mm,
            zones: self.zones.clone(),
            buses: self.buses.clone(),
            active_zone_weights_bps: self.active_zone_weights_bps.clone(),
            current_dry_gain_bps: self.current_dry_gain_bps,
            current_wet_gain_bps: self.current_wet_gain_bps,
            target_dry_gain_bps: self.target_dry_gain_bps,
            target_wet_gain_bps: self.target_wet_gain_bps,
            dominant_zone_id: self.dominant_zone_id,
            last_pruned_bus_count: self.last_pruned_bus_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.tick = snapshot.tick;
            self.listener_position_mm = snapshot.listener_position_mm;
            self.zones = snapshot.zones;
            self.buses = snapshot.buses;
            self.active_zone_weights_bps = snapshot.active_zone_weights_bps;
            self.current_dry_gain_bps = snapshot.current_dry_gain_bps;
            self.current_wet_gain_bps = snapshot.current_wet_gain_bps;
            self.target_dry_gain_bps = snapshot.target_dry_gain_bps;
            self.target_wet_gain_bps = snapshot.target_wet_gain_bps;
            self.dominant_zone_id = snapshot.dominant_zone_id;
            self.last_pruned_bus_count = snapshot.last_pruned_bus_count;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[inline]
fn slew_towards(current: u16, target: u16, max_up_step: u16, max_down_step: u16) -> u16 {
    if target > current {
        current.saturating_add(max_up_step).min(target)
    } else if target < current {
        current.saturating_sub(max_down_step).max(target)
    } else {
        current
    }
}

#[inline]
fn axis_outside_mm(coord_mm: i64, center_mm: i64, half_extent_mm: u32) -> u128 {
    let delta = (i128::from(coord_mm) - i128::from(center_mm)).unsigned_abs();
    delta.saturating_sub(u128::from(half_extent_mm))
}

#[inline]
fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let shift = (128 - n.leading_zeros()).div_ceil(2);
    let mut x = 1_u128 << shift;
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

#[inline]
fn write_position(hasher: &mut Blake3Hasher, pos: ReverbListenerPositionMm) {
    hasher.write_i64(pos.x_mm);
    hasher.write_i64(pos.y_mm);
    hasher.write_i64(pos.z_mm);
}

#[inline]
fn write_opt_zone_id(hasher: &mut Blake3Hasher, value: Option<ReverbBlendZoneId>) {
    match value {
        Some(id) => {
            hasher.write_bool(true);
            hasher.write_u32(id.0);
        }
        None => hasher.write_bool(false),
    }
}

#[inline]
fn write_volume(hasher: &mut Blake3Hasher, volume: ReverbZoneVolume) {
    match volume {
        ReverbZoneVolume::Sphere {
            center_mm,
            inner_radius_mm,
            outer_radius_mm,
        } => {
            hasher.write_u32(0);
            write_position(hasher, center_mm);
            hasher.write_u32(inner_radius_mm);
            hasher.write_u32(outer_radius_mm);
        }
        ReverbZoneVolume::Aabb {
            center_mm,
            half_extents_mm,
            fade_distance_mm,
        } => {
            hasher.write_u32(1);
            write_position(hasher, center_mm);
            hasher.write_u32(half_extents_mm[0]);
            hasher.write_u32(half_extents_mm[1]);
            hasher.write_u32(half_extents_mm[2]);
            hasher.write_u32(fade_distance_mm);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AudioReverbZoneBlendRouter, REVERB_BLEND_BPS_SCALE, ReverbBlendZoneId, ReverbBusId,
        ReverbListenerPositionMm, ReverbZoneBlendConfig, ReverbZoneBlendError, ReverbZoneBlendSpec,
        ReverbZoneVolume, isqrt_u128,
    };

    #[test]
    fn integer_sqrt_and_distance_are_exact() {
        assert_eq!(isqrt_u128(0), 0);
        assert_eq!(isqrt_u128(1), 1);
        assert_eq!(isqrt_u128(9), 3);
        assert_eq!(isqrt_u128(10), 3);
        assert_eq!(isqrt_u128(1_000_000), 1_000);

        let a = ReverbListenerPositionMm::new(0, 0, 0);
        let b = ReverbListenerPositionMm::new(3_000, 4_000, 0);
        assert_eq!(a.distance_mm_to(b), 5_000);
    }

    #[test]
    fn invalid_config_and_zone_spec_are_rejected() {
        let bad_cfg = ReverbZoneBlendConfig {
            wet_attack_step_bps_per_tick: 0,
            ..ReverbZoneBlendConfig::default()
        };
        assert!(matches!(
            AudioReverbZoneBlendRouter::new(bad_cfg),
            Err(ReverbZoneBlendError::InvalidConfig(_))
        ));

        let mut router = AudioReverbZoneBlendRouter::default();
        let bad_sphere = ReverbZoneBlendSpec::new(
            ReverbBlendZoneId(1),
            ReverbBusId(1),
            10,
            ReverbZoneVolume::Sphere {
                center_mm: ReverbListenerPositionMm::zero(),
                inner_radius_mm: 5_000,
                outer_radius_mm: 2_000,
            },
        );
        assert!(matches!(
            router.upsert_zone(bad_sphere),
            Err(ReverbZoneBlendError::InvalidZoneSpec(_))
        ));

        let bad_wet = ReverbZoneBlendSpec::new(
            ReverbBlendZoneId(2),
            ReverbBusId(2),
            10,
            ReverbZoneVolume::Sphere {
                center_mm: ReverbListenerPositionMm::zero(),
                inner_radius_mm: 1_000,
                outer_radius_mm: 2_000,
            },
        )
        .with_dry_wet_bps(REVERB_BLEND_BPS_SCALE, REVERB_BLEND_BPS_SCALE + 1);
        assert!(matches!(
            router.upsert_zone(bad_wet),
            Err(ReverbZoneBlendError::InvalidZoneSpec(_))
        ));
    }
}
