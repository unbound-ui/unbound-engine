//! Deterministic footstep surface-material router and speed-tier throttler.
//!
//! This module routes character footstep trigger requests to surface-material sound banks
//! using pure integer arithmetic (milliseconds, millimeters per second, millimeters, and
//! basis points `0..=10_000`), enforcing:
//! - Speed-tier classification (`Sneak` / `Walk` / `Run`) with per-tier gain and minimum
//!   interval policies;
//! - Per-entity throttling windows scaled by surface material interval multipliers;
//! - Global concurrent footstep voice limits with distance-attenuation budget arbitration;
//! - Deterministic round-robin variant selection that avoids consecutive duplicate variants;
//! - Bounded trigger log, global and per-material statistics, domain-separated BLAKE3
//!   `state_hash()`, and full zero-residue [`PieParticipant`] support.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator prefix for BLAKE3 state hashing.
pub const AUDIO_FOOTSTEP_SURFACE_MATERIAL_ROUTER_HASH_DOMAIN: &[u8] =
    b"unbound.audio.audio_footstep_surface_material_router.v1";

/// Basis-point scale representing 100.00% (`10_000` bps).
pub const FOOTSTEP_ROUTER_BPS_SCALE: u32 = 10_000;

/// Default maximum movement speed (mm/s) classified as [`FootstepSpeedTier::Sneak`].
pub const DEFAULT_FOOTSTEP_SNEAK_MAX_SPEED_MM_S: u32 = 1_800;
/// Default maximum movement speed (mm/s) classified as [`FootstepSpeedTier::Walk`].
pub const DEFAULT_FOOTSTEP_WALK_MAX_SPEED_MM_S: u32 = 4_500;

/// Default minimum step interval (ms) while sneaking.
pub const DEFAULT_FOOTSTEP_SNEAK_MIN_INTERVAL_MS: u32 = 550;
/// Default minimum step interval (ms) while walking.
pub const DEFAULT_FOOTSTEP_WALK_MIN_INTERVAL_MS: u32 = 380;
/// Default minimum step interval (ms) while running.
pub const DEFAULT_FOOTSTEP_RUN_MIN_INTERVAL_MS: u32 = 240;

/// Default gain multiplier (bps) while sneaking.
pub const DEFAULT_FOOTSTEP_SNEAK_GAIN_BPS: u32 = 4_500;
/// Default gain multiplier (bps) while walking.
pub const DEFAULT_FOOTSTEP_WALK_GAIN_BPS: u32 = 7_500;
/// Default gain multiplier (bps) while running.
pub const DEFAULT_FOOTSTEP_RUN_GAIN_BPS: u32 = 10_000;

/// Default global cap on simultaneously active footstep voices.
pub const DEFAULT_FOOTSTEP_MAX_GLOBAL_CONCURRENT: usize = 8;
/// Default active voice duration (ms) when a surface rule does not specify its own duration.
pub const DEFAULT_FOOTSTEP_VOICE_DURATION_MS: u32 = 280;
/// Default full-gain reference distance (mm) from listener.
pub const DEFAULT_FOOTSTEP_REF_DISTANCE_MM: u32 = 2_000;
/// Default maximum audible distance (mm) from listener.
pub const DEFAULT_FOOTSTEP_MAX_AUDIBLE_DISTANCE_MM: u32 = 30_000;
/// Default minimum effective gain (bps) required to survive distance culling.
pub const DEFAULT_FOOTSTEP_MIN_AUDIBLE_GAIN_BPS: u32 = 100;
/// Default capacity of the bounded trigger history ring buffer.
pub const DEFAULT_FOOTSTEP_TRIGGER_LOG_CAPACITY: usize = 256;

/// Stable identifier for a ground/surface acoustic material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FootstepSurfaceMaterialId(pub u32);

impl FootstepSurfaceMaterialId {
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Stable identifier for a footstep sound bank associated with a surface material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FootstepSoundBankId(pub u32);

impl FootstepSoundBankId {
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Stable identifier for an individual footstep sound variant inside a bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FootstepVariantId(pub u32);

impl FootstepVariantId {
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Stable identifier for an entity emitting footstep requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FootstepEntityId(pub u64);

impl FootstepEntityId {
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Discrete character locomotion speed tier derived from integer mm/s speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FootstepSpeedTier {
    Sneak,
    Walk,
    Run,
}

impl FootstepSpeedTier {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Sneak => 0,
            Self::Walk => 1,
            Self::Run => 2,
        }
    }
}

/// Gain and minimum interval policy for a single [`FootstepSpeedTier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FootstepSpeedTierPolicy {
    /// Minimum time interval in milliseconds between consecutive steps for an entity.
    pub min_interval_ms: u32,
    /// Gain multiplier in basis points (`0..=10_000`).
    pub gain_bps: u32,
}

impl FootstepSpeedTierPolicy {
    #[must_use]
    pub const fn new(min_interval_ms: u32, gain_bps: u32) -> Self {
        Self {
            min_interval_ms,
            gain_bps,
        }
    }
}

/// Speed thresholds (mm/s) and per-tier policies for sneak, walk, and run tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FootstepSpeedTierConfig {
    /// Upper inclusive speed bound (mm/s) for [`FootstepSpeedTier::Sneak`].
    pub sneak_max_speed_mm_s: u32,
    /// Upper inclusive speed bound (mm/s) for [`FootstepSpeedTier::Walk`].
    /// Speeds strictly above this threshold are classified as [`FootstepSpeedTier::Run`].
    pub walk_max_speed_mm_s: u32,
    pub sneak: FootstepSpeedTierPolicy,
    pub walk: FootstepSpeedTierPolicy,
    pub run: FootstepSpeedTierPolicy,
}

impl Default for FootstepSpeedTierConfig {
    fn default() -> Self {
        Self {
            sneak_max_speed_mm_s: DEFAULT_FOOTSTEP_SNEAK_MAX_SPEED_MM_S,
            walk_max_speed_mm_s: DEFAULT_FOOTSTEP_WALK_MAX_SPEED_MM_S,
            sneak: FootstepSpeedTierPolicy::new(
                DEFAULT_FOOTSTEP_SNEAK_MIN_INTERVAL_MS,
                DEFAULT_FOOTSTEP_SNEAK_GAIN_BPS,
            ),
            walk: FootstepSpeedTierPolicy::new(
                DEFAULT_FOOTSTEP_WALK_MIN_INTERVAL_MS,
                DEFAULT_FOOTSTEP_WALK_GAIN_BPS,
            ),
            run: FootstepSpeedTierPolicy::new(
                DEFAULT_FOOTSTEP_RUN_MIN_INTERVAL_MS,
                DEFAULT_FOOTSTEP_RUN_GAIN_BPS,
            ),
        }
    }
}

impl FootstepSpeedTierConfig {
    /// Classifies a non-zero speed (mm/s) into its discrete locomotion tier.
    #[must_use]
    pub const fn classify(&self, speed_mm_s: u32) -> FootstepSpeedTier {
        if speed_mm_s <= self.sneak_max_speed_mm_s {
            FootstepSpeedTier::Sneak
        } else if speed_mm_s <= self.walk_max_speed_mm_s {
            FootstepSpeedTier::Walk
        } else {
            FootstepSpeedTier::Run
        }
    }

    /// Returns the configured policy for `tier`.
    #[must_use]
    pub const fn policy(&self, tier: FootstepSpeedTier) -> FootstepSpeedTierPolicy {
        match tier {
            FootstepSpeedTier::Sneak => self.sneak,
            FootstepSpeedTier::Walk => self.walk,
            FootstepSpeedTier::Run => self.run,
        }
    }
}

/// Sound-bank routing rule for a single surface material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FootstepSurfaceRule {
    pub material_id: FootstepSurfaceMaterialId,
    pub sound_bank_id: FootstepSoundBankId,
    pub variant_ids: Vec<FootstepVariantId>,
    /// Material base gain in basis points (`0..=10_000`).
    pub base_gain_bps: u32,
    /// Multiplier applied to the speed-tier minimum interval in basis points (`10_000` = 100%).
    pub interval_scale_bps: u32,
    /// Optional active voice duration override in ms (`0` uses `FootstepRouterConfig::default_voice_duration_ms`).
    pub voice_duration_ms: u32,
}

impl FootstepSurfaceRule {
    #[must_use]
    pub fn new(
        material_id: FootstepSurfaceMaterialId,
        sound_bank_id: FootstepSoundBankId,
        variant_ids: Vec<FootstepVariantId>,
    ) -> Self {
        Self {
            material_id,
            sound_bank_id,
            variant_ids,
            base_gain_bps: FOOTSTEP_ROUTER_BPS_SCALE,
            interval_scale_bps: FOOTSTEP_ROUTER_BPS_SCALE,
            voice_duration_ms: 0,
        }
    }

    #[must_use]
    pub const fn with_base_gain_bps(mut self, base_gain_bps: u32) -> Self {
        self.base_gain_bps = base_gain_bps;
        self
    }

    #[must_use]
    pub const fn with_interval_scale_bps(mut self, interval_scale_bps: u32) -> Self {
        self.interval_scale_bps = interval_scale_bps;
        self
    }

    #[must_use]
    pub const fn with_voice_duration_ms(mut self, voice_duration_ms: u32) -> Self {
        self.voice_duration_ms = voice_duration_ms;
        self
    }
}

/// Configuration for [`AudioFootstepSurfaceMaterialRouter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FootstepRouterConfig {
    pub speed_tiers: FootstepSpeedTierConfig,
    /// Global cap on simultaneously active footstep voices.
    pub max_global_concurrent: usize,
    /// Default voice active duration (ms) when a surface rule sets `voice_duration_ms == 0`.
    pub default_voice_duration_ms: u32,
    /// Reference distance (mm) within which distance attenuation stays at `10_000` bps.
    pub ref_distance_mm: u32,
    /// Maximum audible distance (mm) at or beyond which attenuation reaches `0` bps.
    pub max_audible_distance_mm: u32,
    /// Minimum effective gain (bps) required to emit a footstep after distance attenuation.
    pub min_audible_gain_bps: u32,
    /// Optional fallback material used when a request references an unregistered material.
    pub fallback_material: Option<FootstepSurfaceMaterialId>,
    /// Maximum number of triggered events retained in the trigger log ring buffer.
    pub trigger_log_capacity: usize,
}

impl Default for FootstepRouterConfig {
    fn default() -> Self {
        Self {
            speed_tiers: FootstepSpeedTierConfig::default(),
            max_global_concurrent: DEFAULT_FOOTSTEP_MAX_GLOBAL_CONCURRENT,
            default_voice_duration_ms: DEFAULT_FOOTSTEP_VOICE_DURATION_MS,
            ref_distance_mm: DEFAULT_FOOTSTEP_REF_DISTANCE_MM,
            max_audible_distance_mm: DEFAULT_FOOTSTEP_MAX_AUDIBLE_DISTANCE_MM,
            min_audible_gain_bps: DEFAULT_FOOTSTEP_MIN_AUDIBLE_GAIN_BPS,
            fallback_material: None,
            trigger_log_capacity: DEFAULT_FOOTSTEP_TRIGGER_LOG_CAPACITY,
        }
    }
}

/// Incoming footstep routing request in pure integer units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FootstepRouteRequest {
    pub entity_id: FootstepEntityId,
    pub material_id: FootstepSurfaceMaterialId,
    /// Character horizontal movement speed in mm/s.
    pub speed_mm_s: u32,
    /// Distance from emitter to listener in mm.
    pub distance_mm: u32,
    /// Monotonic simulation timestamp in milliseconds.
    pub now_ms: u64,
}

impl FootstepRouteRequest {
    #[must_use]
    pub const fn new(
        entity_id: FootstepEntityId,
        material_id: FootstepSurfaceMaterialId,
        speed_mm_s: u32,
        distance_mm: u32,
        now_ms: u64,
    ) -> Self {
        Self {
            entity_id,
            material_id,
            speed_mm_s,
            distance_mm,
            now_ms,
        }
    }
}

/// Deterministic footstep trigger event emitted when a request passes routing and arbitration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FootstepTriggerEvent {
    pub trigger_seq: u64,
    pub entity_id: FootstepEntityId,
    pub material_id: FootstepSurfaceMaterialId,
    pub sound_bank_id: FootstepSoundBankId,
    pub variant_id: FootstepVariantId,
    pub speed_tier: FootstepSpeedTier,
    pub effective_gain_bps: u32,
    pub distance_attenuation_bps: u32,
    pub effective_interval_ms: u32,
    pub timestamp_ms: u64,
    pub expires_at_ms: u64,
    pub preempted_entity_id: Option<FootstepEntityId>,
}

/// Reason a footstep trigger request was suppressed without error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FootstepSuppressReason {
    /// Character speed was zero (stationary).
    Stationary,
    /// Entity is still inside its per-entity minimum interval throttle window.
    EntityThrottled,
    /// Emitter exceeded audible distance or attenuated below `min_audible_gain_bps`.
    DistanceCulled,
    /// Global concurrency budget was saturated by equal-or-higher priority active footsteps.
    GlobalBudgetExhausted,
}

/// Outcome of routing a single [`FootstepRouteRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FootstepRouteDecision {
    Triggered(FootstepTriggerEvent),
    Suppressed(FootstepSuppressReason),
}

impl FootstepRouteDecision {
    #[must_use]
    pub const fn is_triggered(self) -> bool {
        matches!(self, Self::Triggered(_))
    }

    #[must_use]
    pub const fn event(self) -> Option<FootstepTriggerEvent> {
        match self {
            Self::Triggered(ev) => Some(ev),
            Self::Suppressed(_) => None,
        }
    }

    #[must_use]
    pub const fn suppress_reason(self) -> Option<FootstepSuppressReason> {
        match self {
            Self::Triggered(_) => None,
            Self::Suppressed(reason) => Some(reason),
        }
    }
}

/// Errors returned by fallible [`AudioFootstepSurfaceMaterialRouter`] APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FootstepRouterError {
    InvalidConfig(&'static str),
    EmptyVariantSet(FootstepSurfaceMaterialId),
    InvalidMaterialRule(&'static str),
    UnknownMaterial(FootstepSurfaceMaterialId),
    TimeRegression { current_ms: u64, requested_ms: u64 },
}

impl fmt::Display for FootstepRouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => {
                write!(f, "invalid footstep surface material router config: {msg}")
            }
            Self::EmptyVariantSet(id) => {
                write!(
                    f,
                    "footstep surface material {} must register at least one variant",
                    id.0
                )
            }
            Self::InvalidMaterialRule(msg) => {
                write!(f, "invalid footstep surface material rule: {msg}")
            }
            Self::UnknownMaterial(id) => {
                write!(
                    f,
                    "footstep surface material {} is not registered and no fallback exists",
                    id.0
                )
            }
            Self::TimeRegression {
                current_ms,
                requested_ms,
            } => {
                write!(
                    f,
                    "footstep router time regression: requested {requested_ms} ms < current {current_ms} ms"
                )
            }
        }
    }
}

impl std::error::Error for FootstepRouterError {}

/// Cumulative routing and suppression counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FootstepRouterStats {
    pub total_requests: u64,
    pub triggered_count: u64,
    pub preempted_count: u64,
    pub suppressed_stationary: u64,
    pub suppressed_entity_throttled: u64,
    pub suppressed_distance_culled: u64,
    pub suppressed_global_budget: u64,
}

impl FootstepRouterStats {
    #[must_use]
    pub const fn suppressed_total(self) -> u64 {
        self.suppressed_stationary
            .saturating_add(self.suppressed_entity_throttled)
            .saturating_add(self.suppressed_distance_culled)
            .saturating_add(self.suppressed_global_budget)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MaterialSlot {
    rule: FootstepSurfaceRule,
    next_cursor: usize,
    last_variant_id: Option<FootstepVariantId>,
}

impl MaterialSlot {
    fn reset_runtime(&mut self) {
        self.next_cursor = 0;
        self.last_variant_id = None;
    }

    fn select_next_variant(&mut self) -> FootstepVariantId {
        let len = self.rule.variant_ids.len();
        if len == 1 {
            let chosen = self.rule.variant_ids[0];
            self.next_cursor = 0;
            self.last_variant_id = Some(chosen);
            return chosen;
        }

        let start = self.next_cursor % len;
        let mut chosen_idx = start;

        if let Some(prev) = self.last_variant_id
            && self.rule.variant_ids[chosen_idx] == prev
        {
            let mut found = None;
            for offset in 1..len {
                let candidate_idx = (start + offset) % len;
                if self.rule.variant_ids[candidate_idx] != prev {
                    found = Some(candidate_idx);
                    break;
                }
            }
            chosen_idx = found.unwrap_or((start + 1) % len);
        }

        let chosen = self.rule.variant_ids[chosen_idx];
        self.next_cursor = (chosen_idx + 1) % len;
        self.last_variant_id = Some(chosen);
        chosen
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EntityThrottleState {
    last_trigger_ms: u64,
    last_material_id: FootstepSurfaceMaterialId,
    last_speed_tier: FootstepSpeedTier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveFootstepVoice {
    trigger_seq: u64,
    entity_id: FootstepEntityId,
    material_id: FootstepSurfaceMaterialId,
    effective_gain_bps: u32,
    distance_mm: u32,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouterPieSnapshot {
    config: FootstepRouterConfig,
    last_timestamp_ms: Option<u64>,
    next_trigger_seq: u64,
    materials: BTreeMap<FootstepSurfaceMaterialId, MaterialSlot>,
    entity_states: BTreeMap<FootstepEntityId, EntityThrottleState>,
    active_voices: Vec<ActiveFootstepVoice>,
    trigger_log: VecDeque<FootstepTriggerEvent>,
    stats: FootstepRouterStats,
    material_stats: BTreeMap<FootstepSurfaceMaterialId, FootstepRouterStats>,
}

/// Deterministic integer-only footstep surface-material router and speed-tier throttler.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AudioFootstepSurfaceMaterialRouter {
    config: FootstepRouterConfig,
    last_timestamp_ms: Option<u64>,
    next_trigger_seq: u64,
    materials: BTreeMap<FootstepSurfaceMaterialId, MaterialSlot>,
    entity_states: BTreeMap<FootstepEntityId, EntityThrottleState>,
    active_voices: Vec<ActiveFootstepVoice>,
    trigger_log: VecDeque<FootstepTriggerEvent>,
    stats: FootstepRouterStats,
    material_stats: BTreeMap<FootstepSurfaceMaterialId, FootstepRouterStats>,
    pie_snapshot: Option<RouterPieSnapshot>,
}

impl AudioFootstepSurfaceMaterialRouter {
    /// Creates a validated [`AudioFootstepSurfaceMaterialRouter`].
    pub fn new(config: FootstepRouterConfig) -> Result<Self, FootstepRouterError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            last_timestamp_ms: None,
            next_trigger_seq: 0,
            materials: BTreeMap::new(),
            entity_states: BTreeMap::new(),
            active_voices: Vec::new(),
            trigger_log: VecDeque::new(),
            stats: FootstepRouterStats::default(),
            material_stats: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &FootstepRouterConfig {
        &self.config
    }

    #[must_use]
    pub const fn last_timestamp_ms(&self) -> Option<u64> {
        self.last_timestamp_ms
    }

    #[must_use]
    pub const fn next_trigger_seq(&self) -> u64 {
        self.next_trigger_seq
    }

    #[must_use]
    pub fn material_count(&self) -> usize {
        self.materials.len()
    }

    #[must_use]
    pub fn tracked_entity_count(&self) -> usize {
        self.entity_states.len()
    }

    #[must_use]
    pub fn active_voice_count(&self) -> usize {
        self.active_voices.len()
    }

    #[must_use]
    pub const fn stats(&self) -> FootstepRouterStats {
        self.stats
    }

    #[must_use]
    pub fn material_stats(&self, material_id: FootstepSurfaceMaterialId) -> FootstepRouterStats {
        self.material_stats
            .get(&material_id)
            .copied()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn trigger_log(&self) -> &VecDeque<FootstepTriggerEvent> {
        &self.trigger_log
    }

    #[must_use]
    pub fn recent_triggers(&self, max_count: usize) -> Vec<FootstepTriggerEvent> {
        if max_count == 0 || self.trigger_log.is_empty() {
            return Vec::new();
        }
        let len = self.trigger_log.len();
        let skip = len.saturating_sub(max_count);
        self.trigger_log.iter().skip(skip).copied().collect()
    }

    #[must_use]
    pub fn material_rule(
        &self,
        material_id: FootstepSurfaceMaterialId,
    ) -> Option<&FootstepSurfaceRule> {
        self.materials.get(&material_id).map(|slot| &slot.rule)
    }

    #[must_use]
    pub fn entity_last_trigger_ms(&self, entity_id: FootstepEntityId) -> Option<u64> {
        self.entity_states
            .get(&entity_id)
            .map(|state| state.last_trigger_ms)
    }

    /// Registers or replaces a surface material rule.
    pub fn register_material(
        &mut self,
        rule: FootstepSurfaceRule,
    ) -> Result<Option<FootstepSurfaceRule>, FootstepRouterError> {
        validate_material_rule(&rule)?;
        let id = rule.material_id;
        let previous = self
            .materials
            .insert(
                id,
                MaterialSlot {
                    rule,
                    next_cursor: 0,
                    last_variant_id: None,
                },
            )
            .map(|slot| slot.rule);
        Ok(previous)
    }

    /// Removes a surface material rule if registered.
    pub fn unregister_material(
        &mut self,
        material_id: FootstepSurfaceMaterialId,
    ) -> Option<FootstepSurfaceRule> {
        self.materials.remove(&material_id).map(|slot| slot.rule)
    }

    /// Computes linear distance attenuation in basis points (`0..=10_000`) using pure integer math.
    #[must_use]
    pub const fn distance_attenuation_bps(&self, distance_mm: u32) -> u32 {
        if distance_mm <= self.config.ref_distance_mm {
            return FOOTSTEP_ROUTER_BPS_SCALE;
        }
        if distance_mm >= self.config.max_audible_distance_mm {
            return 0;
        }
        let span = self
            .config
            .max_audible_distance_mm
            .saturating_sub(self.config.ref_distance_mm);
        if span == 0 {
            return 0;
        }
        let remaining = self
            .config
            .max_audible_distance_mm
            .saturating_sub(distance_mm);
        ((remaining as u128).saturating_mul(FOOTSTEP_ROUTER_BPS_SCALE as u128) / (span as u128))
            as u32
    }

    /// Expires active voices whose `expires_at_ms <= now_ms`.
    pub fn prune_expired_voices(&mut self, now_ms: u64) -> Result<usize, FootstepRouterError> {
        self.check_time_order(now_ms)?;
        self.last_timestamp_ms = Some(now_ms);
        let before = self.active_voices.len();
        self.active_voices
            .retain(|voice| voice.expires_at_ms > now_ms);
        Ok(before.saturating_sub(self.active_voices.len()))
    }

    /// Routes a single footstep request through speed classification, entity throttling,
    /// distance attenuation culling, global concurrency arbitration, and anti-repeat variant
    /// selection.
    pub fn route(
        &mut self,
        request: FootstepRouteRequest,
    ) -> Result<FootstepRouteDecision, FootstepRouterError> {
        self.check_time_order(request.now_ms)?;
        self.last_timestamp_ms = Some(request.now_ms);
        self.active_voices
            .retain(|voice| voice.expires_at_ms > request.now_ms);

        if request.speed_mm_s == 0 {
            self.stats.total_requests = self.stats.total_requests.saturating_add(1);
            self.stats.suppressed_stationary = self.stats.suppressed_stationary.saturating_add(1);
            return Ok(FootstepRouteDecision::Suppressed(
                FootstepSuppressReason::Stationary,
            ));
        }

        let resolved_material_id = self.resolve_material_id(request.material_id)?;

        self.stats.total_requests = self.stats.total_requests.saturating_add(1);
        {
            let m_stats = self.material_stats.entry(resolved_material_id).or_default();
            m_stats.total_requests = m_stats.total_requests.saturating_add(1);
        }

        let speed_tier = self.config.speed_tiers.classify(request.speed_mm_s);
        let tier_policy = self.config.speed_tiers.policy(speed_tier);

        let (base_gain_bps, interval_scale_bps, voice_duration_ms, sound_bank_id) = {
            let slot = self
                .materials
                .get(&resolved_material_id)
                .ok_or(FootstepRouterError::UnknownMaterial(resolved_material_id))?;
            (
                slot.rule.base_gain_bps,
                slot.rule.interval_scale_bps,
                if slot.rule.voice_duration_ms > 0 {
                    slot.rule.voice_duration_ms
                } else {
                    self.config.default_voice_duration_ms
                },
                slot.rule.sound_bank_id,
            )
        };

        let effective_interval_ms =
            scale_u32_by_bps(tier_policy.min_interval_ms, interval_scale_bps);

        if effective_interval_ms > 0
            && let Some(entity_state) = self.entity_states.get(&request.entity_id)
            && request.now_ms.saturating_sub(entity_state.last_trigger_ms)
                < u64::from(effective_interval_ms)
        {
            self.stats.suppressed_entity_throttled =
                self.stats.suppressed_entity_throttled.saturating_add(1);
            let m_stats = self.material_stats.entry(resolved_material_id).or_default();
            m_stats.suppressed_entity_throttled =
                m_stats.suppressed_entity_throttled.saturating_add(1);
            return Ok(FootstepRouteDecision::Suppressed(
                FootstepSuppressReason::EntityThrottled,
            ));
        }

        let distance_attenuation_bps = self.distance_attenuation_bps(request.distance_mm);
        let effective_gain_bps = compute_effective_gain_bps(
            base_gain_bps,
            tier_policy.gain_bps,
            distance_attenuation_bps,
        );

        if distance_attenuation_bps == 0 || effective_gain_bps < self.config.min_audible_gain_bps {
            self.stats.suppressed_distance_culled =
                self.stats.suppressed_distance_culled.saturating_add(1);
            let m_stats = self.material_stats.entry(resolved_material_id).or_default();
            m_stats.suppressed_distance_culled =
                m_stats.suppressed_distance_culled.saturating_add(1);
            return Ok(FootstepRouteDecision::Suppressed(
                FootstepSuppressReason::DistanceCulled,
            ));
        }

        if self.config.max_global_concurrent == 0 {
            self.stats.suppressed_global_budget =
                self.stats.suppressed_global_budget.saturating_add(1);
            let m_stats = self.material_stats.entry(resolved_material_id).or_default();
            m_stats.suppressed_global_budget = m_stats.suppressed_global_budget.saturating_add(1);
            return Ok(FootstepRouteDecision::Suppressed(
                FootstepSuppressReason::GlobalBudgetExhausted,
            ));
        }

        let mut preempted_entity_id = None;
        if self.active_voices.len() >= self.config.max_global_concurrent
            && let Some(victim_idx) = self.find_weakest_voice_index()
        {
            let victim = self.active_voices[victim_idx];
            let can_preempt = effective_gain_bps > victim.effective_gain_bps
                || (effective_gain_bps == victim.effective_gain_bps
                    && request.distance_mm < victim.distance_mm);
            if can_preempt {
                self.active_voices.remove(victim_idx);
                preempted_entity_id = Some(victim.entity_id);
                self.stats.preempted_count = self.stats.preempted_count.saturating_add(1);
                let m_stats = self.material_stats.entry(resolved_material_id).or_default();
                m_stats.preempted_count = m_stats.preempted_count.saturating_add(1);
            } else {
                self.stats.suppressed_global_budget =
                    self.stats.suppressed_global_budget.saturating_add(1);
                let m_stats = self.material_stats.entry(resolved_material_id).or_default();
                m_stats.suppressed_global_budget =
                    m_stats.suppressed_global_budget.saturating_add(1);
                return Ok(FootstepRouteDecision::Suppressed(
                    FootstepSuppressReason::GlobalBudgetExhausted,
                ));
            }
        }

        let variant_id = self
            .materials
            .get_mut(&resolved_material_id)
            .ok_or(FootstepRouterError::UnknownMaterial(resolved_material_id))?
            .select_next_variant();

        let trigger_seq = self.next_trigger_seq;
        self.next_trigger_seq = self.next_trigger_seq.saturating_add(1);
        let expires_at_ms = request.now_ms.saturating_add(u64::from(voice_duration_ms));

        self.entity_states.insert(
            request.entity_id,
            EntityThrottleState {
                last_trigger_ms: request.now_ms,
                last_material_id: resolved_material_id,
                last_speed_tier: speed_tier,
            },
        );

        if voice_duration_ms > 0 {
            self.active_voices.push(ActiveFootstepVoice {
                trigger_seq,
                entity_id: request.entity_id,
                material_id: resolved_material_id,
                effective_gain_bps,
                distance_mm: request.distance_mm,
                expires_at_ms,
            });
        }

        let event = FootstepTriggerEvent {
            trigger_seq,
            entity_id: request.entity_id,
            material_id: resolved_material_id,
            sound_bank_id,
            variant_id,
            speed_tier,
            effective_gain_bps,
            distance_attenuation_bps,
            effective_interval_ms,
            timestamp_ms: request.now_ms,
            expires_at_ms,
            preempted_entity_id,
        };

        self.stats.triggered_count = self.stats.triggered_count.saturating_add(1);
        {
            let m_stats = self.material_stats.entry(resolved_material_id).or_default();
            m_stats.triggered_count = m_stats.triggered_count.saturating_add(1);
        }

        if self.config.trigger_log_capacity > 0 {
            while self.trigger_log.len() >= self.config.trigger_log_capacity {
                self.trigger_log.pop_front();
            }
            self.trigger_log.push_back(event);
        }

        Ok(FootstepRouteDecision::Triggered(event))
    }

    /// Processes a batch of same-frame requests in deterministic order (sorted by ascending
    /// distance, descending speed, and ascending [`FootstepEntityId`]) so arbitration is
    /// independent of caller slice ordering.
    pub fn route_batch_at(
        &mut self,
        now_ms: u64,
        requests: &[FootstepRouteRequest],
    ) -> Result<Vec<(FootstepEntityId, FootstepRouteDecision)>, FootstepRouterError> {
        self.check_time_order(now_ms)?;
        for req in requests {
            self.check_time_order(req.now_ms)?;
        }

        // Canonical deterministic ordering independent of input slice permutation.
        let mut ordered: Vec<FootstepRouteRequest> = requests
            .iter()
            .copied()
            .filter(|req| req.now_ms == now_ms)
            .collect();
        ordered.sort_by(|a, b| {
            a.distance_mm
                .cmp(&b.distance_mm)
                .then_with(|| b.speed_mm_s.cmp(&a.speed_mm_s))
                .then_with(|| a.entity_id.cmp(&b.entity_id))
                .then_with(|| a.material_id.cmp(&b.material_id))
        });

        let mut results = Vec::with_capacity(ordered.len());
        for req in ordered {
            let decision = self.route(req)?;
            results.push((req.entity_id, decision));
        }
        Ok(results)
    }

    /// Clears all runtime throttling, active voices, logs, stats, and variant cursors while
    /// preserving configuration and registered surface material rules.
    pub fn reset_for_pie(&mut self) {
        self.last_timestamp_ms = None;
        self.next_trigger_seq = 0;
        self.entity_states.clear();
        self.active_voices.clear();
        self.trigger_log.clear();
        self.stats = FootstepRouterStats::default();
        self.material_stats.clear();
        for slot in self.materials.values_mut() {
            slot.reset_runtime();
        }
    }

    /// Computes a domain-separated BLAKE3 digest over the complete deterministic router state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(AUDIO_FOOTSTEP_SURFACE_MATERIAL_ROUTER_HASH_DOMAIN);

        // Configuration
        hasher.write_u32(self.config.speed_tiers.sneak_max_speed_mm_s);
        hasher.write_u32(self.config.speed_tiers.walk_max_speed_mm_s);
        hasher.write_u32(self.config.speed_tiers.sneak.min_interval_ms);
        hasher.write_u32(self.config.speed_tiers.sneak.gain_bps);
        hasher.write_u32(self.config.speed_tiers.walk.min_interval_ms);
        hasher.write_u32(self.config.speed_tiers.walk.gain_bps);
        hasher.write_u32(self.config.speed_tiers.run.min_interval_ms);
        hasher.write_u32(self.config.speed_tiers.run.gain_bps);
        hasher.write_u64(self.config.max_global_concurrent as u64);
        hasher.write_u32(self.config.default_voice_duration_ms);
        hasher.write_u32(self.config.ref_distance_mm);
        hasher.write_u32(self.config.max_audible_distance_mm);
        hasher.write_u32(self.config.min_audible_gain_bps);
        write_opt_u32(
            &mut hasher,
            self.config
                .fallback_material
                .map(FootstepSurfaceMaterialId::raw),
        );
        hasher.write_u64(self.config.trigger_log_capacity as u64);

        // Clocks and counters
        write_opt_u64(&mut hasher, self.last_timestamp_ms);
        hasher.write_u64(self.next_trigger_seq);

        // Registered material rules and round-robin state (BTreeMap ascending order)
        hasher.write_u64(self.materials.len() as u64);
        for (&mat_id, slot) in &self.materials {
            hasher.write_u32(mat_id.0);
            hasher.write_u32(slot.rule.sound_bank_id.0);
            hasher.write_u32(slot.rule.base_gain_bps);
            hasher.write_u32(slot.rule.interval_scale_bps);
            hasher.write_u32(slot.rule.voice_duration_ms);
            hasher.write_u64(slot.rule.variant_ids.len() as u64);
            for &vid in &slot.rule.variant_ids {
                hasher.write_u32(vid.0);
            }
            hasher.write_u64(slot.next_cursor as u64);
            write_opt_u32(
                &mut hasher,
                slot.last_variant_id.map(FootstepVariantId::raw),
            );
        }

        // Per-entity throttle state (BTreeMap ascending order)
        hasher.write_u64(self.entity_states.len() as u64);
        for (&entity_id, state) in &self.entity_states {
            hasher.write_u64(entity_id.0);
            hasher.write_u64(state.last_trigger_ms);
            hasher.write_u32(state.last_material_id.0);
            hasher.write_u32(state.last_speed_tier.discriminant());
        }

        // Active voices
        hasher.write_u64(self.active_voices.len() as u64);
        for voice in &self.active_voices {
            hasher.write_u64(voice.trigger_seq);
            hasher.write_u64(voice.entity_id.0);
            hasher.write_u32(voice.material_id.0);
            hasher.write_u32(voice.effective_gain_bps);
            hasher.write_u32(voice.distance_mm);
            hasher.write_u64(voice.expires_at_ms);
        }

        // Trigger log
        hasher.write_u64(self.trigger_log.len() as u64);
        for ev in &self.trigger_log {
            hasher.write_u64(ev.trigger_seq);
            hasher.write_u64(ev.entity_id.0);
            hasher.write_u32(ev.material_id.0);
            hasher.write_u32(ev.sound_bank_id.0);
            hasher.write_u32(ev.variant_id.0);
            hasher.write_u32(ev.speed_tier.discriminant());
            hasher.write_u32(ev.effective_gain_bps);
            hasher.write_u32(ev.distance_attenuation_bps);
            hasher.write_u32(ev.effective_interval_ms);
            hasher.write_u64(ev.timestamp_ms);
            hasher.write_u64(ev.expires_at_ms);
            write_opt_u64(
                &mut hasher,
                ev.preempted_entity_id.map(FootstepEntityId::raw),
            );
        }

        // Global and per-material statistics
        write_stats_hash(&mut hasher, self.stats);
        hasher.write_u64(self.material_stats.len() as u64);
        for (&mat_id, &m_stats) in &self.material_stats {
            hasher.write_u32(mat_id.0);
            write_stats_hash(&mut hasher, m_stats);
        }

        hasher.finalize()
    }

    fn check_time_order(&self, requested_ms: u64) -> Result<(), FootstepRouterError> {
        if let Some(current_ms) = self.last_timestamp_ms
            && requested_ms < current_ms
        {
            return Err(FootstepRouterError::TimeRegression {
                current_ms,
                requested_ms,
            });
        }
        Ok(())
    }

    fn resolve_material_id(
        &self,
        requested: FootstepSurfaceMaterialId,
    ) -> Result<FootstepSurfaceMaterialId, FootstepRouterError> {
        if self.materials.contains_key(&requested) {
            return Ok(requested);
        }
        if let Some(fallback) = self.config.fallback_material
            && self.materials.contains_key(&fallback)
        {
            return Ok(fallback);
        }
        Err(FootstepRouterError::UnknownMaterial(requested))
    }

    fn find_weakest_voice_index(&self) -> Option<usize> {
        let mut weakest: Option<(usize, ActiveFootstepVoice)> = None;
        for (idx, &voice) in self.active_voices.iter().enumerate() {
            let is_weaker = match weakest {
                None => true,
                Some((_, best)) => {
                    voice.effective_gain_bps < best.effective_gain_bps
                        || (voice.effective_gain_bps == best.effective_gain_bps
                            && voice.distance_mm > best.distance_mm)
                        || (voice.effective_gain_bps == best.effective_gain_bps
                            && voice.distance_mm == best.distance_mm
                            && voice.trigger_seq < best.trigger_seq)
                }
            };
            if is_weaker {
                weakest = Some((idx, voice));
            }
        }
        weakest.map(|(idx, _)| idx)
    }
}

impl PieParticipant for AudioFootstepSurfaceMaterialRouter {
    fn participant_name(&self) -> &'static str {
        "audio_footstep_surface_material_router"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(RouterPieSnapshot {
            config: self.config,
            last_timestamp_ms: self.last_timestamp_ms,
            next_trigger_seq: self.next_trigger_seq,
            materials: self.materials.clone(),
            entity_states: self.entity_states.clone(),
            active_voices: self.active_voices.clone(),
            trigger_log: self.trigger_log.clone(),
            stats: self.stats,
            material_stats: self.material_stats.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.last_timestamp_ms = snapshot.last_timestamp_ms;
            self.next_trigger_seq = snapshot.next_trigger_seq;
            self.materials = snapshot.materials;
            self.entity_states = snapshot.entity_states;
            self.active_voices = snapshot.active_voices;
            self.trigger_log = snapshot.trigger_log;
            self.stats = snapshot.stats;
            self.material_stats = snapshot.material_stats;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_config(config: &FootstepRouterConfig) -> Result<(), FootstepRouterError> {
    if config.speed_tiers.sneak_max_speed_mm_s == 0 {
        return Err(FootstepRouterError::InvalidConfig(
            "sneak_max_speed_mm_s must be > 0",
        ));
    }
    if config.speed_tiers.walk_max_speed_mm_s <= config.speed_tiers.sneak_max_speed_mm_s {
        return Err(FootstepRouterError::InvalidConfig(
            "walk_max_speed_mm_s must be > sneak_max_speed_mm_s",
        ));
    }
    if config.speed_tiers.sneak.gain_bps > FOOTSTEP_ROUTER_BPS_SCALE
        || config.speed_tiers.walk.gain_bps > FOOTSTEP_ROUTER_BPS_SCALE
        || config.speed_tiers.run.gain_bps > FOOTSTEP_ROUTER_BPS_SCALE
    {
        return Err(FootstepRouterError::InvalidConfig(
            "speed tier gain_bps must be <= FOOTSTEP_ROUTER_BPS_SCALE",
        ));
    }
    if config.max_audible_distance_mm == 0 {
        return Err(FootstepRouterError::InvalidConfig(
            "max_audible_distance_mm must be > 0",
        ));
    }
    if config.ref_distance_mm > config.max_audible_distance_mm {
        return Err(FootstepRouterError::InvalidConfig(
            "ref_distance_mm must be <= max_audible_distance_mm",
        ));
    }
    if config.min_audible_gain_bps > FOOTSTEP_ROUTER_BPS_SCALE {
        return Err(FootstepRouterError::InvalidConfig(
            "min_audible_gain_bps must be <= FOOTSTEP_ROUTER_BPS_SCALE",
        ));
    }
    Ok(())
}

fn validate_material_rule(rule: &FootstepSurfaceRule) -> Result<(), FootstepRouterError> {
    if rule.variant_ids.is_empty() {
        return Err(FootstepRouterError::EmptyVariantSet(rule.material_id));
    }
    if rule.base_gain_bps > FOOTSTEP_ROUTER_BPS_SCALE {
        return Err(FootstepRouterError::InvalidMaterialRule(
            "base_gain_bps must be <= FOOTSTEP_ROUTER_BPS_SCALE",
        ));
    }
    if rule.interval_scale_bps == 0 {
        return Err(FootstepRouterError::InvalidMaterialRule(
            "interval_scale_bps must be > 0",
        ));
    }
    Ok(())
}

#[must_use]
const fn scale_u32_by_bps(value: u32, bps: u32) -> u32 {
    let scaled = (value as u128).saturating_mul(bps as u128) / (FOOTSTEP_ROUTER_BPS_SCALE as u128);
    if scaled > u32::MAX as u128 {
        u32::MAX
    } else {
        scaled as u32
    }
}

#[must_use]
const fn compute_effective_gain_bps(
    base_gain_bps: u32,
    tier_gain_bps: u32,
    distance_attenuation_bps: u32,
) -> u32 {
    let scale = FOOTSTEP_ROUTER_BPS_SCALE as u128;
    let after_tier = (base_gain_bps as u128).saturating_mul(tier_gain_bps as u128) / scale;
    let after_dist = after_tier.saturating_mul(distance_attenuation_bps as u128) / scale;
    if after_dist > scale {
        FOOTSTEP_ROUTER_BPS_SCALE
    } else {
        after_dist as u32
    }
}

#[inline]
fn write_opt_u32(hasher: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u32(v);
        }
        None => hasher.write_bool(false),
    }
}

#[inline]
fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => hasher.write_bool(false),
    }
}

fn write_stats_hash(hasher: &mut Blake3Hasher, stats: FootstepRouterStats) {
    hasher.write_u64(stats.total_requests);
    hasher.write_u64(stats.triggered_count);
    hasher.write_u64(stats.preempted_count);
    hasher.write_u64(stats.suppressed_stationary);
    hasher.write_u64(stats.suppressed_entity_throttled);
    hasher.write_u64(stats.suppressed_distance_culled);
    hasher.write_u64(stats.suppressed_global_budget);
}

#[cfg(test)]
mod tests {
    use super::{
        AUDIO_FOOTSTEP_SURFACE_MATERIAL_ROUTER_HASH_DOMAIN, AudioFootstepSurfaceMaterialRouter,
        FOOTSTEP_ROUTER_BPS_SCALE, FootstepEntityId, FootstepRouteDecision, FootstepRouteRequest,
        FootstepRouterConfig, FootstepRouterError, FootstepSoundBankId, FootstepSpeedTier,
        FootstepSpeedTierConfig, FootstepSuppressReason, FootstepSurfaceMaterialId,
        FootstepSurfaceRule, FootstepVariantId,
    };
    use unbound_engine_core::PieParticipant;

    fn sample_rule(
        mat: u32,
        bank: u32,
        variants: &[u32],
        base_gain_bps: u32,
    ) -> FootstepSurfaceRule {
        FootstepSurfaceRule::new(
            FootstepSurfaceMaterialId::new(mat),
            FootstepSoundBankId::new(bank),
            variants
                .iter()
                .copied()
                .map(FootstepVariantId::new)
                .collect(),
        )
        .with_base_gain_bps(base_gain_bps)
    }

    #[test]
    fn validates_config_and_material_rules_without_panicking() {
        assert!(matches!(
            AudioFootstepSurfaceMaterialRouter::new(FootstepRouterConfig {
                speed_tiers: FootstepSpeedTierConfig {
                    sneak_max_speed_mm_s: 0,
                    ..FootstepSpeedTierConfig::default()
                },
                ..FootstepRouterConfig::default()
            }),
            Err(FootstepRouterError::InvalidConfig(_))
        ));

        assert!(matches!(
            AudioFootstepSurfaceMaterialRouter::new(FootstepRouterConfig {
                speed_tiers: FootstepSpeedTierConfig {
                    sneak_max_speed_mm_s: 3_000,
                    walk_max_speed_mm_s: 3_000,
                    ..FootstepSpeedTierConfig::default()
                },
                ..FootstepRouterConfig::default()
            }),
            Err(FootstepRouterError::InvalidConfig(_))
        ));

        assert!(matches!(
            AudioFootstepSurfaceMaterialRouter::new(FootstepRouterConfig {
                ref_distance_mm: 5_000,
                max_audible_distance_mm: 4_000,
                ..FootstepRouterConfig::default()
            }),
            Err(FootstepRouterError::InvalidConfig(_))
        ));

        let mut router = AudioFootstepSurfaceMaterialRouter::default();
        assert_eq!(
            router.register_material(sample_rule(1, 10, &[], 8_000)),
            Err(FootstepRouterError::EmptyVariantSet(
                FootstepSurfaceMaterialId::new(1)
            ))
        );
        assert!(matches!(
            router.register_material(sample_rule(1, 10, &[1], FOOTSTEP_ROUTER_BPS_SCALE + 1)),
            Err(FootstepRouterError::InvalidMaterialRule(_))
        ));
        assert!(matches!(
            router.register_material(sample_rule(1, 10, &[1], 8_000).with_interval_scale_bps(0)),
            Err(FootstepRouterError::InvalidMaterialRule(_))
        ));
    }

    #[test]
    fn speed_tiers_apply_distinct_gains_and_per_entity_throttle_windows() {
        let mut router = AudioFootstepSurfaceMaterialRouter::default();
        let stone = FootstepSurfaceMaterialId::new(1);
        router
            .register_material(sample_rule(1, 100, &[11, 12, 13], 10_000))
            .expect("register stone");

        let hero = FootstepEntityId::new(42);

        // Stationary request is suppressed cleanly.
        let stationary = router
            .route(FootstepRouteRequest::new(hero, stone, 0, 1_000, 1_000))
            .expect("stationary route");
        assert_eq!(
            stationary,
            FootstepRouteDecision::Suppressed(FootstepSuppressReason::Stationary)
        );

        // Sneak at 1_200 mm/s -> 4_500 bps gain, 550 ms min interval.
        let sneak = router
            .route(FootstepRouteRequest::new(hero, stone, 1_200, 1_000, 1_000))
            .expect("sneak route")
            .event()
            .expect("sneak should trigger");
        assert_eq!(sneak.speed_tier, FootstepSpeedTier::Sneak);
        assert_eq!(sneak.effective_gain_bps, 4_500);
        assert_eq!(sneak.effective_interval_ms, 550);

        // 400 ms later while still sneaking -> throttled (400 < 550).
        let throttled = router
            .route(FootstepRouteRequest::new(hero, stone, 1_200, 1_000, 1_400))
            .expect("throttled sneak");
        assert_eq!(
            throttled,
            FootstepRouteDecision::Suppressed(FootstepSuppressReason::EntityThrottled)
        );

        // Same timestamp 1_400 ms, switching to Run (6_000 mm/s -> 240 ms interval, 400 >= 240) triggers immediately.
        let run = router
            .route(FootstepRouteRequest::new(hero, stone, 6_000, 1_000, 1_400))
            .expect("run route")
            .event()
            .expect("run should trigger");
        assert_eq!(run.speed_tier, FootstepSpeedTier::Run);
        assert_eq!(run.effective_gain_bps, 10_000);
        assert_eq!(run.effective_interval_ms, 240);

        // 380 ms later while walking (3_000 mm/s -> 380 ms interval, 7_500 bps gain).
        let walk = router
            .route(FootstepRouteRequest::new(hero, stone, 3_000, 1_000, 1_780))
            .expect("walk route")
            .event()
            .expect("walk should trigger");
        assert_eq!(walk.speed_tier, FootstepSpeedTier::Walk);
        assert_eq!(walk.effective_gain_bps, 7_500);
        assert_eq!(walk.effective_interval_ms, 380);
    }

    #[test]
    fn round_robin_variant_selection_avoids_consecutive_repeats() {
        let mut router = AudioFootstepSurfaceMaterialRouter::new(FootstepRouterConfig {
            speed_tiers: FootstepSpeedTierConfig {
                run: super::FootstepSpeedTierPolicy::new(0, 10_000),
                ..FootstepSpeedTierConfig::default()
            },
            ..FootstepRouterConfig::default()
        })
        .expect("valid config");

        // Intentionally include adjacent duplicate variant IDs to verify anti-repeat skipping.
        let gravel = FootstepSurfaceMaterialId::new(2);
        router
            .register_material(sample_rule(2, 200, &[10, 10, 20, 30], 9_000))
            .expect("register gravel");

        let entity = FootstepEntityId::new(1);
        let mut prev: Option<FootstepVariantId> = None;
        for step in 0..24_u64 {
            let ev = router
                .route(FootstepRouteRequest::new(
                    entity,
                    gravel,
                    5_500,
                    1_000,
                    step * 300,
                ))
                .expect("route ok")
                .event()
                .expect("should trigger");
            if let Some(prev_var) = prev {
                assert_ne!(ev.variant_id, prev_var);
            }
            prev = Some(ev.variant_id);
        }
    }

    #[test]
    fn global_concurrency_cap_and_distance_budget_arbitration_work_deterministically() {
        let mut router = AudioFootstepSurfaceMaterialRouter::new(FootstepRouterConfig {
            max_global_concurrent: 2,
            default_voice_duration_ms: 300,
            ref_distance_mm: 2_000,
            max_audible_distance_mm: 22_000,
            min_audible_gain_bps: 200,
            ..FootstepRouterConfig::default()
        })
        .expect("valid config");

        let wood = FootstepSurfaceMaterialId::new(3);
        router
            .register_material(sample_rule(3, 300, &[1, 2], 10_000))
            .expect("register wood");

        // Distance >= max_audible_distance_mm is culled cleanly.
        let far = router
            .route(FootstepRouteRequest::new(
                FootstepEntityId::new(99),
                wood,
                5_000,
                22_000,
                100,
            ))
            .expect("far route");
        assert_eq!(
            far,
            FootstepRouteDecision::Suppressed(FootstepSuppressReason::DistanceCulled)
        );

        // Two voices occupy the 2-slot global cap at distances 12_000 mm (50% att) and 16_000 mm (30% att).
        let e1 = router
            .route(FootstepRouteRequest::new(
                FootstepEntityId::new(1),
                wood,
                5_000,
                12_000,
                100,
            ))
            .expect("e1")
            .event()
            .expect("e1 triggered");
        assert_eq!(e1.distance_attenuation_bps, 5_000);
        assert_eq!(e1.effective_gain_bps, 5_000);

        let e2 = router
            .route(FootstepRouteRequest::new(
                FootstepEntityId::new(2),
                wood,
                5_000,
                16_000,
                100,
            ))
            .expect("e2")
            .event()
            .expect("e2 triggered");
        assert_eq!(e2.distance_attenuation_bps, 3_000);
        assert_eq!(router.active_voice_count(), 2);

        // A weaker/farther request (18_000 mm -> 2_000 bps) is rejected by global budget.
        let rejected = router
            .route(FootstepRouteRequest::new(
                FootstepEntityId::new(3),
                wood,
                5_000,
                18_000,
                100,
            ))
            .expect("e3");
        assert_eq!(
            rejected,
            FootstepRouteDecision::Suppressed(FootstepSuppressReason::GlobalBudgetExhausted)
        );

        // A closer, louder request (2_000 mm -> 10_000 bps) preempts the weakest voice (entity 2).
        let preempting = router
            .route(FootstepRouteRequest::new(
                FootstepEntityId::new(4),
                wood,
                5_000,
                2_000,
                100,
            ))
            .expect("e4")
            .event()
            .expect("e4 should preempt");
        assert_eq!(
            preempting.preempted_entity_id,
            Some(FootstepEntityId::new(2))
        );
        assert_eq!(router.active_voice_count(), 2);
        assert_eq!(router.stats().preempted_count, 1);
        assert_eq!(router.stats().suppressed_global_budget, 1);
    }

    #[test]
    fn pie_snapshot_reset_restore_and_state_hash_leave_zero_residue() {
        assert_eq!(
            AUDIO_FOOTSTEP_SURFACE_MATERIAL_ROUTER_HASH_DOMAIN,
            b"unbound.audio.audio_footstep_surface_material_router.v1"
        );

        let mut router = AudioFootstepSurfaceMaterialRouter::default();
        let metal = FootstepSurfaceMaterialId::new(5);
        router
            .register_material(sample_rule(5, 500, &[51, 52, 53], 9_500))
            .expect("register metal");

        let baseline_hash = router.state_hash();
        router.capture_pie_snapshot();

        let _ = router
            .route(FootstepRouteRequest::new(
                FootstepEntityId::new(7),
                metal,
                5_000,
                1_500,
                500,
            ))
            .expect("route ok");
        assert_ne!(router.state_hash(), baseline_hash);
        assert_eq!(router.trigger_log().len(), 1);
        assert_eq!(router.stats().triggered_count, 1);

        router.reset_pie_state();
        assert_eq!(router.state_hash(), baseline_hash);
        assert!(router.trigger_log().is_empty());
        assert_eq!(router.active_voice_count(), 0);
        assert_eq!(router.tracked_entity_count(), 0);

        // Mutate both materials and runtime state, then restore snapshot.
        router
            .register_material(sample_rule(99, 990, &[991], 5_000))
            .expect("register temp material");
        let _ = router
            .route(FootstepRouteRequest::new(
                FootstepEntityId::new(8),
                FootstepSurfaceMaterialId::new(99),
                3_000,
                1_000,
                800,
            ))
            .expect("temp route");
        assert_ne!(router.state_hash(), baseline_hash);

        router.restore_pie_snapshot();
        assert_eq!(router.state_hash(), baseline_hash);
        assert_eq!(router.material_count(), 1);
        assert_eq!(router.tracked_entity_count(), 0);
        assert_eq!(router.active_voice_count(), 0);
        assert!(router.trigger_log().is_empty());
        assert_eq!(
            router.participant_name(),
            "audio_footstep_surface_material_router"
        );
    }
}
