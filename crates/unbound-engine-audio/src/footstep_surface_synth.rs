//! Deterministic surface-material footstep trigger scheduler and anti-repeat shuffle-bag selector.
//!
//! This module is the Single Source of Truth (SSOT) within `unbound-engine-audio` for
//! surface-material footstep scheduling, integer-tick per-emitter cooldown suppression,
//! per-tick global concurrency throttling (arbitrated by ascending [`FootstepEmitterId`]),
//! and deterministic shuffle-bag variant selection with strict no-consecutive-repeat
//! guarantees when at least two distinct variants are registered.
//!
//! All internal tables use `BTreeMap` for canonical iteration order, all fallible inputs
//! are defensively sanitized or rejected with [`FootstepSynthError`] without panicking,
//! state digests use domain-separated BLAKE3 (`unbound.audio.footstep_surface_synth.v1`),
//! and [`PieParticipant`] ensures zero-residue snapshot/restore/reset semantics.

use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator prefix for BLAKE3 state hashing and deterministic shuffle mixing.
pub const FOOTSTEP_SURFACE_SYNTH_HASH_DOMAIN: &[u8] = b"unbound.audio.footstep_surface_synth.v1";

/// Default deterministic PRNG seed for shuffle-bag and pitch jitter derivation.
pub const DEFAULT_FOOTSTEP_SEED: u64 = 0x464F_4F54_5354_4550;
/// Default per-emitter cooldown window in simulation ticks.
pub const DEFAULT_FOOTSTEP_COOLDOWN_TICKS: u64 = 12;
/// Default maximum concurrent footsteps dispatched within a single tick.
pub const DEFAULT_FOOTSTEP_MAX_CONCURRENT_PER_TICK: usize = 8;
/// Default movement speed scalar corresponding to full (`1.0`) speed gain scaling.
pub const DEFAULT_FOOTSTEP_REFERENCE_SPEED: f32 = 5.0;
/// Minimum sanitized reference speed to prevent division by zero.
pub const MIN_FOOTSTEP_REFERENCE_SPEED: f32 = 1e-4;
/// Maximum sanitized reference speed.
pub const MAX_FOOTSTEP_REFERENCE_SPEED: f32 = 10_000.0;
/// Default lower bound of speed-derived gain scaling when speed is zero.
pub const DEFAULT_FOOTSTEP_MIN_SPEED_GAIN_SCALE: f32 = 0.25;

/// Default base gain for a footstep material variant set.
pub const DEFAULT_FOOTSTEP_BASE_GAIN: f32 = 1.0;
/// Maximum sanitized linear gain.
pub const MAX_FOOTSTEP_GAIN: f32 = 1.0;
/// Default lower pitch jitter ratio.
pub const DEFAULT_FOOTSTEP_MIN_PITCH: f32 = 0.95;
/// Default upper pitch jitter ratio.
pub const DEFAULT_FOOTSTEP_MAX_PITCH: f32 = 1.05;
/// Absolute minimum allowed pitch ratio.
pub const MIN_ALLOWED_FOOTSTEP_PITCH: f32 = 0.25;
/// Absolute maximum allowed pitch ratio.
pub const MAX_ALLOWED_FOOTSTEP_PITCH: f32 = 4.0;

const SHUFFLE_SALT_BASE: u64 = 0x1000_0000_0000_0000;
const PITCH_JITTER_SALT: u64 = 0x9E37_79B9_7F4A_7C15;

/// Stable deterministic identifier for a ground/surface acoustic material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SurfaceMaterialId(pub u64);

impl SurfaceMaterialId {
    /// Creates a new surface material identifier.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Returns the raw `u64` value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Stable deterministic identifier for an entity emitting footstep triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FootstepEmitterId(pub u64);

impl FootstepEmitterId {
    /// Creates a new footstep emitter identifier.
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Returns the raw `u64` value.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Errors returned by fallible [`FootstepSurfaceScheduler`] and [`FootstepVariantSet`] APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FootstepSynthError {
    /// A variant set was constructed or registered with zero variant IDs.
    EmptyVariantSet,
    /// Base gain was non-finite or outside `[0.0, 1.0]`.
    InvalidBaseGain,
    /// Pitch range was non-finite, non-positive, out of bounds, or inverted (`min > max`).
    InvalidPitchRange,
    /// Reference speed was non-finite or non-positive.
    InvalidReferenceSpeed,
    /// Minimum speed gain scale was non-finite or outside `[0.0, 1.0]`.
    InvalidSpeedGainScale,
    /// Requested surface material was not registered and no registered fallback material exists.
    UnknownMaterial(SurfaceMaterialId),
    /// Provided simulation tick was strictly earlier than the scheduler's latest processed tick.
    TickRegression {
        /// Latest processed simulation tick.
        current: u64,
        /// Incoming regressed tick.
        requested: u64,
    },
    /// Strict trigger API received a negative or non-finite speed scalar.
    InvalidSpeed,
    /// Strict trigger API rejected an emitter still inside its cooldown window.
    CooldownActive {
        /// Emitter currently on cooldown.
        emitter_id: FootstepEmitterId,
        /// Remaining ticks until the emitter can trigger again.
        remaining_ticks: u64,
    },
    /// Strict trigger API rejected a trigger because the per-tick concurrency cap was reached.
    FrameConcurrencyLimitReached {
        /// Tick that reached saturation.
        tick: u64,
        /// Configured per-tick concurrency cap.
        limit: usize,
    },
}

impl fmt::Display for FootstepSynthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyVariantSet => write!(f, "footstep variant set must contain at least one ID"),
            Self::InvalidBaseGain => {
                write!(f, "footstep base gain must be finite and within [0.0, 1.0]")
            }
            Self::InvalidPitchRange => {
                write!(
                    f,
                    "footstep pitch range must be finite, within [{MIN_ALLOWED_FOOTSTEP_PITCH}, {MAX_ALLOWED_FOOTSTEP_PITCH}], and min <= max"
                )
            }
            Self::InvalidReferenceSpeed => {
                write!(f, "footstep reference speed must be finite and positive")
            }
            Self::InvalidSpeedGainScale => {
                write!(
                    f,
                    "footstep min speed gain scale must be finite and within [0.0, 1.0]"
                )
            }
            Self::UnknownMaterial(id) => {
                write!(
                    f,
                    "surface material {} is not registered and no fallback material is available",
                    id.0
                )
            }
            Self::TickRegression { current, requested } => {
                write!(
                    f,
                    "footstep tick regression: requested tick {requested} < current tick {current}"
                )
            }
            Self::InvalidSpeed => write!(f, "footstep speed must be finite and non-negative"),
            Self::CooldownActive {
                emitter_id,
                remaining_ticks,
            } => {
                write!(
                    f,
                    "footstep emitter {} is on cooldown ({remaining_ticks} ticks remaining)",
                    emitter_id.0
                )
            }
            Self::FrameConcurrencyLimitReached { tick, limit } => {
                write!(
                    f,
                    "footstep per-tick concurrency limit ({limit}) reached at tick {tick}"
                )
            }
        }
    }
}

impl std::error::Error for FootstepSynthError {}

/// Per-material footstep sound variant set and anti-repeat shuffle-bag state.
#[derive(Debug, Clone, PartialEq)]
pub struct FootstepVariantSet {
    variant_ids: Vec<u64>,
    base_gain: f32,
    min_pitch: f32,
    max_pitch: f32,
    shuffle_bag: Vec<usize>,
    last_variant_index: Option<usize>,
    bag_generation: u64,
}

impl FootstepVariantSet {
    /// Creates a validated [`FootstepVariantSet`].
    ///
    /// Returns an error if `variant_ids` is empty, `base_gain` is non-finite or outside
    /// `[0.0, 1.0]`, or the pitch bounds are non-finite, out of bounds, or inverted (`min > max`).
    pub fn new(
        variant_ids: Vec<u64>,
        base_gain: f32,
        min_pitch: f32,
        max_pitch: f32,
    ) -> Result<Self, FootstepSynthError> {
        let candidate = Self {
            variant_ids,
            base_gain: normalize_zero(base_gain),
            min_pitch: normalize_zero(min_pitch),
            max_pitch: normalize_zero(max_pitch),
            shuffle_bag: Vec::new(),
            last_variant_index: None,
            bag_generation: 0,
        };
        candidate.validate()?;
        Ok(candidate)
    }

    /// Creates a [`FootstepVariantSet`] by defensively sanitizing gain and pitch bounds.
    ///
    /// Inverted pitch ranges (`min > max`) are swapped cleanly after clamping.
    /// Still returns [`FootstepSynthError::EmptyVariantSet`] when `variant_ids` is empty.
    pub fn new_sanitized(
        variant_ids: Vec<u64>,
        base_gain: f32,
        min_pitch: f32,
        max_pitch: f32,
    ) -> Result<Self, FootstepSynthError> {
        if variant_ids.is_empty() {
            return Err(FootstepSynthError::EmptyVariantSet);
        }
        let clean_gain = if base_gain.is_finite() {
            base_gain.clamp(0.0, MAX_FOOTSTEP_GAIN)
        } else {
            DEFAULT_FOOTSTEP_BASE_GAIN
        };
        let raw_min = if min_pitch.is_finite() {
            min_pitch.clamp(MIN_ALLOWED_FOOTSTEP_PITCH, MAX_ALLOWED_FOOTSTEP_PITCH)
        } else {
            DEFAULT_FOOTSTEP_MIN_PITCH
        };
        let raw_max = if max_pitch.is_finite() {
            max_pitch.clamp(MIN_ALLOWED_FOOTSTEP_PITCH, MAX_ALLOWED_FOOTSTEP_PITCH)
        } else {
            DEFAULT_FOOTSTEP_MAX_PITCH
        };
        let (clean_min, clean_max) = if raw_min <= raw_max {
            (raw_min, raw_max)
        } else {
            (raw_max, raw_min)
        };

        Ok(Self {
            variant_ids,
            base_gain: normalize_zero(clean_gain),
            min_pitch: normalize_zero(clean_min),
            max_pitch: normalize_zero(clean_max),
            shuffle_bag: Vec::new(),
            last_variant_index: None,
            bag_generation: 0,
        })
    }

    /// Strictly validates all variant set parameters.
    pub fn validate(&self) -> Result<(), FootstepSynthError> {
        if self.variant_ids.is_empty() {
            return Err(FootstepSynthError::EmptyVariantSet);
        }
        if !self.base_gain.is_finite() || !(0.0..=MAX_FOOTSTEP_GAIN).contains(&self.base_gain) {
            return Err(FootstepSynthError::InvalidBaseGain);
        }
        if !self.min_pitch.is_finite()
            || !self.max_pitch.is_finite()
            || self.min_pitch < MIN_ALLOWED_FOOTSTEP_PITCH
            || self.max_pitch > MAX_ALLOWED_FOOTSTEP_PITCH
            || self.min_pitch > self.max_pitch
        {
            return Err(FootstepSynthError::InvalidPitchRange);
        }
        Ok(())
    }

    /// Returns the registered variant ID slice.
    #[must_use]
    pub fn variant_ids(&self) -> &[u64] {
        &self.variant_ids
    }

    /// Returns the base linear gain in `[0.0, 1.0]`.
    #[must_use]
    pub const fn base_gain(&self) -> f32 {
        self.base_gain
    }

    /// Returns the lower pitch ratio bound.
    #[must_use]
    pub const fn min_pitch(&self) -> f32 {
        self.min_pitch
    }

    /// Returns the upper pitch ratio bound.
    #[must_use]
    pub const fn max_pitch(&self) -> f32 {
        self.max_pitch
    }

    /// Returns the variant ID emitted by the most recent draw, if any.
    #[must_use]
    pub fn last_variant_id(&self) -> Option<u64> {
        self.last_variant_index
            .and_then(|idx| self.variant_ids.get(idx).copied())
    }

    /// Returns the number of unconsumed entries remaining in the active shuffle bag.
    #[must_use]
    pub fn remaining_bag_len(&self) -> usize {
        self.shuffle_bag.len()
    }

    /// Returns the number of shuffle-bag refills performed so far.
    #[must_use]
    pub const fn bag_generation(&self) -> u64 {
        self.bag_generation
    }

    /// Clears runtime shuffle-bag state while keeping the variant definitions intact.
    pub fn reset_bag(&mut self) {
        self.shuffle_bag.clear();
        self.last_variant_index = None;
        self.bag_generation = 0;
    }

    /// Draws the next variant ID deterministically using `(seed, emitter_id, trigger_seq)`.
    ///
    /// When at least two variants exist, consecutive draws are guaranteed not to repeat
    /// the previous variant index (and not to repeat the previous variant ID whenever
    /// at least two distinct variant IDs exist).
    fn draw_next_variant(
        &mut self,
        seed: u64,
        emitter_id: FootstepEmitterId,
        trigger_seq: u64,
        material_id: SurfaceMaterialId,
    ) -> Result<u64, FootstepSynthError> {
        let len = self.variant_ids.len();
        if len == 0 {
            return Err(FootstepSynthError::EmptyVariantSet);
        }
        if len == 1 {
            self.last_variant_index = Some(0);
            return Ok(self.variant_ids[0]);
        }

        if self.shuffle_bag.is_empty() {
            self.refill_bag(seed, emitter_id, trigger_seq, material_id);
        }

        // We pop from the back of `shuffle_bag`; ensure the back element does not repeat
        // the immediately preceding draw when an alternative exists in the bag.
        if let Some(prev_idx) = self.last_variant_index {
            let prev_id = self.variant_ids.get(prev_idx).copied();
            if let Some(&candidate_idx) = self.shuffle_bag.last() {
                let candidate_id = self.variant_ids.get(candidate_idx).copied();
                let repeats =
                    candidate_idx == prev_idx || (prev_id.is_some() && candidate_id == prev_id);
                if repeats {
                    let back = self.shuffle_bag.len().saturating_sub(1);
                    if let Some(swap_pos) = self.shuffle_bag[..back].iter().rposition(|&idx| {
                        idx != prev_idx && self.variant_ids.get(idx).copied() != prev_id
                    }) {
                        self.shuffle_bag.swap(swap_pos, back);
                    } else if let Some(swap_pos) = self.shuffle_bag[..back]
                        .iter()
                        .rposition(|&idx| idx != prev_idx)
                    {
                        self.shuffle_bag.swap(swap_pos, back);
                    }
                }
            }
        }

        let chosen_idx = self.shuffle_bag.pop().unwrap_or(0);
        self.last_variant_index = Some(chosen_idx);
        self.variant_ids
            .get(chosen_idx)
            .copied()
            .ok_or(FootstepSynthError::EmptyVariantSet)
    }

    fn refill_bag(
        &mut self,
        seed: u64,
        emitter_id: FootstepEmitterId,
        trigger_seq: u64,
        material_id: SurfaceMaterialId,
    ) {
        let len = self.variant_ids.len();
        self.shuffle_bag.clear();
        self.shuffle_bag.extend(0..len);

        // Deterministic Fisher-Yates shuffle keyed by (seed, emitter_id, trigger_seq, material_id, generation).
        let gen_offset = self.bag_generation.wrapping_mul(0x0001_0000);
        for i in (1..len).rev() {
            let salt = SHUFFLE_SALT_BASE
                .wrapping_add(gen_offset)
                .wrapping_add(i as u64);
            let rnd = deterministic_mix_u64(seed, emitter_id, trigger_seq, material_id, salt);
            let j = (rnd % ((i as u64) + 1)) as usize;
            self.shuffle_bag.swap(i, j);
        }

        self.bag_generation = self.bag_generation.saturating_add(1);
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.variant_ids.len() as u64);
        for &vid in &self.variant_ids {
            hasher.write_u64(vid);
        }
        hasher.write_f32(self.base_gain);
        hasher.write_f32(self.min_pitch);
        hasher.write_f32(self.max_pitch);

        hasher.write_u64(self.shuffle_bag.len() as u64);
        for &idx in &self.shuffle_bag {
            hasher.write_u64(idx as u64);
        }
        write_opt_u64(hasher, self.last_variant_index.map(|idx| idx as u64));
        hasher.write_u64(self.bag_generation);
    }
}

/// Incoming request to trigger a footstep on a given surface material at an integer tick.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FootstepTriggerRequest {
    /// Entity emitting the footstep.
    pub emitter_id: FootstepEmitterId,
    /// Ground surface material under the emitter.
    pub material_id: SurfaceMaterialId,
    /// Scalar movement speed (used to modulate normalized gain; non-finite/negative values are safely clamped).
    pub speed: f32,
    /// Discrete integer simulation tick.
    pub tick: u64,
}

impl FootstepTriggerRequest {
    /// Creates a new footstep trigger request.
    #[must_use]
    pub const fn new(
        emitter_id: FootstepEmitterId,
        material_id: SurfaceMaterialId,
        speed: f32,
        tick: u64,
    ) -> Self {
        Self {
            emitter_id,
            material_id,
            speed,
            tick,
        }
    }
}

/// Deterministic footstep playback command produced by [`FootstepSurfaceScheduler`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FootstepDispatchCommand {
    /// Entity that triggered the footstep.
    pub emitter_id: FootstepEmitterId,
    /// Resolved surface material ID (equals the fallback material when fallback occurred).
    pub material_id: SurfaceMaterialId,
    /// Selected variant ID from the material's shuffle bag.
    pub variant_id: u64,
    /// Normalized linear gain in `[0.0, 1.0]`.
    pub gain: f32,
    /// Deterministic playback pitch multiplier within `[min_pitch, max_pitch]`.
    pub pitch_ratio: f32,
    /// Simulation tick at which this command was dispatched.
    pub tick: u64,
    /// Monotonic trigger sequence number assigned to this dispatch.
    pub trigger_seq: u64,
}

/// Global configuration for [`FootstepSurfaceScheduler`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FootstepConfig {
    /// Deterministic seed mixed into shuffle-bag refills and pitch micro-variation.
    pub seed: u64,
    /// Minimum tick interval required between two consecutive triggers from the same emitter.
    pub emitter_cooldown_ticks: u64,
    /// Maximum number of footstep commands dispatched globally within a single tick.
    pub max_concurrent_per_tick: usize,
    /// Optional fallback material used when a request references an unregistered material.
    pub fallback_material: Option<SurfaceMaterialId>,
    /// Reference speed scalar corresponding to `1.0` speed gain scaling.
    pub reference_speed: f32,
    /// Floor gain multiplier applied when speed is `0.0` (linearly interpolated to `1.0` at `reference_speed`).
    pub min_speed_gain_scale: f32,
}

impl Default for FootstepConfig {
    fn default() -> Self {
        Self {
            seed: DEFAULT_FOOTSTEP_SEED,
            emitter_cooldown_ticks: DEFAULT_FOOTSTEP_COOLDOWN_TICKS,
            max_concurrent_per_tick: DEFAULT_FOOTSTEP_MAX_CONCURRENT_PER_TICK,
            fallback_material: None,
            reference_speed: DEFAULT_FOOTSTEP_REFERENCE_SPEED,
            min_speed_gain_scale: DEFAULT_FOOTSTEP_MIN_SPEED_GAIN_SCALE,
        }
    }
}

impl FootstepConfig {
    /// Strictly validates all numeric configuration fields.
    pub fn validate(&self) -> Result<(), FootstepSynthError> {
        if !self.reference_speed.is_finite() || self.reference_speed <= 0.0 {
            return Err(FootstepSynthError::InvalidReferenceSpeed);
        }
        if !self.min_speed_gain_scale.is_finite()
            || !(0.0..=1.0).contains(&self.min_speed_gain_scale)
        {
            return Err(FootstepSynthError::InvalidSpeedGainScale);
        }
        Ok(())
    }

    /// Returns a defensively sanitized copy of this configuration.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let reference_speed = if self.reference_speed.is_finite() && self.reference_speed > 0.0 {
            self.reference_speed
                .clamp(MIN_FOOTSTEP_REFERENCE_SPEED, MAX_FOOTSTEP_REFERENCE_SPEED)
        } else {
            DEFAULT_FOOTSTEP_REFERENCE_SPEED
        };
        let min_speed_gain_scale = if self.min_speed_gain_scale.is_finite() {
            self.min_speed_gain_scale.clamp(0.0, 1.0)
        } else {
            DEFAULT_FOOTSTEP_MIN_SPEED_GAIN_SCALE
        };

        Self {
            seed: self.seed,
            emitter_cooldown_ticks: self.emitter_cooldown_ticks,
            max_concurrent_per_tick: self.max_concurrent_per_tick,
            fallback_material: self.fallback_material,
            reference_speed: normalize_zero(reference_speed),
            min_speed_gain_scale: normalize_zero(min_speed_gain_scale),
        }
    }
}

/// Private PIE snapshot payload (never hashed into `state_hash()`).
#[derive(Debug, Clone)]
struct FootstepSchedulerPieSnapshot {
    config: FootstepConfig,
    materials: BTreeMap<SurfaceMaterialId, FootstepVariantSet>,
    emitter_last_trigger_tick: BTreeMap<FootstepEmitterId, u64>,
    last_tick: Option<u64>,
    dispatched_in_current_tick: usize,
    trigger_seq: u64,
}

/// Deterministic surface-material footstep trigger scheduler.
///
/// Stores all material tables and per-emitter cooldown records in `BTreeMap`s so iteration,
/// arbitration, and BLAKE3 state hashing are strictly reproducible across runs and platforms.
#[derive(Debug, Clone)]
pub struct FootstepSurfaceScheduler {
    config: FootstepConfig,
    materials: BTreeMap<SurfaceMaterialId, FootstepVariantSet>,
    emitter_last_trigger_tick: BTreeMap<FootstepEmitterId, u64>,
    last_tick: Option<u64>,
    dispatched_in_current_tick: usize,
    trigger_seq: u64,
    pie_snapshot: Option<FootstepSchedulerPieSnapshot>,
}

impl Default for FootstepSurfaceScheduler {
    fn default() -> Self {
        Self::new(FootstepConfig::default())
    }
}

impl FootstepSurfaceScheduler {
    /// Creates a new scheduler with a sanitized [`FootstepConfig`].
    #[must_use]
    pub fn new(config: FootstepConfig) -> Self {
        Self {
            config: config.sanitized(),
            materials: BTreeMap::new(),
            emitter_last_trigger_tick: BTreeMap::new(),
            last_tick: None,
            dispatched_in_current_tick: 0,
            trigger_seq: 0,
            pie_snapshot: None,
        }
    }

    /// Creates a new scheduler after strictly validating `config`.
    pub fn try_new(config: FootstepConfig) -> Result<Self, FootstepSynthError> {
        config.validate()?;
        Ok(Self::new(config))
    }

    /// Returns the active sanitized [`FootstepConfig`].
    #[must_use]
    pub const fn config(&self) -> FootstepConfig {
        self.config
    }

    /// Replaces the active configuration with a sanitized copy.
    pub fn set_config(&mut self, config: FootstepConfig) {
        self.config = config.sanitized();
    }

    /// Strictly validates and replaces the active configuration.
    pub fn try_set_config(&mut self, config: FootstepConfig) -> Result<(), FootstepSynthError> {
        config.validate()?;
        self.config = config.sanitized();
        Ok(())
    }

    /// Registers or replaces the [`FootstepVariantSet`] for a surface material.
    pub fn register_material(
        &mut self,
        material_id: SurfaceMaterialId,
        variant_set: FootstepVariantSet,
    ) -> Result<(), FootstepSynthError> {
        variant_set.validate()?;
        self.materials.insert(material_id, variant_set);
        Ok(())
    }

    /// Removes a registered surface material, returning its previous variant set if present.
    pub fn unregister_material(
        &mut self,
        material_id: SurfaceMaterialId,
    ) -> Option<FootstepVariantSet> {
        self.materials.remove(&material_id)
    }

    /// Returns a reference to a registered surface material's variant set.
    #[must_use]
    pub fn material(&self, material_id: SurfaceMaterialId) -> Option<&FootstepVariantSet> {
        self.materials.get(&material_id)
    }

    /// Returns the number of registered surface materials.
    #[must_use]
    pub fn material_count(&self) -> usize {
        self.materials.len()
    }

    /// Returns the latest tick at which `emitter_id` successfully dispatched a footstep.
    #[must_use]
    pub fn emitter_last_trigger_tick(&self, emitter_id: FootstepEmitterId) -> Option<u64> {
        self.emitter_last_trigger_tick.get(&emitter_id).copied()
    }

    /// Returns `true` if `emitter_id` is still inside its cooldown window at `tick`.
    #[must_use]
    pub fn is_emitter_on_cooldown(&self, emitter_id: FootstepEmitterId, tick: u64) -> bool {
        self.cooldown_remaining(emitter_id, tick) > 0
    }

    /// Returns the number of remaining cooldown ticks for `emitter_id` at `tick` (`0` if ready).
    #[must_use]
    pub fn cooldown_remaining(&self, emitter_id: FootstepEmitterId, tick: u64) -> u64 {
        if self.config.emitter_cooldown_ticks == 0 {
            return 0;
        }
        match self.emitter_last_trigger_tick.get(&emitter_id) {
            Some(&prev_tick) => {
                let elapsed = tick.saturating_sub(prev_tick);
                self.config.emitter_cooldown_ticks.saturating_sub(elapsed)
            }
            None => 0,
        }
    }

    /// Returns the latest processed simulation tick, if any.
    #[must_use]
    pub const fn last_tick(&self) -> Option<u64> {
        self.last_tick
    }

    /// Returns the number of footsteps dispatched during `last_tick`.
    #[must_use]
    pub const fn dispatched_in_current_tick(&self) -> usize {
        self.dispatched_in_current_tick
    }

    /// Returns the total monotonic trigger sequence counter.
    #[must_use]
    pub const fn trigger_seq(&self) -> u64 {
        self.trigger_seq
    }

    /// Clears all runtime cooldown records, tick counters, trigger sequence, and shuffle-bag states
    /// while preserving the registered material definitions and configuration.
    pub fn clear_runtime_state(&mut self) {
        self.emitter_last_trigger_tick.clear();
        self.last_tick = None;
        self.dispatched_in_current_tick = 0;
        self.trigger_seq = 0;
        for variant_set in self.materials.values_mut() {
            variant_set.reset_bag();
        }
    }

    /// Evaluates a single footstep trigger request with defensive zero-panic clamping.
    ///
    /// - Returns `Err(FootstepSynthError::TickRegression { .. })` when `request.tick < last_tick`.
    /// - Returns `Ok(None)` when the emitter is on cooldown or the per-tick concurrency cap is full.
    /// - Falls back to `config.fallback_material` when `request.material_id` is unregistered;
    ///   returns `Err(FootstepSynthError::UnknownMaterial(..))` only if neither is registered.
    /// - Clamps zero, negative, `NaN`, or `Inf` speeds safely without panicking.
    pub fn trigger(
        &mut self,
        request: FootstepTriggerRequest,
    ) -> Result<Option<FootstepDispatchCommand>, FootstepSynthError> {
        self.check_tick_order(request.tick)?;

        let current_tick_dispatched = if self.last_tick == Some(request.tick) {
            self.dispatched_in_current_tick
        } else {
            0
        };

        if self.config.max_concurrent_per_tick == 0
            || current_tick_dispatched >= self.config.max_concurrent_per_tick
        {
            self.advance_tick_bookkeeping(request.tick);
            return Ok(None);
        }

        if self.cooldown_remaining(request.emitter_id, request.tick) > 0 {
            self.advance_tick_bookkeeping(request.tick);
            return Ok(None);
        }

        let resolved_material = self.resolve_material_id(request.material_id)?;
        self.advance_tick_bookkeeping(request.tick);
        let cmd = self.execute_dispatch(
            request.emitter_id,
            resolved_material,
            request.speed,
            request.tick,
        )?;
        Ok(Some(cmd))
    }

    /// Strict variant of [`Self::trigger`] that surfaces invalid speed, active cooldown,
    /// and per-tick concurrency saturation as explicit [`FootstepSynthError`] variants.
    pub fn try_trigger_strict(
        &mut self,
        request: FootstepTriggerRequest,
    ) -> Result<FootstepDispatchCommand, FootstepSynthError> {
        if !request.speed.is_finite() || request.speed < 0.0 {
            return Err(FootstepSynthError::InvalidSpeed);
        }
        self.check_tick_order(request.tick)?;

        let current_tick_dispatched = if self.last_tick == Some(request.tick) {
            self.dispatched_in_current_tick
        } else {
            0
        };

        if self.config.max_concurrent_per_tick == 0
            || current_tick_dispatched >= self.config.max_concurrent_per_tick
        {
            return Err(FootstepSynthError::FrameConcurrencyLimitReached {
                tick: request.tick,
                limit: self.config.max_concurrent_per_tick,
            });
        }

        let remaining = self.cooldown_remaining(request.emitter_id, request.tick);
        if remaining > 0 {
            return Err(FootstepSynthError::CooldownActive {
                emitter_id: request.emitter_id,
                remaining_ticks: remaining,
            });
        }

        let resolved_material = self.resolve_material_id(request.material_id)?;
        self.advance_tick_bookkeeping(request.tick);
        self.execute_dispatch(
            request.emitter_id,
            resolved_material,
            request.speed,
            request.tick,
        )
    }

    /// Processes a batch of requests for a single simulation `tick` with deterministic arbitration.
    ///
    /// - Requests are deduplicated per [`FootstepEmitterId`] (first request for a given emitter
    ///   in the slice wins) and sorted in strictly ascending [`FootstepEmitterId`] order via `BTreeMap`.
    /// - When eligible requests exceed `config.max_concurrent_per_tick`, emitters with smaller
    ///   [`FootstepEmitterId`] values win deterministically regardless of input slice order.
    /// - Rejected or throttled emitters do not consume cooldown state or shuffle-bag entries.
    /// - Returns `Err(FootstepSynthError::TickRegression { .. })` if `tick` or any request's
    ///   tick is earlier than `last_tick`.
    pub fn dispatch_tick(
        &mut self,
        tick: u64,
        requests: &[FootstepTriggerRequest],
    ) -> Result<Vec<FootstepDispatchCommand>, FootstepSynthError> {
        self.check_tick_order(tick)?;
        for req in requests {
            self.check_tick_order(req.tick)?;
        }

        // Canonical ascending ordering by FootstepEmitterId via BTreeMap.
        let mut ordered: BTreeMap<FootstepEmitterId, FootstepTriggerRequest> = BTreeMap::new();
        for &req in requests {
            if req.tick != tick {
                continue;
            }
            ordered.entry(req.emitter_id).or_insert(req);
        }

        // Pre-resolve eligible candidates so unknown-material errors fail atomically without
        // leaving partially mutated cooldown or shuffle-bag state.
        let current_tick_dispatched = if self.last_tick == Some(tick) {
            self.dispatched_in_current_tick
        } else {
            0
        };
        let remaining_slots = self
            .config
            .max_concurrent_per_tick
            .saturating_sub(current_tick_dispatched);

        let mut planned: Vec<(FootstepEmitterId, SurfaceMaterialId, f32)> = Vec::new();
        for (emitter_id, req) in ordered {
            if planned.len() >= remaining_slots {
                break;
            }
            if self.cooldown_remaining(emitter_id, tick) > 0 {
                continue;
            }
            let resolved_material = self.resolve_material_id(req.material_id)?;
            planned.push((emitter_id, resolved_material, req.speed));
        }

        self.advance_tick_bookkeeping(tick);

        let mut commands = Vec::with_capacity(planned.len());
        for (emitter_id, resolved_material, speed) in planned {
            let cmd = self.execute_dispatch(emitter_id, resolved_material, speed, tick)?;
            commands.push(cmd);
        }

        Ok(commands)
    }

    /// Computes a domain-separated BLAKE3 digest over the full deterministic state
    /// (`unbound.audio.footstep_surface_synth.v1`), covering configuration, material variant
    /// tables, shuffle-bag histories, per-emitter cooldown ticks, and trigger sequence counters.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(FOOTSTEP_SURFACE_SYNTH_HASH_DOMAIN);

        // Configuration
        hasher.write_u64(self.config.seed);
        hasher.write_u64(self.config.emitter_cooldown_ticks);
        hasher.write_u64(self.config.max_concurrent_per_tick as u64);
        write_opt_u64(
            &mut hasher,
            self.config.fallback_material.map(SurfaceMaterialId::raw),
        );
        hasher.write_f32(self.config.reference_speed);
        hasher.write_f32(self.config.min_speed_gain_scale);

        // Tick & sequence counters
        write_opt_u64(&mut hasher, self.last_tick);
        hasher.write_u64(self.dispatched_in_current_tick as u64);
        hasher.write_u64(self.trigger_seq);

        // Material table and shuffle-bag states (BTreeMap ascending SurfaceMaterialId order)
        hasher.write_u64(self.materials.len() as u64);
        for (&material_id, variant_set) in &self.materials {
            hasher.write_u64(material_id.0);
            variant_set.write_to_hasher(&mut hasher);
        }

        // Per-emitter cooldown table (BTreeMap ascending FootstepEmitterId order)
        hasher.write_u64(self.emitter_last_trigger_tick.len() as u64);
        for (&emitter_id, &tick) in &self.emitter_last_trigger_tick {
            hasher.write_u64(emitter_id.0);
            hasher.write_u64(tick);
        }

        hasher.finalize()
    }

    fn check_tick_order(&self, tick: u64) -> Result<(), FootstepSynthError> {
        if let Some(current) = self.last_tick
            && tick < current
        {
            return Err(FootstepSynthError::TickRegression {
                current,
                requested: tick,
            });
        }
        Ok(())
    }

    fn advance_tick_bookkeeping(&mut self, tick: u64) {
        if self.last_tick != Some(tick) {
            self.last_tick = Some(tick);
            self.dispatched_in_current_tick = 0;
        }
    }

    fn resolve_material_id(
        &self,
        requested: SurfaceMaterialId,
    ) -> Result<SurfaceMaterialId, FootstepSynthError> {
        if self.materials.contains_key(&requested) {
            return Ok(requested);
        }
        if let Some(fallback) = self.config.fallback_material
            && self.materials.contains_key(&fallback)
        {
            return Ok(fallback);
        }
        Err(FootstepSynthError::UnknownMaterial(requested))
    }

    fn execute_dispatch(
        &mut self,
        emitter_id: FootstepEmitterId,
        resolved_material: SurfaceMaterialId,
        raw_speed: f32,
        tick: u64,
    ) -> Result<FootstepDispatchCommand, FootstepSynthError> {
        let seq = self.trigger_seq;
        let seed = self.config.seed;
        let speed_scale = compute_speed_gain_scale(
            raw_speed,
            self.config.reference_speed,
            self.config.min_speed_gain_scale,
        );

        let (variant_id, base_gain, min_pitch, max_pitch) = {
            let variant_set = self
                .materials
                .get_mut(&resolved_material)
                .ok_or(FootstepSynthError::UnknownMaterial(resolved_material))?;
            let variant_id =
                variant_set.draw_next_variant(seed, emitter_id, seq, resolved_material)?;
            (
                variant_id,
                variant_set.base_gain,
                variant_set.min_pitch,
                variant_set.max_pitch,
            )
        };

        let gain = normalize_zero((base_gain * speed_scale).clamp(0.0, MAX_FOOTSTEP_GAIN));
        let pitch_ratio = compute_deterministic_pitch(
            seed,
            emitter_id,
            seq,
            resolved_material,
            min_pitch,
            max_pitch,
        );

        self.emitter_last_trigger_tick.insert(emitter_id, tick);
        self.dispatched_in_current_tick = self.dispatched_in_current_tick.saturating_add(1);
        self.trigger_seq = self.trigger_seq.saturating_add(1);

        Ok(FootstepDispatchCommand {
            emitter_id,
            material_id: resolved_material,
            variant_id,
            gain,
            pitch_ratio,
            tick,
            trigger_seq: seq,
        })
    }
}

impl PieParticipant for FootstepSurfaceScheduler {
    fn participant_name(&self) -> &'static str {
        "footstep_surface_synth"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FootstepSchedulerPieSnapshot {
            config: self.config,
            materials: self.materials.clone(),
            emitter_last_trigger_tick: self.emitter_last_trigger_tick.clone(),
            last_tick: self.last_tick,
            dispatched_in_current_tick: self.dispatched_in_current_tick,
            trigger_seq: self.trigger_seq,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.materials = snapshot.materials;
            self.emitter_last_trigger_tick = snapshot.emitter_last_trigger_tick;
            self.last_tick = snapshot.last_tick;
            self.dispatched_in_current_tick = snapshot.dispatched_in_current_tick;
            self.trigger_seq = snapshot.trigger_seq;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
fn deterministic_mix_u64(
    seed: u64,
    emitter_id: FootstepEmitterId,
    trigger_seq: u64,
    material_id: SurfaceMaterialId,
    salt: u64,
) -> u64 {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(FOOTSTEP_SURFACE_SYNTH_HASH_DOMAIN);
    hasher.write_u64(seed);
    hasher.write_u64(emitter_id.0);
    hasher.write_u64(trigger_seq);
    hasher.write_u64(material_id.0);
    hasher.write_u64(salt);
    let digest = hasher.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

#[must_use]
fn compute_speed_gain_scale(raw_speed: f32, reference_speed: f32, min_scale: f32) -> f32 {
    let normalized = if raw_speed.is_nan() {
        0.0
    } else if raw_speed.is_infinite() {
        if raw_speed.is_sign_positive() {
            1.0
        } else {
            0.0
        }
    } else if raw_speed <= 0.0 {
        0.0
    } else {
        (raw_speed / reference_speed).clamp(0.0, 1.0)
    };

    let scale = min_scale + (1.0 - min_scale) * normalized;
    if scale.is_finite() {
        normalize_zero(scale.clamp(0.0, 1.0))
    } else {
        normalize_zero(min_scale.clamp(0.0, 1.0))
    }
}

#[must_use]
fn compute_deterministic_pitch(
    seed: u64,
    emitter_id: FootstepEmitterId,
    trigger_seq: u64,
    material_id: SurfaceMaterialId,
    min_pitch: f32,
    max_pitch: f32,
) -> f32 {
    if (max_pitch - min_pitch).abs() <= f32::EPSILON {
        return normalize_zero(min_pitch);
    }
    let mixed = deterministic_mix_u64(
        seed,
        emitter_id,
        trigger_seq,
        material_id,
        PITCH_JITTER_SALT,
    );
    // Map top 24 bits uniformly into [0.0, 1.0] without precision loss.
    let unit = ((mixed >> 40) as f32) / ((1_u32 << 24) as f32);
    let pitch = (min_pitch + (max_pitch - min_pitch) * unit).clamp(min_pitch, max_pitch);
    if pitch.is_finite() {
        normalize_zero(pitch)
    } else {
        normalize_zero(min_pitch)
    }
}

#[inline]
fn normalize_zero(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffle_bag_never_repeats_consecutively_with_two_or_more_variants() {
        let mut scheduler = FootstepSurfaceScheduler::new(FootstepConfig {
            emitter_cooldown_ticks: 0,
            max_concurrent_per_tick: 16,
            ..FootstepConfig::default()
        });
        let stone = SurfaceMaterialId::new(1);
        let variants = FootstepVariantSet::new(vec![101, 102], 0.9, 0.95, 1.05);
        assert!(variants.is_ok());
        if let Ok(set) = variants {
            assert!(scheduler.register_material(stone, set).is_ok());
        }

        let emitter = FootstepEmitterId::new(7);
        let mut prev: Option<u64> = None;
        for tick in 0..64 {
            let result = scheduler.trigger(FootstepTriggerRequest::new(emitter, stone, 4.0, tick));
            assert!(result.is_ok());
            if let Ok(Some(cmd)) = result {
                if let Some(prev_id) = prev {
                    assert_ne!(cmd.variant_id, prev_id);
                }
                assert!((0.95..=1.05).contains(&cmd.pitch_ratio));
                assert!((0.0..=1.0).contains(&cmd.gain));
                prev = Some(cmd.variant_id);
            }
        }
    }

    #[test]
    fn single_variant_and_empty_variant_edge_cases_never_panic() {
        assert_eq!(
            FootstepVariantSet::new(Vec::new(), 1.0, 0.9, 1.1),
            Err(FootstepSynthError::EmptyVariantSet)
        );
        assert_eq!(
            FootstepVariantSet::new(vec![1, 2], 1.0, 1.2, 0.8),
            Err(FootstepSynthError::InvalidPitchRange)
        );

        let sanitized = FootstepVariantSet::new_sanitized(vec![42], f32::NAN, 1.4, 0.7);
        assert!(sanitized.is_ok());
        if let Ok(set) = sanitized {
            assert_eq!(set.min_pitch(), 0.7);
            assert_eq!(set.max_pitch(), 1.4);
            assert_eq!(set.base_gain(), DEFAULT_FOOTSTEP_BASE_GAIN);

            let mut scheduler = FootstepSurfaceScheduler::new(FootstepConfig {
                emitter_cooldown_ticks: 0,
                ..FootstepConfig::default()
            });
            let mat = SurfaceMaterialId::new(9);
            assert!(scheduler.register_material(mat, set).is_ok());

            for tick in 0..5 {
                let res = scheduler.trigger(FootstepTriggerRequest::new(
                    FootstepEmitterId::new(1),
                    mat,
                    f32::NAN,
                    tick,
                ));
                assert!(res.is_ok());
                if let Ok(Some(cmd)) = res {
                    assert_eq!(cmd.variant_id, 42);
                    assert!(cmd.gain.is_finite());
                    assert!(cmd.pitch_ratio.is_finite());
                }
            }
        }
    }
}
