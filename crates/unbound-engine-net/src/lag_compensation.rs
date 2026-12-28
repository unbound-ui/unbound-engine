//! Deterministic lag compensation history pose rewind and hit-verification solver.
//!
//! Stores per-tick quantized entity hit volumes (AABB, sphere, and capsule) in a
//! fixed-capacity ordered ring buffer, enforces RTT-constrained rewind windows with
//! anti-cheat clamping, performs integer basis-point (`0..=10_000`) pose interpolation
//! without floating-point branches, executes deterministic ray/segment hit queries
//! sorted by `(distance_mm, t_ppm, entity_id, hit_zone)`, and produces reproducible
//! BLAKE3 verification hashes.

use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::Blake3Hasher;

use crate::interest_management::{NetEntityId, QuantizedPosition};

/// Basis-point scale (`10_000 = 1.0`) for deterministic integer interpolation weights.
pub const ALPHA_BPS_SCALE: u16 = 10_000;
/// Default fixed ring capacity of [`LagHistoryBuffer`] in recorded ticks.
pub const DEFAULT_LAG_HISTORY_CAPACITY: usize = 128;
/// Hard ceiling on [`LagHistoryBuffer`] capacity to bound memory usage.
pub const MAX_LAG_HISTORY_CAPACITY: usize = 4_096;
/// Default maximum allowed rewind window in ticks (~333 ms at 60 Hz).
pub const DEFAULT_MAX_REWIND_TICKS: u64 = 20;
/// Hard anti-cheat ceiling on configurable `max_rewind_ticks`.
pub const MAX_ALLOWED_REWIND_TICKS: u64 = 240;
/// Default single-frame jitter tolerance added on top of `max_rewind_ticks`.
pub const DEFAULT_JITTER_TOLERANCE_TICKS: u64 = 1;
/// Default simulation tick duration in microseconds (60 Hz).
pub const DEFAULT_LAG_TICK_DURATION_US: u64 = 16_667;
/// Maximum absolute coordinate magnitude (`±100 km` in millimeter units) guaranteeing
/// overflow-free `i128` geometric intermediates.
pub const MAX_QUANTIZED_COORD: i64 = 100_000_000;
/// Maximum supported quantized sphere/capsule radius (`10 km` in millimeter units).
pub const MAX_HIT_VOLUME_RADIUS: u64 = 10_000_000;
/// Parts-per-million parametric ray scale (`1_000_000 = ray end`).
pub const RAY_T_PPM_SCALE: u64 = 1_000_000;

/// Errors returned by lag compensation configuration, history recording, or hit queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LagCompensationError {
    /// Ring buffer capacity is zero or exceeds [`MAX_LAG_HISTORY_CAPACITY`].
    InvalidHistoryCapacity { capacity: usize },
    /// Configured `max_rewind_ticks` exceeds [`MAX_ALLOWED_REWIND_TICKS`].
    InvalidMaxRewindTicks { max_rewind_ticks: u64 },
    /// Configured `jitter_tolerance_ticks` exceeds [`MAX_ALLOWED_REWIND_TICKS`].
    InvalidJitterTolerance { jitter_tolerance_ticks: u64 },
    /// Configured `tick_duration_us` must be non-zero.
    InvalidTickDuration { tick_duration_us: u64 },
    /// Coordinate exceeds `±MAX_QUANTIZED_COORD` safety bound.
    CoordinateOutOfRange { coord: QuantizedPosition },
    /// AABB `min` exceeds `max` on at least one axis.
    InvalidAabbBounds {
        min: QuantizedPosition,
        max: QuantizedPosition,
    },
    /// Sphere or capsule radius exceeds [`MAX_HIT_VOLUME_RADIUS`].
    RadiusOutOfRange { radius: u64 },
    /// Frame tick is strictly older than the latest recorded tick in the buffer.
    NonMonotonicTick { tick: u64, latest_tick: u64 },
    /// Interpolation weight `alpha_bps` exceeds [`ALPHA_BPS_SCALE`] (`10_000`).
    InvalidAlphaBps { alpha_bps: u16 },
    /// History buffer has no recorded frames to rewind against.
    EmptyHistory,
}

impl fmt::Display for LagCompensationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHistoryCapacity { capacity } => write!(
                f,
                "invalid lag history capacity {capacity}: expected 1..={MAX_LAG_HISTORY_CAPACITY}"
            ),
            Self::InvalidMaxRewindTicks { max_rewind_ticks } => write!(
                f,
                "invalid max_rewind_ticks {max_rewind_ticks}: expected <= {MAX_ALLOWED_REWIND_TICKS}"
            ),
            Self::InvalidJitterTolerance {
                jitter_tolerance_ticks,
            } => write!(
                f,
                "invalid jitter_tolerance_ticks {jitter_tolerance_ticks}: expected <= {MAX_ALLOWED_REWIND_TICKS}"
            ),
            Self::InvalidTickDuration { tick_duration_us } => {
                write!(
                    f,
                    "invalid tick_duration_us {tick_duration_us}: expected > 0"
                )
            }
            Self::CoordinateOutOfRange { coord } => write!(
                f,
                "quantized coordinate ({}, {}, {}) exceeds +/-{MAX_QUANTIZED_COORD}",
                coord.x, coord.y, coord.z
            ),
            Self::InvalidAabbBounds { min, max } => write!(
                f,
                "invalid AABB bounds: min ({}, {}, {}) > max ({}, {}, {})",
                min.x, min.y, min.z, max.x, max.y, max.z
            ),
            Self::RadiusOutOfRange { radius } => write!(
                f,
                "hit volume radius {radius} exceeds {MAX_HIT_VOLUME_RADIUS}"
            ),
            Self::NonMonotonicTick { tick, latest_tick } => write!(
                f,
                "non-monotonic lag history tick {tick} < latest recorded tick {latest_tick}"
            ),
            Self::InvalidAlphaBps { alpha_bps } => write!(
                f,
                "invalid alpha_bps {alpha_bps}: expected 0..={ALPHA_BPS_SCALE}"
            ),
            Self::EmptyHistory => write!(f, "lag history buffer is empty"),
        }
    }
}

impl Error for LagCompensationError {}

/// Quantized millimeter-scale (`1_000 = 1 m`) hit volume primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HitVolumeShape {
    /// Axis-aligned bounding box with inclusive `[min, max]` bounds.
    Aabb {
        min: QuantizedPosition,
        max: QuantizedPosition,
    },
    /// Sphere centered at `center` with quantized `radius`.
    Sphere {
        center: QuantizedPosition,
        radius: u64,
    },
    /// Capsule swept along segment `[start, end]` with quantized `radius`.
    Capsule {
        start: QuantizedPosition,
        end: QuantizedPosition,
        radius: u64,
    },
}

impl HitVolumeShape {
    /// Validates coordinate bounds, AABB ordering, and radius ceilings.
    pub fn validate(&self) -> Result<(), LagCompensationError> {
        match *self {
            Self::Aabb { min, max } => {
                validate_coord(min)?;
                validate_coord(max)?;
                if min.x > max.x || min.y > max.y || min.z > max.z {
                    return Err(LagCompensationError::InvalidAabbBounds { min, max });
                }
                Ok(())
            }
            Self::Sphere { center, radius } => {
                validate_coord(center)?;
                validate_radius(radius)?;
                Ok(())
            }
            Self::Capsule { start, end, radius } => {
                validate_coord(start)?;
                validate_coord(end)?;
                validate_radius(radius)?;
                Ok(())
            }
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match *self {
            Self::Aabb { min, max } => {
                hasher.write_u32(1);
                hash_pos(hasher, min);
                hash_pos(hasher, max);
            }
            Self::Sphere { center, radius } => {
                hasher.write_u32(2);
                hash_pos(hasher, center);
                hasher.write_u64(radius);
            }
            Self::Capsule { start, end, radius } => {
                hasher.write_u32(3);
                hash_pos(hasher, start);
                hash_pos(hasher, end);
                hasher.write_u64(radius);
            }
        }
    }
}

/// Historical hit volume record for a single entity at a simulation tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityHitVolume {
    /// Deterministic network entity identifier.
    pub entity_id: NetEntityId,
    /// Quantized hit volume geometry.
    pub shape: HitVolumeShape,
    /// Bitmask used to filter hit queries (default `u32::MAX`).
    pub layer_mask: u32,
    /// Optional deterministic hit zone identifier (e.g. body = 0, head = 1).
    pub hit_zone: u16,
}

impl EntityHitVolume {
    /// Creates an entity hit volume with default `layer_mask = u32::MAX` and `hit_zone = 0`.
    #[must_use]
    pub const fn new(entity_id: NetEntityId, shape: HitVolumeShape) -> Self {
        Self {
            entity_id,
            shape,
            layer_mask: u32::MAX,
            hit_zone: 0,
        }
    }

    /// Returns a copy with an explicit layer filter bitmask.
    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: u32) -> Self {
        self.layer_mask = layer_mask;
        self
    }

    /// Returns a copy with an explicit hit zone tag.
    #[must_use]
    pub const fn with_hit_zone(mut self, hit_zone: u16) -> Self {
        self.hit_zone = hit_zone;
        self
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.entity_id.raw());
        self.shape.hash_into(hasher);
        hasher.write_u32(self.layer_mask);
        hasher.write_u32(u32::from(self.hit_zone));
    }
}

/// All entity hit volumes captured at a single simulation tick, ordered by [`NetEntityId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityHitVolumeFrame {
    /// Simulation tick at which these hit volumes were authoritative.
    pub tick: u64,
    /// Deterministic map of entity hit volumes ordered by [`NetEntityId`].
    pub entities: BTreeMap<NetEntityId, EntityHitVolume>,
}

impl EntityHitVolumeFrame {
    /// Creates an empty frame for `tick`.
    #[must_use]
    pub const fn new(tick: u64) -> Self {
        Self {
            tick,
            entities: BTreeMap::new(),
        }
    }

    /// Validates and inserts or replaces an entity hit volume in this frame.
    pub fn insert_entity(
        &mut self,
        volume: EntityHitVolume,
    ) -> Result<Option<EntityHitVolume>, LagCompensationError> {
        volume.shape.validate()?;
        Ok(self.entities.insert(volume.entity_id, volume))
    }

    /// Returns the hit volume for `entity_id` if present.
    #[must_use]
    pub fn get(&self, entity_id: NetEntityId) -> Option<&EntityHitVolume> {
        self.entities.get(&entity_id)
    }

    /// Returns the number of entities stored in this frame.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    /// Returns `true` if this frame has no entity hit volumes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Validates all stored entity volumes in deterministic order.
    pub fn validate(&self) -> Result<(), LagCompensationError> {
        for volume in self.entities.values() {
            volume.shape.validate()?;
        }
        Ok(())
    }

    /// Computes a deterministic BLAKE3 digest of this frame.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.tick);
        hasher.write_u64(self.entities.len() as u64);
        for volume in self.entities.values() {
            volume.hash_into(&mut hasher);
        }
        hasher.finalize()
    }
}

/// Result of locating a target tick inside [`LagHistoryBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryTickBracket<'a> {
    /// Exact frame recorded at the requested tick.
    Exact(&'a EntityHitVolumeFrame),
    /// Two adjacent recorded frames bracketing the requested tick (`earlier.tick < tick < later.tick`).
    Between {
        earlier: &'a EntityHitVolumeFrame,
        later: &'a EntityHitVolumeFrame,
    },
}

/// Fixed-capacity ordered ring buffer storing historical [`EntityHitVolumeFrame`] snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LagHistoryBuffer {
    capacity: usize,
    frames: VecDeque<EntityHitVolumeFrame>,
    evicted_frames: u64,
    total_recorded_frames: u64,
}

impl LagHistoryBuffer {
    /// Constructs a new [`LagHistoryBuffer`] with fixed ring capacity.
    pub fn new(capacity: usize) -> Result<Self, LagCompensationError> {
        if capacity == 0 || capacity > MAX_LAG_HISTORY_CAPACITY {
            return Err(LagCompensationError::InvalidHistoryCapacity { capacity });
        }
        Ok(Self {
            capacity,
            frames: VecDeque::with_capacity(capacity),
            evicted_frames: 0,
            total_recorded_frames: 0,
        })
    }

    /// Returns the configured maximum number of retained frames.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently retained frames.
    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    /// Returns `true` when no frames are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    /// Returns the oldest retained tick, if any.
    #[must_use]
    pub fn oldest_tick(&self) -> Option<u64> {
        self.frames.front().map(|frame| frame.tick)
    }

    /// Returns the latest retained tick, if any.
    #[must_use]
    pub fn latest_tick(&self) -> Option<u64> {
        self.frames.back().map(|frame| frame.tick)
    }

    /// Returns how many frames have been evicted due to ring capacity overflow.
    #[must_use]
    pub const fn evicted_frames(&self) -> u64 {
        self.evicted_frames
    }

    /// Returns total recorded frame writes (including in-place updates of `latest_tick`).
    #[must_use]
    pub const fn total_recorded_frames(&self) -> u64 {
        self.total_recorded_frames
    }

    /// Iterates retained frames in strictly ascending `tick` order.
    pub fn iter(&self) -> impl Iterator<Item = &EntityHitVolumeFrame> {
        self.frames.iter()
    }

    /// Records a new frame in monotonic tick order, evicting the oldest frame if full.
    ///
    /// Writing a frame with `frame.tick == latest_tick` replaces the latest frame in place.
    /// Writing a frame with `frame.tick < latest_tick` returns [`LagCompensationError::NonMonotonicTick`].
    pub fn record_frame(
        &mut self,
        frame: EntityHitVolumeFrame,
    ) -> Result<(), LagCompensationError> {
        frame.validate()?;
        if let Some(last) = self.frames.back_mut() {
            if frame.tick < last.tick {
                return Err(LagCompensationError::NonMonotonicTick {
                    tick: frame.tick,
                    latest_tick: last.tick,
                });
            }
            if frame.tick == last.tick {
                *last = frame;
                self.total_recorded_frames = self.total_recorded_frames.saturating_add(1);
                return Ok(());
            }
        }
        if self.frames.len() == self.capacity {
            let _ = self.frames.pop_front();
            self.evicted_frames = self.evicted_frames.saturating_add(1);
        }
        self.frames.push_back(frame);
        self.total_recorded_frames = self.total_recorded_frames.saturating_add(1);
        Ok(())
    }

    /// Looks up a frame by exact `tick` using an O(1) contiguous fast path with O(log N) fallback.
    #[must_use]
    pub fn frame_at(&self, tick: u64) -> Option<&EntityHitVolumeFrame> {
        let first = self.frames.front()?;
        if tick < first.tick {
            return None;
        }
        if let Ok(offset) = usize::try_from(tick - first.tick)
            && let Some(candidate) = self.frames.get(offset)
            && candidate.tick == tick
        {
            return Some(candidate);
        }
        self.frames
            .binary_search_by_key(&tick, |frame| frame.tick)
            .ok()
            .and_then(|idx| self.frames.get(idx))
    }

    /// Finds either the exact frame at `target_tick` or the adjacent `[earlier, later]` pair
    /// bracketing `target_tick`. Returns `None` if the buffer is empty or `target_tick` lies
    /// outside `[oldest_tick, latest_tick]`.
    #[must_use]
    pub fn bracket_ticks(&self, target_tick: u64) -> Option<HistoryTickBracket<'_>> {
        let oldest = self.oldest_tick()?;
        let latest = self.latest_tick()?;
        if target_tick < oldest || target_tick > latest {
            return None;
        }
        if let Some(exact) = self.frame_at(target_tick) {
            return Some(HistoryTickBracket::Exact(exact));
        }
        match self
            .frames
            .binary_search_by_key(&target_tick, |frame| frame.tick)
        {
            Ok(idx) => Some(HistoryTickBracket::Exact(&self.frames[idx])),
            Err(insert_idx) => {
                debug_assert!(insert_idx > 0 && insert_idx < self.frames.len());
                Some(HistoryTickBracket::Between {
                    earlier: &self.frames[insert_idx - 1],
                    later: &self.frames[insert_idx],
                })
            }
        }
    }

    /// Finds the bracketing pair for a sub-tick position `tick + alpha_bps / 10_000` guaranteed
    /// to lie within `[oldest_tick, latest_tick]`.
    fn bracket_subtick(
        &self,
        tick: u64,
        alpha_bps: u16,
    ) -> Option<(&EntityHitVolumeFrame, &EntityHitVolumeFrame)> {
        if self.frames.is_empty() {
            return None;
        }
        if alpha_bps == 0 {
            return match self.bracket_ticks(tick)? {
                HistoryTickBracket::Exact(frame) => Some((frame, frame)),
                HistoryTickBracket::Between { earlier, later } => Some((earlier, later)),
            };
        }
        let later_idx = self.frames.partition_point(|frame| frame.tick <= tick);
        if later_idx == 0 {
            let first = self.frames.front()?;
            return Some((first, first));
        }
        if later_idx >= self.frames.len() {
            let last = self.frames.back()?;
            return Some((last, last));
        }
        Some((&self.frames[later_idx - 1], &self.frames[later_idx]))
    }

    /// PIE reset: clears all stored frames and counters while preserving configured capacity.
    pub fn reset(&mut self) {
        self.frames.clear();
        self.evicted_frames = 0;
        self.total_recorded_frames = 0;
    }

    /// Computes a deterministic BLAKE3 state hash of the entire ring buffer.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.capacity as u64);
        hasher.write_u64(self.evicted_frames);
        hasher.write_u64(self.total_recorded_frames);
        hasher.write_u64(self.frames.len() as u64);
        for frame in &self.frames {
            hasher.write_bytes(&frame.state_hash());
        }
        hasher.finalize()
    }
}

/// Configuration for [`LagCompensationSolver`], including anti-cheat rewind limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LagCompensationConfig {
    /// Fixed number of historical ticks retained in [`LagHistoryBuffer`].
    pub history_capacity: usize,
    /// Maximum allowed rewind distance in ticks before anti-cheat clamping engages.
    pub max_rewind_ticks: u64,
    /// Additional jitter allowance in ticks added to `max_rewind_ticks`.
    pub jitter_tolerance_ticks: u64,
    /// Minimum valid tick allowed for rewind (e.g., round/match start tick).
    pub min_valid_tick: u64,
    /// Simulation tick duration in microseconds used for RTT-to-tick conversion.
    pub tick_duration_us: u64,
}

impl Default for LagCompensationConfig {
    fn default() -> Self {
        Self {
            history_capacity: DEFAULT_LAG_HISTORY_CAPACITY,
            max_rewind_ticks: DEFAULT_MAX_REWIND_TICKS,
            jitter_tolerance_ticks: DEFAULT_JITTER_TOLERANCE_TICKS,
            min_valid_tick: 0,
            tick_duration_us: DEFAULT_LAG_TICK_DURATION_US,
        }
    }
}

impl LagCompensationConfig {
    /// Validates all configuration bounds.
    pub fn validate(&self) -> Result<(), LagCompensationError> {
        if self.history_capacity == 0 || self.history_capacity > MAX_LAG_HISTORY_CAPACITY {
            return Err(LagCompensationError::InvalidHistoryCapacity {
                capacity: self.history_capacity,
            });
        }
        if self.max_rewind_ticks > MAX_ALLOWED_REWIND_TICKS {
            return Err(LagCompensationError::InvalidMaxRewindTicks {
                max_rewind_ticks: self.max_rewind_ticks,
            });
        }
        if self.jitter_tolerance_ticks > MAX_ALLOWED_REWIND_TICKS {
            return Err(LagCompensationError::InvalidJitterTolerance {
                jitter_tolerance_ticks: self.jitter_tolerance_ticks,
            });
        }
        if self.tick_duration_us == 0 {
            return Err(LagCompensationError::InvalidTickDuration {
                tick_duration_us: self.tick_duration_us,
            });
        }
        Ok(())
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.history_capacity as u64);
        hasher.write_u64(self.max_rewind_ticks);
        hasher.write_u64(self.jitter_tolerance_ticks);
        hasher.write_u64(self.min_valid_tick);
        hasher.write_u64(self.tick_duration_us);
    }
}

/// Explicit reason describing whether and why a rewind request was clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RewindClampReason {
    /// Request fell within anti-cheat bounds and retained history without clamping.
    None,
    /// Request exceeded `max_rewind_ticks + jitter_tolerance_ticks` and was clamped.
    ExceededMaxRewindWindow,
    /// Request fell below `config.min_valid_tick` and was clamped upward.
    BelowMinValidTick,
    /// Request targeted a future tick/sub-tick ahead of `server_tick` and was clamped down.
    FutureTickClampedToServer,
    /// Request predated the oldest frame still retained in [`LagHistoryBuffer`].
    BeforeOldestHistory,
    /// Request exceeded the latest frame recorded in [`LagHistoryBuffer`].
    AfterLatestHistory,
}

impl RewindClampReason {
    /// Returns `true` if any clamping occurred.
    #[must_use]
    pub const fn is_clamped(self) -> bool {
        !matches!(self, Self::None)
    }

    const fn tag(self) -> u32 {
        match self {
            Self::None => 0,
            Self::ExceededMaxRewindWindow => 1,
            Self::BelowMinValidTick => 2,
            Self::FutureTickClampedToServer => 3,
            Self::BeforeOldestHistory => 4,
            Self::AfterLatestHistory => 5,
        }
    }
}

/// Deterministic directed quantized ray/line segment from `origin` to `end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuantizedRay {
    /// Ray origin in quantized millimeter coordinates.
    pub origin: QuantizedPosition,
    /// Ray end point in quantized millimeter coordinates.
    pub end: QuantizedPosition,
}

impl QuantizedRay {
    /// Constructs a quantized ray segment `[origin, end]`.
    #[must_use]
    pub const fn new(origin: QuantizedPosition, end: QuantizedPosition) -> Self {
        Self { origin, end }
    }

    /// Validates both endpoints against [`MAX_QUANTIZED_COORD`].
    pub fn validate(&self) -> Result<(), LagCompensationError> {
        validate_coord(self.origin)?;
        validate_coord(self.end)?;
        Ok(())
    }

    /// Returns exact quantized Euclidean segment length in millimeter units (`floor(sqrt(L^2))`).
    #[must_use]
    pub const fn length_mm(&self) -> u64 {
        let sq = self.origin.distance_squared(self.end);
        isqrt_u128(sq) as u64
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hash_pos(hasher, self.origin);
        hash_pos(hasher, self.end);
    }
}

/// Input parameters for a deterministic lag-compensated hit verification query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LagRewindQuery {
    /// Current authoritative server tick.
    pub server_tick: u64,
    /// Client-requested base tick to rewind to.
    pub requested_tick: u64,
    /// Sub-tick interpolation weight in basis points (`0..=10_000`), interpolating from
    /// `requested_tick` toward `requested_tick + 1`.
    pub alpha_bps: u16,
    /// Directed quantized ray segment to test against rewound entity hit volumes.
    pub ray: QuantizedRay,
    /// Bitmask requiring `(entity.layer_mask & query.layer_mask) != 0`.
    pub layer_mask: u32,
    /// Optional shooter/self entity excluded from hit results.
    pub ignore_entity: Option<NetEntityId>,
}

impl LagRewindQuery {
    /// Creates a query for an exact tick (`alpha_bps = 0`) matching all layers.
    #[must_use]
    pub const fn exact_tick(server_tick: u64, requested_tick: u64, ray: QuantizedRay) -> Self {
        Self {
            server_tick,
            requested_tick,
            alpha_bps: 0,
            ray,
            layer_mask: u32::MAX,
            ignore_entity: None,
        }
    }

    /// Creates a query for an interpolated sub-tick `[requested_tick, requested_tick + 1]`
    /// with basis-point weight `alpha_bps` (`0..=10_000`).
    #[must_use]
    pub const fn interpolated(
        server_tick: u64,
        requested_tick: u64,
        alpha_bps: u16,
        ray: QuantizedRay,
    ) -> Self {
        Self {
            server_tick,
            requested_tick,
            alpha_bps,
            ray,
            layer_mask: u32::MAX,
            ignore_entity: None,
        }
    }

    /// Deterministically derives `(requested_tick, alpha_bps)` from client RTT and
    /// interpolation buffer delay in microseconds using pure integer arithmetic.
    ///
    /// Total rewind offset is `(rtt_us / 2) + interp_delay_us`.
    pub fn from_rtt_and_interp_us(
        server_tick: u64,
        rtt_us: u64,
        interp_delay_us: u64,
        tick_duration_us: u64,
        ray: QuantizedRay,
    ) -> Result<Self, LagCompensationError> {
        if tick_duration_us == 0 {
            return Err(LagCompensationError::InvalidTickDuration { tick_duration_us });
        }
        let one_way_us = rtt_us / 2;
        let total_rewind_us = u128::from(one_way_us).saturating_add(u128::from(interp_delay_us));
        let tick_dur = u128::from(tick_duration_us);
        let server_bps = u128::from(server_tick).saturating_mul(u128::from(ALPHA_BPS_SCALE));
        let rewind_bps = total_rewind_us
            .saturating_mul(u128::from(ALPHA_BPS_SCALE))
            .saturating_add(tick_dur / 2)
            / tick_dur;
        let target_bps = server_bps.saturating_sub(rewind_bps);
        let requested_tick = (target_bps / u128::from(ALPHA_BPS_SCALE)) as u64;
        let alpha_bps = (target_bps % u128::from(ALPHA_BPS_SCALE)) as u16;
        Ok(Self {
            server_tick,
            requested_tick,
            alpha_bps,
            ray,
            layer_mask: u32::MAX,
            ignore_entity: None,
        })
    }

    /// Sets a custom layer filter bitmask.
    #[must_use]
    pub const fn with_layer_mask(mut self, layer_mask: u32) -> Self {
        self.layer_mask = layer_mask;
        self
    }

    /// Excludes a specific entity (typically the firing player) from hit evaluation.
    #[must_use]
    pub const fn with_ignore_entity(mut self, entity_id: NetEntityId) -> Self {
        self.ignore_entity = Some(entity_id);
        self
    }
}

/// Resolved history bracket and clamping outcome for a rewind query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRewindTarget {
    /// Earlier bracketing frame tick.
    pub tick_a: u64,
    /// Later bracketing frame tick (equals `tick_a` on exact frame evaluation).
    pub tick_b: u64,
    /// Effective integer interpolation weight in `0..=10_000` between `tick_a` and `tick_b`.
    pub alpha_bps: u16,
    /// Explicit clamping classification.
    pub clamp_reason: RewindClampReason,
}

impl ResolvedRewindTarget {
    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick_a);
        hasher.write_u64(self.tick_b);
        hasher.write_u32(u32::from(self.alpha_bps));
        hasher.write_u32(self.clamp_reason.tag());
    }
}

/// Single deterministic entity hit detected along a [`QuantizedRay`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LagHitResult {
    /// Hit entity identifier.
    pub entity_id: NetEntityId,
    /// Hit zone identifier copied from the evaluated [`EntityHitVolume`].
    pub hit_zone: u16,
    /// Quantized Euclidean distance from `ray.origin` to `hit_point` in millimeters.
    pub distance_mm: u64,
    /// Parametric ray position in parts per million (`0..=1_000_000`).
    pub t_ppm: u64,
    /// Quantized hit entry point along the ray.
    pub hit_point: QuantizedPosition,
    /// Interpolated entity hit volume shape evaluated at the rewound instant.
    pub evaluated_shape: HitVolumeShape,
}

impl LagHitResult {
    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.entity_id.raw());
        hasher.write_u32(u32::from(self.hit_zone));
        hasher.write_u64(self.distance_mm);
        hasher.write_u64(self.t_ppm);
        hash_pos(hasher, self.hit_point);
        self.evaluated_shape.hash_into(hasher);
    }
}

/// Complete deterministic report returned by [`LagCompensationSolver::verify_ray_hit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LagHitReport {
    /// Resolved bracketing ticks, effective interpolation weight, and clamp marker.
    pub resolved: ResolvedRewindTarget,
    /// Number of entity hit volumes evaluated against the ray.
    pub evaluated_entities: usize,
    /// Deterministic hit list ordered by `(distance_mm, t_ppm, entity_id, hit_zone)` ascending.
    pub hits: Vec<LagHitResult>,
    /// Reproducible BLAKE3 verification digest covering query, target, and ordered hits.
    pub verification_hash: [u8; 32],
}

impl LagHitReport {
    /// Returns the closest hit (tie-broken by ascending `entity_id`), if any.
    #[must_use]
    pub fn closest_hit(&self) -> Option<&LagHitResult> {
        self.hits.first()
    }
}

/// Cumulative deterministic counters tracked by [`LagCompensationSolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LagCompensationStats {
    /// Total hit verification queries executed since creation or last [`LagCompensationSolver::reset`].
    pub total_queries: u64,
    /// Queries whose requested tick/sub-tick was clamped by anti-cheat or history bounds.
    pub clamped_queries: u64,
    /// Queries specifically clamped by the anti-cheat max-rewind ceiling.
    pub anti_cheat_clamped_queries: u64,
    /// Total individual hits produced across all queries.
    pub total_hits_detected: u64,
}

impl LagCompensationStats {
    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.total_queries);
        hasher.write_u64(self.clamped_queries);
        hasher.write_u64(self.anti_cheat_clamped_queries);
        hasher.write_u64(self.total_hits_detected);
    }
}

/// Stateful deterministic lag compensation history recorder and hit verification solver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LagCompensationSolver {
    config: LagCompensationConfig,
    history: LagHistoryBuffer,
    stats: LagCompensationStats,
}

impl LagCompensationSolver {
    /// Creates a new [`LagCompensationSolver`] after validating `config`.
    pub fn new(config: LagCompensationConfig) -> Result<Self, LagCompensationError> {
        config.validate()?;
        let history = LagHistoryBuffer::new(config.history_capacity)?;
        Ok(Self {
            config,
            history,
            stats: LagCompensationStats::default(),
        })
    }

    /// Returns the active [`LagCompensationConfig`].
    #[must_use]
    pub const fn config(&self) -> LagCompensationConfig {
        self.config
    }

    /// Returns a read-only view of the underlying [`LagHistoryBuffer`].
    #[must_use]
    pub const fn history(&self) -> &LagHistoryBuffer {
        &self.history
    }

    /// Returns cumulative solver statistics.
    #[must_use]
    pub const fn stats(&self) -> LagCompensationStats {
        self.stats
    }

    /// Records an authoritative entity hit-volume frame into the ring buffer.
    pub fn record_frame(
        &mut self,
        frame: EntityHitVolumeFrame,
    ) -> Result<(), LagCompensationError> {
        self.history.record_frame(frame)
    }

    /// Resolves and clamps a `(server_tick, requested_tick, alpha_bps)` target against
    /// anti-cheat limits and currently retained history frames without mutating solver stats.
    pub fn resolve_rewind_target(
        &self,
        server_tick: u64,
        requested_tick: u64,
        alpha_bps: u16,
    ) -> Result<ResolvedRewindTarget, LagCompensationError> {
        if alpha_bps > ALPHA_BPS_SCALE {
            return Err(LagCompensationError::InvalidAlphaBps { alpha_bps });
        }
        let oldest_tick = self
            .history
            .oldest_tick()
            .ok_or(LagCompensationError::EmptyHistory)?;
        let latest_tick = self
            .history
            .latest_tick()
            .ok_or(LagCompensationError::EmptyHistory)?;

        let scale = u128::from(ALPHA_BPS_SCALE);
        let (norm_tick, norm_alpha) = if alpha_bps == ALPHA_BPS_SCALE {
            (requested_tick.saturating_add(1), 0_u16)
        } else {
            (requested_tick, alpha_bps)
        };

        let mut effective_bps = u128::from(norm_tick)
            .saturating_mul(scale)
            .saturating_add(u128::from(norm_alpha));
        let mut clamp_reason = RewindClampReason::None;

        let server_bps = u128::from(server_tick).saturating_mul(scale);
        if effective_bps > server_bps {
            effective_bps = server_bps;
            clamp_reason = RewindClampReason::FutureTickClampedToServer;
        }

        let max_allowed_rewind = self
            .config
            .max_rewind_ticks
            .saturating_add(self.config.jitter_tolerance_ticks);
        let anti_cheat_floor_tick = server_tick.saturating_sub(max_allowed_rewind);
        let anti_cheat_floor_bps = u128::from(anti_cheat_floor_tick).saturating_mul(scale);
        let min_valid_bps = u128::from(self.config.min_valid_tick).saturating_mul(scale);

        if anti_cheat_floor_bps >= min_valid_bps {
            if effective_bps < anti_cheat_floor_bps {
                effective_bps = anti_cheat_floor_bps;
                clamp_reason = RewindClampReason::ExceededMaxRewindWindow;
            }
        } else if effective_bps < min_valid_bps {
            effective_bps = min_valid_bps;
            clamp_reason = RewindClampReason::BelowMinValidTick;
        }

        let oldest_bps = u128::from(oldest_tick).saturating_mul(scale);
        let latest_bps = u128::from(latest_tick).saturating_mul(scale);

        if effective_bps < oldest_bps {
            effective_bps = oldest_bps;
            if clamp_reason == RewindClampReason::None {
                clamp_reason = RewindClampReason::BeforeOldestHistory;
            }
        } else if effective_bps > latest_bps {
            effective_bps = latest_bps;
            if clamp_reason == RewindClampReason::None {
                clamp_reason = RewindClampReason::AfterLatestHistory;
            }
        }

        let eff_tick = (effective_bps / scale) as u64;
        let eff_alpha = (effective_bps % scale) as u16;

        let (earlier, later) = self
            .history
            .bracket_subtick(eff_tick, eff_alpha)
            .ok_or(LagCompensationError::EmptyHistory)?;

        let resolved_alpha = if earlier.tick == later.tick {
            0
        } else {
            let earlier_bps = u128::from(earlier.tick).saturating_mul(scale);
            let span_bps = u128::from(later.tick - earlier.tick).saturating_mul(scale);
            let offset_bps = effective_bps.saturating_sub(earlier_bps);
            let rounded = offset_bps
                .saturating_mul(scale)
                .saturating_add(span_bps / 2)
                / span_bps;
            rounded.min(scale) as u16
        };

        Ok(ResolvedRewindTarget {
            tick_a: earlier.tick,
            tick_b: later.tick,
            alpha_bps: resolved_alpha,
            clamp_reason,
        })
    }

    /// Evaluates a lag-compensated ray/segment hit query against the rewound entity set.
    ///
    /// Hits are deterministically sorted by `(distance_mm, t_ppm, entity_id, hit_zone)` ascending
    /// and sealed with a reproducible BLAKE3 `verification_hash`.
    pub fn verify_ray_hit(
        &mut self,
        query: LagRewindQuery,
    ) -> Result<LagHitReport, LagCompensationError> {
        query.ray.validate()?;
        let resolved =
            self.resolve_rewind_target(query.server_tick, query.requested_tick, query.alpha_bps)?;

        let frame_a = self
            .history
            .frame_at(resolved.tick_a)
            .ok_or(LagCompensationError::EmptyHistory)?;
        let frame_b = self
            .history
            .frame_at(resolved.tick_b)
            .ok_or(LagCompensationError::EmptyHistory)?;

        let mut evaluated_entities = 0_usize;
        let mut hits = Vec::new();

        if resolved.tick_a == resolved.tick_b || resolved.alpha_bps == 0 {
            for volume in frame_a.entities.values() {
                if !passes_filter(volume, query.layer_mask, query.ignore_entity) {
                    continue;
                }
                evaluated_entities += 1;
                if let Some((t_ppm, distance_mm, hit_point)) =
                    intersect_ray_with_shape(query.ray, volume.shape)
                {
                    hits.push(LagHitResult {
                        entity_id: volume.entity_id,
                        hit_zone: volume.hit_zone,
                        distance_mm,
                        t_ppm,
                        hit_point,
                        evaluated_shape: volume.shape,
                    });
                }
            }
        } else if resolved.alpha_bps == ALPHA_BPS_SCALE {
            for volume in frame_b.entities.values() {
                if !passes_filter(volume, query.layer_mask, query.ignore_entity) {
                    continue;
                }
                evaluated_entities += 1;
                if let Some((t_ppm, distance_mm, hit_point)) =
                    intersect_ray_with_shape(query.ray, volume.shape)
                {
                    hits.push(LagHitResult {
                        entity_id: volume.entity_id,
                        hit_zone: volume.hit_zone,
                        distance_mm,
                        t_ppm,
                        hit_point,
                        evaluated_shape: volume.shape,
                    });
                }
            }
        } else {
            // Merge-iterate two BTreeMaps in strictly ascending NetEntityId order.
            let mut iter_a = frame_a.entities.iter().peekable();
            let mut iter_b = frame_b.entities.iter().peekable();

            loop {
                let candidate = match (iter_a.peek(), iter_b.peek()) {
                    (Some(&(&id_a, _)), Some(&(&id_b, _))) => {
                        if id_a == id_b {
                            let (_, vol_a) = iter_a.next().expect("peeked Some");
                            let (_, vol_b) = iter_b.next().expect("peeked Some");
                            let interp_shape = interpolate_hit_volume_shape(
                                &vol_a.shape,
                                &vol_b.shape,
                                resolved.alpha_bps,
                            );
                            let (layer_mask, hit_zone) = if resolved.alpha_bps < ALPHA_BPS_SCALE / 2
                            {
                                (vol_a.layer_mask, vol_a.hit_zone)
                            } else {
                                (vol_b.layer_mask, vol_b.hit_zone)
                            };
                            Some(EntityHitVolume {
                                entity_id: id_a,
                                shape: interp_shape,
                                layer_mask,
                                hit_zone,
                            })
                        } else if id_a < id_b {
                            let (_, vol_a) = iter_a.next().expect("peeked Some");
                            (resolved.alpha_bps < ALPHA_BPS_SCALE / 2).then_some(*vol_a)
                        } else {
                            let (_, vol_b) = iter_b.next().expect("peeked Some");
                            (resolved.alpha_bps >= ALPHA_BPS_SCALE / 2).then_some(*vol_b)
                        }
                    }
                    (Some(_), None) => {
                        let (_, vol_a) = iter_a.next().expect("peeked Some");
                        (resolved.alpha_bps < ALPHA_BPS_SCALE / 2).then_some(*vol_a)
                    }
                    (None, Some(_)) => {
                        let (_, vol_b) = iter_b.next().expect("peeked Some");
                        (resolved.alpha_bps >= ALPHA_BPS_SCALE / 2).then_some(*vol_b)
                    }
                    (None, None) => break,
                };

                if let Some(volume) = candidate {
                    if !passes_filter(&volume, query.layer_mask, query.ignore_entity) {
                        continue;
                    }
                    evaluated_entities += 1;
                    if let Some((t_ppm, distance_mm, hit_point)) =
                        intersect_ray_with_shape(query.ray, volume.shape)
                    {
                        hits.push(LagHitResult {
                            entity_id: volume.entity_id,
                            hit_zone: volume.hit_zone,
                            distance_mm,
                            t_ppm,
                            hit_point,
                            evaluated_shape: volume.shape,
                        });
                    }
                }
            }
        }

        hits.sort_by(|lhs, rhs| {
            lhs.distance_mm
                .cmp(&rhs.distance_mm)
                .then_with(|| lhs.t_ppm.cmp(&rhs.t_ppm))
                .then_with(|| lhs.entity_id.cmp(&rhs.entity_id))
                .then_with(|| lhs.hit_zone.cmp(&rhs.hit_zone))
        });

        self.stats.total_queries = self.stats.total_queries.saturating_add(1);
        if resolved.clamp_reason.is_clamped() {
            self.stats.clamped_queries = self.stats.clamped_queries.saturating_add(1);
        }
        if resolved.clamp_reason == RewindClampReason::ExceededMaxRewindWindow {
            self.stats.anti_cheat_clamped_queries =
                self.stats.anti_cheat_clamped_queries.saturating_add(1);
        }
        self.stats.total_hits_detected = self
            .stats
            .total_hits_detected
            .saturating_add(hits.len() as u64);

        let verification_hash = compute_report_hash(query, resolved, evaluated_entities, &hits);
        Ok(LagHitReport {
            resolved,
            evaluated_entities,
            hits,
            verification_hash,
        })
    }

    /// PIE reset: clears all historical pose frames and resets solver statistics while
    /// preserving the validated [`LagCompensationConfig`].
    pub fn reset(&mut self) {
        self.history.reset();
        self.stats = LagCompensationStats::default();
    }

    /// Computes a deterministic BLAKE3 state hash of config, history ring, and solver counters.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.config.hash_into(&mut hasher);
        hasher.write_bytes(&self.history.state_hash());
        self.stats.hash_into(&mut hasher);
        hasher.finalize()
    }
}

/// Deterministic integer linear interpolation for `i64` with basis-point weight `0..=10_000`.
#[must_use]
pub const fn lerp_i64_bps(a: i64, b: i64, alpha_bps: u16) -> i64 {
    let clamped = if alpha_bps > ALPHA_BPS_SCALE {
        ALPHA_BPS_SCALE
    } else {
        alpha_bps
    };
    if clamped == 0 {
        return a;
    }
    if clamped == ALPHA_BPS_SCALE {
        return b;
    }
    let delta = (b as i128) - (a as i128);
    let scaled = delta * (clamped as i128);
    let half = (ALPHA_BPS_SCALE / 2) as i128;
    let rounded = if scaled >= 0 {
        (scaled + half) / (ALPHA_BPS_SCALE as i128)
    } else {
        (scaled - half) / (ALPHA_BPS_SCALE as i128)
    };
    ((a as i128) + rounded) as i64
}

/// Deterministic integer linear interpolation for `u64` with basis-point weight `0..=10_000`.
#[must_use]
pub const fn lerp_u64_bps(a: u64, b: u64, alpha_bps: u16) -> u64 {
    let clamped = if alpha_bps > ALPHA_BPS_SCALE {
        ALPHA_BPS_SCALE
    } else {
        alpha_bps
    };
    if clamped == 0 {
        return a;
    }
    if clamped == ALPHA_BPS_SCALE {
        return b;
    }
    let delta = (b as i128) - (a as i128);
    let scaled = delta * (clamped as i128);
    let half = (ALPHA_BPS_SCALE / 2) as i128;
    let rounded = if scaled >= 0 {
        (scaled + half) / (ALPHA_BPS_SCALE as i128)
    } else {
        (scaled - half) / (ALPHA_BPS_SCALE as i128)
    };
    ((a as i128) + rounded) as u64
}

/// Deterministic integer linear interpolation for [`QuantizedPosition`] with basis-point weight.
#[must_use]
pub const fn lerp_quantized_position(
    a: QuantizedPosition,
    b: QuantizedPosition,
    alpha_bps: u16,
) -> QuantizedPosition {
    QuantizedPosition::new(
        lerp_i64_bps(a.x, b.x, alpha_bps),
        lerp_i64_bps(a.y, b.y, alpha_bps),
        lerp_i64_bps(a.z, b.z, alpha_bps),
    )
}

/// Deterministic integer interpolation between two [`HitVolumeShape`] values.
///
/// Matching variants interpolate component-wise; mismatched variants step cleanly at `5_000` bps.
#[must_use]
pub const fn interpolate_hit_volume_shape(
    a: &HitVolumeShape,
    b: &HitVolumeShape,
    alpha_bps: u16,
) -> HitVolumeShape {
    match (*a, *b) {
        (
            HitVolumeShape::Aabb {
                min: min_a,
                max: max_a,
            },
            HitVolumeShape::Aabb {
                min: min_b,
                max: max_b,
            },
        ) => HitVolumeShape::Aabb {
            min: lerp_quantized_position(min_a, min_b, alpha_bps),
            max: lerp_quantized_position(max_a, max_b, alpha_bps),
        },
        (
            HitVolumeShape::Sphere {
                center: center_a,
                radius: radius_a,
            },
            HitVolumeShape::Sphere {
                center: center_b,
                radius: radius_b,
            },
        ) => HitVolumeShape::Sphere {
            center: lerp_quantized_position(center_a, center_b, alpha_bps),
            radius: lerp_u64_bps(radius_a, radius_b, alpha_bps),
        },
        (
            HitVolumeShape::Capsule {
                start: start_a,
                end: end_a,
                radius: radius_a,
            },
            HitVolumeShape::Capsule {
                start: start_b,
                end: end_b,
                radius: radius_b,
            },
        ) => HitVolumeShape::Capsule {
            start: lerp_quantized_position(start_a, start_b, alpha_bps),
            end: lerp_quantized_position(end_a, end_b, alpha_bps),
            radius: lerp_u64_bps(radius_a, radius_b, alpha_bps),
        },
        _ => {
            if alpha_bps < ALPHA_BPS_SCALE / 2 {
                *a
            } else {
                *b
            }
        }
    }
}

const fn passes_filter(
    volume: &EntityHitVolume,
    layer_mask: u32,
    ignore_entity: Option<NetEntityId>,
) -> bool {
    if (volume.layer_mask & layer_mask) == 0 {
        return false;
    }
    if let Some(ignored) = ignore_entity
        && volume.entity_id.raw() == ignored.raw()
    {
        return false;
    }
    true
}

fn validate_coord(coord: QuantizedPosition) -> Result<(), LagCompensationError> {
    if coord.x.abs() > MAX_QUANTIZED_COORD
        || coord.y.abs() > MAX_QUANTIZED_COORD
        || coord.z.abs() > MAX_QUANTIZED_COORD
    {
        return Err(LagCompensationError::CoordinateOutOfRange { coord });
    }
    Ok(())
}

fn validate_radius(radius: u64) -> Result<(), LagCompensationError> {
    if radius > MAX_HIT_VOLUME_RADIUS {
        return Err(LagCompensationError::RadiusOutOfRange { radius });
    }
    Ok(())
}

fn hash_pos(hasher: &mut Blake3Hasher, pos: QuantizedPosition) {
    hasher.write_i64(pos.x);
    hasher.write_i64(pos.y);
    hasher.write_i64(pos.z);
}

fn compute_report_hash(
    query: LagRewindQuery,
    resolved: ResolvedRewindTarget,
    evaluated_entities: usize,
    hits: &[LagHitResult],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_u64(query.server_tick);
    hasher.write_u64(query.requested_tick);
    hasher.write_u32(u32::from(query.alpha_bps));
    query.ray.hash_into(&mut hasher);
    hasher.write_u32(query.layer_mask);
    match query.ignore_entity {
        Some(id) => {
            hasher.write_u32(1);
            hasher.write_u64(id.raw());
        }
        None => hasher.write_u32(0),
    }
    resolved.hash_into(&mut hasher);
    hasher.write_u64(evaluated_entities as u64);
    hasher.write_u64(hits.len() as u64);
    for hit in hits {
        hit.hash_into(&mut hasher);
    }
    hasher.finalize()
}

/// Exact integer floor square root for `u128`.
const fn isqrt_u128(n: u128) -> u128 {
    n.isqrt()
}

/// Exact rational `num / den` (`den > 0`) comparison helper.
#[derive(Debug, Clone, Copy)]
struct Rational128 {
    num: i128,
    den: i128,
}

impl Rational128 {
    const ZERO: Self = Self { num: 0, den: 1 };
    const ONE: Self = Self { num: 1, den: 1 };

    const fn gt(self, other: Self) -> bool {
        self.num * other.den > other.num * self.den
    }

    const fn lt(self, other: Self) -> bool {
        self.num * other.den < other.num * self.den
    }

    fn to_ppm(self) -> u64 {
        if self.num <= 0 {
            return 0;
        }
        if self.num >= self.den {
            return RAY_T_PPM_SCALE;
        }
        scaled_ratio_to_ppm(self.num, self.den)
    }
}

/// Computes `round(num * RAY_T_PPM_SCALE / den)` for `0 <= num <= den` without `i128` overflow.
fn scaled_ratio_to_ppm(num: i128, den: i128) -> u64 {
    if num <= 0 || den <= 0 {
        return 0;
    }
    if num >= den {
        return RAY_T_PPM_SCALE;
    }
    let mut n = num as u128;
    let mut d = den as u128;
    let scale = u128::from(RAY_T_PPM_SCALE);
    let max_safe = u128::MAX / scale;
    while n > max_safe {
        n >>= 1;
        d >>= 1;
    }
    if d == 0 {
        return RAY_T_PPM_SCALE;
    }
    let ppm = (n * scale + (d / 2)) / d;
    ppm.min(scale) as u64
}

fn eval_ray_point_rational(ray: QuantizedRay, t: Rational128) -> QuantizedPosition {
    if t.num <= 0 {
        return ray.origin;
    }
    if t.num >= t.den {
        return ray.end;
    }
    let dx = i128::from(ray.end.x) - i128::from(ray.origin.x);
    let dy = i128::from(ray.end.y) - i128::from(ray.origin.y);
    let dz = i128::from(ray.end.z) - i128::from(ray.origin.z);
    let x = i128::from(ray.origin.x) + round_mul_div_i128(dx, t.num, t.den);
    let y = i128::from(ray.origin.y) + round_mul_div_i128(dy, t.num, t.den);
    let z = i128::from(ray.origin.z) + round_mul_div_i128(dz, t.num, t.den);
    QuantizedPosition::new(x as i64, y as i64, z as i64)
}

fn eval_ray_point_ppm(ray: QuantizedRay, t_ppm: u64) -> QuantizedPosition {
    eval_ray_point_rational(
        ray,
        Rational128 {
            num: i128::from(t_ppm),
            den: i128::from(RAY_T_PPM_SCALE),
        },
    )
}

fn round_mul_div_i128(val: i128, num: i128, den: i128) -> i128 {
    debug_assert!(num >= 0 && den > 0);
    if val == 0 || num == 0 {
        return 0;
    }
    let neg = val < 0;
    let a = val.unsigned_abs();
    let mut b = num as u128;
    let mut d = den as u128;
    while a > 0 && b > u128::MAX / a {
        b >>= 1;
        d >>= 1;
    }
    if d == 0 {
        return val;
    }
    let q = (a * b + (d / 2)) / d;
    if neg { -(q as i128) } else { q as i128 }
}

fn intersect_ray_with_shape(
    ray: QuantizedRay,
    shape: HitVolumeShape,
) -> Option<(u64, u64, QuantizedPosition)> {
    match shape {
        HitVolumeShape::Aabb { min, max } => intersect_ray_aabb(ray, min, max),
        HitVolumeShape::Sphere { center, radius } => intersect_ray_sphere(ray, center, radius),
        HitVolumeShape::Capsule { start, end, radius } => {
            intersect_ray_capsule(ray, start, end, radius)
        }
    }
}

/// Exact integer slab ray-AABB intersection in `i128` rationals.
fn intersect_ray_aabb(
    ray: QuantizedRay,
    min: QuantizedPosition,
    max: QuantizedPosition,
) -> Option<(u64, u64, QuantizedPosition)> {
    let mut t_enter = Rational128::ZERO;
    let mut t_exit = Rational128::ONE;

    let axes = [
        (ray.origin.x, ray.end.x, min.x, max.x),
        (ray.origin.y, ray.end.y, min.y, max.y),
        (ray.origin.z, ray.end.z, min.z, max.z),
    ];

    for (o, e, b_min, b_max) in axes {
        let d = i128::from(e) - i128::from(o);
        if d == 0 {
            if o < b_min || o > b_max {
                return None;
            }
            continue;
        }
        let (slab_min, slab_max) = if d > 0 {
            (
                Rational128 {
                    num: i128::from(b_min) - i128::from(o),
                    den: d,
                },
                Rational128 {
                    num: i128::from(b_max) - i128::from(o),
                    den: d,
                },
            )
        } else {
            let neg_d = -d;
            (
                Rational128 {
                    num: i128::from(o) - i128::from(b_max),
                    den: neg_d,
                },
                Rational128 {
                    num: i128::from(o) - i128::from(b_min),
                    den: neg_d,
                },
            )
        };

        if slab_min.gt(t_enter) {
            t_enter = slab_min;
        }
        if slab_max.lt(t_exit) {
            t_exit = slab_max;
        }
        if t_enter.gt(t_exit) {
            return None;
        }
    }

    let t_ppm = t_enter.to_ppm();
    let hit_point = eval_ray_point_rational(ray, t_enter);
    let distance_mm = isqrt_u128(ray.origin.distance_squared(hit_point)) as u64;
    Some((t_ppm, distance_mm, hit_point))
}

/// Exact integer ray-sphere intersection using `i128` quadratic formula.
fn intersect_ray_sphere(
    ray: QuantizedRay,
    center: QuantizedPosition,
    radius: u64,
) -> Option<(u64, u64, QuantizedPosition)> {
    let r_sq = u128::from(radius) * u128::from(radius);
    let m_sq = ray.origin.distance_squared(center);
    if m_sq <= r_sq {
        return Some((0, 0, ray.origin));
    }

    let dx = i128::from(ray.end.x) - i128::from(ray.origin.x);
    let dy = i128::from(ray.end.y) - i128::from(ray.origin.y);
    let dz = i128::from(ray.end.z) - i128::from(ray.origin.z);
    let a = dx * dx + dy * dy + dz * dz;
    if a == 0 {
        return None;
    }

    let mx = i128::from(ray.origin.x) - i128::from(center.x);
    let my = i128::from(ray.origin.y) - i128::from(center.y);
    let mz = i128::from(ray.origin.z) - i128::from(center.z);
    let b = mx * dx + my * dy + mz * dz;
    if b >= 0 {
        return None;
    }

    let c = (m_sq - r_sq) as i128;
    let disc = b * b - a * c;
    if disc < 0 {
        return None;
    }

    let s = isqrt_u128(disc as u128) as i128;
    let num = (-b - s).max(0);
    if num > a {
        return None;
    }
    let t = Rational128 { num, den: a };
    let t_ppm = t.to_ppm();
    let hit_point = eval_ray_point_rational(ray, t);
    let distance_mm = isqrt_u128(ray.origin.distance_squared(hit_point)) as u64;
    Some((t_ppm, distance_mm, hit_point))
}

/// Exact integer point-to-segment squared distance comparison: returns `true` iff
/// `dist_sq(point, segment[start, end]) <= radius^2`.
fn point_in_capsule(
    point: QuantizedPosition,
    start: QuantizedPosition,
    end: QuantizedPosition,
    radius: u64,
) -> bool {
    let r_sq = u128::from(radius) * u128::from(radius);
    let ux = i128::from(end.x) - i128::from(start.x);
    let uy = i128::from(end.y) - i128::from(start.y);
    let uz = i128::from(end.z) - i128::from(start.z);
    let u2 = ux * ux + uy * uy + uz * uz;
    if u2 == 0 {
        return point.distance_squared(start) <= r_sq;
    }

    let wx = i128::from(point.x) - i128::from(start.x);
    let wy = i128::from(point.y) - i128::from(start.y);
    let wz = i128::from(point.z) - i128::from(start.z);
    let proj = wx * ux + wy * uy + wz * uz;
    if proj <= 0 {
        return point.distance_squared(start) <= r_sq;
    }
    if proj >= u2 {
        return point.distance_squared(end) <= r_sq;
    }

    let w2 = wx * wx + wy * wy + wz * wz;
    // Exact check without division: w2 - proj^2 / u2 <= r_sq  <=>  w2 * u2 - proj^2 <= r_sq * u2
    let lhs = w2 * u2 - proj * proj;
    let rhs = (r_sq as i128) * u2;
    lhs <= rhs
}

/// Deterministic integer ray-capsule intersection combining analytical closest-approach
/// projection, endpoint sphere intersections, and binary search over the convex entry interval.
fn intersect_ray_capsule(
    ray: QuantizedRay,
    start: QuantizedPosition,
    end: QuantizedPosition,
    radius: u64,
) -> Option<(u64, u64, QuantizedPosition)> {
    let ux = i128::from(end.x) - i128::from(start.x);
    let uy = i128::from(end.y) - i128::from(start.y);
    let uz = i128::from(end.z) - i128::from(start.z);
    let e = ux * ux + uy * uy + uz * uz;
    if e == 0 {
        return intersect_ray_sphere(ray, start, radius);
    }

    if point_in_capsule(ray.origin, start, end, radius) {
        return Some((0, 0, ray.origin));
    }

    let dx = i128::from(ray.end.x) - i128::from(ray.origin.x);
    let dy = i128::from(ray.end.y) - i128::from(ray.origin.y);
    let dz = i128::from(ray.end.z) - i128::from(ray.origin.z);
    let a = dx * dx + dy * dy + dz * dz;
    if a == 0 {
        return None;
    }

    // Check spherical end caps analytically first.
    let mut best_hit: Option<(u64, u64, QuantizedPosition)> = None;
    for cap_center in [start, end] {
        if let Some(hit) = intersect_ray_sphere(ray, cap_center, radius) {
            best_hit = match best_hit {
                None => Some(hit),
                Some(prev) if hit.0 < prev.0 => Some(hit),
                Some(prev) => Some(prev),
            };
        }
    }

    // Compute closest approach t_min_ppm between ray segment and capsule axis segment.
    let w0x = i128::from(ray.origin.x) - i128::from(start.x);
    let w0y = i128::from(ray.origin.y) - i128::from(start.y);
    let w0z = i128::from(ray.origin.z) - i128::from(start.z);
    let b = dx * ux + dy * uy + dz * uz;
    let c = dx * w0x + dy * w0y + dz * w0z;
    let f = ux * w0x + uy * w0y + uz * w0z;
    let denom = a * e - b * b;

    let mut candidate_ts = [0_u64, RAY_T_PPM_SCALE, 0_u64, 0_u64, 0_u64];
    let mut candidate_count = 2_usize;

    if denom > 0 {
        let s_num = b * f - c * e;
        let t_ppm = if s_num <= 0 {
            0
        } else if s_num >= denom {
            RAY_T_PPM_SCALE
        } else {
            scaled_ratio_to_ppm(s_num, denom)
        };
        candidate_ts[candidate_count] = t_ppm;
        candidate_count += 1;
    } else {
        // Parallel segments: project both capsule endpoints onto the ray segment.
        let t_a = if -c <= 0 {
            0
        } else if -c >= a {
            RAY_T_PPM_SCALE
        } else {
            scaled_ratio_to_ppm(-c, a)
        };
        let c_end = dx * (i128::from(ray.origin.x) - i128::from(end.x))
            + dy * (i128::from(ray.origin.y) - i128::from(end.y))
            + dz * (i128::from(ray.origin.z) - i128::from(end.z));
        let t_b = if -c_end <= 0 {
            0
        } else if -c_end >= a {
            RAY_T_PPM_SCALE
        } else {
            scaled_ratio_to_ppm(-c_end, a)
        };
        candidate_ts[candidate_count] = t_a;
        candidate_ts[candidate_count + 1] = t_b;
        candidate_ts[candidate_count + 2] = t_a.midpoint(t_b);
        candidate_count += 3;
    }

    // Find any candidate t_inside where P(t) lies inside the capsule.
    let mut inside_t: Option<u64> = None;
    for &t in &candidate_ts[..candidate_count] {
        let pt = eval_ray_point_ppm(ray, t);
        if point_in_capsule(pt, start, end, radius) {
            inside_t = match inside_t {
                None => Some(t),
                Some(prev) => Some(prev.min(t)),
            };
        }
    }

    if let Some(mut hi) = inside_t {
        let mut lo = 0_u64;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            let pt = eval_ray_point_ppm(ray, mid);
            if point_in_capsule(pt, start, end, radius) {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        let hit_point = eval_ray_point_ppm(ray, hi);
        let distance_mm = isqrt_u128(ray.origin.distance_squared(hit_point)) as u64;
        let cyl_hit = (hi, distance_mm, hit_point);
        best_hit = match best_hit {
            None => Some(cyl_hit),
            Some(prev) if cyl_hit.0 < prev.0 => Some(cyl_hit),
            Some(prev) => Some(prev),
        };
    }

    best_hit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aabb_at(cx: i64, cy: i64, cz: i64, half: i64) -> HitVolumeShape {
        HitVolumeShape::Aabb {
            min: QuantizedPosition::new(cx - half, cy - half, cz - half),
            max: QuantizedPosition::new(cx + half, cy + half, cz + half),
        }
    }

    #[test]
    fn history_buffer_records_evicts_and_looks_up_deterministically() {
        let mut buf = LagHistoryBuffer::new(3).unwrap();
        assert!(buf.is_empty());

        for tick in 10..15 {
            let mut frame = EntityHitVolumeFrame::new(tick);
            frame
                .insert_entity(EntityHitVolume::new(
                    NetEntityId(1),
                    aabb_at((tick as i64) * 1_000, 0, 0, 500),
                ))
                .unwrap();
            buf.record_frame(frame).unwrap();
        }

        assert_eq!(buf.len(), 3);
        assert_eq!(buf.evicted_frames(), 2);
        assert_eq!(buf.oldest_tick(), Some(12));
        assert_eq!(buf.latest_tick(), Some(14));
        assert!(buf.frame_at(11).is_none());
        assert_eq!(buf.frame_at(12).unwrap().tick, 12);
        assert_eq!(buf.frame_at(14).unwrap().tick, 14);

        let err = buf.record_frame(EntityHitVolumeFrame::new(13)).unwrap_err();
        assert_eq!(
            err,
            LagCompensationError::NonMonotonicTick {
                tick: 13,
                latest_tick: 14,
            }
        );
    }

    #[test]
    fn integer_lerp_and_shape_interpolation_are_exact_and_monotonic() {
        assert_eq!(lerp_i64_bps(-1_000, 3_000, 0), -1_000);
        assert_eq!(lerp_i64_bps(-1_000, 3_000, 5_000), 1_000);
        assert_eq!(lerp_i64_bps(-1_000, 3_000, 10_000), 3_000);

        let a = HitVolumeShape::Sphere {
            center: QuantizedPosition::new(0, 0, 0),
            radius: 1_000,
        };
        let b = HitVolumeShape::Sphere {
            center: QuantizedPosition::new(10_000, -4_000, 2_000),
            radius: 3_000,
        };
        let mid = interpolate_hit_volume_shape(&a, &b, 2_500);
        assert_eq!(
            mid,
            HitVolumeShape::Sphere {
                center: QuantizedPosition::new(2_500, -1_000, 500),
                radius: 1_500,
            }
        );
    }

    #[test]
    fn ray_aabb_sphere_and_capsule_intersections_work() {
        let ray = QuantizedRay::new(
            QuantizedPosition::new(0, 0, 0),
            QuantizedPosition::new(20_000, 0, 0),
        );

        let aabb_hit = intersect_ray_with_shape(ray, aabb_at(10_000, 0, 0, 1_000)).unwrap();
        assert_eq!(aabb_hit.1, 9_000);
        assert_eq!(aabb_hit.2, QuantizedPosition::new(9_000, 0, 0));

        let sphere_hit = intersect_ray_with_shape(
            ray,
            HitVolumeShape::Sphere {
                center: QuantizedPosition::new(10_000, 0, 0),
                radius: 1_000,
            },
        )
        .unwrap();
        assert_eq!(sphere_hit.1, 9_000);
        assert_eq!(sphere_hit.2, QuantizedPosition::new(9_000, 0, 0));

        let capsule_hit = intersect_ray_with_shape(
            ray,
            HitVolumeShape::Capsule {
                start: QuantizedPosition::new(10_000, -2_000, 0),
                end: QuantizedPosition::new(10_000, 2_000, 0),
                radius: 1_000,
            },
        )
        .unwrap();
        assert!((8_995..=9_005).contains(&capsule_hit.1));
        assert!((8_995..=9_005).contains(&capsule_hit.2.x));
    }

    #[test]
    fn anti_cheat_clamps_excessive_rewind_and_reports_reason() {
        let config = LagCompensationConfig {
            history_capacity: 64,
            max_rewind_ticks: 5,
            jitter_tolerance_ticks: 1,
            min_valid_tick: 0,
            tick_duration_us: 16_667,
        };
        let mut solver = LagCompensationSolver::new(config).unwrap();
        for tick in 0..=30 {
            let mut frame = EntityHitVolumeFrame::new(tick);
            frame
                .insert_entity(EntityHitVolume::new(
                    NetEntityId(7),
                    aabb_at((tick as i64) * 1_000, 0, 0, 500),
                ))
                .unwrap();
            solver.record_frame(frame).unwrap();
        }

        let ray = QuantizedRay::new(
            QuantizedPosition::new(24_000, -5_000, 0),
            QuantizedPosition::new(24_000, 5_000, 0),
        );
        let report = solver
            .verify_ray_hit(LagRewindQuery::exact_tick(30, 5, ray))
            .unwrap();
        assert_eq!(
            report.resolved.clamp_reason,
            RewindClampReason::ExceededMaxRewindWindow
        );
        assert_eq!(report.resolved.tick_a, 24);
        assert_eq!(report.resolved.tick_b, 24);
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].entity_id, NetEntityId(7));
        assert_eq!(solver.stats().anti_cheat_clamped_queries, 1);
    }

    #[test]
    fn reset_restores_initial_state_hash() {
        let config = LagCompensationConfig::default();
        let mut solver = LagCompensationSolver::new(config).unwrap();
        let initial_hash = solver.state_hash();

        let mut frame = EntityHitVolumeFrame::new(1);
        frame
            .insert_entity(EntityHitVolume::new(
                NetEntityId(1),
                aabb_at(5_000, 0, 0, 500),
            ))
            .unwrap();
        solver.record_frame(frame).unwrap();
        let _ = solver
            .verify_ray_hit(LagRewindQuery::exact_tick(
                1,
                1,
                QuantizedRay::new(
                    QuantizedPosition::new(0, 0, 0),
                    QuantizedPosition::new(10_000, 0, 0),
                ),
            ))
            .unwrap();
        assert_ne!(solver.state_hash(), initial_hash);

        solver.reset();
        assert!(solver.history().is_empty());
        assert_eq!(solver.stats(), LagCompensationStats::default());
        assert_eq!(solver.state_hash(), initial_hash);
    }
}
