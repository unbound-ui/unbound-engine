//! Pure-integer deterministic radial swipe gesture sector classifier and anti-rebound debouncer.
//!
//! Accepts discrete `(dx_permille, dy_permille, tick)` samples per [`SwipeChannelId`], maps them
//! into configurable 4-way or 8-way radial sectors using exact integer quadrant/slope arithmetic
//! (zero floating-point operations, zero `HashMap`/`HashSet`), enforces minimum displacement
//! thresholds, maximum duration tick windows, reversal/timeout cancellation, and anti-rebound
//! cooldown suppression, and provides canonical BLAKE3 `state_hash` + `PieParticipant` support.

use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_engine_core::pie::PieParticipant;

/// Canonical BLAKE3 domain tag for [`GestureRadialSwipeClassifier::state_hash`].
pub const GESTURE_RADIAL_SWIPE_CLASSIFIER_HASH_DOMAIN: &str =
    "unbound.input.gesture_radial_swipe_classifier.v1";

/// Fixed-point permille scale (`1_000` == `1.0`).
pub const SWIPE_PERMILLE_SCALE: i32 = 1_000;

/// Rational approximation of `tan(22.5°) = sqrt(2) - 1 ≈ 0.41421356` as `4142 / 10000`.
const OCTANT_TAN_22_5_NUM: u128 = 4_142;
const OCTANT_TAN_22_5_DEN: u128 = 10_000;

/// Identifier for an independent radial swipe input channel (e.g., player slot, stick, or touch pad).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SwipeChannelId(pub u32);

/// Sector partitioning mode for radial swipe classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RadialSectorLayout {
    /// Four cardinal sectors (`East`, `North`, `West`, `South`), split along the 45° diagonals.
    FourWay,
    /// Eight octant sectors (`East`, `NorthEast`, ..., `SouthEast`), split along 22.5° boundaries.
    EightWay,
}

impl RadialSectorLayout {
    const fn tag(self) -> u32 {
        match self {
            Self::FourWay => 1,
            Self::EightWay => 2,
        }
    }
}

/// Canonical radial swipe direction sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RadialSwipeSector {
    /// Positive X (`+x`).
    East,
    /// Positive X, positive Y (`+x, +y`).
    NorthEast,
    /// Positive Y (`+y`).
    North,
    /// Negative X, positive Y (`-x, +y`).
    NorthWest,
    /// Negative X (`-x`).
    West,
    /// Negative X, negative Y (`-x, -y`).
    SouthWest,
    /// Negative Y (`-y`).
    South,
    /// Positive X, negative Y (`+x, -y`).
    SouthEast,
}

impl RadialSwipeSector {
    /// Returns the deterministic 0..=7 index in counter-clockwise order starting at `East`.
    #[must_use]
    pub const fn as_index(self) -> u8 {
        match self {
            Self::East => 0,
            Self::NorthEast => 1,
            Self::North => 2,
            Self::NorthWest => 3,
            Self::West => 4,
            Self::SouthWest => 5,
            Self::South => 6,
            Self::SouthEast => 7,
        }
    }

    /// Returns the opposite sector (180° rotation).
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::East => Self::West,
            Self::NorthEast => Self::SouthWest,
            Self::North => Self::South,
            Self::NorthWest => Self::SouthEast,
            Self::West => Self::East,
            Self::SouthWest => Self::NorthEast,
            Self::South => Self::North,
            Self::SouthEast => Self::NorthWest,
        }
    }

    /// Returns `true` for the four cardinal directions (`East`, `North`, `West`, `South`).
    #[must_use]
    pub const fn is_cardinal(self) -> bool {
        matches!(self, Self::East | Self::North | Self::West | Self::South)
    }

    const fn tag(self) -> u32 {
        (self.as_index() as u32) + 1
    }
}

/// Configuration validation errors for [`GestureRadialSwipeClassifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadialSwipeError {
    /// Configuration violates parameter invariants (e.g., zero threshold/window or deadzone >= threshold).
    InvalidConfig,
}

impl fmt::Display for RadialSwipeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig => f.write_str("invalid radial swipe classifier configuration"),
        }
    }
}

impl std::error::Error for RadialSwipeError {}

/// Pure-integer configuration for radial swipe classification and debouncing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadialSwipeConfig {
    /// Sector layout (4-way or 8-way).
    pub layout: RadialSectorLayout,
    /// Minimum Euclidean displacement magnitude (in permille) required to recognize a swipe.
    pub min_displacement_permille: u32,
    /// Neutral deadzone radius (in permille) below or equal to which samples are treated as idle noise.
    pub start_deadzone_permille: u32,
    /// Maximum inclusive duration (in ticks) from swipe start to threshold crossing before timing out.
    pub max_duration_ticks: u64,
    /// Anti-rebound cooldown window (in ticks) after a recognized swipe during which new swipes are suppressed.
    pub cooldown_ticks: u64,
    /// Whether an active swipe is cancelled if displacement reverses direction (`dot < 0` against start vector).
    pub cancel_on_reversal: bool,
}

impl Default for RadialSwipeConfig {
    fn default() -> Self {
        Self {
            layout: RadialSectorLayout::EightWay,
            min_displacement_permille: 600,
            start_deadzone_permille: 150,
            max_duration_ticks: 18,
            cooldown_ticks: 12,
            cancel_on_reversal: true,
        }
    }
}

impl RadialSwipeConfig {
    /// Validates configuration invariants.
    pub const fn validate(self) -> Result<(), RadialSwipeError> {
        if self.min_displacement_permille == 0
            || self.start_deadzone_permille >= self.min_displacement_permille
            || self.max_duration_ticks == 0
        {
            return Err(RadialSwipeError::InvalidConfig);
        }
        Ok(())
    }

    const fn start_deadzone_sq(self) -> u128 {
        let r = self.start_deadzone_permille as u128;
        r * r
    }

    const fn min_displacement_sq(self) -> u128 {
        let r = self.min_displacement_permille as u128;
        r * r
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.layout.tag());
        hasher.write_u32(self.min_displacement_permille);
        hasher.write_u32(self.start_deadzone_permille);
        hasher.write_u64(self.max_duration_ticks);
        hasher.write_u64(self.cooldown_ticks);
        hasher.write_u32(u32::from(self.cancel_on_reversal));
    }
}

/// Discrete integer displacement sample in permille units at a fixed simulation tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadialSwipeSample {
    /// Horizontal displacement in permille (`+` East, `-` West).
    pub dx_permille: i32,
    /// Vertical displacement in permille (`+` North, `-` South).
    pub dy_permille: i32,
    /// Monotonic simulation tick.
    pub tick: u64,
}

impl RadialSwipeSample {
    /// Creates a new discrete radial swipe sample.
    #[must_use]
    pub const fn new(dx_permille: i32, dy_permille: i32, tick: u64) -> Self {
        Self {
            dx_permille,
            dy_permille,
            tick,
        }
    }
}

/// Reason why an in-progress radial swipe gesture was cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RadialSwipeCancelReason {
    /// Active swipe exceeded [`RadialSwipeConfig::max_duration_ticks`] without reaching threshold.
    TimedOut,
    /// Pointer returned to neutral deadzone before crossing [`RadialSwipeConfig::min_displacement_permille`].
    ReturnedToNeutral,
    /// Pointer reversed direction (`dot < 0`) relative to the initial swipe vector.
    DirectionReversed,
    /// Gesture was explicitly cancelled via [`GestureRadialSwipeClassifier::cancel_channel`].
    ExplicitCancel,
}

/// Normalized output event produced by [`GestureRadialSwipeClassifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadialSwipeEvent {
    /// A valid radial swipe crossed the minimum displacement threshold within the tick window.
    Recognized {
        /// Channel that emitted the swipe.
        channel: SwipeChannelId,
        /// Classified 4-way or 8-way sector.
        sector: RadialSwipeSector,
        /// Integer Euclidean displacement magnitude in permille at recognition.
        displacement_permille: u32,
        /// Tick when the swipe left the neutral deadzone.
        start_tick: u64,
        /// Tick when the swipe crossed the minimum displacement threshold.
        end_tick: u64,
        /// Elapsed ticks (`end_tick - start_tick`).
        duration_ticks: u64,
    },
    /// An in-progress radial swipe was cancelled before recognition.
    Cancelled {
        /// Channel whose gesture was cancelled.
        channel: SwipeChannelId,
        /// Cancellation cause.
        reason: RadialSwipeCancelReason,
        /// Tick when the swipe started.
        start_tick: u64,
        /// Tick when cancellation occurred.
        end_tick: u64,
        /// Elapsed ticks (`end_tick - start_tick`).
        duration_ticks: u64,
    },
}

/// Observable lifecycle phase for a swipe channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadialSwipePhase {
    /// Waiting in neutral for a displacement beyond `start_deadzone_permille`.
    Idle,
    /// Tracking an active swipe candidate that has not yet crossed `min_displacement_permille`.
    Tracking,
    /// Suppressing rebound or bounce samples until the anti-rebound cooldown expires.
    Cooldown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelPhaseState {
    Idle,
    Tracking {
        start_tick: u64,
        anchor_dx: i32,
        anchor_dy: i32,
        peak_dist_sq: u128,
        sample_count: u32,
    },
    Cooldown {
        until_tick: u64,
        last_sector: RadialSwipeSector,
    },
}

impl ChannelPhaseState {
    const fn phase(self) -> RadialSwipePhase {
        match self {
            Self::Idle => RadialSwipePhase::Idle,
            Self::Tracking { .. } => RadialSwipePhase::Tracking,
            Self::Cooldown { .. } => RadialSwipePhase::Cooldown,
        }
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Idle => {
                hasher.write_u32(1);
            }
            Self::Tracking {
                start_tick,
                anchor_dx,
                anchor_dy,
                peak_dist_sq,
                sample_count,
            } => {
                hasher.write_u32(2);
                hasher.write_u64(start_tick);
                hasher.write_i32(anchor_dx);
                hasher.write_i32(anchor_dy);
                hasher.write_u64((peak_dist_sq >> 64) as u64);
                hasher.write_u64(peak_dist_sq as u64);
                hasher.write_u32(sample_count);
            }
            Self::Cooldown {
                until_tick,
                last_sector,
            } => {
                hasher.write_u32(3);
                hasher.write_u64(until_tick);
                hasher.write_u32(last_sector.tag());
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChannelRuntimeState {
    phase: ChannelPhaseState,
    last_tick: Option<u64>,
}

impl Default for ChannelRuntimeState {
    fn default() -> Self {
        Self {
            phase: ChannelPhaseState::Idle,
            last_tick: None,
        }
    }
}

impl ChannelRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.phase.write_blake3(hasher);
        match self.last_tick {
            Some(tick) => {
                hasher.write_u32(1);
                hasher.write_u64(tick);
            }
            None => {
                hasher.write_u32(0);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClassifierPieSnapshot {
    default_config: RadialSwipeConfig,
    channel_configs: BTreeMap<SwipeChannelId, RadialSwipeConfig>,
}

/// Pure-integer deterministic radial swipe sector classifier with anti-rebound cooldown debouncing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GestureRadialSwipeClassifier {
    default_config: RadialSwipeConfig,
    channel_configs: BTreeMap<SwipeChannelId, RadialSwipeConfig>,
    channel_states: BTreeMap<SwipeChannelId, ChannelRuntimeState>,
    recognized_count: u64,
    cancelled_count: u64,
    suppressed_cooldown_count: u64,
    pie_snapshot: Option<ClassifierPieSnapshot>,
}

/// Classifies a non-zero `(dx_permille, dy_permille)` vector into a 4-way or 8-way sector
/// using exact pure-integer quadrant and rational slope cross-multiplication.
///
/// Returns `None` if and only if `dx_permille == 0 && dy_permille == 0`.
#[must_use]
pub const fn classify_radial_sector(
    dx_permille: i32,
    dy_permille: i32,
    layout: RadialSectorLayout,
) -> Option<RadialSwipeSector> {
    if dx_permille == 0 && dy_permille == 0 {
        return None;
    }

    let ax = (dx_permille as i128).unsigned_abs();
    let ay = (dy_permille as i128).unsigned_abs();

    let sector = match layout {
        RadialSectorLayout::FourWay => {
            if ax >= ay {
                if dx_permille > 0 {
                    RadialSwipeSector::East
                } else {
                    RadialSwipeSector::West
                }
            } else if dy_permille > 0 {
                RadialSwipeSector::North
            } else {
                RadialSwipeSector::South
            }
        }
        RadialSectorLayout::EightWay => {
            if ay * OCTANT_TAN_22_5_DEN <= ax * OCTANT_TAN_22_5_NUM {
                if dx_permille > 0 {
                    RadialSwipeSector::East
                } else {
                    RadialSwipeSector::West
                }
            } else if ax * OCTANT_TAN_22_5_DEN <= ay * OCTANT_TAN_22_5_NUM {
                if dy_permille > 0 {
                    RadialSwipeSector::North
                } else {
                    RadialSwipeSector::South
                }
            } else if dx_permille > 0 {
                if dy_permille > 0 {
                    RadialSwipeSector::NorthEast
                } else {
                    RadialSwipeSector::SouthEast
                }
            } else if dy_permille > 0 {
                RadialSwipeSector::NorthWest
            } else {
                RadialSwipeSector::SouthWest
            }
        }
    };

    Some(sector)
}

/// Exact integer floor square root (`floor(sqrt(n))`) using binary restoring algorithm.
#[must_use]
pub const fn isqrt_u128(n: u128) -> u128 {
    if n < 2 {
        return n;
    }
    let mut bit: u128 = 1_u128 << 126;
    while bit > n {
        bit >>= 2;
    }
    let mut rem = n;
    let mut res = 0_u128;
    while bit != 0 {
        if rem >= res + bit {
            rem -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

const fn squared_distance_u128(dx: i32, dy: i32) -> u128 {
    let x = (dx as i128).unsigned_abs();
    let y = (dy as i128).unsigned_abs();
    x * x + y * y
}

impl GestureRadialSwipeClassifier {
    /// Creates a new classifier with a validated default configuration.
    pub fn new(default_config: RadialSwipeConfig) -> Result<Self, RadialSwipeError> {
        default_config.validate()?;
        Ok(Self {
            default_config,
            channel_configs: BTreeMap::new(),
            channel_states: BTreeMap::new(),
            recognized_count: 0,
            cancelled_count: 0,
            suppressed_cooldown_count: 0,
            pie_snapshot: None,
        })
    }

    /// Returns the default configuration used for channels without an explicit override.
    #[must_use]
    pub const fn default_config(&self) -> RadialSwipeConfig {
        self.default_config
    }

    /// Updates the default configuration after validating invariants.
    pub fn set_default_config(
        &mut self,
        default_config: RadialSwipeConfig,
    ) -> Result<(), RadialSwipeError> {
        default_config.validate()?;
        self.default_config = default_config;
        Ok(())
    }

    /// Sets or replaces a per-channel configuration override.
    pub fn set_channel_config(
        &mut self,
        channel: SwipeChannelId,
        config: RadialSwipeConfig,
    ) -> Result<(), RadialSwipeError> {
        config.validate()?;
        self.channel_configs.insert(channel, config);
        Ok(())
    }

    /// Removes a per-channel configuration override, falling back to [`Self::default_config`].
    pub fn remove_channel_config(&mut self, channel: SwipeChannelId) -> Option<RadialSwipeConfig> {
        self.channel_configs.remove(&channel)
    }

    /// Returns the effective configuration for `channel`.
    #[must_use]
    pub fn effective_config(&self, channel: SwipeChannelId) -> RadialSwipeConfig {
        self.channel_configs
            .get(&channel)
            .copied()
            .unwrap_or(self.default_config)
    }

    /// Returns the current lifecycle phase for `channel`.
    #[must_use]
    pub fn channel_phase(&self, channel: SwipeChannelId) -> RadialSwipePhase {
        self.channel_states
            .get(&channel)
            .map_or(RadialSwipePhase::Idle, |s| s.phase.phase())
    }

    /// Returns the total number of recognized swipe events since creation or PIE reset.
    #[must_use]
    pub const fn recognized_count(&self) -> u64 {
        self.recognized_count
    }

    /// Returns the total number of cancelled swipe events since creation or PIE reset.
    #[must_use]
    pub const fn cancelled_count(&self) -> u64 {
        self.cancelled_count
    }

    /// Returns the total number of samples suppressed during anti-rebound cooldown.
    #[must_use]
    pub const fn suppressed_cooldown_count(&self) -> u64 {
        self.suppressed_cooldown_count
    }

    /// Returns the number of channels that currently hold runtime state.
    #[must_use]
    pub fn tracked_channel_count(&self) -> usize {
        self.channel_states.len()
    }

    /// Feeds a discrete `(dx_permille, dy_permille, tick)` sample for `channel`.
    ///
    /// Out-of-order samples (`tick < last_tick` on the same channel) are deterministically ignored.
    pub fn feed_sample(
        &mut self,
        channel: SwipeChannelId,
        dx_permille: i32,
        dy_permille: i32,
        tick: u64,
    ) -> Option<RadialSwipeEvent> {
        self.feed_sample_struct(
            channel,
            RadialSwipeSample::new(dx_permille, dy_permille, tick),
        )
    }

    /// Feeds a [`RadialSwipeSample`] for `channel`.
    pub fn feed_sample_struct(
        &mut self,
        channel: SwipeChannelId,
        sample: RadialSwipeSample,
    ) -> Option<RadialSwipeEvent> {
        let config = self.effective_config(channel);
        let state = self.channel_states.entry(channel).or_default();

        if let Some(prev_tick) = state.last_tick
            && sample.tick < prev_tick
        {
            return None;
        }
        state.last_tick = Some(sample.tick);

        let dist_sq = squared_distance_u128(sample.dx_permille, sample.dy_permille);
        let deadzone_sq = config.start_deadzone_sq();
        let min_disp_sq = config.min_displacement_sq();

        // Transition out of Cooldown once the anti-rebound window has elapsed.
        if let ChannelPhaseState::Cooldown { until_tick, .. } = state.phase {
            if sample.tick < until_tick {
                if dist_sq > deadzone_sq {
                    self.suppressed_cooldown_count =
                        self.suppressed_cooldown_count.saturating_add(1);
                }
                return None;
            }
            state.phase = ChannelPhaseState::Idle;
        }

        match state.phase {
            ChannelPhaseState::Idle => {
                if dist_sq <= deadzone_sq {
                    return None;
                }
                if dist_sq >= min_disp_sq {
                    return self.commit_swipe(
                        channel,
                        config,
                        sample.dx_permille,
                        sample.dy_permille,
                        dist_sq,
                        sample.tick,
                        sample.tick,
                    );
                }
                state.phase = ChannelPhaseState::Tracking {
                    start_tick: sample.tick,
                    anchor_dx: sample.dx_permille,
                    anchor_dy: sample.dy_permille,
                    peak_dist_sq: dist_sq,
                    sample_count: 1,
                };
                None
            }
            ChannelPhaseState::Tracking {
                start_tick,
                anchor_dx,
                anchor_dy,
                peak_dist_sq,
                sample_count,
            } => {
                let duration_ticks = sample.tick.saturating_sub(start_tick);
                if duration_ticks > config.max_duration_ticks {
                    state.phase = ChannelPhaseState::Idle;
                    self.cancelled_count = self.cancelled_count.saturating_add(1);
                    return Some(RadialSwipeEvent::Cancelled {
                        channel,
                        reason: RadialSwipeCancelReason::TimedOut,
                        start_tick,
                        end_tick: sample.tick,
                        duration_ticks,
                    });
                }

                if dist_sq <= deadzone_sq {
                    state.phase = ChannelPhaseState::Idle;
                    self.cancelled_count = self.cancelled_count.saturating_add(1);
                    return Some(RadialSwipeEvent::Cancelled {
                        channel,
                        reason: RadialSwipeCancelReason::ReturnedToNeutral,
                        start_tick,
                        end_tick: sample.tick,
                        duration_ticks,
                    });
                }

                if config.cancel_on_reversal {
                    let dot = i128::from(anchor_dx) * i128::from(sample.dx_permille)
                        + i128::from(anchor_dy) * i128::from(sample.dy_permille);
                    if dot < 0 {
                        state.phase = ChannelPhaseState::Idle;
                        self.cancelled_count = self.cancelled_count.saturating_add(1);
                        return Some(RadialSwipeEvent::Cancelled {
                            channel,
                            reason: RadialSwipeCancelReason::DirectionReversed,
                            start_tick,
                            end_tick: sample.tick,
                            duration_ticks,
                        });
                    }
                }

                if dist_sq >= min_disp_sq {
                    return self.commit_swipe(
                        channel,
                        config,
                        sample.dx_permille,
                        sample.dy_permille,
                        dist_sq,
                        start_tick,
                        sample.tick,
                    );
                }

                let next_peak = if dist_sq > peak_dist_sq {
                    dist_sq
                } else {
                    peak_dist_sq
                };
                state.phase = ChannelPhaseState::Tracking {
                    start_tick,
                    anchor_dx,
                    anchor_dy,
                    peak_dist_sq: next_peak,
                    sample_count: sample_count.saturating_add(1),
                };
                None
            }
            ChannelPhaseState::Cooldown { .. } => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_swipe(
        &mut self,
        channel: SwipeChannelId,
        config: RadialSwipeConfig,
        dx_permille: i32,
        dy_permille: i32,
        dist_sq: u128,
        start_tick: u64,
        end_tick: u64,
    ) -> Option<RadialSwipeEvent> {
        let sector = classify_radial_sector(dx_permille, dy_permille, config.layout)?;
        let displacement_permille = u32::try_from(isqrt_u128(dist_sq)).unwrap_or(u32::MAX);
        let duration_ticks = end_tick.saturating_sub(start_tick);

        let state = self.channel_states.entry(channel).or_default();
        if config.cooldown_ticks > 0 {
            state.phase = ChannelPhaseState::Cooldown {
                until_tick: end_tick.saturating_add(config.cooldown_ticks),
                last_sector: sector,
            };
        } else {
            state.phase = ChannelPhaseState::Idle;
        }
        self.recognized_count = self.recognized_count.saturating_add(1);

        Some(RadialSwipeEvent::Recognized {
            channel,
            sector,
            displacement_permille,
            start_tick,
            end_tick,
            duration_ticks,
        })
    }

    /// Explicitly cancels an in-progress gesture on `channel` at `tick` (e.g., on focus loss).
    ///
    /// Returns `Some(RadialSwipeEvent::Cancelled)` if the channel was actively tracking a swipe.
    pub fn cancel_channel(
        &mut self,
        channel: SwipeChannelId,
        tick: u64,
    ) -> Option<RadialSwipeEvent> {
        let state = self.channel_states.get_mut(&channel)?;
        if let Some(prev_tick) = state.last_tick
            && tick < prev_tick
        {
            return None;
        }
        state.last_tick = Some(tick);

        if let ChannelPhaseState::Tracking { start_tick, .. } = state.phase {
            state.phase = ChannelPhaseState::Idle;
            self.cancelled_count = self.cancelled_count.saturating_add(1);
            let duration_ticks = tick.saturating_sub(start_tick);
            Some(RadialSwipeEvent::Cancelled {
                channel,
                reason: RadialSwipeCancelReason::ExplicitCancel,
                start_tick,
                end_tick: tick,
                duration_ticks,
            })
        } else {
            None
        }
    }

    /// Feeds canonical classifier state into `hasher` using domain separation.
    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(GESTURE_RADIAL_SWIPE_CLASSIFIER_HASH_DOMAIN);
        self.default_config.write_blake3(hasher);
        hasher.write_u64(self.recognized_count);
        hasher.write_u64(self.cancelled_count);
        hasher.write_u64(self.suppressed_cooldown_count);

        hasher.write_u64(self.channel_configs.len() as u64);
        for (&channel, &config) in &self.channel_configs {
            hasher.write_u32(channel.0);
            config.write_blake3(hasher);
        }

        hasher.write_u64(self.channel_states.len() as u64);
        for (&channel, state) in &self.channel_states {
            hasher.write_u32(channel.0);
            state.write_blake3(hasher);
        }
    }

    /// Computes the canonical 32-byte BLAKE3 state hash for determinism verification.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    /// Clears transient runtime tracking/cooldown state and counters while retaining configs.
    pub fn reset_for_pie(&mut self) {
        self.channel_states.clear();
        self.recognized_count = 0;
        self.cancelled_count = 0;
        self.suppressed_cooldown_count = 0;
    }
}

impl PieParticipant for GestureRadialSwipeClassifier {
    fn participant_name(&self) -> &'static str {
        "gesture_radial_swipe_classifier"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ClassifierPieSnapshot {
            default_config: self.default_config,
            channel_configs: self.channel_configs.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.default_config = snapshot.default_config;
            self.channel_configs = snapshot.channel_configs;
        }
        self.reset_for_pie();
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eight_way_and_four_way_sector_classification_pure_integer() {
        let eight_way_cases = [
            ((800, 0), RadialSwipeSector::East),
            ((800, 300), RadialSwipeSector::East),
            ((700, 700), RadialSwipeSector::NorthEast),
            ((0, 800), RadialSwipeSector::North),
            ((-300, 800), RadialSwipeSector::North),
            ((-700, 700), RadialSwipeSector::NorthWest),
            ((-800, 0), RadialSwipeSector::West),
            ((-700, -700), RadialSwipeSector::SouthWest),
            ((0, -800), RadialSwipeSector::South),
            ((700, -700), RadialSwipeSector::SouthEast),
        ];

        for ((dx, dy), expected) in eight_way_cases {
            assert_eq!(
                classify_radial_sector(dx, dy, RadialSectorLayout::EightWay),
                Some(expected),
                "8-way mismatch for ({dx}, {dy})"
            );
        }

        // Exact 22.5° boundary check: 4142 / 10000 -> East; 4143 / 10000 -> NorthEast.
        assert_eq!(
            classify_radial_sector(10_000, 4_142, RadialSectorLayout::EightWay),
            Some(RadialSwipeSector::East)
        );
        assert_eq!(
            classify_radial_sector(10_000, 4_143, RadialSectorLayout::EightWay),
            Some(RadialSwipeSector::NorthEast)
        );

        // 4-way cardinal layout.
        assert_eq!(
            classify_radial_sector(700, 700, RadialSectorLayout::FourWay),
            Some(RadialSwipeSector::East)
        );
        assert_eq!(
            classify_radial_sector(400, 700, RadialSectorLayout::FourWay),
            Some(RadialSwipeSector::North)
        );
        assert_eq!(
            classify_radial_sector(-700, 300, RadialSectorLayout::FourWay),
            Some(RadialSwipeSector::West)
        );
        assert_eq!(
            classify_radial_sector(0, -900, RadialSectorLayout::FourWay),
            Some(RadialSwipeSector::South)
        );
        assert_eq!(
            classify_radial_sector(0, 0, RadialSectorLayout::EightWay),
            None
        );

        // Overflow safety on i32::MIN.
        assert_eq!(
            classify_radial_sector(i32::MIN, 0, RadialSectorLayout::EightWay),
            Some(RadialSwipeSector::West)
        );
    }

    #[test]
    fn short_displacement_noise_is_filtered_and_neutral_return_cancels() {
        let mut classifier = GestureRadialSwipeClassifier::default();
        let ch = SwipeChannelId(0);

        // Samples inside start_deadzone (150 permille) are completely ignored.
        assert_eq!(classifier.feed_sample(ch, 50, 50, 1), None);
        assert_eq!(classifier.feed_sample(ch, 150, 0, 2), None);
        assert_eq!(classifier.channel_phase(ch), RadialSwipePhase::Idle);
        assert_eq!(classifier.recognized_count(), 0);
        assert_eq!(classifier.cancelled_count(), 0);

        // Displacement above deadzone (150) but below min_displacement (600) enters Tracking.
        assert_eq!(classifier.feed_sample(ch, 300, 0, 5), None);
        assert_eq!(classifier.channel_phase(ch), RadialSwipePhase::Tracking);

        // Returning to neutral cancels without emitting Recognized.
        let evt = classifier.feed_sample(ch, 100, 0, 8);
        assert_eq!(
            evt,
            Some(RadialSwipeEvent::Cancelled {
                channel: ch,
                reason: RadialSwipeCancelReason::ReturnedToNeutral,
                start_tick: 5,
                end_tick: 8,
                duration_ticks: 3,
            })
        );
        assert_eq!(classifier.channel_phase(ch), RadialSwipePhase::Idle);
        assert_eq!(classifier.recognized_count(), 0);
        assert_eq!(classifier.cancelled_count(), 1);
    }

    #[test]
    fn timeout_and_reversal_cancellation_enforce_window_and_direction() {
        let config = RadialSwipeConfig {
            layout: RadialSectorLayout::EightWay,
            min_displacement_permille: 600,
            start_deadzone_permille: 150,
            max_duration_ticks: 10,
            cooldown_ticks: 8,
            cancel_on_reversal: true,
        };
        let mut classifier =
            GestureRadialSwipeClassifier::new(config).expect("valid config should succeed");
        let ch = SwipeChannelId(1);

        // Start tracking at tick 10, sample at tick 21 (elapsed 11 > 10) -> TimedOut.
        assert_eq!(classifier.feed_sample(ch, 250, 0, 10), None);
        assert_eq!(classifier.feed_sample(ch, 400, 0, 20), None);
        let timeout_evt = classifier.feed_sample(ch, 750, 0, 21);
        assert_eq!(
            timeout_evt,
            Some(RadialSwipeEvent::Cancelled {
                channel: ch,
                reason: RadialSwipeCancelReason::TimedOut,
                start_tick: 10,
                end_tick: 21,
                duration_ticks: 11,
            })
        );
        assert_eq!(classifier.channel_phase(ch), RadialSwipePhase::Idle);

        // Start tracking East at tick 30, then reverse West at tick 33 -> DirectionReversed.
        assert_eq!(classifier.feed_sample(ch, 250, 0, 30), None);
        let rev_evt = classifier.feed_sample(ch, -300, 0, 33);
        assert_eq!(
            rev_evt,
            Some(RadialSwipeEvent::Cancelled {
                channel: ch,
                reason: RadialSwipeCancelReason::DirectionReversed,
                start_tick: 30,
                end_tick: 33,
                duration_ticks: 3,
            })
        );
        assert_eq!(classifier.cancelled_count(), 2);
        assert_eq!(classifier.recognized_count(), 0);
    }

    #[test]
    fn cooldown_debounce_suppresses_rebound_and_rearms_after_window() {
        let config = RadialSwipeConfig {
            layout: RadialSectorLayout::EightWay,
            min_displacement_permille: 600,
            start_deadzone_permille: 150,
            max_duration_ticks: 12,
            cooldown_ticks: 10,
            cancel_on_reversal: true,
        };
        let mut classifier =
            GestureRadialSwipeClassifier::new(config).expect("valid config should succeed");
        let ch = SwipeChannelId(2);

        // Multi-tick swipe NorthEast recognized at tick 105.
        assert_eq!(classifier.feed_sample(ch, 200, 200, 100), None);
        let first = classifier.feed_sample(ch, 500, 500, 105);
        assert_eq!(
            first,
            Some(RadialSwipeEvent::Recognized {
                channel: ch,
                sector: RadialSwipeSector::NorthEast,
                displacement_permille: 707,
                start_tick: 100,
                end_tick: 105,
                duration_ticks: 5,
            })
        );
        assert_eq!(classifier.channel_phase(ch), RadialSwipePhase::Cooldown);

        // Opposite-direction rebound inside cooldown [105, 115) is suppressed.
        assert_eq!(classifier.feed_sample(ch, -700, -700, 108), None);
        assert_eq!(classifier.feed_sample(ch, -800, -800, 114), None);
        assert_eq!(classifier.suppressed_cooldown_count(), 2);
        assert_eq!(classifier.recognized_count(), 1);

        // At tick 115 (105 + 10), cooldown has elapsed and a new swipe South is recognized.
        let second = classifier.feed_sample(ch, 0, -700, 115);
        assert_eq!(
            second,
            Some(RadialSwipeEvent::Recognized {
                channel: ch,
                sector: RadialSwipeSector::South,
                displacement_permille: 700,
                start_tick: 115,
                end_tick: 115,
                duration_ticks: 0,
            })
        );
        assert_eq!(classifier.recognized_count(), 2);
    }

    #[test]
    fn deterministic_blake3_hash_and_pie_participant_roundtrip() {
        let mut a = GestureRadialSwipeClassifier::default();
        let mut b = GestureRadialSwipeClassifier::default();
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.participant_name(), "gesture_radial_swipe_classifier");

        let ch0 = SwipeChannelId(0);
        let ch1 = SwipeChannelId(1);
        let four_way = RadialSwipeConfig {
            layout: RadialSectorLayout::FourWay,
            ..RadialSwipeConfig::default()
        };
        a.set_channel_config(ch1, four_way)
            .expect("valid channel config");
        b.set_channel_config(ch1, four_way)
            .expect("valid channel config");
        assert_eq!(a.state_hash(), b.state_hash());

        let pre_pie_hash = a.state_hash();
        a.capture_pie_snapshot();

        // Feed identical sequences into both classifiers and mutate PIE config on `a`.
        let samples = [
            (ch0, 250, 250, 10),
            (ch0, 500, 500, 13),
            (ch0, -700, 0, 15),
            (ch1, 0, -650, 20),
        ];
        for (ch, dx, dy, tick) in samples {
            let ea = a.feed_sample(ch, dx, dy, tick);
            let eb = b.feed_sample(ch, dx, dy, tick);
            assert_eq!(ea, eb);
        }
        assert_eq!(a.state_hash(), b.state_hash());
        assert_ne!(a.state_hash(), pre_pie_hash);

        // Mutate config during PIE, then roll back via PieParticipant trait.
        a.set_channel_config(
            ch0,
            RadialSwipeConfig {
                cooldown_ticks: 50,
                ..RadialSwipeConfig::default()
            },
        )
        .expect("valid override");
        assert_ne!(a.state_hash(), b.state_hash());

        let participant: &mut dyn PieParticipant = &mut a;
        participant.reset_pie_state();
        participant.restore_pie_snapshot();

        assert_eq!(a.state_hash(), pre_pie_hash);
        assert_eq!(a.recognized_count(), 0);
        assert_eq!(a.cancelled_count(), 0);
        assert_eq!(a.suppressed_cooldown_count(), 0);
        assert_eq!(a.tracked_channel_count(), 0);
        assert_eq!(a.effective_config(ch1).layout, RadialSectorLayout::FourWay);
    }

    #[test]
    fn invalid_configs_are_rejected_and_explicit_cancel_works() {
        let zero_disp = RadialSwipeConfig {
            min_displacement_permille: 0,
            ..RadialSwipeConfig::default()
        };
        assert_eq!(
            GestureRadialSwipeClassifier::new(zero_disp),
            Err(RadialSwipeError::InvalidConfig)
        );

        let bad_deadzone = RadialSwipeConfig {
            min_displacement_permille: 500,
            start_deadzone_permille: 500,
            ..RadialSwipeConfig::default()
        };
        assert_eq!(
            GestureRadialSwipeClassifier::new(bad_deadzone),
            Err(RadialSwipeError::InvalidConfig)
        );

        let zero_window = RadialSwipeConfig {
            max_duration_ticks: 0,
            ..RadialSwipeConfig::default()
        };
        assert_eq!(
            GestureRadialSwipeClassifier::new(zero_window),
            Err(RadialSwipeError::InvalidConfig)
        );

        let mut classifier = GestureRadialSwipeClassifier::default();
        let ch = SwipeChannelId(7);
        assert_eq!(classifier.cancel_channel(ch, 10), None);
        assert_eq!(classifier.feed_sample(ch, 300, 0, 10), None);
        assert_eq!(
            classifier.cancel_channel(ch, 14),
            Some(RadialSwipeEvent::Cancelled {
                channel: ch,
                reason: RadialSwipeCancelReason::ExplicitCancel,
                start_tick: 10,
                end_tick: 14,
                duration_ticks: 4,
            })
        );
        assert_eq!(classifier.channel_phase(ch), RadialSwipePhase::Idle);
    }
}
