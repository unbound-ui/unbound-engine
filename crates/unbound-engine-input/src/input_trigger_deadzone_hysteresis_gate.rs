//! Pure-integer deterministic analog trigger deadzone and two-stage hysteresis gate.
//!
//! Processes per-channel trigger pressure in basis points (`0..=10_000`) using strictly integer
//! arithmetic (zero `f32`/`f64`, zero `HashMap`/`HashSet`, zero wall-clock or RNG dependencies).
//! Supports inner/outer deadzone remapping, independent half-pull and full-pull enter/exit
//! hysteresis bands, consecutive stable-frame debouncing, deterministic `BTreeMap` multi-channel
//! state tracking, domain-separated BLAKE3 [`InputTriggerDeadzoneHysteresisGate::state_digest`],
//! and full [`PieParticipant`] snapshot/rollback support.

use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_engine_core::pie::PieParticipant;

/// Canonical BLAKE3 domain tag for [`InputTriggerDeadzoneHysteresisGate::state_digest`].
pub const INPUT_TRIGGER_DEADZONE_HYSTERESIS_GATE_HASH_DOMAIN: &str =
    "unbound.input.input_trigger_deadzone_hysteresis_gate.v1";

/// Fixed-point basis-point full scale (`10_000` == 100.00%).
pub const TRIGGER_GATE_BPS_SCALE: u16 = 10_000;

/// Stable deterministic identifier for an analog trigger channel (e.g. L2/R2 per player slot).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TriggerGateChannelId(pub u32);

impl TriggerGateChannelId {
    /// Creates a new [`TriggerGateChannelId`] from a raw `u32`.
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    /// Returns the underlying integer channel identifier.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Latched discrete pull stage of a trigger channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum TriggerPullStage {
    /// Trigger is released (below active half-pull threshold).
    #[default]
    Released,
    /// Trigger is latched in the half-pull detent stage.
    HalfPull,
    /// Trigger is latched in the full-pull stage.
    FullPull,
}

impl TriggerPullStage {
    const fn tag(self) -> u32 {
        match self {
            Self::Released => 0,
            Self::HalfPull => 1,
            Self::FullPull => 2,
        }
    }

    /// Returns `true` when the trigger is at least half-pulled (`HalfPull` or `FullPull`).
    #[must_use]
    pub const fn is_engaged(self) -> bool {
        matches!(self, Self::HalfPull | Self::FullPull)
    }

    /// Returns `true` when the trigger is latched in [`TriggerPullStage::FullPull`].
    #[must_use]
    pub const fn is_full_pull(self) -> bool {
        matches!(self, Self::FullPull)
    }
}

/// Edge transition kind emitted when a trigger channel commits a stage change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TriggerGateEventKind {
    /// Transitioned from [`TriggerPullStage::Released`] to [`TriggerPullStage::HalfPull`].
    HalfPullEntered,
    /// Transitioned into [`TriggerPullStage::FullPull`] (from `Released` or `HalfPull`).
    FullPullEntered,
    /// Stepped down from [`TriggerPullStage::FullPull`] to [`TriggerPullStage::HalfPull`].
    FullPullExitedToHalf,
    /// Released from [`TriggerPullStage::HalfPull`] to [`TriggerPullStage::Released`].
    HalfPullReleased,
    /// Released directly from [`TriggerPullStage::FullPull`] to [`TriggerPullStage::Released`].
    FullPullReleased,
}

impl TriggerGateEventKind {
    fn from_transition(from: TriggerPullStage, to: TriggerPullStage) -> Option<Self> {
        match (from, to) {
            (TriggerPullStage::Released, TriggerPullStage::HalfPull) => Some(Self::HalfPullEntered),
            (
                TriggerPullStage::Released | TriggerPullStage::HalfPull,
                TriggerPullStage::FullPull,
            ) => Some(Self::FullPullEntered),
            (TriggerPullStage::FullPull, TriggerPullStage::HalfPull) => {
                Some(Self::FullPullExitedToHalf)
            }
            (TriggerPullStage::HalfPull, TriggerPullStage::Released) => {
                Some(Self::HalfPullReleased)
            }
            (TriggerPullStage::FullPull, TriggerPullStage::Released) => {
                Some(Self::FullPullReleased)
            }
            _ => None,
        }
    }
}

/// Validation or runtime error returned by [`InputTriggerDeadzoneHysteresisGate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerGateError {
    /// Outer deadzone exceeds [`TRIGGER_GATE_BPS_SCALE`].
    OuterDeadzoneOutOfRange {
        /// Supplied outer deadzone in bps.
        outer_deadzone_bps: u16,
    },
    /// Inner deadzone must be strictly less than outer deadzone.
    InvalidDeadzoneRange {
        /// Supplied inner deadzone in bps.
        inner_deadzone_bps: u16,
        /// Supplied outer deadzone in bps.
        outer_deadzone_bps: u16,
    },
    /// Half-pull exit threshold must be >= 1 and >= `inner_deadzone_bps`.
    InvalidHalfExitThreshold {
        /// Supplied inner deadzone in bps.
        inner_deadzone_bps: u16,
        /// Supplied half-pull exit threshold in bps.
        half_exit_bps: u16,
    },
    /// Half-pull enter threshold must be >= `half_exit_bps` and < `full_enter_bps`.
    InvalidHalfEnterThreshold {
        /// Supplied half-pull exit threshold in bps.
        half_exit_bps: u16,
        /// Supplied half-pull enter threshold in bps.
        half_enter_bps: u16,
        /// Supplied full-pull enter threshold in bps.
        full_enter_bps: u16,
    },
    /// Full-pull exit threshold must be in `[half_exit_bps, full_enter_bps]`.
    InvalidFullExitThreshold {
        /// Supplied half-pull exit threshold in bps.
        half_exit_bps: u16,
        /// Supplied full-pull exit threshold in bps.
        full_exit_bps: u16,
        /// Supplied full-pull enter threshold in bps.
        full_enter_bps: u16,
    },
    /// Full-pull enter threshold exceeds `outer_deadzone_bps`.
    FullEnterExceedsOuterDeadzone {
        /// Supplied full-pull enter threshold in bps.
        full_enter_bps: u16,
        /// Supplied outer deadzone in bps.
        outer_deadzone_bps: u16,
    },
    /// Stable frame count required for debouncing must be >= 1.
    ZeroStableFrames,
    /// Channel identifier is already registered.
    DuplicateChannel(TriggerGateChannelId),
    /// Channel identifier is not registered.
    ChannelNotFound(TriggerGateChannelId),
    /// Raw trigger pressure exceeded [`TRIGGER_GATE_BPS_SCALE`].
    PressureOutOfRange {
        /// Target channel identifier.
        channel: TriggerGateChannelId,
        /// Out-of-range raw pressure value.
        pressure_bps: u16,
    },
    /// Input frame regressed earlier than the last processed frame.
    NonMonotonicFrame {
        /// Last frame number accepted by the gate (or channel).
        current_frame: u64,
        /// Earlier frame number provided by the caller.
        provided_frame: u64,
    },
    /// A batch update contained duplicate entries for the same channel on one frame.
    DuplicateChannelInBatch(TriggerGateChannelId),
}

impl fmt::Display for TriggerGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OuterDeadzoneOutOfRange { outer_deadzone_bps } => write!(
                f,
                "outer_deadzone_bps ({outer_deadzone_bps}) exceeds max {TRIGGER_GATE_BPS_SCALE}"
            ),
            Self::InvalidDeadzoneRange {
                inner_deadzone_bps,
                outer_deadzone_bps,
            } => write!(
                f,
                "inner_deadzone_bps ({inner_deadzone_bps}) must be < outer_deadzone_bps ({outer_deadzone_bps})"
            ),
            Self::InvalidHalfExitThreshold {
                inner_deadzone_bps,
                half_exit_bps,
            } => write!(
                f,
                "half_exit_bps ({half_exit_bps}) must be >= 1 and >= inner_deadzone_bps ({inner_deadzone_bps})"
            ),
            Self::InvalidHalfEnterThreshold {
                half_exit_bps,
                half_enter_bps,
                full_enter_bps,
            } => write!(
                f,
                "half_enter_bps ({half_enter_bps}) must satisfy half_exit_bps ({half_exit_bps}) <= half_enter_bps < full_enter_bps ({full_enter_bps})"
            ),
            Self::InvalidFullExitThreshold {
                half_exit_bps,
                full_exit_bps,
                full_enter_bps,
            } => write!(
                f,
                "full_exit_bps ({full_exit_bps}) must satisfy half_exit_bps ({half_exit_bps}) <= full_exit_bps <= full_enter_bps ({full_enter_bps})"
            ),
            Self::FullEnterExceedsOuterDeadzone {
                full_enter_bps,
                outer_deadzone_bps,
            } => write!(
                f,
                "full_enter_bps ({full_enter_bps}) exceeds outer_deadzone_bps ({outer_deadzone_bps})"
            ),
            Self::ZeroStableFrames => write!(f, "stable_frames_required must be >= 1"),
            Self::DuplicateChannel(id) => {
                write!(f, "trigger channel {} is already registered", id.0)
            }
            Self::ChannelNotFound(id) => write!(f, "trigger channel {} is not registered", id.0),
            Self::PressureOutOfRange {
                channel,
                pressure_bps,
            } => write!(
                f,
                "channel {} raw pressure {pressure_bps} exceeds max {TRIGGER_GATE_BPS_SCALE}",
                channel.0
            ),
            Self::NonMonotonicFrame {
                current_frame,
                provided_frame,
            } => write!(
                f,
                "non-monotonic frame {provided_frame} is earlier than current frame {current_frame}"
            ),
            Self::DuplicateChannelInBatch(id) => {
                write!(
                    f,
                    "duplicate trigger channel {} in single frame batch",
                    id.0
                )
            }
        }
    }
}

impl std::error::Error for TriggerGateError {}

/// Pure-integer deadzone, two-stage hysteresis, and stable-frame debounce configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TriggerGateConfig {
    /// Inner deadzone in basis points (`0..outer_deadzone_bps`). Pressures at or below this
    /// threshold normalize to `0`.
    pub inner_deadzone_bps: u16,
    /// Outer deadzone / saturation ceiling in basis points (`inner_deadzone_bps < outer <= 10_000`).
    /// Pressures at or above this threshold normalize to `10_000`.
    pub outer_deadzone_bps: u16,
    /// Threshold in raw bps required to enter [`TriggerPullStage::HalfPull`] from `Released`.
    pub half_enter_bps: u16,
    /// Threshold in raw bps below which [`TriggerPullStage::HalfPull`] (or `FullPull`) releases
    /// back to `Released`.
    pub half_exit_bps: u16,
    /// Threshold in raw bps required to enter [`TriggerPullStage::FullPull`].
    pub full_enter_bps: u16,
    /// Threshold in raw bps below which [`TriggerPullStage::FullPull`] exits to `HalfPull`
    /// (or `Released` if also below `half_exit_bps`).
    pub full_exit_bps: u16,
    /// Number of consecutive samples in the candidate target stage required to commit a stage
    /// transition (`>= 1`; `1` commits immediately on the first qualifying frame).
    pub stable_frames_required: u32,
}

impl Default for TriggerGateConfig {
    fn default() -> Self {
        Self {
            inner_deadzone_bps: 500,
            outer_deadzone_bps: 9_500,
            half_enter_bps: 3_000,
            half_exit_bps: 2_200,
            full_enter_bps: 8_000,
            full_exit_bps: 7_000,
            stable_frames_required: 2,
        }
    }
}

impl TriggerGateConfig {
    /// Creates a new configuration with explicit thresholds and debounce frame count.
    #[must_use]
    pub const fn new(
        inner_deadzone_bps: u16,
        outer_deadzone_bps: u16,
        half_enter_bps: u16,
        half_exit_bps: u16,
        full_enter_bps: u16,
        full_exit_bps: u16,
        stable_frames_required: u32,
    ) -> Self {
        Self {
            inner_deadzone_bps,
            outer_deadzone_bps,
            half_enter_bps,
            half_exit_bps,
            full_enter_bps,
            full_exit_bps,
            stable_frames_required,
        }
    }

    /// Validates all integer threshold ordering and debounce invariants.
    pub const fn validate(&self) -> Result<(), TriggerGateError> {
        if self.outer_deadzone_bps > TRIGGER_GATE_BPS_SCALE {
            return Err(TriggerGateError::OuterDeadzoneOutOfRange {
                outer_deadzone_bps: self.outer_deadzone_bps,
            });
        }
        if self.inner_deadzone_bps >= self.outer_deadzone_bps {
            return Err(TriggerGateError::InvalidDeadzoneRange {
                inner_deadzone_bps: self.inner_deadzone_bps,
                outer_deadzone_bps: self.outer_deadzone_bps,
            });
        }
        if self.half_exit_bps == 0 || self.half_exit_bps < self.inner_deadzone_bps {
            return Err(TriggerGateError::InvalidHalfExitThreshold {
                inner_deadzone_bps: self.inner_deadzone_bps,
                half_exit_bps: self.half_exit_bps,
            });
        }
        if self.half_enter_bps < self.half_exit_bps || self.half_enter_bps >= self.full_enter_bps {
            return Err(TriggerGateError::InvalidHalfEnterThreshold {
                half_exit_bps: self.half_exit_bps,
                half_enter_bps: self.half_enter_bps,
                full_enter_bps: self.full_enter_bps,
            });
        }
        if self.full_exit_bps < self.half_exit_bps || self.full_exit_bps > self.full_enter_bps {
            return Err(TriggerGateError::InvalidFullExitThreshold {
                half_exit_bps: self.half_exit_bps,
                full_exit_bps: self.full_exit_bps,
                full_enter_bps: self.full_enter_bps,
            });
        }
        if self.full_enter_bps > self.outer_deadzone_bps {
            return Err(TriggerGateError::FullEnterExceedsOuterDeadzone {
                full_enter_bps: self.full_enter_bps,
                outer_deadzone_bps: self.outer_deadzone_bps,
            });
        }
        if self.stable_frames_required == 0 {
            return Err(TriggerGateError::ZeroStableFrames);
        }
        Ok(())
    }

    /// Pure-integer linear deadzone normalization from raw `0..=10_000` into effective `0..=10_000`
    /// using symmetric half-up integer rounding.
    #[must_use]
    pub const fn normalize_pressure_bps(&self, raw_pressure_bps: u16) -> u16 {
        if raw_pressure_bps <= self.inner_deadzone_bps {
            return 0;
        }
        if raw_pressure_bps >= self.outer_deadzone_bps {
            return TRIGGER_GATE_BPS_SCALE;
        }
        let span = (self.outer_deadzone_bps - self.inner_deadzone_bps) as u64;
        let numer =
            (raw_pressure_bps - self.inner_deadzone_bps) as u64 * (TRIGGER_GATE_BPS_SCALE as u64);
        let rounded = (numer + span / 2) / span;
        if rounded >= TRIGGER_GATE_BPS_SCALE as u64 {
            TRIGGER_GATE_BPS_SCALE
        } else {
            rounded as u16
        }
    }

    /// Evaluates the instantaneous hysteresis target stage given `current_stage` and `raw_pressure_bps`.
    #[must_use]
    pub const fn evaluate_target_stage(
        &self,
        current_stage: TriggerPullStage,
        raw_pressure_bps: u16,
    ) -> TriggerPullStage {
        match current_stage {
            TriggerPullStage::Released => {
                if raw_pressure_bps >= self.full_enter_bps {
                    TriggerPullStage::FullPull
                } else if raw_pressure_bps >= self.half_enter_bps {
                    TriggerPullStage::HalfPull
                } else {
                    TriggerPullStage::Released
                }
            }
            TriggerPullStage::HalfPull => {
                if raw_pressure_bps >= self.full_enter_bps {
                    TriggerPullStage::FullPull
                } else if raw_pressure_bps < self.half_exit_bps {
                    TriggerPullStage::Released
                } else {
                    TriggerPullStage::HalfPull
                }
            }
            TriggerPullStage::FullPull => {
                if raw_pressure_bps < self.half_exit_bps {
                    TriggerPullStage::Released
                } else if raw_pressure_bps < self.full_exit_bps {
                    TriggerPullStage::HalfPull
                } else {
                    TriggerPullStage::FullPull
                }
            }
        }
    }
}

/// Edge-triggered stage transition event emitted by [`InputTriggerDeadzoneHysteresisGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerGateEvent {
    /// Channel on which the transition occurred.
    pub channel: TriggerGateChannelId,
    /// Simulation frame on which the transition committed.
    pub frame: u64,
    /// Stage before the transition.
    pub from_stage: TriggerPullStage,
    /// Stage after the transition.
    pub to_stage: TriggerPullStage,
    /// Semantic edge transition classification.
    pub kind: TriggerGateEventKind,
    /// Raw trigger pressure in bps (`0..=10_000`) on the committing frame.
    pub raw_pressure_bps: u16,
    /// Normalized effective trigger pressure in bps (`0..=10_000`) on the committing frame.
    pub normalized_pressure_bps: u16,
}

/// Read-only snapshot of a single trigger channel's current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerChannelState {
    /// Active configuration for this channel.
    pub config: TriggerGateConfig,
    /// Current latched pull stage.
    pub stage: TriggerPullStage,
    /// Most recent raw pressure in bps (`0..=10_000`).
    pub last_raw_pressure_bps: u16,
    /// Most recent deadzone-normalized effective pressure in bps (`0..=10_000`).
    pub normalized_pressure_bps: u16,
    /// Candidate target stage currently accumulating debounce stability frames, if any.
    pub pending_stage: Option<TriggerPullStage>,
    /// Number of consecutive frames accumulated for `pending_stage`.
    pub pending_stable_frames: u32,
    /// Last simulation frame sampled on this channel, if any.
    pub last_frame: Option<u64>,
    /// Cumulative number of stage transition events emitted by this channel.
    pub transition_count: u64,
}

impl TriggerChannelState {
    const fn new(config: TriggerGateConfig) -> Self {
        Self {
            config,
            stage: TriggerPullStage::Released,
            last_raw_pressure_bps: 0,
            normalized_pressure_bps: 0,
            pending_stage: None,
            pending_stable_frames: 0,
            last_frame: None,
            transition_count: 0,
        }
    }

    fn reset_runtime(&mut self) {
        self.stage = TriggerPullStage::Released;
        self.last_raw_pressure_bps = 0;
        self.normalized_pressure_bps = 0;
        self.pending_stage = None;
        self.pending_stable_frames = 0;
        self.last_frame = None;
        self.transition_count = 0;
    }
}

/// Output returned for a single channel evaluation step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerChannelUpdate {
    /// Evaluated channel identifier.
    pub channel: TriggerGateChannelId,
    /// Simulation frame of the evaluation.
    pub frame: u64,
    /// Latched pull stage after evaluating this frame.
    pub stage: TriggerPullStage,
    /// Raw input pressure in bps (`0..=10_000`).
    pub raw_pressure_bps: u16,
    /// Deadzone-normalized effective pressure in bps (`0..=10_000`).
    pub normalized_pressure_bps: u16,
    /// Edge transition event emitted on this frame, if a stage transition committed.
    pub event: Option<TriggerGateEvent>,
}

#[derive(Debug, Clone)]
struct TriggerGatePieSnapshot {
    default_config: TriggerGateConfig,
    channels: BTreeMap<TriggerGateChannelId, TriggerChannelState>,
    last_frame: Option<u64>,
    total_events_emitted: u64,
}

/// Pure-integer deterministic multi-channel trigger deadzone & two-stage hysteresis gate.
#[derive(Debug, Clone, Default)]
pub struct InputTriggerDeadzoneHysteresisGate {
    default_config: TriggerGateConfig,
    channels: BTreeMap<TriggerGateChannelId, TriggerChannelState>,
    last_frame: Option<u64>,
    total_events_emitted: u64,
    pie_snapshot: Option<TriggerGatePieSnapshot>,
}

impl InputTriggerDeadzoneHysteresisGate {
    /// Creates a new gate using [`TriggerGateConfig::default()`] as the default channel config.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new gate with a validated default [`TriggerGateConfig`].
    pub fn with_default_config(
        default_config: TriggerGateConfig,
    ) -> Result<Self, TriggerGateError> {
        default_config.validate()?;
        Ok(Self {
            default_config,
            channels: BTreeMap::new(),
            last_frame: None,
            total_events_emitted: 0,
            pie_snapshot: None,
        })
    }

    /// Returns the default configuration used for channels registered via [`Self::register_channel`].
    #[must_use]
    pub const fn default_config(&self) -> TriggerGateConfig {
        self.default_config
    }

    /// Returns the number of registered trigger channels.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    /// Returns the last simulation frame accepted by the gate, if any.
    #[must_use]
    pub const fn last_frame(&self) -> Option<u64> {
        self.last_frame
    }

    /// Returns the cumulative number of edge transition events emitted across all channels.
    #[must_use]
    pub const fn total_events_emitted(&self) -> u64 {
        self.total_events_emitted
    }

    /// Registers a new trigger channel using the gate's default configuration.
    pub fn register_channel(
        &mut self,
        channel: TriggerGateChannelId,
    ) -> Result<(), TriggerGateError> {
        self.register_channel_with_config(channel, self.default_config)
    }

    /// Registers a new trigger channel with an explicit validated [`TriggerGateConfig`].
    pub fn register_channel_with_config(
        &mut self,
        channel: TriggerGateChannelId,
        config: TriggerGateConfig,
    ) -> Result<(), TriggerGateError> {
        config.validate()?;
        if self.channels.contains_key(&channel) {
            return Err(TriggerGateError::DuplicateChannel(channel));
        }
        self.channels
            .insert(channel, TriggerChannelState::new(config));
        Ok(())
    }

    /// Updates the configuration of an existing channel, resetting any in-flight debounce candidate.
    pub fn set_channel_config(
        &mut self,
        channel: TriggerGateChannelId,
        config: TriggerGateConfig,
    ) -> Result<(), TriggerGateError> {
        config.validate()?;
        let state = self
            .channels
            .get_mut(&channel)
            .ok_or(TriggerGateError::ChannelNotFound(channel))?;
        state.config = config;
        state.normalized_pressure_bps = config.normalize_pressure_bps(state.last_raw_pressure_bps);
        state.pending_stage = None;
        state.pending_stable_frames = 0;
        Ok(())
    }

    /// Unregisters a trigger channel and returns its last recorded state.
    pub fn unregister_channel(
        &mut self,
        channel: TriggerGateChannelId,
    ) -> Result<TriggerChannelState, TriggerGateError> {
        self.channels
            .remove(&channel)
            .ok_or(TriggerGateError::ChannelNotFound(channel))
    }

    /// Returns the current state snapshot of a registered channel, if present.
    #[must_use]
    pub fn channel_state(&self, channel: TriggerGateChannelId) -> Option<&TriggerChannelState> {
        self.channels.get(&channel)
    }

    /// Iterates over all registered channels in deterministic ascending [`TriggerGateChannelId`] order.
    pub fn channels(&self) -> impl Iterator<Item = (TriggerGateChannelId, &TriggerChannelState)> {
        self.channels.iter().map(|(&id, state)| (id, state))
    }

    /// Resets dynamic runtime state across all registered channels while preserving channel
    /// registrations and configurations.
    pub fn reset_for_pie(&mut self) {
        self.last_frame = None;
        self.total_events_emitted = 0;
        for state in self.channels.values_mut() {
            state.reset_runtime();
        }
    }

    /// Evaluates a single raw pressure sample (`0..=10_000`) for a registered channel on `frame`.
    pub fn update_channel(
        &mut self,
        channel: TriggerGateChannelId,
        frame: u64,
        raw_pressure_bps: u16,
    ) -> Result<TriggerChannelUpdate, TriggerGateError> {
        if raw_pressure_bps > TRIGGER_GATE_BPS_SCALE {
            return Err(TriggerGateError::PressureOutOfRange {
                channel,
                pressure_bps: raw_pressure_bps,
            });
        }
        if let Some(current_frame) = self.last_frame
            && frame < current_frame
        {
            return Err(TriggerGateError::NonMonotonicFrame {
                current_frame,
                provided_frame: frame,
            });
        }

        let state = self
            .channels
            .get_mut(&channel)
            .ok_or(TriggerGateError::ChannelNotFound(channel))?;

        if let Some(ch_last) = state.last_frame
            && frame < ch_last
        {
            return Err(TriggerGateError::NonMonotonicFrame {
                current_frame: ch_last,
                provided_frame: frame,
            });
        }

        let update = Self::apply_sample(channel, state, frame, raw_pressure_bps);
        self.last_frame = Some(frame);
        if update.event.is_some() {
            self.total_events_emitted = self.total_events_emitted.saturating_add(1);
        }
        Ok(update)
    }

    /// Evaluates a batch of `(channel, raw_pressure_bps)` samples on `frame` in canonical
    /// ascending [`TriggerGateChannelId`] order, making results independent of input slice order.
    ///
    /// All samples are validated before any state is mutated.
    pub fn update_batch(
        &mut self,
        frame: u64,
        samples: &[(TriggerGateChannelId, u16)],
    ) -> Result<Vec<TriggerChannelUpdate>, TriggerGateError> {
        if let Some(current_frame) = self.last_frame
            && frame < current_frame
        {
            return Err(TriggerGateError::NonMonotonicFrame {
                current_frame,
                provided_frame: frame,
            });
        }

        let mut canonical: BTreeMap<TriggerGateChannelId, u16> = BTreeMap::new();
        for &(channel, raw_pressure_bps) in samples {
            if raw_pressure_bps > TRIGGER_GATE_BPS_SCALE {
                return Err(TriggerGateError::PressureOutOfRange {
                    channel,
                    pressure_bps: raw_pressure_bps,
                });
            }
            if !self.channels.contains_key(&channel) {
                return Err(TriggerGateError::ChannelNotFound(channel));
            }
            if canonical.insert(channel, raw_pressure_bps).is_some() {
                return Err(TriggerGateError::DuplicateChannelInBatch(channel));
            }
        }

        let mut updates = Vec::with_capacity(canonical.len());
        for (channel, raw_pressure_bps) in canonical {
            if let Some(state) = self.channels.get_mut(&channel) {
                let update = Self::apply_sample(channel, state, frame, raw_pressure_bps);
                if update.event.is_some() {
                    self.total_events_emitted = self.total_events_emitted.saturating_add(1);
                }
                updates.push(update);
            }
        }
        self.last_frame = Some(frame);
        Ok(updates)
    }

    fn apply_sample(
        channel: TriggerGateChannelId,
        state: &mut TriggerChannelState,
        frame: u64,
        raw_pressure_bps: u16,
    ) -> TriggerChannelUpdate {
        let normalized_pressure_bps = state.config.normalize_pressure_bps(raw_pressure_bps);
        state.last_raw_pressure_bps = raw_pressure_bps;
        state.normalized_pressure_bps = normalized_pressure_bps;
        state.last_frame = Some(frame);

        let target = state
            .config
            .evaluate_target_stage(state.stage, raw_pressure_bps);
        let mut emitted_event = None;

        if target == state.stage {
            state.pending_stage = None;
            state.pending_stable_frames = 0;
        } else {
            if state.pending_stage == Some(target) {
                state.pending_stable_frames = state.pending_stable_frames.saturating_add(1);
            } else {
                state.pending_stage = Some(target);
                state.pending_stable_frames = 1;
            }

            if state.pending_stable_frames >= state.config.stable_frames_required {
                let from_stage = state.stage;
                state.stage = target;
                state.pending_stage = None;
                state.pending_stable_frames = 0;
                state.transition_count = state.transition_count.saturating_add(1);

                if let Some(kind) = TriggerGateEventKind::from_transition(from_stage, target) {
                    emitted_event = Some(TriggerGateEvent {
                        channel,
                        frame,
                        from_stage,
                        to_stage: target,
                        kind,
                        raw_pressure_bps,
                        normalized_pressure_bps,
                    });
                }
            }
        }

        TriggerChannelUpdate {
            channel,
            frame,
            stage: state.stage,
            raw_pressure_bps,
            normalized_pressure_bps,
            event: emitted_event,
        }
    }

    /// Computes a canonical, domain-separated BLAKE3 digest of all configurations and channel
    /// runtime states (excluding transient PIE snapshot storage).
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(INPUT_TRIGGER_DEADZONE_HYSTERESIS_GATE_HASH_DOMAIN);
        Self::hash_config(&mut hasher, &self.default_config);

        match self.last_frame {
            Some(frame) => {
                hasher.write_u32(1);
                hasher.write_u64(frame);
            }
            None => hasher.write_u32(0),
        }
        hasher.write_u64(self.total_events_emitted);

        hasher.write_u64(self.channels.len() as u64);
        for (&channel_id, state) in &self.channels {
            hasher.write_u32(channel_id.0);
            Self::hash_config(&mut hasher, &state.config);
            hasher.write_u32(state.stage.tag());
            hasher.write_u32(u32::from(state.last_raw_pressure_bps));
            hasher.write_u32(u32::from(state.normalized_pressure_bps));
            match state.pending_stage {
                Some(pending) => {
                    hasher.write_u32(1);
                    hasher.write_u32(pending.tag());
                }
                None => hasher.write_u32(0),
            }
            hasher.write_u32(state.pending_stable_frames);
            match state.last_frame {
                Some(frame) => {
                    hasher.write_u32(1);
                    hasher.write_u64(frame);
                }
                None => hasher.write_u32(0),
            }
            hasher.write_u64(state.transition_count);
        }

        hasher.finalize()
    }

    /// Alias of [`Self::state_digest`] matching the crate-wide deterministic hashing convention.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    fn hash_config(hasher: &mut Blake3Hasher, config: &TriggerGateConfig) {
        hasher.write_u32(u32::from(config.inner_deadzone_bps));
        hasher.write_u32(u32::from(config.outer_deadzone_bps));
        hasher.write_u32(u32::from(config.half_enter_bps));
        hasher.write_u32(u32::from(config.half_exit_bps));
        hasher.write_u32(u32::from(config.full_enter_bps));
        hasher.write_u32(u32::from(config.full_exit_bps));
        hasher.write_u32(config.stable_frames_required);
    }
}

impl PieParticipant for InputTriggerDeadzoneHysteresisGate {
    fn participant_name(&self) -> &'static str {
        "input_trigger_deadzone_hysteresis_gate"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(TriggerGatePieSnapshot {
            default_config: self.default_config,
            channels: self.channels.clone(),
            last_frame: self.last_frame,
            total_events_emitted: self.total_events_emitted,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.default_config = snapshot.default_config;
            self.channels = snapshot.channels;
            self.last_frame = snapshot.last_frame;
            self.total_events_emitted = snapshot.total_events_emitted;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_invalid_thresholds_and_zero_stable_frames() {
        assert_eq!(TriggerGateConfig::default().validate(), Ok(()));

        let bad_outer = TriggerGateConfig::new(500, 10_001, 3_000, 2_000, 8_000, 7_000, 2);
        assert_eq!(
            bad_outer.validate(),
            Err(TriggerGateError::OuterDeadzoneOutOfRange {
                outer_deadzone_bps: 10_001
            })
        );

        let bad_deadzone = TriggerGateConfig::new(5_000, 5_000, 6_000, 5_000, 8_000, 7_000, 1);
        assert_eq!(
            bad_deadzone.validate(),
            Err(TriggerGateError::InvalidDeadzoneRange {
                inner_deadzone_bps: 5_000,
                outer_deadzone_bps: 5_000,
            })
        );

        let bad_half_exit = TriggerGateConfig::new(1_000, 9_500, 3_000, 900, 8_000, 7_000, 1);
        assert_eq!(
            bad_half_exit.validate(),
            Err(TriggerGateError::InvalidHalfExitThreshold {
                inner_deadzone_bps: 1_000,
                half_exit_bps: 900,
            })
        );

        let bad_half_enter = TriggerGateConfig::new(500, 9_500, 2_000, 2_500, 8_000, 7_000, 1);
        assert_eq!(
            bad_half_enter.validate(),
            Err(TriggerGateError::InvalidHalfEnterThreshold {
                half_exit_bps: 2_500,
                half_enter_bps: 2_000,
                full_enter_bps: 8_000,
            })
        );

        let bad_full_exit = TriggerGateConfig::new(500, 9_500, 3_000, 2_000, 8_000, 8_500, 1);
        assert_eq!(
            bad_full_exit.validate(),
            Err(TriggerGateError::InvalidFullExitThreshold {
                half_exit_bps: 2_000,
                full_exit_bps: 8_500,
                full_enter_bps: 8_000,
            })
        );

        let bad_full_enter = TriggerGateConfig::new(500, 9_000, 3_000, 2_000, 9_200, 8_000, 1);
        assert_eq!(
            bad_full_enter.validate(),
            Err(TriggerGateError::FullEnterExceedsOuterDeadzone {
                full_enter_bps: 9_200,
                outer_deadzone_bps: 9_000,
            })
        );

        let zero_debounce = TriggerGateConfig::new(500, 9_500, 3_000, 2_000, 8_000, 7_000, 0);
        assert_eq!(
            zero_debounce.validate(),
            Err(TriggerGateError::ZeroStableFrames)
        );
    }

    #[test]
    fn pure_integer_deadzone_normalization_is_exact_and_monotonic() {
        let cfg = TriggerGateConfig::new(1_000, 9_000, 3_000, 2_000, 8_000, 7_000, 1);
        assert_eq!(cfg.normalize_pressure_bps(0), 0);
        assert_eq!(cfg.normalize_pressure_bps(1_000), 0);
        assert_eq!(cfg.normalize_pressure_bps(5_000), 5_000);
        assert_eq!(cfg.normalize_pressure_bps(9_000), 10_000);
        assert_eq!(cfg.normalize_pressure_bps(10_000), 10_000);

        let mut prev = 0_u16;
        for raw in 0..=TRIGGER_GATE_BPS_SCALE {
            let norm = cfg.normalize_pressure_bps(raw);
            assert!(norm >= prev, "non-monotonic normalization at raw={raw}");
            assert!(norm <= TRIGGER_GATE_BPS_SCALE);
            prev = norm;
        }
    }

    #[test]
    fn hysteresis_bands_and_stable_frame_debounce_reject_glitches() {
        let cfg = TriggerGateConfig::new(500, 9_500, 3_000, 2_200, 8_000, 7_000, 3);
        let ch = TriggerGateChannelId::new(1);
        let mut gate = InputTriggerDeadzoneHysteresisGate::with_default_config(cfg)
            .unwrap_or_else(|err| panic!("init failed: {err}"));
        assert_eq!(gate.register_channel(ch), Ok(()));

        // 2-frame spike into half-pull followed by drop -> rejected by 3-frame debounce.
        assert_eq!(
            gate.update_channel(ch, 1, 3_500).map(|u| u.stage),
            Ok(TriggerPullStage::Released)
        );
        assert_eq!(
            gate.update_channel(ch, 2, 3_600).map(|u| u.stage),
            Ok(TriggerPullStage::Released)
        );
        assert_eq!(
            gate.update_channel(ch, 3, 1_000).map(|u| u.stage),
            Ok(TriggerPullStage::Released)
        );
        assert_eq!(gate.total_events_emitted(), 0);

        // 3 consecutive frames >= 3_000 -> commits HalfPull on frame 6.
        assert!(
            gate.update_channel(ch, 4, 3_000)
                .ok()
                .and_then(|u| u.event)
                .is_none()
        );
        assert!(
            gate.update_channel(ch, 5, 3_100)
                .ok()
                .and_then(|u| u.event)
                .is_none()
        );
        let u6 = gate
            .update_channel(ch, 6, 3_200)
            .unwrap_or_else(|err| panic!("frame 6 failed: {err}"));
        assert_eq!(u6.stage, TriggerPullStage::HalfPull);
        assert_eq!(
            u6.event.map(|e| e.kind),
            Some(TriggerGateEventKind::HalfPullEntered)
        );

        // Pressure dips into hysteresis band [2_200, 3_000) -> stays HalfPull indefinitely.
        for frame in 7..=12 {
            let u = gate
                .update_channel(ch, frame, 2_400)
                .unwrap_or_else(|err| panic!("frame {frame} failed: {err}"));
            assert_eq!(u.stage, TriggerPullStage::HalfPull);
            assert!(u.event.is_none());
        }

        // 3 consecutive frames >= 8_000 -> commits FullPull on frame 15.
        for frame in 13..=14 {
            assert!(
                gate.update_channel(ch, frame, 8_200)
                    .ok()
                    .and_then(|u| u.event)
                    .is_none()
            );
        }
        let u15 = gate
            .update_channel(ch, 15, 8_500)
            .unwrap_or_else(|err| panic!("frame 15 failed: {err}"));
        assert_eq!(u15.stage, TriggerPullStage::FullPull);
        assert_eq!(
            u15.event.map(|e| e.kind),
            Some(TriggerGateEventKind::FullPullEntered)
        );

        // Dip into full-pull hysteresis band [7_000, 8_000) -> stays FullPull.
        for frame in 16..=19 {
            let u = gate
                .update_channel(ch, frame, 7_200)
                .unwrap_or_else(|err| panic!("frame {frame} failed: {err}"));
            assert_eq!(u.stage, TriggerPullStage::FullPull);
            assert!(u.event.is_none());
        }
    }

    #[test]
    fn order_independent_registration_and_pie_roundtrip() {
        let ch_a = TriggerGateChannelId::new(10);
        let ch_b = TriggerGateChannelId::new(20);
        let cfg_a = TriggerGateConfig::default();
        let cfg_b = TriggerGateConfig::new(400, 9_600, 2_500, 1_800, 7_800, 6_800, 1);

        let mut gate_ab = InputTriggerDeadzoneHysteresisGate::new();
        assert_eq!(gate_ab.register_channel_with_config(ch_a, cfg_a), Ok(()));
        assert_eq!(gate_ab.register_channel_with_config(ch_b, cfg_b), Ok(()));

        let mut gate_ba = InputTriggerDeadzoneHysteresisGate::new();
        assert_eq!(gate_ba.register_channel_with_config(ch_b, cfg_b), Ok(()));
        assert_eq!(gate_ba.register_channel_with_config(ch_a, cfg_a), Ok(()));

        assert_eq!(gate_ab.state_digest(), gate_ba.state_digest());
        assert_eq!(
            gate_ab.participant_name(),
            "input_trigger_deadzone_hysteresis_gate"
        );

        let pre_pie = gate_ab.state_digest();
        gate_ab.capture_pie_snapshot();
        let _ = gate_ab.update_batch(1, &[(ch_b, 8_000), (ch_a, 4_000)]);
        assert_ne!(gate_ab.state_digest(), pre_pie);

        gate_ab.reset_pie_state();
        gate_ab.restore_pie_snapshot();
        assert_eq!(gate_ab.state_digest(), pre_pie);
        assert_eq!(gate_ab.total_events_emitted(), 0);
    }
}
