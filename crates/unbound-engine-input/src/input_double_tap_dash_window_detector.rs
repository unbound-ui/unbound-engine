use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_engine_core::pie::PieParticipant;

pub const INPUT_DOUBLE_TAP_DASH_WINDOW_DETECTOR_HASH_DOMAIN: &str =
    "unbound.input.input_double_tap_dash_window_detector.v1";

pub const DOUBLE_TAP_DASH_BPS_SCALE: i32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DashPlayerChannelId(pub u32);

impl DashPlayerChannelId {
    #[must_use]
    pub const fn new(id: u32) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DashDirectionBps {
    pub x_bps: i32,
    pub y_bps: i32,
}

impl DashDirectionBps {
    #[must_use]
    pub const fn new(x_bps: i32, y_bps: i32) -> Self {
        Self { x_bps, y_bps }
    }

    #[must_use]
    pub const fn zero() -> Self {
        Self { x_bps: 0, y_bps: 0 }
    }

    #[must_use]
    pub const fn is_within_bounds(self) -> bool {
        self.x_bps >= -DOUBLE_TAP_DASH_BPS_SCALE
            && self.x_bps <= DOUBLE_TAP_DASH_BPS_SCALE
            && self.y_bps >= -DOUBLE_TAP_DASH_BPS_SCALE
            && self.y_bps <= DOUBLE_TAP_DASH_BPS_SCALE
    }

    #[must_use]
    pub const fn magnitude_squared(self) -> u64 {
        let x = self.x_bps as i64;
        let y = self.y_bps as i64;
        (x * x + y * y) as u64
    }

    #[must_use]
    pub const fn dot(self, other: Self) -> i64 {
        (self.x_bps as i64) * (other.x_bps as i64) + (self.y_bps as i64) * (other.y_bps as i64)
    }
}

#[must_use]
pub const fn direction_alignment_satisfied(
    first: DashDirectionBps,
    second: DashDirectionBps,
    min_direction_dot_bps: i32,
) -> bool {
    let mag_sq_a = first.magnitude_squared() as u128;
    let mag_sq_b = second.magnitude_squared() as u128;
    if mag_sq_a == 0 || mag_sq_b == 0 {
        return false;
    }

    let dot = first.dot(second);
    let scale = DOUBLE_TAP_DASH_BPS_SCALE as u128;

    if min_direction_dot_bps >= 0 {
        if dot < 0 {
            return false;
        }
        let lhs = (dot as u128) * scale;
        let lhs_sq = lhs * lhs;
        let threshold = min_direction_dot_bps as u128;
        let rhs_sq = threshold * threshold * mag_sq_a * mag_sq_b;
        lhs_sq >= rhs_sq
    } else {
        if dot >= 0 {
            return true;
        }
        let abs_dot = dot.unsigned_abs() as u128;
        let lhs = abs_dot * scale;
        let lhs_sq = lhs * lhs;
        let abs_threshold = min_direction_dot_bps.unsigned_abs() as u128;
        let rhs_sq = abs_threshold * abs_threshold * mag_sq_a * mag_sq_b;
        lhs_sq <= rhs_sq
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoubleTapDashError {
    EngageThresholdOutOfRange {
        engage_threshold_bps: u16,
    },
    InvalidReleaseThreshold {
        release_threshold_bps: u16,
        engage_threshold_bps: u16,
    },
    ZeroFirstTapHoldTicks,
    ZeroMinInterTapGapTicks,
    InvalidInterTapWindow {
        min_inter_tap_gap_ticks: u32,
        max_inter_tap_gap_ticks: u32,
    },
    DirectionDotOutOfRange {
        min_direction_dot_bps: i32,
    },
    DuplicateChannel(DashPlayerChannelId),
    ChannelNotFound(DashPlayerChannelId),
    DirectionOutOfRange {
        channel: DashPlayerChannelId,
        direction: DashDirectionBps,
    },
    NonMonotonicTick {
        current_tick: u64,
        provided_tick: u64,
    },
    DuplicateChannelInBatch(DashPlayerChannelId),
}

impl fmt::Display for DoubleTapDashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EngageThresholdOutOfRange {
                engage_threshold_bps,
            } => write!(
                f,
                "engage_threshold_bps ({engage_threshold_bps}) must be within 1..={DOUBLE_TAP_DASH_BPS_SCALE}"
            ),
            Self::InvalidReleaseThreshold {
                release_threshold_bps,
                engage_threshold_bps,
            } => write!(
                f,
                "release_threshold_bps ({release_threshold_bps}) must be < engage_threshold_bps ({engage_threshold_bps})"
            ),
            Self::ZeroFirstTapHoldTicks => {
                write!(f, "max_first_tap_hold_ticks must be >= 1")
            }
            Self::ZeroMinInterTapGapTicks => {
                write!(f, "min_inter_tap_gap_ticks must be >= 1")
            }
            Self::InvalidInterTapWindow {
                min_inter_tap_gap_ticks,
                max_inter_tap_gap_ticks,
            } => write!(
                f,
                "min_inter_tap_gap_ticks ({min_inter_tap_gap_ticks}) must be <= max_inter_tap_gap_ticks ({max_inter_tap_gap_ticks})"
            ),
            Self::DirectionDotOutOfRange {
                min_direction_dot_bps,
            } => write!(
                f,
                "min_direction_dot_bps ({min_direction_dot_bps}) must be within -{DOUBLE_TAP_DASH_BPS_SCALE}..={DOUBLE_TAP_DASH_BPS_SCALE}"
            ),
            Self::DuplicateChannel(id) => {
                write!(f, "dash player channel {} is already registered", id.0)
            }
            Self::ChannelNotFound(id) => {
                write!(f, "dash player channel {} is not registered", id.0)
            }
            Self::DirectionOutOfRange { channel, direction } => write!(
                f,
                "channel {} direction ({}, {}) exceeds bounds -{DOUBLE_TAP_DASH_BPS_SCALE}..={DOUBLE_TAP_DASH_BPS_SCALE}",
                channel.0, direction.x_bps, direction.y_bps
            ),
            Self::NonMonotonicTick {
                current_tick,
                provided_tick,
            } => write!(
                f,
                "non-monotonic tick {provided_tick} is earlier than current tick {current_tick}"
            ),
            Self::DuplicateChannelInBatch(id) => {
                write!(
                    f,
                    "duplicate dash player channel {} in single tick batch",
                    id.0
                )
            }
        }
    }
}

impl std::error::Error for DoubleTapDashError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DoubleTapDashConfig {
    pub engage_threshold_bps: u16,
    pub release_threshold_bps: u16,
    pub max_first_tap_hold_ticks: u32,
    pub min_inter_tap_gap_ticks: u32,
    pub max_inter_tap_gap_ticks: u32,
    pub min_direction_dot_bps: i32,
    pub cooldown_ticks: u32,
}

impl Default for DoubleTapDashConfig {
    fn default() -> Self {
        Self {
            engage_threshold_bps: 6_000,
            release_threshold_bps: 2_500,
            max_first_tap_hold_ticks: 10,
            min_inter_tap_gap_ticks: 1,
            max_inter_tap_gap_ticks: 14,
            min_direction_dot_bps: 7_071,
            cooldown_ticks: 18,
        }
    }
}

impl DoubleTapDashConfig {
    #[must_use]
    pub const fn new(
        engage_threshold_bps: u16,
        release_threshold_bps: u16,
        max_first_tap_hold_ticks: u32,
        min_inter_tap_gap_ticks: u32,
        max_inter_tap_gap_ticks: u32,
        min_direction_dot_bps: i32,
        cooldown_ticks: u32,
    ) -> Self {
        Self {
            engage_threshold_bps,
            release_threshold_bps,
            max_first_tap_hold_ticks,
            min_inter_tap_gap_ticks,
            max_inter_tap_gap_ticks,
            min_direction_dot_bps,
            cooldown_ticks,
        }
    }

    pub const fn validate(&self) -> Result<(), DoubleTapDashError> {
        if self.engage_threshold_bps == 0
            || self.engage_threshold_bps as i32 > DOUBLE_TAP_DASH_BPS_SCALE
        {
            return Err(DoubleTapDashError::EngageThresholdOutOfRange {
                engage_threshold_bps: self.engage_threshold_bps,
            });
        }
        if self.release_threshold_bps >= self.engage_threshold_bps {
            return Err(DoubleTapDashError::InvalidReleaseThreshold {
                release_threshold_bps: self.release_threshold_bps,
                engage_threshold_bps: self.engage_threshold_bps,
            });
        }
        if self.max_first_tap_hold_ticks == 0 {
            return Err(DoubleTapDashError::ZeroFirstTapHoldTicks);
        }
        if self.min_inter_tap_gap_ticks == 0 {
            return Err(DoubleTapDashError::ZeroMinInterTapGapTicks);
        }
        if self.min_inter_tap_gap_ticks > self.max_inter_tap_gap_ticks {
            return Err(DoubleTapDashError::InvalidInterTapWindow {
                min_inter_tap_gap_ticks: self.min_inter_tap_gap_ticks,
                max_inter_tap_gap_ticks: self.max_inter_tap_gap_ticks,
            });
        }
        if self.min_direction_dot_bps < -DOUBLE_TAP_DASH_BPS_SCALE
            || self.min_direction_dot_bps > DOUBLE_TAP_DASH_BPS_SCALE
        {
            return Err(DoubleTapDashError::DirectionDotOutOfRange {
                min_direction_dot_bps: self.min_direction_dot_bps,
            });
        }
        Ok(())
    }

    #[must_use]
    pub const fn is_engaged(&self, direction: DashDirectionBps) -> bool {
        let threshold = self.engage_threshold_bps as u64;
        direction.magnitude_squared() >= threshold * threshold
    }

    #[must_use]
    pub const fn is_released(&self, direction: DashDirectionBps) -> bool {
        let threshold = self.release_threshold_bps as u64;
        direction.magnitude_squared() <= threshold * threshold
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum DashDetectorPhase {
    #[default]
    Idle,
    FirstTapHeld {
        press_tick: u64,
        direction: DashDirectionBps,
    },
    AwaitingSecondTap {
        first_press_tick: u64,
        first_release_tick: u64,
        direction: DashDirectionBps,
    },
    Cooldown {
        triggered_tick: u64,
        until_tick: u64,
    },
}

impl DashDetectorPhase {
    const fn tag(self) -> u32 {
        match self {
            Self::Idle => 0,
            Self::FirstTapHeld { .. } => 1,
            Self::AwaitingSecondTap { .. } => 2,
            Self::Cooldown { .. } => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DashRejectionReason {
    FirstTapHoldExpired,
    InterTapGapTooShort,
    InterTapWindowExpired,
    DirectionMismatch,
    InCooldown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashTriggerEvent {
    pub channel: DashPlayerChannelId,
    pub first_press_tick: u64,
    pub first_release_tick: u64,
    pub triggered_tick: u64,
    pub first_direction: DashDirectionBps,
    pub second_direction: DashDirectionBps,
    pub cooldown_until_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashChannelStepOutput {
    pub channel: DashPlayerChannelId,
    pub tick: u64,
    pub phase: DashDetectorPhase,
    pub triggered: Option<DashTriggerEvent>,
    pub rejection: Option<DashRejectionReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashChannelExpiryEvent {
    pub channel: DashPlayerChannelId,
    pub tick: u64,
    pub reason: DashRejectionReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashPlayerChannelState {
    pub config: DoubleTapDashConfig,
    pub phase: DashDetectorPhase,
    pub was_engaged: bool,
    pub last_direction: DashDirectionBps,
    pub last_tick: Option<u64>,
    pub trigger_count: u64,
    pub rejection_count: u64,
}

impl DashPlayerChannelState {
    const fn new(config: DoubleTapDashConfig) -> Self {
        Self {
            config,
            phase: DashDetectorPhase::Idle,
            was_engaged: false,
            last_direction: DashDirectionBps::zero(),
            last_tick: None,
            trigger_count: 0,
            rejection_count: 0,
        }
    }

    fn reset_runtime(&mut self) {
        self.phase = DashDetectorPhase::Idle;
        self.was_engaged = false;
        self.last_direction = DashDirectionBps::zero();
        self.last_tick = None;
        self.trigger_count = 0;
        self.rejection_count = 0;
    }
}

#[derive(Debug, Clone)]
struct DoubleTapDashPieSnapshot {
    default_config: DoubleTapDashConfig,
    channels: BTreeMap<DashPlayerChannelId, DashPlayerChannelState>,
    last_tick: Option<u64>,
    total_triggers_emitted: u64,
    total_rejections: u64,
}

#[derive(Debug, Clone, Default)]
pub struct InputDoubleTapDashWindowDetector {
    default_config: DoubleTapDashConfig,
    channels: BTreeMap<DashPlayerChannelId, DashPlayerChannelState>,
    last_tick: Option<u64>,
    total_triggers_emitted: u64,
    total_rejections: u64,
    pie_snapshot: Option<DoubleTapDashPieSnapshot>,
}

impl InputDoubleTapDashWindowDetector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default_config(
        default_config: DoubleTapDashConfig,
    ) -> Result<Self, DoubleTapDashError> {
        default_config.validate()?;
        Ok(Self {
            default_config,
            channels: BTreeMap::new(),
            last_tick: None,
            total_triggers_emitted: 0,
            total_rejections: 0,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn default_config(&self) -> DoubleTapDashConfig {
        self.default_config
    }

    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels.len()
    }

    #[must_use]
    pub const fn last_tick(&self) -> Option<u64> {
        self.last_tick
    }

    #[must_use]
    pub const fn total_triggers_emitted(&self) -> u64 {
        self.total_triggers_emitted
    }

    #[must_use]
    pub const fn total_rejections(&self) -> u64 {
        self.total_rejections
    }

    pub fn register_channel(
        &mut self,
        channel: DashPlayerChannelId,
    ) -> Result<(), DoubleTapDashError> {
        self.register_channel_with_config(channel, self.default_config)
    }

    pub fn register_channel_with_config(
        &mut self,
        channel: DashPlayerChannelId,
        config: DoubleTapDashConfig,
    ) -> Result<(), DoubleTapDashError> {
        config.validate()?;
        if self.channels.contains_key(&channel) {
            return Err(DoubleTapDashError::DuplicateChannel(channel));
        }
        self.channels
            .insert(channel, DashPlayerChannelState::new(config));
        Ok(())
    }

    pub fn set_channel_config(
        &mut self,
        channel: DashPlayerChannelId,
        config: DoubleTapDashConfig,
    ) -> Result<(), DoubleTapDashError> {
        config.validate()?;
        let state = self
            .channels
            .get_mut(&channel)
            .ok_or(DoubleTapDashError::ChannelNotFound(channel))?;
        state.config = config;
        state.phase = DashDetectorPhase::Idle;
        Ok(())
    }

    pub fn unregister_channel(
        &mut self,
        channel: DashPlayerChannelId,
    ) -> Result<DashPlayerChannelState, DoubleTapDashError> {
        self.channels
            .remove(&channel)
            .ok_or(DoubleTapDashError::ChannelNotFound(channel))
    }

    #[must_use]
    pub fn channel_state(&self, channel: DashPlayerChannelId) -> Option<&DashPlayerChannelState> {
        self.channels.get(&channel)
    }

    pub fn channels(&self) -> impl Iterator<Item = (DashPlayerChannelId, &DashPlayerChannelState)> {
        self.channels.iter().map(|(&id, state)| (id, state))
    }

    pub fn reset_for_pie(&mut self) {
        self.last_tick = None;
        self.total_triggers_emitted = 0;
        self.total_rejections = 0;
        for state in self.channels.values_mut() {
            state.reset_runtime();
        }
    }

    pub fn advance_tick(
        &mut self,
        tick: u64,
    ) -> Result<Vec<DashChannelExpiryEvent>, DoubleTapDashError> {
        if let Some(current_tick) = self.last_tick
            && tick < current_tick
        {
            return Err(DoubleTapDashError::NonMonotonicTick {
                current_tick,
                provided_tick: tick,
            });
        }

        let mut expiries = Vec::new();
        for (&channel, state) in &mut self.channels {
            if let Some(reason) = Self::expire_phase_for_tick(state, tick) {
                state.rejection_count = state.rejection_count.saturating_add(1);
                self.total_rejections = self.total_rejections.saturating_add(1);
                expiries.push(DashChannelExpiryEvent {
                    channel,
                    tick,
                    reason,
                });
            }
            state.last_tick = Some(tick);
        }
        self.last_tick = Some(tick);
        Ok(expiries)
    }

    pub fn update_channel(
        &mut self,
        channel: DashPlayerChannelId,
        tick: u64,
        direction: DashDirectionBps,
    ) -> Result<DashChannelStepOutput, DoubleTapDashError> {
        if !direction.is_within_bounds() {
            return Err(DoubleTapDashError::DirectionOutOfRange { channel, direction });
        }
        if let Some(current_tick) = self.last_tick
            && tick < current_tick
        {
            return Err(DoubleTapDashError::NonMonotonicTick {
                current_tick,
                provided_tick: tick,
            });
        }

        let state = self
            .channels
            .get_mut(&channel)
            .ok_or(DoubleTapDashError::ChannelNotFound(channel))?;

        if let Some(ch_last) = state.last_tick
            && tick < ch_last
        {
            return Err(DoubleTapDashError::NonMonotonicTick {
                current_tick: ch_last,
                provided_tick: tick,
            });
        }

        let output = Self::apply_sample(channel, state, tick, direction);
        self.last_tick = Some(tick);
        if output.triggered.is_some() {
            self.total_triggers_emitted = self.total_triggers_emitted.saturating_add(1);
        }
        if output.rejection.is_some() {
            self.total_rejections = self.total_rejections.saturating_add(1);
        }
        Ok(output)
    }

    pub fn update_batch(
        &mut self,
        tick: u64,
        samples: &[(DashPlayerChannelId, DashDirectionBps)],
    ) -> Result<Vec<DashChannelStepOutput>, DoubleTapDashError> {
        if let Some(current_tick) = self.last_tick
            && tick < current_tick
        {
            return Err(DoubleTapDashError::NonMonotonicTick {
                current_tick,
                provided_tick: tick,
            });
        }

        let mut canonical: BTreeMap<DashPlayerChannelId, DashDirectionBps> = BTreeMap::new();
        for &(channel, direction) in samples {
            if !direction.is_within_bounds() {
                return Err(DoubleTapDashError::DirectionOutOfRange { channel, direction });
            }
            if !self.channels.contains_key(&channel) {
                return Err(DoubleTapDashError::ChannelNotFound(channel));
            }
            if canonical.insert(channel, direction).is_some() {
                return Err(DoubleTapDashError::DuplicateChannelInBatch(channel));
            }
        }

        let mut outputs = Vec::with_capacity(canonical.len());
        for (channel, direction) in canonical {
            if let Some(state) = self.channels.get_mut(&channel) {
                let output = Self::apply_sample(channel, state, tick, direction);
                if output.triggered.is_some() {
                    self.total_triggers_emitted = self.total_triggers_emitted.saturating_add(1);
                }
                if output.rejection.is_some() {
                    self.total_rejections = self.total_rejections.saturating_add(1);
                }
                outputs.push(output);
            }
        }
        self.last_tick = Some(tick);
        Ok(outputs)
    }

    fn expire_phase_for_tick(
        state: &mut DashPlayerChannelState,
        tick: u64,
    ) -> Option<DashRejectionReason> {
        match state.phase {
            DashDetectorPhase::Idle => None,
            DashDetectorPhase::FirstTapHeld { press_tick, .. } => {
                if tick.saturating_sub(press_tick)
                    > u64::from(state.config.max_first_tap_hold_ticks)
                {
                    state.phase = DashDetectorPhase::Idle;
                    Some(DashRejectionReason::FirstTapHoldExpired)
                } else {
                    None
                }
            }
            DashDetectorPhase::AwaitingSecondTap {
                first_release_tick, ..
            } => {
                if tick.saturating_sub(first_release_tick)
                    > u64::from(state.config.max_inter_tap_gap_ticks)
                {
                    state.phase = DashDetectorPhase::Idle;
                    Some(DashRejectionReason::InterTapWindowExpired)
                } else {
                    None
                }
            }
            DashDetectorPhase::Cooldown { until_tick, .. } => {
                if tick >= until_tick {
                    state.phase = DashDetectorPhase::Idle;
                }
                None
            }
        }
    }

    fn apply_sample(
        channel: DashPlayerChannelId,
        state: &mut DashPlayerChannelState,
        tick: u64,
        direction: DashDirectionBps,
    ) -> DashChannelStepOutput {
        let is_engaged = state.config.is_engaged(direction);
        let is_released = state.config.is_released(direction);
        let new_engaged = if is_engaged {
            true
        } else if is_released {
            false
        } else {
            state.was_engaged
        };

        let just_engaged = !state.was_engaged && new_engaged;
        let just_released = state.was_engaged && !new_engaged;

        let mut triggered = None;
        let mut rejection = Self::expire_phase_for_tick(state, tick);

        match state.phase {
            DashDetectorPhase::Idle => {
                if just_engaged {
                    state.phase = DashDetectorPhase::FirstTapHeld {
                        press_tick: tick,
                        direction,
                    };
                }
            }
            DashDetectorPhase::FirstTapHeld {
                press_tick,
                direction: first_direction,
            } => {
                if just_released {
                    let hold_ticks = tick.saturating_sub(press_tick);
                    if hold_ticks <= u64::from(state.config.max_first_tap_hold_ticks) {
                        state.phase = DashDetectorPhase::AwaitingSecondTap {
                            first_press_tick: press_tick,
                            first_release_tick: tick,
                            direction: first_direction,
                        };
                    } else {
                        state.phase = DashDetectorPhase::Idle;
                        rejection = Some(DashRejectionReason::FirstTapHoldExpired);
                    }
                }
            }
            DashDetectorPhase::AwaitingSecondTap {
                first_press_tick,
                first_release_tick,
                direction: first_direction,
            } => {
                if just_engaged {
                    let gap_ticks = tick.saturating_sub(first_release_tick);
                    if gap_ticks < u64::from(state.config.min_inter_tap_gap_ticks) {
                        state.phase = DashDetectorPhase::Idle;
                        rejection = Some(DashRejectionReason::InterTapGapTooShort);
                    } else if direction_alignment_satisfied(
                        first_direction,
                        direction,
                        state.config.min_direction_dot_bps,
                    ) {
                        let cooldown_until_tick =
                            tick.saturating_add(u64::from(state.config.cooldown_ticks));
                        state.phase = if state.config.cooldown_ticks > 0 {
                            DashDetectorPhase::Cooldown {
                                triggered_tick: tick,
                                until_tick: cooldown_until_tick,
                            }
                        } else {
                            DashDetectorPhase::Idle
                        };
                        state.trigger_count = state.trigger_count.saturating_add(1);
                        triggered = Some(DashTriggerEvent {
                            channel,
                            first_press_tick,
                            first_release_tick,
                            triggered_tick: tick,
                            first_direction,
                            second_direction: direction,
                            cooldown_until_tick,
                        });
                    } else {
                        state.phase = DashDetectorPhase::FirstTapHeld {
                            press_tick: tick,
                            direction,
                        };
                        rejection = Some(DashRejectionReason::DirectionMismatch);
                    }
                }
            }
            DashDetectorPhase::Cooldown { .. } => {
                if just_engaged {
                    rejection = Some(DashRejectionReason::InCooldown);
                }
            }
        }

        if rejection.is_some() {
            state.rejection_count = state.rejection_count.saturating_add(1);
        }

        state.was_engaged = new_engaged;
        state.last_direction = direction;
        state.last_tick = Some(tick);

        DashChannelStepOutput {
            channel,
            tick,
            phase: state.phase,
            triggered,
            rejection,
        }
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(INPUT_DOUBLE_TAP_DASH_WINDOW_DETECTOR_HASH_DOMAIN);
        Self::hash_config(&mut hasher, &self.default_config);

        match self.last_tick {
            Some(tick) => {
                hasher.write_u32(1);
                hasher.write_u64(tick);
            }
            None => hasher.write_u32(0),
        }
        hasher.write_u64(self.total_triggers_emitted);
        hasher.write_u64(self.total_rejections);

        hasher.write_u64(self.channels.len() as u64);
        for (&channel_id, state) in &self.channels {
            hasher.write_u32(channel_id.0);
            Self::hash_config(&mut hasher, &state.config);
            Self::hash_phase(&mut hasher, state.phase);
            hasher.write_u32(u32::from(state.was_engaged));
            Self::hash_direction(&mut hasher, state.last_direction);
            match state.last_tick {
                Some(tick) => {
                    hasher.write_u32(1);
                    hasher.write_u64(tick);
                }
                None => hasher.write_u32(0),
            }
            hasher.write_u64(state.trigger_count);
            hasher.write_u64(state.rejection_count);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    fn hash_config(hasher: &mut Blake3Hasher, config: &DoubleTapDashConfig) {
        hasher.write_u32(u32::from(config.engage_threshold_bps));
        hasher.write_u32(u32::from(config.release_threshold_bps));
        hasher.write_u32(config.max_first_tap_hold_ticks);
        hasher.write_u32(config.min_inter_tap_gap_ticks);
        hasher.write_u32(config.max_inter_tap_gap_ticks);
        hasher.write_bytes(&config.min_direction_dot_bps.to_le_bytes());
        hasher.write_u32(config.cooldown_ticks);
    }

    fn hash_direction(hasher: &mut Blake3Hasher, direction: DashDirectionBps) {
        hasher.write_bytes(&direction.x_bps.to_le_bytes());
        hasher.write_bytes(&direction.y_bps.to_le_bytes());
    }

    fn hash_phase(hasher: &mut Blake3Hasher, phase: DashDetectorPhase) {
        hasher.write_u32(phase.tag());
        match phase {
            DashDetectorPhase::Idle => {}
            DashDetectorPhase::FirstTapHeld {
                press_tick,
                direction,
            } => {
                hasher.write_u64(press_tick);
                Self::hash_direction(hasher, direction);
            }
            DashDetectorPhase::AwaitingSecondTap {
                first_press_tick,
                first_release_tick,
                direction,
            } => {
                hasher.write_u64(first_press_tick);
                hasher.write_u64(first_release_tick);
                Self::hash_direction(hasher, direction);
            }
            DashDetectorPhase::Cooldown {
                triggered_tick,
                until_tick,
            } => {
                hasher.write_u64(triggered_tick);
                hasher.write_u64(until_tick);
            }
        }
    }
}

impl PieParticipant for InputDoubleTapDashWindowDetector {
    fn participant_name(&self) -> &'static str {
        "input_double_tap_dash_window_detector"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(DoubleTapDashPieSnapshot {
            default_config: self.default_config,
            channels: self.channels.clone(),
            last_tick: self.last_tick,
            total_triggers_emitted: self.total_triggers_emitted,
            total_rejections: self.total_rejections,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.default_config = snapshot.default_config;
            self.channels = snapshot.channels;
            self.last_tick = snapshot.last_tick;
            self.total_triggers_emitted = snapshot.total_triggers_emitted;
            self.total_rejections = snapshot.total_rejections;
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
    fn config_validation_rejects_invalid_thresholds_windows_and_dot() {
        assert_eq!(DoubleTapDashConfig::default().validate(), Ok(()));

        assert_eq!(
            DoubleTapDashConfig::new(0, 0, 8, 1, 12, 7_071, 10).validate(),
            Err(DoubleTapDashError::EngageThresholdOutOfRange {
                engage_threshold_bps: 0
            })
        );
        assert_eq!(
            DoubleTapDashConfig::new(10_001, 2_000, 8, 1, 12, 7_071, 10).validate(),
            Err(DoubleTapDashError::EngageThresholdOutOfRange {
                engage_threshold_bps: 10_001
            })
        );
        assert_eq!(
            DoubleTapDashConfig::new(5_000, 5_000, 8, 1, 12, 7_071, 10).validate(),
            Err(DoubleTapDashError::InvalidReleaseThreshold {
                release_threshold_bps: 5_000,
                engage_threshold_bps: 5_000,
            })
        );
        assert_eq!(
            DoubleTapDashConfig::new(6_000, 2_500, 0, 1, 12, 7_071, 10).validate(),
            Err(DoubleTapDashError::ZeroFirstTapHoldTicks)
        );
        assert_eq!(
            DoubleTapDashConfig::new(6_000, 2_500, 8, 0, 12, 7_071, 10).validate(),
            Err(DoubleTapDashError::ZeroMinInterTapGapTicks)
        );
        assert_eq!(
            DoubleTapDashConfig::new(6_000, 2_500, 8, 10, 6, 7_071, 10).validate(),
            Err(DoubleTapDashError::InvalidInterTapWindow {
                min_inter_tap_gap_ticks: 10,
                max_inter_tap_gap_ticks: 6,
            })
        );
        assert_eq!(
            DoubleTapDashConfig::new(6_000, 2_500, 8, 1, 12, 10_001, 10).validate(),
            Err(DoubleTapDashError::DirectionDotOutOfRange {
                min_direction_dot_bps: 10_001,
            })
        );
        assert_eq!(
            DoubleTapDashConfig::new(6_000, 2_500, 8, 1, 12, -10_001, 10).validate(),
            Err(DoubleTapDashError::DirectionDotOutOfRange {
                min_direction_dot_bps: -10_001,
            })
        );
    }

    #[test]
    fn integer_direction_alignment_handles_exact_angles_and_negative_thresholds() {
        let east = DashDirectionBps::new(10_000, 0);
        let tilted_37 = DashDirectionBps::new(8_000, 6_000);
        let tilted_53 = DashDirectionBps::new(6_000, 8_000);
        let north = DashDirectionBps::new(0, 10_000);
        let west = DashDirectionBps::new(-10_000, 0);

        assert!(direction_alignment_satisfied(east, east, 10_000));
        assert!(direction_alignment_satisfied(east, tilted_37, 8_000));
        assert!(!direction_alignment_satisfied(east, tilted_37, 8_001));
        assert!(!direction_alignment_satisfied(east, tilted_53, 7_071));
        assert!(direction_alignment_satisfied(east, north, 0));
        assert!(!direction_alignment_satisfied(east, north, 1));
        assert!(direction_alignment_satisfied(east, west, -10_000));
        assert!(!direction_alignment_satisfied(east, west, -9_999));
        assert!(!direction_alignment_satisfied(
            DashDirectionBps::zero(),
            east,
            -10_000
        ));
    }

    #[test]
    fn basic_double_tap_triggers_and_enters_cooldown() {
        let cfg = DoubleTapDashConfig::new(6_000, 2_000, 6, 2, 10, 7_071, 12);
        let p1 = DashPlayerChannelId::new(1);
        let mut detector = InputDoubleTapDashWindowDetector::with_default_config(cfg)
            .unwrap_or_else(|err| panic!("init failed: {err}"));
        assert_eq!(detector.register_channel(p1), Ok(()));

        let s1 = detector
            .update_channel(p1, 10, DashDirectionBps::new(10_000, 0))
            .unwrap_or_else(|err| panic!("tick 10 failed: {err}"));
        assert!(matches!(s1.phase, DashDetectorPhase::FirstTapHeld { .. }));
        assert!(s1.triggered.is_none());

        let s2 = detector
            .update_channel(p1, 14, DashDirectionBps::zero())
            .unwrap_or_else(|err| panic!("tick 14 failed: {err}"));
        assert!(matches!(
            s2.phase,
            DashDetectorPhase::AwaitingSecondTap { .. }
        ));
        assert!(s2.triggered.is_none());

        let s3 = detector
            .update_channel(p1, 18, DashDirectionBps::new(8_000, 6_000))
            .unwrap_or_else(|err| panic!("tick 18 failed: {err}"));
        assert_eq!(
            s3.phase,
            DashDetectorPhase::Cooldown {
                triggered_tick: 18,
                until_tick: 30,
            }
        );
        let trigger = s3
            .triggered
            .unwrap_or_else(|| panic!("expected dash trigger"));
        assert_eq!(trigger.channel, p1);
        assert_eq!(trigger.first_press_tick, 10);
        assert_eq!(trigger.first_release_tick, 14);
        assert_eq!(trigger.triggered_tick, 18);
        assert_eq!(trigger.cooldown_until_tick, 30);
        assert_eq!(detector.total_triggers_emitted(), 1);
    }
}
