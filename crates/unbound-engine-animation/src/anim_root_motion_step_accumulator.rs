use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for [`AnimRootMotionStepAccumulator::state_digest`].
pub const ANIM_ROOT_MOTION_STEP_ACCUMULATOR_HASH_DOMAIN: &[u8] =
    b"unbound.animation.anim_root_motion_step_accumulator.v1";

/// Half circle in millidegrees (`180°`).
pub const ROOT_MOTION_YAW_HALF_TURN_MDEG: i32 = 180_000;

/// Full circle in millidegrees (`360°`).
pub const ROOT_MOTION_YAW_FULL_TURN_MDEG: i32 = 360_000;

/// Unit scale factor in basis points (`10_000 == 1.0x`).
pub const ROOT_MOTION_SCALE_BPS_ONE: u32 = 10_000;

/// Default upper bound on per-channel scale factor in basis points (`5.0x`).
pub const ROOT_MOTION_DEFAULT_MAX_SCALE_BPS: u32 = 50_000;

/// Number of micrometers per meter (`1 m == 1_000_000 um`).
pub const ROOT_MOTION_MICRONS_PER_METER: i64 = 1_000_000;

const FULL_TURN_MDEG_I128: i128 = 360_000;
const HALF_TURN_MDEG_I128: i128 = 180_000;
const SCALE_BPS_ONE_I128: i128 = 10_000;
const MILLIS_PER_SEC_I128: i128 = 1_000;

/// Normalizes an angle in millidegrees into the half-open canonical interval `[-180_000, 180_000)`.
#[inline]
#[must_use]
pub fn normalize_root_yaw_mdeg(yaw_mdeg: i64) -> i32 {
    let shifted = i128::from(yaw_mdeg) + HALF_TURN_MDEG_I128;
    let wrapped = shifted.rem_euclid(FULL_TURN_MDEG_I128) - HALF_TURN_MDEG_I128;
    wrapped as i32
}

/// Computes the shortest signed angular delta from `from_yaw_mdeg` to `to_yaw_mdeg`
/// in the half-open canonical interval `[-180_000, 180_000)`.
#[inline]
#[must_use]
pub fn shortest_root_yaw_delta_mdeg(from_yaw_mdeg: i64, to_yaw_mdeg: i64) -> i32 {
    let diff = i128::from(to_yaw_mdeg) - i128::from(from_yaw_mdeg);
    let wrapped =
        (diff + HALF_TURN_MDEG_I128).rem_euclid(FULL_TURN_MDEG_I128) - HALF_TURN_MDEG_I128;
    wrapped as i32
}

/// Deterministic integer square root of a `u128` value (`floor(sqrt(n))`).
#[inline]
#[must_use]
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

/// Saturating conversion from `i128` to `i64`.
#[inline]
#[must_use]
fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > i128::from(i64::MAX) {
        i64::MAX
    } else if value < i128::from(i64::MIN) {
        i64::MIN
    } else {
        value as i64
    }
}

/// Scales a signed `i64` quantity by basis points (`scale_bps / 10_000`) with truncation toward zero.
#[inline]
#[must_use]
fn scale_i64_bps(value: i64, scale_bps: u32) -> i64 {
    if value == 0 || scale_bps == 0 {
        return 0;
    }
    if scale_bps == ROOT_MOTION_SCALE_BPS_ONE {
        return value;
    }
    let prod = i128::from(value) * i128::from(scale_bps);
    clamp_i128_to_i64(prod / SCALE_BPS_ONE_I128)
}

/// Stable identifier for an entity channel tracked by [`AnimRootMotionStepAccumulator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootMotionEntityId(pub u64);

/// Pure-integer 3D displacement vector measured in micrometers (`1 m = 1_000_000 um`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RootMotionVec3Um {
    pub x_um: i64,
    pub y_um: i64,
    pub z_um: i64,
}

impl RootMotionVec3Um {
    /// Zero displacement vector.
    pub const ZERO: Self = Self {
        x_um: 0,
        y_um: 0,
        z_um: 0,
    };

    /// Constructs a new micrometer vector.
    #[inline]
    #[must_use]
    pub const fn new(x_um: i64, y_um: i64, z_um: i64) -> Self {
        Self { x_um, y_um, z_um }
    }

    /// Returns `true` if all three axes are zero.
    #[inline]
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.x_um == 0 && self.y_um == 0 && self.z_um == 0
    }

    /// Component-wise saturating addition.
    #[inline]
    #[must_use]
    pub const fn saturating_add(self, rhs: Self) -> Self {
        Self {
            x_um: self.x_um.saturating_add(rhs.x_um),
            y_um: self.y_um.saturating_add(rhs.y_um),
            z_um: self.z_um.saturating_add(rhs.z_um),
        }
    }

    /// Component-wise saturating subtraction.
    #[inline]
    #[must_use]
    pub const fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            x_um: self.x_um.saturating_sub(rhs.x_um),
            y_um: self.y_um.saturating_sub(rhs.y_um),
            z_um: self.z_um.saturating_sub(rhs.z_um),
        }
    }

    /// Scales each axis by basis points (`scale_bps / 10_000`).
    #[inline]
    #[must_use]
    pub fn scale_bps(self, scale_bps: u32) -> Self {
        Self {
            x_um: scale_i64_bps(self.x_um, scale_bps),
            y_um: scale_i64_bps(self.y_um, scale_bps),
            z_um: scale_i64_bps(self.z_um, scale_bps),
        }
    }

    /// Exact integer Euclidean length floor in micrometers.
    #[inline]
    #[must_use]
    pub fn magnitude_um(self) -> u64 {
        let sx = u128::from(self.x_um.unsigned_abs());
        let sy = u128::from(self.y_um.unsigned_abs());
        let sz = u128::from(self.z_um.unsigned_abs());
        let sq = sx * sx + sy * sy + sz * sz;
        isqrt_u128(sq) as u64
    }

    /// Clamps the vector's Euclidean length to `max_len_um` using pure-integer scaling.
    ///
    /// Returns `(clamped_vec, was_clamped)`.
    #[inline]
    #[must_use]
    pub fn clamp_magnitude_um(self, max_len_um: i64) -> (Self, bool) {
        if max_len_um <= 0 {
            return (Self::ZERO, !self.is_zero());
        }
        let max_u128 = max_len_um as u128;
        let sx = u128::from(self.x_um.unsigned_abs());
        let sy = u128::from(self.y_um.unsigned_abs());
        let sz = u128::from(self.z_um.unsigned_abs());
        let sq = sx * sx + sy * sy + sz * sz;
        let max_sq = max_u128.saturating_mul(max_u128);
        if sq <= max_sq {
            return (self, false);
        }
        let len = isqrt_u128(sq);
        if len == 0 {
            return (Self::ZERO, false);
        }
        let max_i128 = i128::from(max_len_um);
        let len_i128 = len as i128;
        let clamped = Self {
            x_um: clamp_i128_to_i64((i128::from(self.x_um) * max_i128) / len_i128),
            y_um: clamp_i128_to_i64((i128::from(self.y_um) * max_i128) / len_i128),
            z_um: clamp_i128_to_i64((i128::from(self.z_um) * max_i128) / len_i128),
        };
        (clamped, true)
    }
}

/// Accumulated or per-step root motion delta emitted to movement systems.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RootMotionStepDelta {
    /// Accumulated 3-axis root translation delta in micrometers.
    pub translation_um: RootMotionVec3Um,
    /// Accumulated root yaw delta normalized to `[-180_000, 180_000)` millidegrees.
    pub yaw_mdeg: i32,
    /// Signed loop wrap count spanned by the accumulated steps.
    pub wrapped_loops: i32,
    /// Whether any contributing step hit the linear speed clamp.
    pub clamped_translation: bool,
    /// Whether any contributing step hit the angular yaw speed clamp.
    pub clamped_yaw: bool,
    /// Number of submitted animation steps folded into this delta.
    pub step_count: u32,
}

impl RootMotionStepDelta {
    /// Zero delta.
    pub const ZERO: Self = Self {
        translation_um: RootMotionVec3Um::ZERO,
        yaw_mdeg: 0,
        wrapped_loops: 0,
        clamped_translation: false,
        clamped_yaw: false,
        step_count: 0,
    };

    /// Returns `true` when translation, yaw, and step count are all zero.
    #[inline]
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.translation_um.is_zero() && self.yaw_mdeg == 0 && self.step_count == 0
    }
}

/// Pose-pair sample for seamless root motion extraction across clip loop boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootMotionLoopBoundarySample {
    /// Root translation at the previous sample time in micrometers.
    pub prev_translation_um: RootMotionVec3Um,
    /// Root yaw at the previous sample time in millidegrees.
    pub prev_yaw_mdeg: i32,
    /// Root translation at the current sample time in micrometers.
    pub curr_translation_um: RootMotionVec3Um,
    /// Root yaw at the current sample time in millidegrees.
    pub curr_yaw_mdeg: i32,
    /// Root translation at clip start (`t = 0`) in micrometers.
    pub clip_start_translation_um: RootMotionVec3Um,
    /// Root yaw at clip start (`t = 0`) in millidegrees.
    pub clip_start_yaw_mdeg: i32,
    /// Root translation at clip end (`t = duration`) in micrometers.
    pub clip_end_translation_um: RootMotionVec3Um,
    /// Root yaw at clip end (`t = duration`) in millidegrees.
    pub clip_end_yaw_mdeg: i32,
    /// Signed number of loop boundaries crossed (`> 0` forward wraps, `< 0` reverse wraps, `0` no wrap).
    pub loop_wraps: i32,
}

impl RootMotionLoopBoundarySample {
    /// Extracts the raw unwrapped `(translation_um, yaw_mdeg)` delta across loop boundaries.
    #[must_use]
    pub fn compute_raw_delta(&self) -> (RootMotionVec3Um, i64) {
        if self.loop_wraps == 0 {
            let trans = self
                .curr_translation_um
                .saturating_sub(self.prev_translation_um);
            let yaw = i64::from(shortest_root_yaw_delta_mdeg(
                i64::from(self.prev_yaw_mdeg),
                i64::from(self.curr_yaw_mdeg),
            ));
            return (trans, yaw);
        }

        if self.loop_wraps > 0 {
            let extra_full_loops = i128::from(self.loop_wraps - 1);
            let tail_t = self
                .clip_end_translation_um
                .saturating_sub(self.prev_translation_um);
            let cycle_t = self
                .clip_end_translation_um
                .saturating_sub(self.clip_start_translation_um);
            let head_t = self
                .curr_translation_um
                .saturating_sub(self.clip_start_translation_um);

            let trans = RootMotionVec3Um {
                x_um: clamp_i128_to_i64(
                    i128::from(tail_t.x_um)
                        + extra_full_loops * i128::from(cycle_t.x_um)
                        + i128::from(head_t.x_um),
                ),
                y_um: clamp_i128_to_i64(
                    i128::from(tail_t.y_um)
                        + extra_full_loops * i128::from(cycle_t.y_um)
                        + i128::from(head_t.y_um),
                ),
                z_um: clamp_i128_to_i64(
                    i128::from(tail_t.z_um)
                        + extra_full_loops * i128::from(cycle_t.z_um)
                        + i128::from(head_t.z_um),
                ),
            };

            let tail_y = i128::from(shortest_root_yaw_delta_mdeg(
                i64::from(self.prev_yaw_mdeg),
                i64::from(self.clip_end_yaw_mdeg),
            ));
            let cycle_y = i128::from(shortest_root_yaw_delta_mdeg(
                i64::from(self.clip_start_yaw_mdeg),
                i64::from(self.clip_end_yaw_mdeg),
            ));
            let head_y = i128::from(shortest_root_yaw_delta_mdeg(
                i64::from(self.clip_start_yaw_mdeg),
                i64::from(self.curr_yaw_mdeg),
            ));
            let yaw = clamp_i128_to_i64(tail_y + extra_full_loops * cycle_y + head_y);
            (trans, yaw)
        } else {
            let reverse_wraps = i128::from(self.loop_wraps.unsigned_abs());
            let extra_full_loops = reverse_wraps - 1;
            let tail_t = self
                .clip_start_translation_um
                .saturating_sub(self.prev_translation_um);
            let cycle_t = self
                .clip_start_translation_um
                .saturating_sub(self.clip_end_translation_um);
            let head_t = self
                .curr_translation_um
                .saturating_sub(self.clip_end_translation_um);

            let trans = RootMotionVec3Um {
                x_um: clamp_i128_to_i64(
                    i128::from(tail_t.x_um)
                        + extra_full_loops * i128::from(cycle_t.x_um)
                        + i128::from(head_t.x_um),
                ),
                y_um: clamp_i128_to_i64(
                    i128::from(tail_t.y_um)
                        + extra_full_loops * i128::from(cycle_t.y_um)
                        + i128::from(head_t.y_um),
                ),
                z_um: clamp_i128_to_i64(
                    i128::from(tail_t.z_um)
                        + extra_full_loops * i128::from(cycle_t.z_um)
                        + i128::from(head_t.z_um),
                ),
            };

            let tail_y = i128::from(shortest_root_yaw_delta_mdeg(
                i64::from(self.prev_yaw_mdeg),
                i64::from(self.clip_start_yaw_mdeg),
            ));
            let cycle_y = i128::from(shortest_root_yaw_delta_mdeg(
                i64::from(self.clip_end_yaw_mdeg),
                i64::from(self.clip_start_yaw_mdeg),
            ));
            let head_y = i128::from(shortest_root_yaw_delta_mdeg(
                i64::from(self.clip_end_yaw_mdeg),
                i64::from(self.curr_yaw_mdeg),
            ));
            let yaw = clamp_i128_to_i64(tail_y + extra_full_loops * cycle_y + head_y);
            (trans, yaw)
        }
    }
}

/// Global configuration for [`AnimRootMotionStepAccumulator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootMotionStepConfig {
    /// Maximum number of tracked entity channels.
    pub max_entities: usize,
    /// Default single-step maximum linear speed in micrometers per second (`0` disables clamp).
    pub max_linear_speed_um_per_sec: i64,
    /// Default single-step maximum yaw speed in millidegrees per second (`0` disables clamp).
    pub max_yaw_speed_mdeg_per_sec: i32,
    /// Maximum accepted `dt_ms` per submitted step.
    pub max_step_dt_ms: u32,
    /// Maximum allowed per-channel scale factor in basis points.
    pub max_scale_bps: u32,
}

impl Default for RootMotionStepConfig {
    fn default() -> Self {
        Self {
            max_entities: 512,
            max_linear_speed_um_per_sec: 20_000_000,
            max_yaw_speed_mdeg_per_sec: 720_000,
            max_step_dt_ms: 250,
            max_scale_bps: ROOT_MOTION_DEFAULT_MAX_SCALE_BPS,
        }
    }
}

/// Per-entity control settings for root motion accumulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootMotionChannelControl {
    /// When `true`, submitted root motion deltas are ignored (zero contribution).
    pub frozen: bool,
    /// Linear displacement multiplier in basis points (`10_000 == 1.0x`).
    pub translation_scale_bps: u32,
    /// Yaw rotation multiplier in basis points (`10_000 == 1.0x`).
    pub yaw_scale_bps: u32,
    /// Optional per-entity override for maximum linear speed in micrometers per second (`0` disables clamp).
    pub max_linear_speed_override_um_per_sec: Option<i64>,
    /// Optional per-entity override for maximum yaw speed in millidegrees per second (`0` disables clamp).
    pub max_yaw_speed_override_mdeg_per_sec: Option<i32>,
}

impl Default for RootMotionChannelControl {
    fn default() -> Self {
        Self {
            frozen: false,
            translation_scale_bps: ROOT_MOTION_SCALE_BPS_ONE,
            yaw_scale_bps: ROOT_MOTION_SCALE_BPS_ONE,
            max_linear_speed_override_um_per_sec: None,
            max_yaw_speed_override_mdeg_per_sec: None,
        }
    }
}

/// Read-only inspection view of a registered entity's root motion channel state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootMotionChannelState {
    pub entity: RootMotionEntityId,
    pub control: RootMotionChannelControl,
    pub pending: RootMotionStepDelta,
    pub last_consumed: RootMotionStepDelta,
    pub total_consumed_translation_um: RootMotionVec3Um,
    pub total_consumed_yaw_mdeg: i32,
    pub total_submitted_steps: u64,
    pub total_consumed_calls: u64,
}

/// Error returned by [`AnimRootMotionStepAccumulator`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootMotionStepError {
    InvalidConfig(&'static str),
    CapacityExceeded { max_entities: usize },
    EntityNotRegistered(RootMotionEntityId),
    InvalidScaleBps { scale_bps: u32, max_scale_bps: u32 },
    InvalidSpeedLimit(&'static str),
    InvalidDtMs(u32),
}

impl fmt::Display for RootMotionStepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => {
                write!(f, "invalid root motion step accumulator config: {reason}")
            }
            Self::CapacityExceeded { max_entities } => {
                write!(
                    f,
                    "root motion entity capacity exceeded (max_entities={max_entities})"
                )
            }
            Self::EntityNotRegistered(id) => {
                write!(f, "root motion entity {} is not registered", id.0)
            }
            Self::InvalidScaleBps {
                scale_bps,
                max_scale_bps,
            } => {
                write!(
                    f,
                    "invalid root motion scale_bps {scale_bps} (max {max_scale_bps})"
                )
            }
            Self::InvalidSpeedLimit(reason) => {
                write!(f, "invalid root motion speed limit: {reason}")
            }
            Self::InvalidDtMs(dt_ms) => {
                write!(f, "invalid root motion step dt_ms: {dt_ms}")
            }
        }
    }
}

impl std::error::Error for RootMotionStepError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChannelRuntime {
    control: RootMotionChannelControl,
    pending: RootMotionStepDelta,
    last_consumed: RootMotionStepDelta,
    total_consumed_translation_um: RootMotionVec3Um,
    total_consumed_yaw_mdeg: i32,
    total_submitted_steps: u64,
    total_consumed_calls: u64,
}

impl ChannelRuntime {
    fn new(control: RootMotionChannelControl) -> Self {
        Self {
            control,
            pending: RootMotionStepDelta::ZERO,
            last_consumed: RootMotionStepDelta::ZERO,
            total_consumed_translation_um: RootMotionVec3Um::ZERO,
            total_consumed_yaw_mdeg: 0,
            total_submitted_steps: 0,
            total_consumed_calls: 0,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct AccumulatorRuntimeState {
    channels: BTreeMap<RootMotionEntityId, ChannelRuntime>,
    tick_counter: u64,
    total_submitted_steps: u64,
    total_consumed_calls: u64,
}

/// Deterministic, pure-integer multi-entity root motion step accumulator.
///
/// Accumulates fixed-timestep 3-axis micrometer displacements and millidegree yaw deltas
/// with per-step speed clamping, canonical `[-180_000, 180_000)` millidegree yaw normalization,
/// seamless loop-boundary handling, per-entity freeze/scale controls, and zero-residue PIE
/// snapshot/reset/rollback support.
#[derive(Debug, Clone)]
pub struct AnimRootMotionStepAccumulator {
    config: RootMotionStepConfig,
    runtime: AccumulatorRuntimeState,
    pie_snapshot: Option<AccumulatorRuntimeState>,
}

impl AnimRootMotionStepAccumulator {
    /// Creates a new accumulator after validating `config`.
    pub fn new(config: RootMotionStepConfig) -> Result<Self, RootMotionStepError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            runtime: AccumulatorRuntimeState::default(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable configuration.
    #[inline]
    #[must_use]
    pub fn config(&self) -> &RootMotionStepConfig {
        &self.config
    }

    /// Returns the number of currently registered entity channels.
    #[inline]
    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.runtime.channels.len()
    }

    /// Returns `true` if `entity` is registered.
    #[inline]
    #[must_use]
    pub fn contains_entity(&self, entity: RootMotionEntityId) -> bool {
        self.runtime.channels.contains_key(&entity)
    }

    /// Returns all registered entity IDs in deterministic ascending order.
    #[must_use]
    pub fn entity_ids(&self) -> Vec<RootMotionEntityId> {
        self.runtime.channels.keys().copied().collect()
    }

    /// Returns the current deterministic tick counter.
    #[inline]
    #[must_use]
    pub fn tick_counter(&self) -> u64 {
        self.runtime.tick_counter
    }

    /// Advances the internal tick counter by 1 (saturating).
    #[inline]
    pub fn advance_tick(&mut self) {
        self.runtime.tick_counter = self.runtime.tick_counter.saturating_add(1);
    }

    /// Registers a new entity channel or updates an existing channel's control settings.
    pub fn register_entity(
        &mut self,
        entity: RootMotionEntityId,
        control: RootMotionChannelControl,
    ) -> Result<(), RootMotionStepError> {
        validate_control(&self.config, &control)?;
        if let Some(existing) = self.runtime.channels.get_mut(&entity) {
            existing.control = control;
            return Ok(());
        }
        if self.runtime.channels.len() >= self.config.max_entities {
            return Err(RootMotionStepError::CapacityExceeded {
                max_entities: self.config.max_entities,
            });
        }
        self.runtime
            .channels
            .insert(entity, ChannelRuntime::new(control));
        Ok(())
    }

    /// Removes an entity channel, returning `true` if it was present.
    pub fn unregister_entity(&mut self, entity: RootMotionEntityId) -> bool {
        self.runtime.channels.remove(&entity).is_some()
    }

    /// Updates the frozen state of a registered entity channel.
    pub fn set_frozen(
        &mut self,
        entity: RootMotionEntityId,
        frozen: bool,
    ) -> Result<(), RootMotionStepError> {
        let Some(channel) = self.runtime.channels.get_mut(&entity) else {
            return Err(RootMotionStepError::EntityNotRegistered(entity));
        };
        channel.control.frozen = frozen;
        Ok(())
    }

    /// Updates the linear and yaw scale multipliers (in basis points) of a registered entity.
    pub fn set_scale_bps(
        &mut self,
        entity: RootMotionEntityId,
        translation_scale_bps: u32,
        yaw_scale_bps: u32,
    ) -> Result<(), RootMotionStepError> {
        if translation_scale_bps > self.config.max_scale_bps {
            return Err(RootMotionStepError::InvalidScaleBps {
                scale_bps: translation_scale_bps,
                max_scale_bps: self.config.max_scale_bps,
            });
        }
        if yaw_scale_bps > self.config.max_scale_bps {
            return Err(RootMotionStepError::InvalidScaleBps {
                scale_bps: yaw_scale_bps,
                max_scale_bps: self.config.max_scale_bps,
            });
        }
        let Some(channel) = self.runtime.channels.get_mut(&entity) else {
            return Err(RootMotionStepError::EntityNotRegistered(entity));
        };
        channel.control.translation_scale_bps = translation_scale_bps;
        channel.control.yaw_scale_bps = yaw_scale_bps;
        Ok(())
    }

    /// Replaces the full control settings of a registered entity channel.
    pub fn set_channel_control(
        &mut self,
        entity: RootMotionEntityId,
        control: RootMotionChannelControl,
    ) -> Result<(), RootMotionStepError> {
        validate_control(&self.config, &control)?;
        let Some(channel) = self.runtime.channels.get_mut(&entity) else {
            return Err(RootMotionStepError::EntityNotRegistered(entity));
        };
        channel.control = control;
        Ok(())
    }

    /// Returns a snapshot view of a registered entity's channel state.
    #[must_use]
    pub fn channel_state(&self, entity: RootMotionEntityId) -> Option<RootMotionChannelState> {
        let ch = self.runtime.channels.get(&entity)?;
        Some(RootMotionChannelState {
            entity,
            control: ch.control,
            pending: ch.pending,
            last_consumed: ch.last_consumed,
            total_consumed_translation_um: ch.total_consumed_translation_um,
            total_consumed_yaw_mdeg: ch.total_consumed_yaw_mdeg,
            total_submitted_steps: ch.total_submitted_steps,
            total_consumed_calls: ch.total_consumed_calls,
        })
    }

    /// Peeks at the pending unconsumed delta for `entity` without clearing it.
    #[inline]
    #[must_use]
    pub fn peek_pending_delta(&self, entity: RootMotionEntityId) -> Option<RootMotionStepDelta> {
        self.runtime.channels.get(&entity).map(|ch| ch.pending)
    }

    /// Submits a single fixed-step root motion delta for `entity`.
    ///
    /// Applies channel freeze, basis-point scaling, per-step linear/yaw speed clamping,
    /// and canonical `[-180_000, 180_000)` millidegree yaw normalization, then folds the
    /// resulting step delta into the entity's pending buffer.
    pub fn submit_delta(
        &mut self,
        entity: RootMotionEntityId,
        delta_translation_um: RootMotionVec3Um,
        delta_yaw_mdeg: i64,
        dt_ms: u32,
    ) -> Result<RootMotionStepDelta, RootMotionStepError> {
        self.submit_internal(entity, delta_translation_um, delta_yaw_mdeg, 0, dt_ms)
    }

    /// Submits a pose-pair sample that may cross one or more clip loop boundaries.
    ///
    /// Seamless wrap-around translation and yaw deltas are extracted purely in integer
    /// arithmetic before applying channel freeze, scaling, speed clamping, and accumulation.
    pub fn submit_loop_boundary_sample(
        &mut self,
        entity: RootMotionEntityId,
        sample: RootMotionLoopBoundarySample,
        dt_ms: u32,
    ) -> Result<RootMotionStepDelta, RootMotionStepError> {
        let (raw_translation_um, raw_yaw_mdeg) = sample.compute_raw_delta();
        self.submit_internal(
            entity,
            raw_translation_um,
            raw_yaw_mdeg,
            sample.loop_wraps,
            dt_ms,
        )
    }

    fn submit_internal(
        &mut self,
        entity: RootMotionEntityId,
        raw_translation_um: RootMotionVec3Um,
        raw_yaw_mdeg: i64,
        loop_wraps: i32,
        dt_ms: u32,
    ) -> Result<RootMotionStepDelta, RootMotionStepError> {
        if dt_ms == 0 || dt_ms > self.config.max_step_dt_ms {
            return Err(RootMotionStepError::InvalidDtMs(dt_ms));
        }
        let Some(channel) = self.runtime.channels.get_mut(&entity) else {
            return Err(RootMotionStepError::EntityNotRegistered(entity));
        };

        if channel.control.frozen {
            return Ok(RootMotionStepDelta::ZERO);
        }

        let scaled_translation =
            raw_translation_um.scale_bps(channel.control.translation_scale_bps);
        let scaled_yaw = scale_i64_bps(raw_yaw_mdeg, channel.control.yaw_scale_bps);

        let max_linear_speed = channel
            .control
            .max_linear_speed_override_um_per_sec
            .unwrap_or(self.config.max_linear_speed_um_per_sec);
        let (clamped_translation, was_clamped_translation) = if max_linear_speed > 0 {
            let max_step_um = clamp_i128_to_i64(
                (i128::from(max_linear_speed) * i128::from(dt_ms)) / MILLIS_PER_SEC_I128,
            );
            scaled_translation.clamp_magnitude_um(max_step_um)
        } else {
            (scaled_translation, false)
        };

        let max_yaw_speed = channel
            .control
            .max_yaw_speed_override_mdeg_per_sec
            .unwrap_or(self.config.max_yaw_speed_mdeg_per_sec);
        let (clamped_yaw_i64, was_clamped_yaw) = if max_yaw_speed > 0 {
            let max_step_yaw = clamp_i128_to_i64(
                (i128::from(max_yaw_speed) * i128::from(dt_ms)) / MILLIS_PER_SEC_I128,
            );
            if scaled_yaw > max_step_yaw {
                (max_step_yaw, true)
            } else if scaled_yaw < -max_step_yaw {
                (-max_step_yaw, true)
            } else {
                (scaled_yaw, false)
            }
        } else {
            (scaled_yaw, false)
        };

        let normalized_step_yaw = normalize_root_yaw_mdeg(clamped_yaw_i64);

        let step_delta = RootMotionStepDelta {
            translation_um: clamped_translation,
            yaw_mdeg: normalized_step_yaw,
            wrapped_loops: loop_wraps,
            clamped_translation: was_clamped_translation,
            clamped_yaw: was_clamped_yaw,
            step_count: 1,
        };

        channel.pending.translation_um = channel
            .pending
            .translation_um
            .saturating_add(step_delta.translation_um);
        channel.pending.yaw_mdeg = normalize_root_yaw_mdeg(
            i64::from(channel.pending.yaw_mdeg).saturating_add(i64::from(step_delta.yaw_mdeg)),
        );
        channel.pending.wrapped_loops = channel
            .pending
            .wrapped_loops
            .saturating_add(step_delta.wrapped_loops);
        channel.pending.clamped_translation |= step_delta.clamped_translation;
        channel.pending.clamped_yaw |= step_delta.clamped_yaw;
        channel.pending.step_count = channel.pending.step_count.saturating_add(1);
        channel.total_submitted_steps = channel.total_submitted_steps.saturating_add(1);
        self.runtime.total_submitted_steps = self.runtime.total_submitted_steps.saturating_add(1);

        Ok(step_delta)
    }

    /// Consumes and zeroes the accumulated root motion delta for `entity`.
    ///
    /// Returns `None` if `entity` is not registered.
    pub fn consume_delta(&mut self, entity: RootMotionEntityId) -> Option<RootMotionStepDelta> {
        let channel = self.runtime.channels.get_mut(&entity)?;
        let consumed = channel.pending;
        channel.pending = RootMotionStepDelta::ZERO;
        channel.last_consumed = consumed;
        channel.total_consumed_translation_um = channel
            .total_consumed_translation_um
            .saturating_add(consumed.translation_um);
        channel.total_consumed_yaw_mdeg = normalize_root_yaw_mdeg(
            i64::from(channel.total_consumed_yaw_mdeg).saturating_add(i64::from(consumed.yaw_mdeg)),
        );
        channel.total_consumed_calls = channel.total_consumed_calls.saturating_add(1);
        self.runtime.total_consumed_calls = self.runtime.total_consumed_calls.saturating_add(1);
        Some(consumed)
    }

    /// Consumes and zeroes all non-empty pending deltas across registered entities
    /// in deterministic ascending [`RootMotionEntityId`] order.
    pub fn consume_all_deltas(&mut self) -> Vec<(RootMotionEntityId, RootMotionStepDelta)> {
        let mut out = Vec::new();
        for (&entity, channel) in &mut self.runtime.channels {
            if channel.pending.is_zero() {
                continue;
            }
            let consumed = channel.pending;
            channel.pending = RootMotionStepDelta::ZERO;
            channel.last_consumed = consumed;
            channel.total_consumed_translation_um = channel
                .total_consumed_translation_um
                .saturating_add(consumed.translation_um);
            channel.total_consumed_yaw_mdeg = normalize_root_yaw_mdeg(
                i64::from(channel.total_consumed_yaw_mdeg)
                    .saturating_add(i64::from(consumed.yaw_mdeg)),
            );
            channel.total_consumed_calls = channel.total_consumed_calls.saturating_add(1);
            self.runtime.total_consumed_calls = self.runtime.total_consumed_calls.saturating_add(1);
            out.push((entity, consumed));
        }
        out
    }

    /// Clears all runtime entity channels and counters for PIE reset.
    pub fn reset_for_pie(&mut self) {
        self.runtime = AccumulatorRuntimeState::default();
    }

    /// Computes a domain-separated `blake3` digest over configuration and all runtime state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ANIM_ROOT_MOTION_STEP_ACCUMULATOR_HASH_DOMAIN);

        // Config
        hasher.write_u64(self.config.max_entities as u64);
        hasher.write_i64(self.config.max_linear_speed_um_per_sec);
        hasher.write_i64(i64::from(self.config.max_yaw_speed_mdeg_per_sec));
        hasher.write_u32(self.config.max_step_dt_ms);
        hasher.write_u32(self.config.max_scale_bps);

        // Global runtime counters
        hasher.write_u64(self.runtime.tick_counter);
        hasher.write_u64(self.runtime.total_submitted_steps);
        hasher.write_u64(self.runtime.total_consumed_calls);
        hasher.write_u64(self.runtime.channels.len() as u64);

        // Per-entity channels in deterministic BTreeMap order
        for (entity, ch) in &self.runtime.channels {
            hasher.write_u64(entity.0);
            hasher.write_u32(u32::from(ch.control.frozen));
            hasher.write_u32(ch.control.translation_scale_bps);
            hasher.write_u32(ch.control.yaw_scale_bps);
            match ch.control.max_linear_speed_override_um_per_sec {
                Some(v) => {
                    hasher.write_u32(1);
                    hasher.write_i64(v);
                }
                None => hasher.write_u32(0),
            }
            match ch.control.max_yaw_speed_override_mdeg_per_sec {
                Some(v) => {
                    hasher.write_u32(1);
                    hasher.write_i64(i64::from(v));
                }
                None => hasher.write_u32(0),
            }

            hash_step_delta(&mut hasher, &ch.pending);
            hash_step_delta(&mut hasher, &ch.last_consumed);

            hasher.write_i64(ch.total_consumed_translation_um.x_um);
            hasher.write_i64(ch.total_consumed_translation_um.y_um);
            hasher.write_i64(ch.total_consumed_translation_um.z_um);
            hasher.write_i64(i64::from(ch.total_consumed_yaw_mdeg));
            hasher.write_u64(ch.total_submitted_steps);
            hasher.write_u64(ch.total_consumed_calls);
        }

        hasher.finalize()
    }

    /// Alias for [`Self::state_digest`] matching [`PieParticipant::state_hash`].
    #[inline]
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

impl PieParticipant for AnimRootMotionStepAccumulator {
    fn participant_name(&self) -> &'static str {
        "anim_root_motion_step_accumulator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.runtime.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.runtime = snapshot;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

fn hash_step_delta(hasher: &mut Blake3Hasher, delta: &RootMotionStepDelta) {
    hasher.write_i64(delta.translation_um.x_um);
    hasher.write_i64(delta.translation_um.y_um);
    hasher.write_i64(delta.translation_um.z_um);
    hasher.write_i64(i64::from(delta.yaw_mdeg));
    hasher.write_i64(i64::from(delta.wrapped_loops));
    hasher.write_u32(u32::from(delta.clamped_translation));
    hasher.write_u32(u32::from(delta.clamped_yaw));
    hasher.write_u32(delta.step_count);
}

fn validate_config(config: &RootMotionStepConfig) -> Result<(), RootMotionStepError> {
    if config.max_entities == 0 {
        return Err(RootMotionStepError::InvalidConfig(
            "max_entities must be > 0",
        ));
    }
    if config.max_linear_speed_um_per_sec < 0 {
        return Err(RootMotionStepError::InvalidConfig(
            "max_linear_speed_um_per_sec must be >= 0",
        ));
    }
    if config.max_yaw_speed_mdeg_per_sec < 0 {
        return Err(RootMotionStepError::InvalidConfig(
            "max_yaw_speed_mdeg_per_sec must be >= 0",
        ));
    }
    if config.max_step_dt_ms == 0 {
        return Err(RootMotionStepError::InvalidConfig(
            "max_step_dt_ms must be > 0",
        ));
    }
    if config.max_scale_bps == 0 {
        return Err(RootMotionStepError::InvalidConfig(
            "max_scale_bps must be > 0",
        ));
    }
    Ok(())
}

fn validate_control(
    config: &RootMotionStepConfig,
    control: &RootMotionChannelControl,
) -> Result<(), RootMotionStepError> {
    if control.translation_scale_bps > config.max_scale_bps {
        return Err(RootMotionStepError::InvalidScaleBps {
            scale_bps: control.translation_scale_bps,
            max_scale_bps: config.max_scale_bps,
        });
    }
    if control.yaw_scale_bps > config.max_scale_bps {
        return Err(RootMotionStepError::InvalidScaleBps {
            scale_bps: control.yaw_scale_bps,
            max_scale_bps: config.max_scale_bps,
        });
    }
    if let Some(speed) = control.max_linear_speed_override_um_per_sec
        && speed < 0
    {
        return Err(RootMotionStepError::InvalidSpeedLimit(
            "max_linear_speed_override_um_per_sec must be >= 0",
        ));
    }
    if let Some(speed) = control.max_yaw_speed_override_mdeg_per_sec
        && speed < 0
    {
        return Err(RootMotionStepError::InvalidSpeedLimit(
            "max_yaw_speed_override_mdeg_per_sec must be >= 0",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaw_normalization_and_shortest_delta_handle_canonical_bounds() {
        assert_eq!(normalize_root_yaw_mdeg(0), 0);
        assert_eq!(normalize_root_yaw_mdeg(179_999), 179_999);
        assert_eq!(normalize_root_yaw_mdeg(180_000), -180_000);
        assert_eq!(normalize_root_yaw_mdeg(-180_000), -180_000);
        assert_eq!(normalize_root_yaw_mdeg(180_001), -179_999);
        assert_eq!(normalize_root_yaw_mdeg(-180_001), 179_999);
        assert_eq!(normalize_root_yaw_mdeg(540_000), -180_000);
        assert_eq!(normalize_root_yaw_mdeg(-540_000), -180_000);
        assert_eq!(
            normalize_root_yaw_mdeg(i64::MAX),
            normalize_root_yaw_mdeg(i64::MAX)
        );
        assert_eq!(
            normalize_root_yaw_mdeg(i64::MIN),
            normalize_root_yaw_mdeg(i64::MIN)
        );

        assert_eq!(shortest_root_yaw_delta_mdeg(170_000, -170_000), 20_000);
        assert_eq!(shortest_root_yaw_delta_mdeg(-170_000, 170_000), -20_000);
        assert_eq!(shortest_root_yaw_delta_mdeg(0, 180_000), -180_000);
    }

    #[test]
    fn vec3_clamping_is_isotropic_and_overflow_safe() {
        let v = RootMotionVec3Um::new(3_000_000, 4_000_000, 0);
        assert_eq!(v.magnitude_um(), 5_000_000);

        let (unclamped, flag) = v.clamp_magnitude_um(5_000_000);
        assert!(!flag);
        assert_eq!(unclamped, v);

        let (clamped, flag) = v.clamp_magnitude_um(2_500_000);
        assert!(flag);
        assert_eq!(clamped, RootMotionVec3Um::new(1_500_000, 2_000_000, 0));

        let extreme = RootMotionVec3Um::new(i64::MAX, i64::MIN, i64::MAX);
        let (clamped_extreme, was_clamped) = extreme.clamp_magnitude_um(1_000_000);
        assert!(was_clamped);
        assert!(clamped_extreme.magnitude_um() <= 1_000_000);
    }

    #[test]
    fn config_and_control_validation_reject_invalid_values() {
        let bad_cfg = RootMotionStepConfig {
            max_entities: 0,
            ..Default::default()
        };
        assert!(matches!(
            AnimRootMotionStepAccumulator::new(bad_cfg),
            Err(RootMotionStepError::InvalidConfig(_))
        ));

        let mut acc = AnimRootMotionStepAccumulator::new(RootMotionStepConfig::default()).unwrap();
        let bad_ctrl = RootMotionChannelControl {
            translation_scale_bps: 99_999,
            ..Default::default()
        };
        assert!(matches!(
            acc.register_entity(RootMotionEntityId(1), bad_ctrl),
            Err(RootMotionStepError::InvalidScaleBps { .. })
        ));
    }

    #[test]
    fn loop_boundary_forward_and_reverse_extraction_is_seamless() {
        let forward = RootMotionLoopBoundarySample {
            prev_translation_um: RootMotionVec3Um::new(0, 0, 1_800_000),
            prev_yaw_mdeg: 165_000,
            curr_translation_um: RootMotionVec3Um::new(0, 0, 300_000),
            curr_yaw_mdeg: -165_000,
            clip_start_translation_um: RootMotionVec3Um::ZERO,
            clip_start_yaw_mdeg: -180_000,
            clip_end_translation_um: RootMotionVec3Um::new(0, 0, 2_000_000),
            clip_end_yaw_mdeg: 180_000,
            loop_wraps: 1,
        };
        let (t_fwd, y_fwd) = forward.compute_raw_delta();
        assert_eq!(t_fwd, RootMotionVec3Um::new(0, 0, 500_000));
        assert_eq!(y_fwd, 30_000);

        let multi_fwd = RootMotionLoopBoundarySample {
            loop_wraps: 3,
            ..forward
        };
        let (t_multi, _) = multi_fwd.compute_raw_delta();
        assert_eq!(t_multi, RootMotionVec3Um::new(0, 0, 4_500_000));

        let reverse = RootMotionLoopBoundarySample {
            prev_translation_um: RootMotionVec3Um::new(0, 0, 200_000),
            prev_yaw_mdeg: 10_000,
            curr_translation_um: RootMotionVec3Um::new(0, 0, 1_700_000),
            curr_yaw_mdeg: 80_000,
            clip_start_translation_um: RootMotionVec3Um::ZERO,
            clip_start_yaw_mdeg: 0,
            clip_end_translation_um: RootMotionVec3Um::new(0, 0, 2_000_000),
            clip_end_yaw_mdeg: 90_000,
            loop_wraps: -1,
        };
        let (t_rev, y_rev) = reverse.compute_raw_delta();
        assert_eq!(t_rev, RootMotionVec3Um::new(0, 0, -500_000));
        assert_eq!(y_rev, -20_000);
    }

    #[test]
    fn pie_participant_roundtrip_and_reset_have_zero_residue() {
        let cfg = RootMotionStepConfig::default();
        let mut acc = AnimRootMotionStepAccumulator::new(cfg.clone()).unwrap();
        let e1 = RootMotionEntityId(7);
        acc.register_entity(e1, RootMotionChannelControl::default())
            .unwrap();
        acc.submit_delta(e1, RootMotionVec3Um::new(100_000, 0, 200_000), 15_000, 20)
            .unwrap();
        let before = PieParticipant::state_hash(&acc);
        assert_eq!(before, acc.state_digest());

        acc.capture_pie_snapshot();
        acc.submit_delta(e1, RootMotionVec3Um::new(50_000, 0, 50_000), 10_000, 20)
            .unwrap();
        acc.advance_tick();
        assert_ne!(PieParticipant::state_hash(&acc), before);

        acc.reset_pie_state();
        assert_eq!(acc.entity_count(), 0);
        assert_eq!(
            acc.state_digest(),
            AnimRootMotionStepAccumulator::new(cfg)
                .unwrap()
                .state_digest()
        );

        acc.restore_pie_snapshot();
        assert_eq!(acc.participant_name(), "anim_root_motion_step_accumulator");
        assert_eq!(PieParticipant::state_hash(&acc), before);
        assert_eq!(acc.entity_count(), 1);
    }
}
