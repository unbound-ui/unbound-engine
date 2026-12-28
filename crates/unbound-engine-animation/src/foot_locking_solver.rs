use std::collections::BTreeMap;
use std::fmt;

use glam::Vec3;
use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const FOOT_LOCKING_HASH_DOMAIN: &[u8] = b"unbound_engine_animation::foot_locking_solver::v1";
pub const FOOT_LOCKING_SNAPSHOT_VERSION: u32 = 1;
const WEIGHT_EPSILON: f32 = 1e-5;

#[inline]
fn canonical_f32(value: f32) -> f32 {
    if value == 0.0 { 0.0 } else { value }
}

#[inline]
fn canonical_vec3(v: Vec3) -> Vec3 {
    Vec3::new(canonical_f32(v.x), canonical_f32(v.y), canonical_f32(v.z))
}

#[inline]
fn apply_blend_curve(raw_weight: f32, curve: FootLockBlendCurve) -> f32 {
    let t = raw_weight.clamp(0.0, 1.0);
    let shaped = match curve {
        FootLockBlendCurve::Linear => t,
        FootLockBlendCurve::Smoothstep => t * t * (3.0 - 2.0 * t),
    };
    canonical_f32(shaped)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FootId(pub u64);

impl FootId {
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FootId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FootLockPhase {
    #[default]
    Unlocked,
    Locking,
    Locked,
    Unlocking,
}

impl FootLockPhase {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Unlocked => 0,
            Self::Locking => 1,
            Self::Locked => 2,
            Self::Unlocking => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FootLockBlendCurve {
    Linear,
    #[default]
    Smoothstep,
}

impl FootLockBlendCurve {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Linear => 0,
            Self::Smoothstep => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FootLockError {
    NonFiniteValue {
        field: &'static str,
    },
    InvalidTimestep,
    InvalidThreshold {
        field: &'static str,
    },
    InvertedThresholds {
        low_field: &'static str,
        high_field: &'static str,
    },
    InvalidRate {
        field: &'static str,
    },
    DuplicateFootId {
        foot_id: FootId,
    },
    UnknownFootId {
        foot_id: FootId,
    },
    SnapshotVersionMismatch {
        expected: u32,
        actual: u32,
    },
}

impl fmt::Display for FootLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteValue { field } => write!(f, "non-finite value in field `{field}`"),
            Self::InvalidTimestep => {
                write!(f, "timestep `dt` must be finite and strictly positive")
            }
            Self::InvalidThreshold { field } => {
                write!(f, "invalid threshold value in field `{field}`")
            }
            Self::InvertedThresholds {
                low_field,
                high_field,
            } => write!(
                f,
                "inverted hysteresis thresholds: `{high_field}` must be >= `{low_field}`"
            ),
            Self::InvalidRate { field } => {
                write!(
                    f,
                    "rate field `{field}` must be finite and strictly positive"
                )
            }
            Self::DuplicateFootId { foot_id } => write!(f, "duplicate foot id {foot_id}"),
            Self::UnknownFootId { foot_id } => write!(f, "unknown foot id {foot_id}"),
            Self::SnapshotVersionMismatch { expected, actual } => write!(
                f,
                "foot locking snapshot version mismatch: expected {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for FootLockError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FootLockConfig {
    pub lock_height_threshold: f32,
    pub unlock_height_threshold: f32,
    pub max_lock_distance: f32,
    pub lock_speed_threshold: f32,
    pub unlock_speed_threshold: f32,
    pub hysteresis_time_sec: f32,
    pub blend_in_rate: f32,
    pub blend_out_rate: f32,
    pub blend_curve: FootLockBlendCurve,
}

impl Default for FootLockConfig {
    fn default() -> Self {
        Self {
            lock_height_threshold: 0.03,
            unlock_height_threshold: 0.08,
            max_lock_distance: 0.35,
            lock_speed_threshold: 0.6,
            unlock_speed_threshold: 1.2,
            hysteresis_time_sec: 0.04,
            blend_in_rate: 12.0,
            blend_out_rate: 8.0,
            blend_curve: FootLockBlendCurve::Smoothstep,
        }
    }
}

impl FootLockConfig {
    pub fn validate(&self) -> Result<(), FootLockError> {
        if !self.lock_height_threshold.is_finite() || self.lock_height_threshold < 0.0 {
            return Err(FootLockError::InvalidThreshold {
                field: "lock_height_threshold",
            });
        }
        if !self.unlock_height_threshold.is_finite() || self.unlock_height_threshold < 0.0 {
            return Err(FootLockError::InvalidThreshold {
                field: "unlock_height_threshold",
            });
        }
        if self.unlock_height_threshold < self.lock_height_threshold {
            return Err(FootLockError::InvertedThresholds {
                low_field: "lock_height_threshold",
                high_field: "unlock_height_threshold",
            });
        }
        if !self.max_lock_distance.is_finite() || self.max_lock_distance <= 0.0 {
            return Err(FootLockError::InvalidThreshold {
                field: "max_lock_distance",
            });
        }
        if !self.lock_speed_threshold.is_finite() || self.lock_speed_threshold < 0.0 {
            return Err(FootLockError::InvalidThreshold {
                field: "lock_speed_threshold",
            });
        }
        if !self.unlock_speed_threshold.is_finite() || self.unlock_speed_threshold < 0.0 {
            return Err(FootLockError::InvalidThreshold {
                field: "unlock_speed_threshold",
            });
        }
        if self.unlock_speed_threshold < self.lock_speed_threshold {
            return Err(FootLockError::InvertedThresholds {
                low_field: "lock_speed_threshold",
                high_field: "unlock_speed_threshold",
            });
        }
        if !self.hysteresis_time_sec.is_finite() || self.hysteresis_time_sec < 0.0 {
            return Err(FootLockError::InvalidThreshold {
                field: "hysteresis_time_sec",
            });
        }
        if !self.blend_in_rate.is_finite() || self.blend_in_rate <= 0.0 {
            return Err(FootLockError::InvalidRate {
                field: "blend_in_rate",
            });
        }
        if !self.blend_out_rate.is_finite() || self.blend_out_rate <= 0.0 {
            return Err(FootLockError::InvalidRate {
                field: "blend_out_rate",
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn canonicalized(self) -> Self {
        Self {
            lock_height_threshold: canonical_f32(self.lock_height_threshold),
            unlock_height_threshold: canonical_f32(self.unlock_height_threshold),
            max_lock_distance: canonical_f32(self.max_lock_distance),
            lock_speed_threshold: canonical_f32(self.lock_speed_threshold),
            unlock_speed_threshold: canonical_f32(self.unlock_speed_threshold),
            hysteresis_time_sec: canonical_f32(self.hysteresis_time_sec),
            blend_in_rate: canonical_f32(self.blend_in_rate),
            blend_out_rate: canonical_f32(self.blend_out_rate),
            blend_curve: self.blend_curve,
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_f32(canonical_f32(self.lock_height_threshold));
        hasher.write_f32(canonical_f32(self.unlock_height_threshold));
        hasher.write_f32(canonical_f32(self.max_lock_distance));
        hasher.write_f32(canonical_f32(self.lock_speed_threshold));
        hasher.write_f32(canonical_f32(self.unlock_speed_threshold));
        hasher.write_f32(canonical_f32(self.hysteresis_time_sec));
        hasher.write_f32(canonical_f32(self.blend_in_rate));
        hasher.write_f32(canonical_f32(self.blend_out_rate));
        hasher.write_u32(self.blend_curve.discriminant());
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FootLockSample {
    pub grounded: bool,
    pub foot_position: Vec3,
    pub foot_velocity: Vec3,
    pub ground_height: f32,
}

impl FootLockSample {
    #[must_use]
    pub const fn new(
        grounded: bool,
        foot_position: Vec3,
        foot_velocity: Vec3,
        ground_height: f32,
    ) -> Self {
        Self {
            grounded,
            foot_position,
            foot_velocity,
            ground_height,
        }
    }

    pub fn validate(&self) -> Result<Self, FootLockError> {
        if !self.foot_position.is_finite() {
            return Err(FootLockError::NonFiniteValue {
                field: "foot_position",
            });
        }
        if !self.foot_velocity.is_finite() {
            return Err(FootLockError::NonFiniteValue {
                field: "foot_velocity",
            });
        }
        if !self.ground_height.is_finite() {
            return Err(FootLockError::NonFiniteValue {
                field: "ground_height",
            });
        }
        Ok(Self {
            grounded: self.grounded,
            foot_position: canonical_vec3(self.foot_position),
            foot_velocity: canonical_vec3(self.foot_velocity),
            ground_height: canonical_f32(self.ground_height),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FootLockState {
    pub foot_id: FootId,
    pub phase: FootLockPhase,
    pub anchor_position: Vec3,
    pub raw_weight: f32,
    pub effective_weight: f32,
    pub hysteresis_timer: f32,
    pub locked_duration: f32,
    pub last_raw_position: Vec3,
    pub last_velocity: Vec3,
    pub force_unlocked: bool,
}

impl FootLockState {
    #[must_use]
    pub const fn new(foot_id: FootId) -> Self {
        Self {
            foot_id,
            phase: FootLockPhase::Unlocked,
            anchor_position: Vec3::ZERO,
            raw_weight: 0.0,
            effective_weight: 0.0,
            hysteresis_timer: 0.0,
            locked_duration: 0.0,
            last_raw_position: Vec3::ZERO,
            last_velocity: Vec3::ZERO,
            force_unlocked: false,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::new(self.foot_id);
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.foot_id.get());
        hasher.write_u32(self.phase.discriminant());
        hasher.write_vec3(canonical_vec3(self.anchor_position));
        hasher.write_f32(canonical_f32(self.raw_weight));
        hasher.write_f32(canonical_f32(self.effective_weight));
        hasher.write_f32(canonical_f32(self.hysteresis_timer));
        hasher.write_f32(canonical_f32(self.locked_duration));
        hasher.write_vec3(canonical_vec3(self.last_raw_position));
        hasher.write_vec3(canonical_vec3(self.last_velocity));
        hasher.write_bool(self.force_unlocked);
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FootLockOutput {
    pub foot_id: FootId,
    pub phase: FootLockPhase,
    pub target_position: Vec3,
    pub anchor_position: Vec3,
    pub weight: f32,
    pub drift_distance: f32,
    pub force_unlocked: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FootLockStepReport {
    pub tick_count: u64,
    pub outputs: BTreeMap<FootId, FootLockOutput>,
    pub locked_count: usize,
    pub force_unlocks_this_step: u64,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq)]
pub struct FootLockSnapshot {
    version: u32,
    config: FootLockConfig,
    feet: BTreeMap<FootId, FootLockState>,
    tick_count: u64,
    force_unlock_count: u64,
}

impl FootLockSnapshot {
    #[must_use]
    pub const fn version(&self) -> u32 {
        self.version
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_solver_state_hash(
            self.version,
            &self.config,
            &self.feet,
            self.tick_count,
            self.force_unlock_count,
        )
    }
}

fn compute_solver_state_hash(
    version: u32,
    config: &FootLockConfig,
    feet: &BTreeMap<FootId, FootLockState>,
    tick_count: u64,
    force_unlock_count: u64,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(FOOT_LOCKING_HASH_DOMAIN);
    hasher.write_u32(version);
    config.hash_into(&mut hasher);
    hasher.write_u64(tick_count);
    hasher.write_u64(force_unlock_count);
    hasher.write_u64(feet.len() as u64);
    for (&foot_id, state) in feet {
        hasher.write_u64(foot_id.get());
        state.hash_into(&mut hasher);
    }
    hasher.finalize()
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct FootLockingSolver {
    config: FootLockConfig,
    feet: BTreeMap<FootId, FootLockState>,
    tick_count: u64,
    force_unlock_count: u64,
    pie_snapshot: Option<FootLockSnapshot>,
}

impl FootLockingSolver {
    pub fn new(config: FootLockConfig) -> Result<Self, FootLockError> {
        config.validate()?;
        Ok(Self {
            config: config.canonicalized(),
            feet: BTreeMap::new(),
            tick_count: 0,
            force_unlock_count: 0,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> FootLockConfig {
        self.config
    }

    pub fn set_config(&mut self, config: FootLockConfig) -> Result<(), FootLockError> {
        config.validate()?;
        self.config = config.canonicalized();
        Ok(())
    }

    pub fn register_foot(&mut self, foot_id: FootId) -> Result<(), FootLockError> {
        if self.feet.contains_key(&foot_id) {
            return Err(FootLockError::DuplicateFootId { foot_id });
        }
        self.feet.insert(foot_id, FootLockState::new(foot_id));
        Ok(())
    }

    pub fn unregister_foot(&mut self, foot_id: FootId) -> Result<(), FootLockError> {
        if self.feet.remove(&foot_id).is_none() {
            return Err(FootLockError::UnknownFootId { foot_id });
        }
        Ok(())
    }

    #[must_use]
    pub fn foot_count(&self) -> usize {
        self.feet.len()
    }

    #[must_use]
    pub fn foot_ids(&self) -> Vec<FootId> {
        self.feet.keys().copied().collect()
    }

    #[must_use]
    pub fn foot_state(&self, foot_id: FootId) -> Option<FootLockState> {
        self.feet.get(&foot_id).copied()
    }

    pub fn reset_foot(&mut self, foot_id: FootId) -> Result<(), FootLockError> {
        let Some(state) = self.feet.get_mut(&foot_id) else {
            return Err(FootLockError::UnknownFootId { foot_id });
        };
        state.reset();
        Ok(())
    }

    pub fn reset_all(&mut self) {
        self.tick_count = 0;
        self.force_unlock_count = 0;
        for state in self.feet.values_mut() {
            state.reset();
        }
    }

    #[must_use]
    pub const fn tick_count(&self) -> u64 {
        self.tick_count
    }

    #[must_use]
    pub const fn force_unlock_count(&self) -> u64 {
        self.force_unlock_count
    }

    pub fn step(
        &mut self,
        dt: f32,
        samples: &BTreeMap<FootId, FootLockSample>,
    ) -> Result<FootLockStepReport, FootLockError> {
        if !dt.is_finite() || dt <= 0.0 {
            return Err(FootLockError::InvalidTimestep);
        }
        self.config.validate()?;

        let mut validated_samples = BTreeMap::new();
        for (&foot_id, raw_sample) in samples {
            if !self.feet.contains_key(&foot_id) {
                return Err(FootLockError::UnknownFootId { foot_id });
            }
            let clean_sample = raw_sample.validate()?;
            validated_samples.insert(foot_id, clean_sample);
        }

        let cfg = self.config;
        let mut outputs = BTreeMap::new();
        let mut locked_count = 0usize;
        let mut force_unlocks_this_step = 0u64;

        for (&foot_id, state) in &mut self.feet {
            let Some(&sample) = validated_samples.get(&foot_id) else {
                if state.phase == FootLockPhase::Locked {
                    locked_count += 1;
                }
                continue;
            };

            state.last_raw_position = sample.foot_position;
            state.last_velocity = sample.foot_velocity;

            let height_above_ground = sample.foot_position.y - sample.ground_height;
            let speed = sample.foot_velocity.length();
            let want_lock = sample.grounded
                && height_above_ground <= cfg.lock_height_threshold
                && speed <= cfg.lock_speed_threshold;
            let want_unlock = !sample.grounded
                || height_above_ground > cfg.unlock_height_threshold
                || speed > cfg.unlock_speed_threshold;
            let drift_from_anchor = (sample.foot_position - state.anchor_position).length();
            let speed_force_limit = cfg.unlock_speed_threshold * 1.5;
            let force_unlock =
                drift_from_anchor > cfg.max_lock_distance || speed > speed_force_limit;

            match state.phase {
                FootLockPhase::Unlocked => {
                    state.force_unlocked = false;
                    state.locked_duration = 0.0;
                    state.raw_weight = 0.0;
                    state.effective_weight = 0.0;
                    if want_lock {
                        state.hysteresis_timer = canonical_f32(state.hysteresis_timer + dt);
                        if state.hysteresis_timer >= cfg.hysteresis_time_sec {
                            state.anchor_position = sample.foot_position;
                            state.hysteresis_timer = 0.0;
                            state.phase = FootLockPhase::Locking;
                            state.raw_weight = canonical_f32((cfg.blend_in_rate * dt).min(1.0));
                            if state.raw_weight >= 1.0 - WEIGHT_EPSILON {
                                state.raw_weight = 1.0;
                                state.phase = FootLockPhase::Locked;
                            }
                            state.effective_weight =
                                apply_blend_curve(state.raw_weight, cfg.blend_curve);
                        }
                    } else {
                        state.hysteresis_timer = 0.0;
                    }
                }
                FootLockPhase::Locking => {
                    if force_unlock {
                        state.force_unlocked = true;
                        state.hysteresis_timer = 0.0;
                        state.phase = FootLockPhase::Unlocking;
                        force_unlocks_this_step = force_unlocks_this_step.saturating_add(1);
                        state.raw_weight =
                            canonical_f32((state.raw_weight - cfg.blend_out_rate * dt).max(0.0));
                        if state.raw_weight <= WEIGHT_EPSILON {
                            state.reset();
                            state.last_raw_position = sample.foot_position;
                            state.last_velocity = sample.foot_velocity;
                        }
                    } else if want_unlock {
                        state.hysteresis_timer = canonical_f32(state.hysteresis_timer + dt);
                        if state.hysteresis_timer >= cfg.hysteresis_time_sec {
                            state.hysteresis_timer = 0.0;
                            state.phase = FootLockPhase::Unlocking;
                            state.raw_weight = canonical_f32(
                                (state.raw_weight - cfg.blend_out_rate * dt).max(0.0),
                            );
                            if state.raw_weight <= WEIGHT_EPSILON {
                                state.reset();
                                state.last_raw_position = sample.foot_position;
                                state.last_velocity = sample.foot_velocity;
                            }
                        } else {
                            state.raw_weight =
                                canonical_f32((state.raw_weight + cfg.blend_in_rate * dt).min(1.0));
                            if state.raw_weight >= 1.0 - WEIGHT_EPSILON {
                                state.raw_weight = 1.0;
                                state.phase = FootLockPhase::Locked;
                            }
                        }
                    } else {
                        state.hysteresis_timer = 0.0;
                        state.raw_weight =
                            canonical_f32((state.raw_weight + cfg.blend_in_rate * dt).min(1.0));
                        if state.raw_weight >= 1.0 - WEIGHT_EPSILON {
                            state.raw_weight = 1.0;
                            state.phase = FootLockPhase::Locked;
                        }
                    }
                    state.effective_weight = apply_blend_curve(state.raw_weight, cfg.blend_curve);
                }
                FootLockPhase::Locked => {
                    state.locked_duration = canonical_f32(state.locked_duration + dt);
                    state.raw_weight = 1.0;
                    if force_unlock {
                        state.force_unlocked = true;
                        state.hysteresis_timer = 0.0;
                        state.phase = FootLockPhase::Unlocking;
                        force_unlocks_this_step = force_unlocks_this_step.saturating_add(1);
                        state.raw_weight =
                            canonical_f32((state.raw_weight - cfg.blend_out_rate * dt).max(0.0));
                        if state.raw_weight <= WEIGHT_EPSILON {
                            state.reset();
                            state.last_raw_position = sample.foot_position;
                            state.last_velocity = sample.foot_velocity;
                        }
                    } else if want_unlock {
                        state.hysteresis_timer = canonical_f32(state.hysteresis_timer + dt);
                        if state.hysteresis_timer >= cfg.hysteresis_time_sec {
                            state.hysteresis_timer = 0.0;
                            state.phase = FootLockPhase::Unlocking;
                            state.raw_weight = canonical_f32(
                                (state.raw_weight - cfg.blend_out_rate * dt).max(0.0),
                            );
                            if state.raw_weight <= WEIGHT_EPSILON {
                                state.reset();
                                state.last_raw_position = sample.foot_position;
                                state.last_velocity = sample.foot_velocity;
                            }
                        }
                    } else {
                        state.hysteresis_timer = 0.0;
                    }
                    state.effective_weight = apply_blend_curve(state.raw_weight, cfg.blend_curve);
                }
                FootLockPhase::Unlocking => {
                    if want_lock && !state.force_unlocked {
                        state.hysteresis_timer = canonical_f32(state.hysteresis_timer + dt);
                        if state.hysteresis_timer >= cfg.hysteresis_time_sec {
                            state.anchor_position = sample.foot_position;
                            state.hysteresis_timer = 0.0;
                            state.phase = FootLockPhase::Locking;
                            state.raw_weight =
                                canonical_f32((state.raw_weight + cfg.blend_in_rate * dt).min(1.0));
                            if state.raw_weight >= 1.0 - WEIGHT_EPSILON {
                                state.raw_weight = 1.0;
                                state.phase = FootLockPhase::Locked;
                            }
                        } else {
                            state.raw_weight = canonical_f32(
                                (state.raw_weight - cfg.blend_out_rate * dt).max(0.0),
                            );
                            if state.raw_weight <= WEIGHT_EPSILON {
                                state.reset();
                                state.last_raw_position = sample.foot_position;
                                state.last_velocity = sample.foot_velocity;
                            }
                        }
                    } else {
                        state.hysteresis_timer = 0.0;
                        state.raw_weight =
                            canonical_f32((state.raw_weight - cfg.blend_out_rate * dt).max(0.0));
                        if state.raw_weight <= WEIGHT_EPSILON {
                            state.reset();
                            state.last_raw_position = sample.foot_position;
                            state.last_velocity = sample.foot_velocity;
                        }
                    }
                    state.effective_weight = apply_blend_curve(state.raw_weight, cfg.blend_curve);
                }
            }

            if state.phase == FootLockPhase::Locked {
                locked_count += 1;
            }

            let is_unlocked = state.phase == FootLockPhase::Unlocked;
            let weight = if is_unlocked {
                0.0
            } else {
                state.effective_weight
            };
            let target_position = if is_unlocked {
                sample.foot_position
            } else {
                let blended = sample.foot_position.lerp(state.anchor_position, weight);
                if blended.is_finite() {
                    canonical_vec3(blended)
                } else {
                    sample.foot_position
                }
            };
            let drift_distance = if is_unlocked {
                0.0
            } else {
                canonical_f32((sample.foot_position - state.anchor_position).length())
            };

            outputs.insert(
                foot_id,
                FootLockOutput {
                    foot_id,
                    phase: state.phase,
                    target_position,
                    anchor_position: state.anchor_position,
                    weight,
                    drift_distance,
                    force_unlocked: state.force_unlocked,
                },
            );
        }

        self.tick_count = self.tick_count.saturating_add(1);
        self.force_unlock_count = self
            .force_unlock_count
            .saturating_add(force_unlocks_this_step);

        let state_hash = self.state_hash();
        Ok(FootLockStepReport {
            tick_count: self.tick_count,
            outputs,
            locked_count,
            force_unlocks_this_step,
            state_hash,
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_solver_state_hash(
            FOOT_LOCKING_SNAPSHOT_VERSION,
            &self.config,
            &self.feet,
            self.tick_count,
            self.force_unlock_count,
        )
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> FootLockSnapshot {
        FootLockSnapshot {
            version: FOOT_LOCKING_SNAPSHOT_VERSION,
            config: self.config,
            feet: self.feet.clone(),
            tick_count: self.tick_count,
            force_unlock_count: self.force_unlock_count,
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &FootLockSnapshot) -> Result<(), FootLockError> {
        if snapshot.version != FOOT_LOCKING_SNAPSHOT_VERSION {
            return Err(FootLockError::SnapshotVersionMismatch {
                expected: FOOT_LOCKING_SNAPSHOT_VERSION,
                actual: snapshot.version,
            });
        }
        snapshot.config.validate()?;
        self.config = snapshot.config.canonicalized();
        self.feet = snapshot.feet.clone();
        self.tick_count = snapshot.tick_count;
        self.force_unlock_count = snapshot.force_unlock_count;
        Ok(())
    }
}

impl PieParticipant for FootLockingSolver {
    fn participant_name(&self) -> &'static str {
        "foot_locking_solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.capture_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset_all();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.feet = snapshot.feet;
            self.tick_count = snapshot.tick_count;
            self.force_unlock_count = snapshot.force_unlock_count;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use glam::Vec3;
    use unbound_engine_core::PieParticipant;

    use super::{
        FOOT_LOCKING_SNAPSHOT_VERSION, FootId, FootLockBlendCurve, FootLockConfig, FootLockError,
        FootLockPhase, FootLockSample, FootLockingSolver,
    };

    #[test]
    fn rejects_invalid_config_timestep_and_non_finite_samples() {
        let inverted_h = FootLockConfig {
            lock_height_threshold: 0.1,
            unlock_height_threshold: 0.05,
            ..FootLockConfig::default()
        };
        assert_eq!(
            FootLockingSolver::new(inverted_h),
            Err(FootLockError::InvertedThresholds {
                low_field: "lock_height_threshold",
                high_field: "unlock_height_threshold",
            })
        );

        let inverted_v = FootLockConfig {
            lock_speed_threshold: 2.0,
            unlock_speed_threshold: 1.0,
            ..FootLockConfig::default()
        };
        assert_eq!(
            FootLockingSolver::new(inverted_v),
            Err(FootLockError::InvertedThresholds {
                low_field: "lock_speed_threshold",
                high_field: "unlock_speed_threshold",
            })
        );

        let bad_rate = FootLockConfig {
            blend_in_rate: 0.0,
            ..FootLockConfig::default()
        };
        assert_eq!(
            FootLockingSolver::new(bad_rate),
            Err(FootLockError::InvalidRate {
                field: "blend_in_rate",
            })
        );

        let mut solver = FootLockingSolver::new(FootLockConfig::default()).expect("solver");
        let left = FootId::new(1);
        solver.register_foot(left).expect("reg left");
        assert_eq!(
            solver.register_foot(left),
            Err(FootLockError::DuplicateFootId { foot_id: left })
        );

        assert_eq!(
            solver.step(0.0, &BTreeMap::new()),
            Err(FootLockError::InvalidTimestep)
        );
        assert_eq!(
            solver.step(-0.016, &BTreeMap::new()),
            Err(FootLockError::InvalidTimestep)
        );
        assert_eq!(
            solver.step(f32::NAN, &BTreeMap::new()),
            Err(FootLockError::InvalidTimestep)
        );

        let mut bad_samples = BTreeMap::new();
        bad_samples.insert(left, FootLockSample::new(true, Vec3::NAN, Vec3::ZERO, 0.0));
        assert_eq!(
            solver.step(1.0 / 60.0, &bad_samples),
            Err(FootLockError::NonFiniteValue {
                field: "foot_position",
            })
        );

        let mut unknown_samples = BTreeMap::new();
        unknown_samples.insert(
            FootId::new(999),
            FootLockSample::new(true, Vec3::ZERO, Vec3::ZERO, 0.0),
        );
        assert_eq!(
            solver.step(1.0 / 60.0, &unknown_samples),
            Err(FootLockError::UnknownFootId {
                foot_id: FootId::new(999),
            })
        );
    }

    #[test]
    fn locks_holds_anchor_and_smoothly_unlocks_with_curve() {
        let cfg = FootLockConfig {
            hysteresis_time_sec: 0.02,
            blend_in_rate: 10.0,
            blend_out_rate: 10.0,
            blend_curve: FootLockBlendCurve::Linear,
            ..FootLockConfig::default()
        };
        let mut solver = FootLockingSolver::new(cfg).expect("solver");
        let left = FootId::new(1);
        solver.register_foot(left).expect("reg");

        let dt = 0.02_f32;
        let anchor = Vec3::new(1.0, 0.01, 2.0);
        let mut samples = BTreeMap::new();
        samples.insert(left, FootLockSample::new(true, anchor, Vec3::ZERO, 0.0));

        // First tick meets hysteresis_time_sec (0.02 >= 0.02) and enters Locking at weight 0.2.
        let r1 = solver.step(dt, &samples).expect("step 1");
        assert_eq!(r1.outputs[&left].phase, FootLockPhase::Locking);
        assert!((r1.outputs[&left].weight - 0.2).abs() <= 1e-5);
        assert_eq!(r1.outputs[&left].anchor_position, anchor);

        for _ in 0..4 {
            solver.step(dt, &samples).expect("ramp in");
        }
        let state = solver.foot_state(left).expect("state");
        assert_eq!(state.phase, FootLockPhase::Locked);
        assert!((state.effective_weight - 1.0).abs() <= 1e-5);

        // Move raw foot slightly while still grounded; anchor stays fixed.
        let drifted = anchor + Vec3::new(0.1, 0.0, 0.0);
        samples.insert(left, FootLockSample::new(true, drifted, Vec3::ZERO, 0.0));
        let r_locked = solver.step(dt, &samples).expect("locked drift");
        assert_eq!(r_locked.outputs[&left].phase, FootLockPhase::Locked);
        assert_eq!(r_locked.outputs[&left].target_position, anchor);

        // Release contact and confirm smooth unlock down to Unlocked.
        samples.insert(
            left,
            FootLockSample::new(false, anchor + Vec3::new(0.0, 0.2, 0.0), Vec3::ZERO, 0.0),
        );
        let mut saw_unlocking = false;
        for _ in 0..10 {
            let r = solver.step(dt, &samples).expect("unlock");
            if r.outputs[&left].phase == FootLockPhase::Unlocking {
                saw_unlocking = true;
            }
        }
        assert!(saw_unlocking);
        assert_eq!(
            solver.foot_state(left).expect("final").phase,
            FootLockPhase::Unlocked
        );
        assert_eq!(
            solver.foot_state(left).expect("final").effective_weight,
            0.0
        );
    }

    #[test]
    fn pie_participant_roundtrip_and_snapshot_version() {
        let mut solver = FootLockingSolver::new(FootLockConfig::default()).expect("solver");
        let left = FootId::new(1);
        solver.register_foot(left).expect("reg");

        let pre_hash = PieParticipant::state_hash(&solver);
        solver.capture_pie_snapshot();

        let mut samples = BTreeMap::new();
        samples.insert(
            left,
            FootLockSample::new(true, Vec3::new(0.5, 0.0, 0.5), Vec3::ZERO, 0.0),
        );
        for _ in 0..20 {
            solver.step(1.0 / 60.0, &samples).expect("pie step");
        }
        assert_ne!(PieParticipant::state_hash(&solver), pre_hash);

        let snap = solver.capture_snapshot();
        assert_eq!(snap.version(), FOOT_LOCKING_SNAPSHOT_VERSION);
        assert_eq!(snap.state_hash(), solver.state_hash());

        solver.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&solver), pre_hash);
        assert_eq!(solver.tick_count(), 0);
        assert_eq!(solver.force_unlock_count(), 0);
        assert_eq!(
            solver.foot_state(left).expect("state").phase,
            FootLockPhase::Unlocked
        );
        assert_eq!(
            solver.foot_state(left).expect("state").anchor_position,
            Vec3::ZERO
        );
    }
}
