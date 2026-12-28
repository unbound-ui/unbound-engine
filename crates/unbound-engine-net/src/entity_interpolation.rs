use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

use crate::interest_management::{NetEntityId, QuantizedPosition};
use crate::types::PPM_SCALE;

pub const ENTITY_INTERPOLATION_HASH_DOMAIN: &[u8] = b"unbound-engine-net::entity_interpolation::v1";
pub const DEFAULT_INTERP_DELAY_TICKS: u32 = 2;
pub const MAX_ALLOWED_INTERP_DELAY_TICKS: u32 = 64;
pub const DEFAULT_SNAPSHOT_CAPACITY_PER_ENTITY: usize = 16;
pub const MIN_SNAPSHOT_CAPACITY_PER_ENTITY: usize = 2;
pub const MAX_SNAPSHOT_CAPACITY_PER_ENTITY: usize = 128;
pub const DEFAULT_MAX_INTERPOLATED_ENTITIES: usize = 1_024;
pub const MAX_ALLOWED_INTERPOLATED_ENTITIES: usize = 65_536;
pub const DEFAULT_SNAP_THRESHOLD_MM: u64 = 5_000;
pub const DEFAULT_MAX_EXTRAPOLATION_TICKS: u32 = 6;
pub const MAX_ALLOWED_EXTRAPOLATION_TICKS: u32 = 64;
pub const DEFAULT_ERROR_DECAY_PPM_PER_TICK: u32 = 350_000;
pub const DEFAULT_ERROR_EPSILON_MM: u64 = 2;
pub const MAX_INTERPOLATION_COORD_MM: i64 = 1_000_000_000;
pub const MAX_INTERPOLATION_VELOCITY_MM_PER_TICK: i64 = 10_000_000;
pub const YAW_FULL_CIRCLE_MDEG: i32 = 360_000;
pub const YAW_HALF_CIRCLE_MDEG: i32 = 180_000;
pub const MAX_YAW_RATE_MDEG_PER_TICK: i32 = 180_000;
const MAX_HERMITE_DT_TICKS: u64 = 1_024;
const YAW_ERROR_EPSILON_MDEG: i32 = 10;
const MAX_DECAY_WHOLE_STEPS: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityInterpolationError {
    InvalidConfig {
        field: &'static str,
        reason: String,
    },
    InvalidSnapshot {
        field: &'static str,
        reason: String,
    },
    InvalidRenderTime {
        field: &'static str,
        reason: String,
    },
    EntityCapacityExceeded {
        entity_id: NetEntityId,
        max_tracked_entities: usize,
    },
}

impl fmt::Display for EntityInterpolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid entity interpolation config field `{field}`: {reason}"
                )
            }
            Self::InvalidSnapshot { field, reason } => {
                write!(
                    f,
                    "invalid entity interpolation snapshot field `{field}`: {reason}"
                )
            }
            Self::InvalidRenderTime { field, reason } => {
                write!(
                    f,
                    "invalid entity interpolation render time field `{field}`: {reason}"
                )
            }
            Self::EntityCapacityExceeded {
                entity_id,
                max_tracked_entities,
            } => write!(
                f,
                "cannot track entity {entity_id}: max_tracked_entities={max_tracked_entities} reached"
            ),
        }
    }
}

impl Error for EntityInterpolationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InterpolationMode {
    Linear,
    #[default]
    Hermite,
}

impl InterpolationMode {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Linear => 0,
            Self::Hermite => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotIngestVerdict {
    Appended,
    InsertedOutOfOrder,
    DuplicateTickIgnored,
    DroppedTooOld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterpolationSampleState {
    Interpolated,
    Extrapolated,
    Stale,
    Snapped,
    ClampedToOldest,
}

impl InterpolationSampleState {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Interpolated => 0,
            Self::Extrapolated => 1,
            Self::Stale => 2,
            Self::Snapped => 3,
            Self::ClampedToOldest => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct QuantizedVelocity {
    pub vx: i64,
    pub vy: i64,
    pub vz: i64,
}

impl QuantizedVelocity {
    pub const ZERO: Self = Self {
        vx: 0,
        vy: 0,
        vz: 0,
    };

    #[must_use]
    pub const fn new(vx: i64, vy: i64, vz: i64) -> Self {
        Self { vx, vy, vz }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_i64(self.vx);
        hasher.write_i64(self.vy);
        hasher.write_i64(self.vz);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityPoseSnapshot {
    pub tick: u64,
    pub position_mm: QuantizedPosition,
    pub velocity_mm_per_tick: QuantizedVelocity,
    pub yaw_mdeg: i32,
    pub yaw_rate_mdeg_per_tick: i32,
}

impl EntityPoseSnapshot {
    #[must_use]
    pub const fn new(
        tick: u64,
        position_mm: QuantizedPosition,
        velocity_mm_per_tick: QuantizedVelocity,
        yaw_mdeg: i32,
        yaw_rate_mdeg_per_tick: i32,
    ) -> Self {
        Self {
            tick,
            position_mm,
            velocity_mm_per_tick,
            yaw_mdeg,
            yaw_rate_mdeg_per_tick,
        }
    }

    fn validate(&self) -> Result<(), EntityInterpolationError> {
        validate_coord("position_mm.x", self.position_mm.x)?;
        validate_coord("position_mm.y", self.position_mm.y)?;
        validate_coord("position_mm.z", self.position_mm.z)?;
        validate_velocity("velocity_mm_per_tick.vx", self.velocity_mm_per_tick.vx)?;
        validate_velocity("velocity_mm_per_tick.vy", self.velocity_mm_per_tick.vy)?;
        validate_velocity("velocity_mm_per_tick.vz", self.velocity_mm_per_tick.vz)?;
        if self.yaw_rate_mdeg_per_tick.abs() > MAX_YAW_RATE_MDEG_PER_TICK {
            return Err(EntityInterpolationError::InvalidSnapshot {
                field: "yaw_rate_mdeg_per_tick",
                reason: format!(
                    "must be within +/-{MAX_YAW_RATE_MDEG_PER_TICK}, got {}",
                    self.yaw_rate_mdeg_per_tick
                ),
            });
        }
        Ok(())
    }

    #[must_use]
    fn normalized(self) -> Self {
        Self {
            tick: self.tick,
            position_mm: self.position_mm,
            velocity_mm_per_tick: self.velocity_mm_per_tick,
            yaw_mdeg: wrap_yaw_mdeg(self.yaw_mdeg),
            yaw_rate_mdeg_per_tick: self.yaw_rate_mdeg_per_tick,
        }
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.tick);
        write_position_blake3(hasher, self.position_mm);
        self.velocity_mm_per_tick.write_blake3(hasher);
        hasher.write_i32(self.yaw_mdeg);
        hasher.write_i32(self.yaw_rate_mdeg_per_tick);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityInterpolationConfig {
    pub interp_delay_ticks: u32,
    pub snapshot_capacity_per_entity: usize,
    pub max_tracked_entities: usize,
    pub interpolation_mode: InterpolationMode,
    pub snap_threshold_mm: u64,
    pub max_extrapolation_ticks: u32,
    pub error_decay_ppm_per_tick: u32,
    pub error_epsilon_mm: u64,
}

impl Default for EntityInterpolationConfig {
    fn default() -> Self {
        Self {
            interp_delay_ticks: DEFAULT_INTERP_DELAY_TICKS,
            snapshot_capacity_per_entity: DEFAULT_SNAPSHOT_CAPACITY_PER_ENTITY,
            max_tracked_entities: DEFAULT_MAX_INTERPOLATED_ENTITIES,
            interpolation_mode: InterpolationMode::Hermite,
            snap_threshold_mm: DEFAULT_SNAP_THRESHOLD_MM,
            max_extrapolation_ticks: DEFAULT_MAX_EXTRAPOLATION_TICKS,
            error_decay_ppm_per_tick: DEFAULT_ERROR_DECAY_PPM_PER_TICK,
            error_epsilon_mm: DEFAULT_ERROR_EPSILON_MM,
        }
    }
}

impl EntityInterpolationConfig {
    pub fn validate(&self) -> Result<(), EntityInterpolationError> {
        if self.interp_delay_ticks > MAX_ALLOWED_INTERP_DELAY_TICKS {
            return Err(EntityInterpolationError::InvalidConfig {
                field: "interp_delay_ticks",
                reason: format!(
                    "must be <= {MAX_ALLOWED_INTERP_DELAY_TICKS}, got {}",
                    self.interp_delay_ticks
                ),
            });
        }
        if self.snapshot_capacity_per_entity < MIN_SNAPSHOT_CAPACITY_PER_ENTITY
            || self.snapshot_capacity_per_entity > MAX_SNAPSHOT_CAPACITY_PER_ENTITY
        {
            return Err(EntityInterpolationError::InvalidConfig {
                field: "snapshot_capacity_per_entity",
                reason: format!(
                    "must be in {MIN_SNAPSHOT_CAPACITY_PER_ENTITY}..={MAX_SNAPSHOT_CAPACITY_PER_ENTITY}, got {}",
                    self.snapshot_capacity_per_entity
                ),
            });
        }
        if self.max_tracked_entities == 0
            || self.max_tracked_entities > MAX_ALLOWED_INTERPOLATED_ENTITIES
        {
            return Err(EntityInterpolationError::InvalidConfig {
                field: "max_tracked_entities",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_INTERPOLATED_ENTITIES}, got {}",
                    self.max_tracked_entities
                ),
            });
        }
        if self.snap_threshold_mm == 0
            || self.snap_threshold_mm > (MAX_INTERPOLATION_COORD_MM as u64).saturating_mul(2)
        {
            return Err(EntityInterpolationError::InvalidConfig {
                field: "snap_threshold_mm",
                reason: format!(
                    "must be in 1..={}, got {}",
                    (MAX_INTERPOLATION_COORD_MM as u64).saturating_mul(2),
                    self.snap_threshold_mm
                ),
            });
        }
        if self.max_extrapolation_ticks > MAX_ALLOWED_EXTRAPOLATION_TICKS {
            return Err(EntityInterpolationError::InvalidConfig {
                field: "max_extrapolation_ticks",
                reason: format!(
                    "must be <= {MAX_ALLOWED_EXTRAPOLATION_TICKS}, got {}",
                    self.max_extrapolation_ticks
                ),
            });
        }
        if self.error_decay_ppm_per_tick == 0 || self.error_decay_ppm_per_tick > PPM_SCALE {
            return Err(EntityInterpolationError::InvalidConfig {
                field: "error_decay_ppm_per_tick",
                reason: format!(
                    "must be in 1..={PPM_SCALE}, got {}",
                    self.error_decay_ppm_per_tick
                ),
            });
        }
        if self.error_epsilon_mm > self.snap_threshold_mm {
            return Err(EntityInterpolationError::InvalidConfig {
                field: "error_epsilon_mm",
                reason: format!(
                    "must be <= snap_threshold_mm ({}), got {}",
                    self.snap_threshold_mm, self.error_epsilon_mm
                ),
            });
        }
        Ok(())
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.interp_delay_ticks);
        hasher.write_u64(self.snapshot_capacity_per_entity as u64);
        hasher.write_u64(self.max_tracked_entities as u64);
        hasher.write_u32(self.interpolation_mode.discriminant());
        hasher.write_u64(self.snap_threshold_mm);
        hasher.write_u32(self.max_extrapolation_ticks);
        hasher.write_u32(self.error_decay_ppm_per_tick);
        hasher.write_u64(self.error_epsilon_mm);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterpolatedEntityPose {
    pub entity_id: NetEntityId,
    pub render_tick: u64,
    pub subtick_ppm: u32,
    pub target_tick: u64,
    pub target_subtick_ppm: u32,
    pub position_mm: QuantizedPosition,
    pub velocity_mm_per_tick: QuantizedVelocity,
    pub yaw_mdeg: i32,
    pub state: InterpolationSampleState,
    pub extrapolation_ppm: u64,
    pub residual_error_mm: QuantizedPosition,
    pub residual_yaw_error_mdeg: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterpolationTelemetry {
    pub tracked_entity_count: usize,
    pub total_buffered_snapshots: usize,
    pub active_extrapolating_entities: usize,
    pub stale_entities: usize,
    pub active_correcting_entities: usize,
    pub accepted_snapshots: u64,
    pub out_of_order_snapshots: u64,
    pub duplicate_snapshots: u64,
    pub dropped_too_old_snapshots: u64,
    pub evicted_snapshots: u64,
    pub interpolated_samples: u64,
    pub extrapolated_samples: u64,
    pub stale_samples: u64,
    pub snapped_samples: u64,
    pub clamped_oldest_samples: u64,
    pub correction_triggered_count: u64,
    pub correction_converged_count: u64,
    pub max_observed_extrapolation_ppm: u64,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct EntityInterpolationTrack {
    snapshots: VecDeque<EntityPoseSnapshot>,
    last_sample_time_ppm: Option<u128>,
    last_output_position_mm: Option<QuantizedPosition>,
    last_output_yaw_mdeg: Option<i32>,
    last_state: Option<InterpolationSampleState>,
    pending_reconciliation: bool,
    correction_offset_mm: QuantizedPosition,
    correction_yaw_mdeg: i32,
}

impl EntityInterpolationTrack {
    #[must_use]
    fn has_active_correction(&self) -> bool {
        self.correction_offset_mm != QuantizedPosition::new(0, 0, 0)
            || self.correction_yaw_mdeg != 0
    }

    fn clear_correction(&mut self) {
        self.correction_offset_mm = QuantizedPosition::new(0, 0, 0);
        self.correction_yaw_mdeg = 0;
        self.pending_reconciliation = false;
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.snapshots.len() as u64);
        for snapshot in &self.snapshots {
            snapshot.write_blake3(hasher);
        }
        match self.last_sample_time_ppm {
            Some(time_ppm) => {
                hasher.write_bool(true);
                hasher.write_u64((time_ppm >> 64) as u64);
                hasher.write_u64(time_ppm as u64);
            }
            None => hasher.write_bool(false),
        }
        match self.last_output_position_mm {
            Some(pos) => {
                hasher.write_bool(true);
                write_position_blake3(hasher, pos);
            }
            None => hasher.write_bool(false),
        }
        match self.last_output_yaw_mdeg {
            Some(yaw) => {
                hasher.write_bool(true);
                hasher.write_i32(yaw);
            }
            None => hasher.write_bool(false),
        }
        match self.last_state {
            Some(state) => {
                hasher.write_bool(true);
                hasher.write_u32(state.discriminant());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_bool(self.pending_reconciliation);
        write_position_blake3(hasher, self.correction_offset_mm);
        hasher.write_i32(self.correction_yaw_mdeg);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct InterpolationRuntimeState {
    tracks: BTreeMap<NetEntityId, EntityInterpolationTrack>,
    accepted_snapshots: u64,
    out_of_order_snapshots: u64,
    duplicate_snapshots: u64,
    dropped_too_old_snapshots: u64,
    evicted_snapshots: u64,
    interpolated_samples: u64,
    extrapolated_samples: u64,
    stale_samples: u64,
    snapped_samples: u64,
    clamped_oldest_samples: u64,
    correction_triggered_count: u64,
    correction_converged_count: u64,
    max_observed_extrapolation_ppm: u64,
}

impl InterpolationRuntimeState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.accepted_snapshots);
        hasher.write_u64(self.out_of_order_snapshots);
        hasher.write_u64(self.duplicate_snapshots);
        hasher.write_u64(self.dropped_too_old_snapshots);
        hasher.write_u64(self.evicted_snapshots);
        hasher.write_u64(self.interpolated_samples);
        hasher.write_u64(self.extrapolated_samples);
        hasher.write_u64(self.stale_samples);
        hasher.write_u64(self.snapped_samples);
        hasher.write_u64(self.clamped_oldest_samples);
        hasher.write_u64(self.correction_triggered_count);
        hasher.write_u64(self.correction_converged_count);
        hasher.write_u64(self.max_observed_extrapolation_ppm);
        hasher.write_u64(self.tracks.len() as u64);
        for (&entity_id, track) in &self.tracks {
            hasher.write_u64(entity_id.raw());
            track.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone)]
struct EntityInterpolationPieSnapshot {
    config: EntityInterpolationConfig,
    runtime: InterpolationRuntimeState,
}

#[derive(Debug, Clone, Default)]
pub struct EntityInterpolationBuffer {
    config: EntityInterpolationConfig,
    runtime: InterpolationRuntimeState,
    pie_snapshot: Option<Box<EntityInterpolationPieSnapshot>>,
}

impl EntityInterpolationBuffer {
    pub fn new(config: EntityInterpolationConfig) -> Result<Self, EntityInterpolationError> {
        config.validate()?;
        Ok(Self {
            config,
            runtime: InterpolationRuntimeState::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> EntityInterpolationConfig {
        self.config
    }

    pub fn set_config(
        &mut self,
        config: EntityInterpolationConfig,
    ) -> Result<(), EntityInterpolationError> {
        config.validate()?;
        self.config = config;
        for track in self.runtime.tracks.values_mut() {
            while track.snapshots.len() > config.snapshot_capacity_per_entity {
                let _ = track.snapshots.pop_front();
                self.runtime.evicted_snapshots = self.runtime.evicted_snapshots.saturating_add(1);
            }
        }
        Ok(())
    }

    pub fn reset(&mut self) {
        self.runtime = InterpolationRuntimeState::default();
    }

    #[must_use]
    pub fn tracked_entity_count(&self) -> usize {
        self.runtime.tracks.len()
    }

    #[must_use]
    pub fn snapshot_count(&self, entity_id: NetEntityId) -> usize {
        self.runtime
            .tracks
            .get(&entity_id)
            .map_or(0, |track| track.snapshots.len())
    }

    #[must_use]
    pub fn latest_snapshot(&self, entity_id: NetEntityId) -> Option<EntityPoseSnapshot> {
        self.runtime
            .tracks
            .get(&entity_id)
            .and_then(|track| track.snapshots.back().copied())
    }

    pub fn remove_entity(&mut self, entity_id: NetEntityId) -> bool {
        self.runtime.tracks.remove(&entity_id).is_some()
    }

    pub fn push_snapshot(
        &mut self,
        entity_id: NetEntityId,
        snapshot: EntityPoseSnapshot,
    ) -> Result<SnapshotIngestVerdict, EntityInterpolationError> {
        snapshot.validate()?;
        let normalized = snapshot.normalized();

        if !self.runtime.tracks.contains_key(&entity_id)
            && self.runtime.tracks.len() >= self.config.max_tracked_entities
        {
            return Err(EntityInterpolationError::EntityCapacityExceeded {
                entity_id,
                max_tracked_entities: self.config.max_tracked_entities,
            });
        }

        let capacity = self.config.snapshot_capacity_per_entity;
        let track = self.runtime.tracks.entry(entity_id).or_default();

        if track.snapshots.is_empty() {
            track.snapshots.push_back(normalized);
            self.runtime.accepted_snapshots = self.runtime.accepted_snapshots.saturating_add(1);
            return Ok(SnapshotIngestVerdict::Appended);
        }

        let Some(latest) = track.snapshots.back().copied() else {
            track.snapshots.push_back(normalized);
            self.runtime.accepted_snapshots = self.runtime.accepted_snapshots.saturating_add(1);
            return Ok(SnapshotIngestVerdict::Appended);
        };

        if normalized.tick > latest.tick {
            if track.snapshots.len() >= capacity {
                let _ = track.snapshots.pop_front();
                self.runtime.evicted_snapshots = self.runtime.evicted_snapshots.saturating_add(1);
            }
            track.snapshots.push_back(normalized);
            if track.last_output_position_mm.is_some() {
                track.pending_reconciliation = true;
            }
            self.runtime.accepted_snapshots = self.runtime.accepted_snapshots.saturating_add(1);
            return Ok(SnapshotIngestVerdict::Appended);
        }

        if normalized.tick == latest.tick {
            self.runtime.duplicate_snapshots = self.runtime.duplicate_snapshots.saturating_add(1);
            return Ok(SnapshotIngestVerdict::DuplicateTickIgnored);
        }

        if track
            .snapshots
            .iter()
            .any(|existing| existing.tick == normalized.tick)
        {
            self.runtime.duplicate_snapshots = self.runtime.duplicate_snapshots.saturating_add(1);
            return Ok(SnapshotIngestVerdict::DuplicateTickIgnored);
        }

        if track.snapshots.len() >= capacity
            && track
                .snapshots
                .front()
                .is_some_and(|oldest| normalized.tick < oldest.tick)
        {
            self.runtime.dropped_too_old_snapshots =
                self.runtime.dropped_too_old_snapshots.saturating_add(1);
            return Ok(SnapshotIngestVerdict::DroppedTooOld);
        }

        let insert_idx = track
            .snapshots
            .iter()
            .position(|existing| existing.tick > normalized.tick)
            .unwrap_or(track.snapshots.len());
        track.snapshots.insert(insert_idx, normalized);
        if track.snapshots.len() > capacity {
            let _ = track.snapshots.pop_front();
            self.runtime.evicted_snapshots = self.runtime.evicted_snapshots.saturating_add(1);
        }
        if track.last_output_position_mm.is_some() {
            track.pending_reconciliation = true;
        }
        self.runtime.accepted_snapshots = self.runtime.accepted_snapshots.saturating_add(1);
        self.runtime.out_of_order_snapshots = self.runtime.out_of_order_snapshots.saturating_add(1);
        Ok(SnapshotIngestVerdict::InsertedOutOfOrder)
    }

    pub fn peek_entity(
        &self,
        entity_id: NetEntityId,
        render_tick: u64,
        subtick_ppm: u32,
    ) -> Result<Option<InterpolatedEntityPose>, EntityInterpolationError> {
        let (_render_time_ppm, target_time_ppm) = compute_render_and_target_time(
            render_tick,
            subtick_ppm,
            self.config.interp_delay_ticks,
        )?;
        let Some(track) = self.runtime.tracks.get(&entity_id) else {
            return Ok(None);
        };
        let Some(raw) = evaluate_track_raw(&track.snapshots, target_time_ppm, self.config) else {
            return Ok(None);
        };
        let target_tick = (target_time_ppm / u128::from(PPM_SCALE)) as u64;
        let target_subtick_ppm = (target_time_ppm % u128::from(PPM_SCALE)) as u32;
        Ok(Some(InterpolatedEntityPose {
            entity_id,
            render_tick,
            subtick_ppm,
            target_tick,
            target_subtick_ppm,
            position_mm: add_position_clamped(raw.position_mm, track.correction_offset_mm),
            velocity_mm_per_tick: raw.velocity_mm_per_tick,
            yaw_mdeg: wrap_yaw_mdeg(raw.yaw_mdeg.saturating_add(track.correction_yaw_mdeg)),
            state: raw.state,
            extrapolation_ppm: raw.extrapolation_ppm,
            residual_error_mm: track.correction_offset_mm,
            residual_yaw_error_mdeg: track.correction_yaw_mdeg,
        }))
    }

    pub fn sample_entity(
        &mut self,
        entity_id: NetEntityId,
        render_tick: u64,
        subtick_ppm: u32,
    ) -> Result<Option<InterpolatedEntityPose>, EntityInterpolationError> {
        let (render_time_ppm, target_time_ppm) = compute_render_and_target_time(
            render_tick,
            subtick_ppm,
            self.config.interp_delay_ticks,
        )?;

        let config = self.config;
        let Some(track) = self.runtime.tracks.get_mut(&entity_id) else {
            return Ok(None);
        };
        let Some(mut raw) = evaluate_track_raw(&track.snapshots, target_time_ppm, config) else {
            return Ok(None);
        };

        let delta_time_ppm = track
            .last_sample_time_ppm
            .map_or(0, |prev| render_time_ppm.saturating_sub(prev));

        if raw.state == InterpolationSampleState::Snapped {
            track.clear_correction();
        } else if track.pending_reconciliation {
            track.pending_reconciliation = false;
            if let (Some(prev_pos), Some(prev_yaw)) =
                (track.last_output_position_mm, track.last_output_yaw_mdeg)
            {
                let should_reconcile = matches!(
                    track.last_state,
                    Some(InterpolationSampleState::Extrapolated | InterpolationSampleState::Stale)
                );
                if should_reconcile {
                    let dist_sq = prev_pos.distance_squared(raw.position_mm);
                    let snap_sq = u128::from(config.snap_threshold_mm)
                        .saturating_mul(u128::from(config.snap_threshold_mm));
                    if dist_sq > snap_sq {
                        raw.state = InterpolationSampleState::Snapped;
                        track.clear_correction();
                    } else {
                        let err_pos = sub_position_saturated(prev_pos, raw.position_mm);
                        let err_yaw = shortest_arc_delta_mdeg(raw.yaw_mdeg, prev_yaw);
                        let cheb = err_pos.chebyshev_distance(QuantizedPosition::new(0, 0, 0));
                        if cheb > u128::from(config.error_epsilon_mm)
                            || err_yaw.abs() > YAW_ERROR_EPSILON_MDEG
                        {
                            track.correction_offset_mm = err_pos;
                            track.correction_yaw_mdeg = err_yaw;
                            self.runtime.correction_triggered_count =
                                self.runtime.correction_triggered_count.saturating_add(1);
                        } else {
                            track.clear_correction();
                        }
                    }
                }
            }
        }

        if track.has_active_correction() && delta_time_ppm > 0 {
            let converged = decay_correction(
                &mut track.correction_offset_mm,
                &mut track.correction_yaw_mdeg,
                delta_time_ppm,
                config.error_decay_ppm_per_tick,
                config.error_epsilon_mm,
            );
            if converged {
                self.runtime.correction_converged_count =
                    self.runtime.correction_converged_count.saturating_add(1);
            }
        }

        let final_position = add_position_clamped(raw.position_mm, track.correction_offset_mm);
        let final_yaw = wrap_yaw_mdeg(raw.yaw_mdeg.saturating_add(track.correction_yaw_mdeg));

        track.last_sample_time_ppm = Some(render_time_ppm);
        track.last_output_position_mm = Some(final_position);
        track.last_output_yaw_mdeg = Some(final_yaw);
        track.last_state = Some(raw.state);

        match raw.state {
            InterpolationSampleState::Interpolated => {
                self.runtime.interpolated_samples =
                    self.runtime.interpolated_samples.saturating_add(1);
            }
            InterpolationSampleState::Extrapolated => {
                self.runtime.extrapolated_samples =
                    self.runtime.extrapolated_samples.saturating_add(1);
            }
            InterpolationSampleState::Stale => {
                self.runtime.stale_samples = self.runtime.stale_samples.saturating_add(1);
            }
            InterpolationSampleState::Snapped => {
                self.runtime.snapped_samples = self.runtime.snapped_samples.saturating_add(1);
            }
            InterpolationSampleState::ClampedToOldest => {
                self.runtime.clamped_oldest_samples =
                    self.runtime.clamped_oldest_samples.saturating_add(1);
            }
        }
        if raw.extrapolation_ppm > self.runtime.max_observed_extrapolation_ppm {
            self.runtime.max_observed_extrapolation_ppm = raw.extrapolation_ppm;
        }

        let target_tick = (target_time_ppm / u128::from(PPM_SCALE)) as u64;
        let target_subtick_ppm = (target_time_ppm % u128::from(PPM_SCALE)) as u32;
        Ok(Some(InterpolatedEntityPose {
            entity_id,
            render_tick,
            subtick_ppm,
            target_tick,
            target_subtick_ppm,
            position_mm: final_position,
            velocity_mm_per_tick: raw.velocity_mm_per_tick,
            yaw_mdeg: final_yaw,
            state: raw.state,
            extrapolation_ppm: raw.extrapolation_ppm,
            residual_error_mm: track.correction_offset_mm,
            residual_yaw_error_mdeg: track.correction_yaw_mdeg,
        }))
    }

    pub fn sample_all(
        &mut self,
        render_tick: u64,
        subtick_ppm: u32,
    ) -> Result<Vec<InterpolatedEntityPose>, EntityInterpolationError> {
        let _ = compute_render_and_target_time(
            render_tick,
            subtick_ppm,
            self.config.interp_delay_ticks,
        )?;
        let entity_ids: Vec<NetEntityId> = self.runtime.tracks.keys().copied().collect();
        let mut results = Vec::with_capacity(entity_ids.len());
        for entity_id in entity_ids {
            if let Some(pose) = self.sample_entity(entity_id, render_tick, subtick_ppm)? {
                results.push(pose);
            }
        }
        Ok(results)
    }

    #[must_use]
    pub fn telemetry(&self) -> InterpolationTelemetry {
        let mut total_buffered_snapshots = 0usize;
        let mut active_extrapolating_entities = 0usize;
        let mut stale_entities = 0usize;
        let mut active_correcting_entities = 0usize;

        for track in self.runtime.tracks.values() {
            total_buffered_snapshots =
                total_buffered_snapshots.saturating_add(track.snapshots.len());
            match track.last_state {
                Some(InterpolationSampleState::Extrapolated) => {
                    active_extrapolating_entities = active_extrapolating_entities.saturating_add(1);
                }
                Some(InterpolationSampleState::Stale) => {
                    stale_entities = stale_entities.saturating_add(1);
                }
                _ => {}
            }
            if track.has_active_correction() {
                active_correcting_entities = active_correcting_entities.saturating_add(1);
            }
        }

        InterpolationTelemetry {
            tracked_entity_count: self.runtime.tracks.len(),
            total_buffered_snapshots,
            active_extrapolating_entities,
            stale_entities,
            active_correcting_entities,
            accepted_snapshots: self.runtime.accepted_snapshots,
            out_of_order_snapshots: self.runtime.out_of_order_snapshots,
            duplicate_snapshots: self.runtime.duplicate_snapshots,
            dropped_too_old_snapshots: self.runtime.dropped_too_old_snapshots,
            evicted_snapshots: self.runtime.evicted_snapshots,
            interpolated_samples: self.runtime.interpolated_samples,
            extrapolated_samples: self.runtime.extrapolated_samples,
            stale_samples: self.runtime.stale_samples,
            snapped_samples: self.runtime.snapped_samples,
            clamped_oldest_samples: self.runtime.clamped_oldest_samples,
            correction_triggered_count: self.runtime.correction_triggered_count,
            correction_converged_count: self.runtime.correction_converged_count,
            max_observed_extrapolation_ppm: self.runtime.max_observed_extrapolation_ppm,
            state_hash: self.state_hash(),
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(ENTITY_INTERPOLATION_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        self.runtime.write_blake3(&mut hasher);
        hasher.finalize()
    }
}

impl PieParticipant for EntityInterpolationBuffer {
    fn participant_name(&self) -> &'static str {
        "net_entity_interpolation"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(EntityInterpolationPieSnapshot {
            config: self.config,
            runtime: self.runtime.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.runtime = snapshot.runtime;
        } else {
            self.reset();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[derive(Debug, Clone, Copy)]
struct RawEvaluatedPose {
    position_mm: QuantizedPosition,
    velocity_mm_per_tick: QuantizedVelocity,
    yaw_mdeg: i32,
    state: InterpolationSampleState,
    extrapolation_ppm: u64,
}

fn evaluate_track_raw(
    snapshots: &VecDeque<EntityPoseSnapshot>,
    target_time_ppm: u128,
    config: EntityInterpolationConfig,
) -> Option<RawEvaluatedPose> {
    let first = *snapshots.front()?;
    let last = *snapshots.back()?;
    let ppm = u128::from(PPM_SCALE);
    let first_time_ppm = u128::from(first.tick).saturating_mul(ppm);
    let last_time_ppm = u128::from(last.tick).saturating_mul(ppm);

    if target_time_ppm <= first_time_ppm {
        let state = if target_time_ppm == first_time_ppm {
            InterpolationSampleState::Interpolated
        } else {
            InterpolationSampleState::ClampedToOldest
        };
        return Some(RawEvaluatedPose {
            position_mm: first.position_mm,
            velocity_mm_per_tick: first.velocity_mm_per_tick,
            yaw_mdeg: first.yaw_mdeg,
            state,
            extrapolation_ppm: 0,
        });
    }

    if target_time_ppm > last_time_ppm {
        let extrap_ppm = target_time_ppm.saturating_sub(last_time_ppm);
        let max_extrap_ppm = u128::from(config.max_extrapolation_ticks).saturating_mul(ppm);
        let is_stale = extrap_ppm > max_extrap_ppm;
        let clamped_extrap_ppm = extrap_ppm.min(max_extrap_ppm);
        let position_mm = extrapolate_position(
            last.position_mm,
            last.velocity_mm_per_tick,
            clamped_extrap_ppm,
        );
        let yaw_delta = div_round_i128(
            i128::from(last.yaw_rate_mdeg_per_tick).saturating_mul(clamped_extrap_ppm as i128),
            i128::from(PPM_SCALE),
        );
        let yaw_mdeg = wrap_yaw_mdeg_i128(i128::from(last.yaw_mdeg).saturating_add(yaw_delta));
        let velocity_mm_per_tick = if is_stale {
            QuantizedVelocity::ZERO
        } else {
            last.velocity_mm_per_tick
        };
        let state = if is_stale {
            InterpolationSampleState::Stale
        } else {
            InterpolationSampleState::Extrapolated
        };
        let reported_extrap = u64::try_from(extrap_ppm).unwrap_or(u64::MAX);
        return Some(RawEvaluatedPose {
            position_mm,
            velocity_mm_per_tick,
            yaw_mdeg,
            state,
            extrapolation_ppm: reported_extrap,
        });
    }

    let mut upper_idx = 0usize;
    for (idx, snap) in snapshots.iter().enumerate() {
        let snap_time = u128::from(snap.tick).saturating_mul(ppm);
        if snap_time >= target_time_ppm {
            upper_idx = idx;
            break;
        }
    }

    if upper_idx == 0 {
        return Some(RawEvaluatedPose {
            position_mm: first.position_mm,
            velocity_mm_per_tick: first.velocity_mm_per_tick,
            yaw_mdeg: first.yaw_mdeg,
            state: InterpolationSampleState::Interpolated,
            extrapolation_ppm: 0,
        });
    }

    let s0 = snapshots[upper_idx - 1];
    let s1 = snapshots[upper_idx];
    let t0 = u128::from(s0.tick).saturating_mul(ppm);
    let dt_ticks = s1.tick.saturating_sub(s0.tick).max(1);
    let dt_ppm = u128::from(dt_ticks).saturating_mul(ppm);
    let elapsed_ppm = target_time_ppm.saturating_sub(t0);
    let alpha_ppm = div_round_u128(elapsed_ppm.saturating_mul(ppm), dt_ppm).min(ppm) as u64;

    let dist_sq = s0.position_mm.distance_squared(s1.position_mm);
    let snap_sq =
        u128::from(config.snap_threshold_mm).saturating_mul(u128::from(config.snap_threshold_mm));
    if dist_sq > snap_sq && alpha_ppm > 0 {
        return Some(RawEvaluatedPose {
            position_mm: s1.position_mm,
            velocity_mm_per_tick: s1.velocity_mm_per_tick,
            yaw_mdeg: s1.yaw_mdeg,
            state: InterpolationSampleState::Snapped,
            extrapolation_ppm: 0,
        });
    }

    let (position_mm, velocity_mm_per_tick) = match config.interpolation_mode {
        InterpolationMode::Linear => (
            lerp_position_ppm(s0.position_mm, s1.position_mm, alpha_ppm),
            lerp_velocity_ppm(s0.velocity_mm_per_tick, s1.velocity_mm_per_tick, alpha_ppm),
        ),
        InterpolationMode::Hermite => hermite_pose_ppm(s0, s1, dt_ticks, alpha_ppm),
    };
    let yaw_mdeg = lerp_yaw_mdeg_ppm(s0.yaw_mdeg, s1.yaw_mdeg, alpha_ppm);

    Some(RawEvaluatedPose {
        position_mm,
        velocity_mm_per_tick,
        yaw_mdeg,
        state: InterpolationSampleState::Interpolated,
        extrapolation_ppm: 0,
    })
}

fn compute_render_and_target_time(
    render_tick: u64,
    subtick_ppm: u32,
    interp_delay_ticks: u32,
) -> Result<(u128, u128), EntityInterpolationError> {
    if subtick_ppm > PPM_SCALE {
        return Err(EntityInterpolationError::InvalidRenderTime {
            field: "subtick_ppm",
            reason: format!("must be in 0..={PPM_SCALE}, got {subtick_ppm}"),
        });
    }
    let ppm = u128::from(PPM_SCALE);
    let render_time_ppm = u128::from(render_tick)
        .saturating_mul(ppm)
        .saturating_add(u128::from(subtick_ppm));
    let delay_ppm = u128::from(interp_delay_ticks).saturating_mul(ppm);
    let target_time_ppm = render_time_ppm.saturating_sub(delay_ppm);
    Ok((render_time_ppm, target_time_ppm))
}

fn validate_coord(field: &'static str, value: i64) -> Result<(), EntityInterpolationError> {
    if value.abs() > MAX_INTERPOLATION_COORD_MM {
        return Err(EntityInterpolationError::InvalidSnapshot {
            field,
            reason: format!("must be within +/-{MAX_INTERPOLATION_COORD_MM}, got {value}"),
        });
    }
    Ok(())
}

fn validate_velocity(field: &'static str, value: i64) -> Result<(), EntityInterpolationError> {
    if value.abs() > MAX_INTERPOLATION_VELOCITY_MM_PER_TICK {
        return Err(EntityInterpolationError::InvalidSnapshot {
            field,
            reason: format!(
                "must be within +/-{MAX_INTERPOLATION_VELOCITY_MM_PER_TICK}, got {value}"
            ),
        });
    }
    Ok(())
}

#[must_use]
fn clamp_coord(value: i128) -> i64 {
    let limit = i128::from(MAX_INTERPOLATION_COORD_MM);
    value.clamp(-limit, limit) as i64
}

#[must_use]
fn clamp_velocity(value: i128) -> i64 {
    let limit = i128::from(MAX_INTERPOLATION_VELOCITY_MM_PER_TICK);
    value.clamp(-limit, limit) as i64
}

#[must_use]
fn add_position_clamped(a: QuantizedPosition, b: QuantizedPosition) -> QuantizedPosition {
    QuantizedPosition::new(
        clamp_coord(i128::from(a.x).saturating_add(i128::from(b.x))),
        clamp_coord(i128::from(a.y).saturating_add(i128::from(b.y))),
        clamp_coord(i128::from(a.z).saturating_add(i128::from(b.z))),
    )
}

#[must_use]
fn sub_position_saturated(a: QuantizedPosition, b: QuantizedPosition) -> QuantizedPosition {
    QuantizedPosition::new(
        a.x.saturating_sub(b.x),
        a.y.saturating_sub(b.y),
        a.z.saturating_sub(b.z),
    )
}

#[must_use]
fn lerp_i64_ppm(a: i64, b: i64, alpha_ppm: u64) -> i64 {
    let diff = i128::from(b).saturating_sub(i128::from(a));
    let delta = div_round_i128(
        diff.saturating_mul(i128::from(alpha_ppm)),
        i128::from(PPM_SCALE),
    );
    i128::from(a).saturating_add(delta) as i64
}

#[must_use]
fn lerp_position_ppm(
    a: QuantizedPosition,
    b: QuantizedPosition,
    alpha_ppm: u64,
) -> QuantizedPosition {
    QuantizedPosition::new(
        clamp_coord(i128::from(lerp_i64_ppm(a.x, b.x, alpha_ppm))),
        clamp_coord(i128::from(lerp_i64_ppm(a.y, b.y, alpha_ppm))),
        clamp_coord(i128::from(lerp_i64_ppm(a.z, b.z, alpha_ppm))),
    )
}

#[must_use]
fn lerp_velocity_ppm(
    a: QuantizedVelocity,
    b: QuantizedVelocity,
    alpha_ppm: u64,
) -> QuantizedVelocity {
    QuantizedVelocity::new(
        clamp_velocity(i128::from(lerp_i64_ppm(a.vx, b.vx, alpha_ppm))),
        clamp_velocity(i128::from(lerp_i64_ppm(a.vy, b.vy, alpha_ppm))),
        clamp_velocity(i128::from(lerp_i64_ppm(a.vz, b.vz, alpha_ppm))),
    )
}

#[must_use]
fn hermite_axis_ppm(
    p0: i64,
    v0: i64,
    p1: i64,
    v1: i64,
    dt_ticks: u64,
    alpha_ppm: u64,
) -> (i64, i64) {
    let s = i128::from(PPM_SCALE);
    let s2 = s * s;
    let s3 = s2 * s;
    let a = i128::from(alpha_ppm);
    let a2 = a * a;
    let a3 = a2 * a;

    let dt = i128::from(dt_ticks.clamp(1, MAX_HERMITE_DT_TICKS));
    let m0 = i128::from(v0).saturating_mul(dt);
    let m1 = i128::from(v1).saturating_mul(dt);

    let h00 = 2 * a3 - 3 * a2 * s + s3;
    let h10 = a3 - 2 * a2 * s + a * s2;
    let h01 = -2 * a3 + 3 * a2 * s;
    let h11 = a3 - a2 * s;

    let pos_num = h00
        .saturating_mul(i128::from(p0))
        .saturating_add(h10.saturating_mul(m0))
        .saturating_add(h01.saturating_mul(i128::from(p1)))
        .saturating_add(h11.saturating_mul(m1));
    let pos = clamp_coord(div_round_i128(pos_num, s3));

    let dh00 = 6 * a2 - 6 * a * s;
    let dh10 = 3 * a2 - 4 * a * s + s2;
    let dh01 = -6 * a2 + 6 * a * s;
    let dh11 = 3 * a2 - 2 * a * s;

    let dp_dt_num = dh00
        .saturating_mul(i128::from(p0))
        .saturating_add(dh10.saturating_mul(m0))
        .saturating_add(dh01.saturating_mul(i128::from(p1)))
        .saturating_add(dh11.saturating_mul(m1));
    let vel = clamp_velocity(div_round_i128(dp_dt_num, s2.saturating_mul(dt)));

    (pos, vel)
}

#[must_use]
fn hermite_pose_ppm(
    s0: EntityPoseSnapshot,
    s1: EntityPoseSnapshot,
    dt_ticks: u64,
    alpha_ppm: u64,
) -> (QuantizedPosition, QuantizedVelocity) {
    let (x, vx) = hermite_axis_ppm(
        s0.position_mm.x,
        s0.velocity_mm_per_tick.vx,
        s1.position_mm.x,
        s1.velocity_mm_per_tick.vx,
        dt_ticks,
        alpha_ppm,
    );
    let (y, vy) = hermite_axis_ppm(
        s0.position_mm.y,
        s0.velocity_mm_per_tick.vy,
        s1.position_mm.y,
        s1.velocity_mm_per_tick.vy,
        dt_ticks,
        alpha_ppm,
    );
    let (z, vz) = hermite_axis_ppm(
        s0.position_mm.z,
        s0.velocity_mm_per_tick.vz,
        s1.position_mm.z,
        s1.velocity_mm_per_tick.vz,
        dt_ticks,
        alpha_ppm,
    );
    (
        QuantizedPosition::new(x, y, z),
        QuantizedVelocity::new(vx, vy, vz),
    )
}

#[must_use]
fn extrapolate_position(
    base: QuantizedPosition,
    vel: QuantizedVelocity,
    extrap_ppm: u128,
) -> QuantizedPosition {
    let ppm = i128::from(PPM_SCALE);
    let dt = extrap_ppm as i128;
    let dx = div_round_i128(i128::from(vel.vx).saturating_mul(dt), ppm);
    let dy = div_round_i128(i128::from(vel.vy).saturating_mul(dt), ppm);
    let dz = div_round_i128(i128::from(vel.vz).saturating_mul(dt), ppm);
    QuantizedPosition::new(
        clamp_coord(i128::from(base.x).saturating_add(dx)),
        clamp_coord(i128::from(base.y).saturating_add(dy)),
        clamp_coord(i128::from(base.z).saturating_add(dz)),
    )
}

#[must_use]
fn decay_correction(
    offset_mm: &mut QuantizedPosition,
    yaw_mdeg: &mut i32,
    delta_time_ppm: u128,
    decay_ppm_per_tick: u32,
    epsilon_mm: u64,
) -> bool {
    let ppm = u128::from(PPM_SCALE);
    let retain_ppm = i128::from(PPM_SCALE.saturating_sub(decay_ppm_per_tick));
    let whole_ticks = (delta_time_ppm / ppm).min(u128::from(MAX_DECAY_WHOLE_STEPS)) as u64;
    let rem_ppm = delta_time_ppm % ppm;

    for _ in 0..whole_ticks {
        offset_mm.x = div_round_i128(
            i128::from(offset_mm.x).saturating_mul(retain_ppm),
            ppm as i128,
        ) as i64;
        offset_mm.y = div_round_i128(
            i128::from(offset_mm.y).saturating_mul(retain_ppm),
            ppm as i128,
        ) as i64;
        offset_mm.z = div_round_i128(
            i128::from(offset_mm.z).saturating_mul(retain_ppm),
            ppm as i128,
        ) as i64;
        *yaw_mdeg = div_round_i128(
            i128::from(*yaw_mdeg).saturating_mul(retain_ppm),
            ppm as i128,
        ) as i32;
        if offset_mm.chebyshev_distance(QuantizedPosition::new(0, 0, 0)) <= u128::from(epsilon_mm)
            && yaw_mdeg.abs() <= YAW_ERROR_EPSILON_MDEG
        {
            *offset_mm = QuantizedPosition::new(0, 0, 0);
            *yaw_mdeg = 0;
            return true;
        }
    }

    if rem_ppm > 0 {
        let partial_decay =
            div_round_u128(u128::from(decay_ppm_per_tick).saturating_mul(rem_ppm), ppm).min(ppm);
        let partial_retain = ppm.saturating_sub(partial_decay) as i128;
        offset_mm.x = div_round_i128(
            i128::from(offset_mm.x).saturating_mul(partial_retain),
            ppm as i128,
        ) as i64;
        offset_mm.y = div_round_i128(
            i128::from(offset_mm.y).saturating_mul(partial_retain),
            ppm as i128,
        ) as i64;
        offset_mm.z = div_round_i128(
            i128::from(offset_mm.z).saturating_mul(partial_retain),
            ppm as i128,
        ) as i64;
        *yaw_mdeg = div_round_i128(
            i128::from(*yaw_mdeg).saturating_mul(partial_retain),
            ppm as i128,
        ) as i32;
    }

    if offset_mm.chebyshev_distance(QuantizedPosition::new(0, 0, 0)) <= u128::from(epsilon_mm)
        && yaw_mdeg.abs() <= YAW_ERROR_EPSILON_MDEG
    {
        *offset_mm = QuantizedPosition::new(0, 0, 0);
        *yaw_mdeg = 0;
        true
    } else {
        false
    }
}

#[must_use]
fn wrap_yaw_mdeg(yaw: i32) -> i32 {
    yaw.rem_euclid(YAW_FULL_CIRCLE_MDEG)
}

#[must_use]
fn wrap_yaw_mdeg_i128(yaw: i128) -> i32 {
    yaw.rem_euclid(i128::from(YAW_FULL_CIRCLE_MDEG)) as i32
}

#[must_use]
fn shortest_arc_delta_mdeg(from: i32, to: i32) -> i32 {
    let mut delta = wrap_yaw_mdeg(to) - wrap_yaw_mdeg(from);
    if delta > YAW_HALF_CIRCLE_MDEG {
        delta -= YAW_FULL_CIRCLE_MDEG;
    } else if delta < -YAW_HALF_CIRCLE_MDEG {
        delta += YAW_FULL_CIRCLE_MDEG;
    }
    delta
}

#[must_use]
fn lerp_yaw_mdeg_ppm(from: i32, to: i32, alpha_ppm: u64) -> i32 {
    let delta = shortest_arc_delta_mdeg(from, to);
    let step = div_round_i128(
        i128::from(delta).saturating_mul(i128::from(alpha_ppm)),
        i128::from(PPM_SCALE),
    );
    wrap_yaw_mdeg_i128(i128::from(wrap_yaw_mdeg(from)).saturating_add(step))
}

#[must_use]
fn div_round_i128(numerator: i128, denominator: i128) -> i128 {
    debug_assert!(denominator > 0);
    let half = denominator / 2;
    if numerator >= 0 {
        numerator.saturating_add(half) / denominator
    } else {
        numerator.saturating_sub(half) / denominator
    }
}

#[must_use]
fn div_round_u128(numerator: u128, denominator: u128) -> u128 {
    debug_assert!(denominator > 0);
    numerator.saturating_add(denominator / 2) / denominator
}

fn write_position_blake3(hasher: &mut Blake3Hasher, pos: QuantizedPosition) {
    hasher.write_i64(pos.x);
    hasher.write_i64(pos.y);
    hasher.write_i64(pos.z);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_and_hermite_exact_for_constant_velocity() {
        let mut linear = EntityInterpolationBuffer::new(EntityInterpolationConfig {
            interp_delay_ticks: 2,
            interpolation_mode: InterpolationMode::Linear,
            ..EntityInterpolationConfig::default()
        })
        .expect("linear config");
        let mut hermite = EntityInterpolationBuffer::new(EntityInterpolationConfig {
            interp_delay_ticks: 2,
            interpolation_mode: InterpolationMode::Hermite,
            ..EntityInterpolationConfig::default()
        })
        .expect("hermite config");

        let e = NetEntityId::new(1);
        let s0 = EntityPoseSnapshot::new(
            10,
            QuantizedPosition::new(1_000, -500, 200),
            QuantizedVelocity::new(100, 50, -20),
            350_000,
            10_000,
        );
        let s1 = EntityPoseSnapshot::new(
            14,
            QuantizedPosition::new(1_400, -300, 120),
            QuantizedVelocity::new(100, 50, -20),
            30_000,
            10_000,
        );

        assert_eq!(
            linear.push_snapshot(e, s0).expect("push s0"),
            SnapshotIngestVerdict::Appended
        );
        assert_eq!(
            linear.push_snapshot(e, s1).expect("push s1"),
            SnapshotIngestVerdict::Appended
        );
        assert_eq!(
            hermite.push_snapshot(e, s0).expect("push s0"),
            SnapshotIngestVerdict::Appended
        );
        assert_eq!(
            hermite.push_snapshot(e, s1).expect("push s1"),
            SnapshotIngestVerdict::Appended
        );

        let p_lin = linear
            .sample_entity(e, 14, 0)
            .expect("sample linear")
            .expect("pose");
        let p_her = hermite
            .sample_entity(e, 14, 0)
            .expect("sample hermite")
            .expect("pose");

        assert_eq!(p_lin.target_tick, 12);
        assert_eq!(p_lin.position_mm, QuantizedPosition::new(1_200, -400, 160));
        assert_eq!(p_her.position_mm, QuantizedPosition::new(1_200, -400, 160));
        assert_eq!(
            p_her.velocity_mm_per_tick,
            QuantizedVelocity::new(100, 50, -20)
        );
        assert_eq!(p_lin.yaw_mdeg, 10_000);
        assert_eq!(p_her.yaw_mdeg, 10_000);
        assert_eq!(p_lin.state, InterpolationSampleState::Interpolated);
        assert_eq!(p_her.state, InterpolationSampleState::Interpolated);
    }

    #[test]
    fn hermite_curves_differ_from_linear_under_acceleration() {
        let mut linear = EntityInterpolationBuffer::new(EntityInterpolationConfig {
            interp_delay_ticks: 0,
            interpolation_mode: InterpolationMode::Linear,
            ..EntityInterpolationConfig::default()
        })
        .expect("linear");
        let mut hermite = EntityInterpolationBuffer::new(EntityInterpolationConfig {
            interp_delay_ticks: 0,
            interpolation_mode: InterpolationMode::Hermite,
            ..EntityInterpolationConfig::default()
        })
        .expect("hermite");

        let e = NetEntityId::new(2);
        let s0 = EntityPoseSnapshot::new(
            0,
            QuantizedPosition::new(0, 0, 0),
            QuantizedVelocity::new(0, 0, 0),
            0,
            0,
        );
        let s1 = EntityPoseSnapshot::new(
            4,
            QuantizedPosition::new(800, 0, 0),
            QuantizedVelocity::new(400, 0, 0),
            0,
            0,
        );
        linear.push_snapshot(e, s0).expect("s0");
        linear.push_snapshot(e, s1).expect("s1");
        hermite.push_snapshot(e, s0).expect("s0");
        hermite.push_snapshot(e, s1).expect("s1");

        let p_lin = linear.sample_entity(e, 2, 0).expect("lin").expect("pose");
        let p_her = hermite.sample_entity(e, 2, 0).expect("her").expect("pose");

        assert_eq!(p_lin.position_mm.x, 400);
        assert_eq!(p_her.position_mm.x, 200);
    }

    #[test]
    fn snap_threshold_triggers_teleport_without_midway_lerp() {
        let mut buf = EntityInterpolationBuffer::new(EntityInterpolationConfig {
            interp_delay_ticks: 0,
            snap_threshold_mm: 2_000,
            ..EntityInterpolationConfig::default()
        })
        .expect("config");
        let e = NetEntityId::new(3);
        buf.push_snapshot(
            e,
            EntityPoseSnapshot::new(
                10,
                QuantizedPosition::new(0, 0, 0),
                QuantizedVelocity::ZERO,
                0,
                0,
            ),
        )
        .expect("s0");
        buf.push_snapshot(
            e,
            EntityPoseSnapshot::new(
                12,
                QuantizedPosition::new(10_000, 0, 0),
                QuantizedVelocity::ZERO,
                90_000,
                0,
            ),
        )
        .expect("s1");

        let pose = buf.sample_entity(e, 11, 0).expect("sample").expect("pose");
        assert_eq!(pose.state, InterpolationSampleState::Snapped);
        assert_eq!(pose.position_mm, QuantizedPosition::new(10_000, 0, 0));
        assert_eq!(pose.yaw_mdeg, 90_000);
        assert_eq!(buf.telemetry().snapped_samples, 1);
    }

    #[test]
    fn bounded_extrapolation_freezes_as_stale_and_reconciles_smoothly() {
        let mut buf = EntityInterpolationBuffer::new(EntityInterpolationConfig {
            interp_delay_ticks: 1,
            max_extrapolation_ticks: 3,
            error_decay_ppm_per_tick: 500_000,
            error_epsilon_mm: 2,
            snap_threshold_mm: 5_000,
            ..EntityInterpolationConfig::default()
        })
        .expect("config");

        let e = NetEntityId::new(4);
        buf.push_snapshot(
            e,
            EntityPoseSnapshot::new(
                10,
                QuantizedPosition::new(0, 0, 0),
                QuantizedVelocity::new(100, 0, 0),
                0,
                0,
            ),
        )
        .expect("s0");

        let ex1 = buf.sample_entity(e, 13, 0).expect("ex1").expect("pose");
        assert_eq!(ex1.state, InterpolationSampleState::Extrapolated);
        assert_eq!(ex1.position_mm.x, 200);
        assert_eq!(ex1.extrapolation_ppm, 2_000_000);

        let stale = buf.sample_entity(e, 17, 0).expect("stale").expect("pose");
        assert_eq!(stale.state, InterpolationSampleState::Stale);
        assert_eq!(stale.position_mm.x, 300);
        assert_eq!(stale.velocity_mm_per_tick, QuantizedVelocity::ZERO);

        buf.push_snapshot(
            e,
            EntityPoseSnapshot::new(
                18,
                QuantizedPosition::new(100, 0, 0),
                QuantizedVelocity::ZERO,
                0,
                0,
            ),
        )
        .expect("s1");

        let rec1 = buf.sample_entity(e, 19, 0).expect("rec1").expect("pose");
        assert_eq!(rec1.state, InterpolationSampleState::Interpolated);
        assert_eq!(rec1.position_mm.x, 150);
        assert_eq!(rec1.residual_error_mm.x, 50);

        let rec2 = buf.sample_entity(e, 20, 0).expect("rec2").expect("pose");
        assert!(rec2.residual_error_mm.x < rec1.residual_error_mm.x);

        for tick in 21..30 {
            let _ = buf.sample_entity(e, tick, 0).expect("decay");
        }
        let settled = buf.sample_entity(e, 30, 0).expect("settled").expect("pose");
        assert_eq!(settled.residual_error_mm, QuantizedPosition::new(0, 0, 0));
        assert_eq!(buf.telemetry().correction_triggered_count, 1);
        assert_eq!(buf.telemetry().correction_converged_count, 1);
    }

    #[test]
    fn out_of_order_duplicates_and_out_of_bounds_are_zero_panic() {
        let mut buf = EntityInterpolationBuffer::new(EntityInterpolationConfig {
            snapshot_capacity_per_entity: 3,
            ..EntityInterpolationConfig::default()
        })
        .expect("config");
        let e = NetEntityId::new(9);

        assert_eq!(
            buf.push_snapshot(
                e,
                EntityPoseSnapshot::new(
                    20,
                    QuantizedPosition::new(200, 0, 0),
                    QuantizedVelocity::ZERO,
                    0,
                    0
                )
            )
            .expect("20"),
            SnapshotIngestVerdict::Appended
        );
        assert_eq!(
            buf.push_snapshot(
                e,
                EntityPoseSnapshot::new(
                    20,
                    QuantizedPosition::new(999, 0, 0),
                    QuantizedVelocity::ZERO,
                    0,
                    0
                )
            )
            .expect("dup"),
            SnapshotIngestVerdict::DuplicateTickIgnored
        );
        assert_eq!(
            buf.push_snapshot(
                e,
                EntityPoseSnapshot::new(
                    10,
                    QuantizedPosition::new(100, 0, 0),
                    QuantizedVelocity::ZERO,
                    0,
                    0
                )
            )
            .expect("10"),
            SnapshotIngestVerdict::InsertedOutOfOrder
        );
        assert_eq!(
            buf.push_snapshot(
                e,
                EntityPoseSnapshot::new(
                    30,
                    QuantizedPosition::new(300, 0, 0),
                    QuantizedVelocity::ZERO,
                    0,
                    0
                )
            )
            .expect("30"),
            SnapshotIngestVerdict::Appended
        );
        assert_eq!(
            buf.push_snapshot(
                e,
                EntityPoseSnapshot::new(
                    5,
                    QuantizedPosition::new(50, 0, 0),
                    QuantizedVelocity::ZERO,
                    0,
                    0
                )
            )
            .expect("5"),
            SnapshotIngestVerdict::DroppedTooOld
        );

        let bad_coord = buf.push_snapshot(
            e,
            EntityPoseSnapshot::new(
                40,
                QuantizedPosition::new(MAX_INTERPOLATION_COORD_MM + 1, 0, 0),
                QuantizedVelocity::ZERO,
                0,
                0,
            ),
        );
        assert!(matches!(
            bad_coord,
            Err(EntityInterpolationError::InvalidSnapshot {
                field: "position_mm.x",
                ..
            })
        ));

        let bad_subtick = buf.sample_entity(e, 25, PPM_SCALE + 1);
        assert!(matches!(
            bad_subtick,
            Err(EntityInterpolationError::InvalidRenderTime {
                field: "subtick_ppm",
                ..
            })
        ));

        let tel = buf.telemetry();
        assert_eq!(tel.duplicate_snapshots, 1);
        assert_eq!(tel.out_of_order_snapshots, 1);
        assert_eq!(tel.dropped_too_old_snapshots, 1);
        assert_eq!(buf.snapshot_count(e), 3);
    }

    #[test]
    fn pie_participant_roundtrip_has_zero_residue() {
        let mut buf = EntityInterpolationBuffer::default();
        let e1 = NetEntityId::new(100);
        let e2 = NetEntityId::new(200);
        buf.push_snapshot(
            e1,
            EntityPoseSnapshot::new(
                10,
                QuantizedPosition::new(100, 200, 300),
                QuantizedVelocity::new(10, 0, 0),
                45_000,
                1_000,
            ),
        )
        .expect("e1");
        let _ = buf.sample_entity(e1, 12, 0).expect("sample");
        let baseline_hash = buf.state_hash();
        let baseline_tel = buf.telemetry();

        buf.capture_pie_snapshot();
        assert_eq!(buf.state_hash(), baseline_hash);

        buf.push_snapshot(
            e2,
            EntityPoseSnapshot::new(
                20,
                QuantizedPosition::new(900, -100, 50),
                QuantizedVelocity::new(50, 0, 0),
                120_000,
                0,
            ),
        )
        .expect("e2");
        let _ = buf.sample_entity(e1, 30, 0).expect("stale e1");
        let _ = buf.sample_entity(e2, 25, 0).expect("extrap e2");
        assert_ne!(buf.state_hash(), baseline_hash);

        buf.restore_pie_snapshot();
        assert_eq!(buf.state_hash(), baseline_hash);
        assert_eq!(buf.telemetry(), baseline_tel);
        assert_eq!(buf.tracked_entity_count(), 1);
        assert_eq!(buf.snapshot_count(e2), 0);

        buf.reset_pie_state();
        assert_eq!(buf.tracked_entity_count(), 0);
        assert_eq!(buf.telemetry().accepted_snapshots, 0);
    }
}
