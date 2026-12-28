use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::entity_interpolation::QuantizedVelocity;
use crate::interest_management::{NetEntityId, QuantizedPosition};

pub const NET_STATE_RECONCILIATION_DRIFT_METER_HASH_DOMAIN: &[u8] =
    b"unbound-engine-net::net_state_reconciliation_drift_meter::v1";

pub const DRIFT_PERMILLE_SCALE: u32 = 1_000;
pub const DEFAULT_DRIFT_WINDOW_SIZE: usize = 16;
pub const MAX_ALLOWED_DRIFT_WINDOW_SIZE: usize = 256;
pub const DEFAULT_MAX_TRACKED_DRIFT_ENTITIES: usize = 1_024;
pub const MAX_ALLOWED_TRACKED_DRIFT_ENTITIES: usize = 65_536;
pub const DEFAULT_IGNORE_THRESHOLD_MM: u64 = 10;
pub const DEFAULT_HARD_SNAP_THRESHOLD_MM: u64 = 1_000;
pub const DEFAULT_SMOOTH_BLEND_PERMILLE: u32 = 250;
pub const DEFAULT_MIN_SMOOTH_STEP_MM: u64 = 1;
pub const DEFAULT_MAX_SMOOTH_STEP_MM: u64 = 250;
pub const DEFAULT_VELOCITY_WEIGHT_PERMILLE: u32 = 100;
pub const DEFAULT_CONSECUTIVE_CORRECTION_ALERT_THRESHOLD: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftMeterError {
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    EntityCapacityExceeded {
        entity_id: NetEntityId,
        max_tracked_entities: usize,
    },
    StaleTick {
        entity_id: NetEntityId,
        tick: u64,
        last_tick: u64,
    },
}

impl fmt::Display for DriftMeterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(f, "invalid drift meter config field `{field}`: {reason}")
            }
            Self::EntityCapacityExceeded {
                entity_id,
                max_tracked_entities,
            } => write!(
                f,
                "cannot track entity {entity_id}: max_tracked_entities={max_tracked_entities} reached"
            ),
            Self::StaleTick {
                entity_id,
                tick,
                last_tick,
            } => write!(
                f,
                "stale reconciliation tick {tick} for entity {entity_id} (last_tick={last_tick})"
            ),
        }
    }
}

impl Error for DriftMeterError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriftMeterConfig {
    pub window_size: usize,
    pub max_tracked_entities: usize,
    pub ignore_threshold_mm: u64,
    pub hard_snap_threshold_mm: u64,
    pub smooth_blend_permille: u32,
    pub min_smooth_step_mm: u64,
    pub max_smooth_step_mm: u64,
    pub velocity_weight_permille: u32,
    pub consecutive_correction_alert_threshold: u32,
}

impl Default for DriftMeterConfig {
    fn default() -> Self {
        Self {
            window_size: DEFAULT_DRIFT_WINDOW_SIZE,
            max_tracked_entities: DEFAULT_MAX_TRACKED_DRIFT_ENTITIES,
            ignore_threshold_mm: DEFAULT_IGNORE_THRESHOLD_MM,
            hard_snap_threshold_mm: DEFAULT_HARD_SNAP_THRESHOLD_MM,
            smooth_blend_permille: DEFAULT_SMOOTH_BLEND_PERMILLE,
            min_smooth_step_mm: DEFAULT_MIN_SMOOTH_STEP_MM,
            max_smooth_step_mm: DEFAULT_MAX_SMOOTH_STEP_MM,
            velocity_weight_permille: DEFAULT_VELOCITY_WEIGHT_PERMILLE,
            consecutive_correction_alert_threshold: DEFAULT_CONSECUTIVE_CORRECTION_ALERT_THRESHOLD,
        }
    }
}

impl DriftMeterConfig {
    pub fn validate(&self) -> Result<(), DriftMeterError> {
        if self.window_size == 0 || self.window_size > MAX_ALLOWED_DRIFT_WINDOW_SIZE {
            return Err(DriftMeterError::InvalidConfig {
                field: "window_size",
                reason: "must be in 1..=MAX_ALLOWED_DRIFT_WINDOW_SIZE",
            });
        }
        if self.max_tracked_entities == 0
            || self.max_tracked_entities > MAX_ALLOWED_TRACKED_DRIFT_ENTITIES
        {
            return Err(DriftMeterError::InvalidConfig {
                field: "max_tracked_entities",
                reason: "must be in 1..=MAX_ALLOWED_TRACKED_DRIFT_ENTITIES",
            });
        }
        if self.ignore_threshold_mm >= self.hard_snap_threshold_mm {
            return Err(DriftMeterError::InvalidConfig {
                field: "ignore_threshold_mm",
                reason: "must be strictly less than hard_snap_threshold_mm",
            });
        }
        if self.smooth_blend_permille == 0 || self.smooth_blend_permille > DRIFT_PERMILLE_SCALE {
            return Err(DriftMeterError::InvalidConfig {
                field: "smooth_blend_permille",
                reason: "must be in 1..=DRIFT_PERMILLE_SCALE",
            });
        }
        if self.min_smooth_step_mm == 0 {
            return Err(DriftMeterError::InvalidConfig {
                field: "min_smooth_step_mm",
                reason: "must be greater than zero",
            });
        }
        if self.min_smooth_step_mm > self.max_smooth_step_mm {
            return Err(DriftMeterError::InvalidConfig {
                field: "min_smooth_step_mm",
                reason: "must be less than or equal to max_smooth_step_mm",
            });
        }
        if self.velocity_weight_permille > DRIFT_PERMILLE_SCALE {
            return Err(DriftMeterError::InvalidConfig {
                field: "velocity_weight_permille",
                reason: "must be in 0..=DRIFT_PERMILLE_SCALE",
            });
        }
        if self.consecutive_correction_alert_threshold == 0 {
            return Err(DriftMeterError::InvalidConfig {
                field: "consecutive_correction_alert_threshold",
                reason: "must be greater than zero",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntityKinematicState {
    pub position_mm: QuantizedPosition,
    pub velocity_mm_per_sec: QuantizedVelocity,
}

impl EntityKinematicState {
    #[must_use]
    pub const fn new(
        position_mm: QuantizedPosition,
        velocity_mm_per_sec: QuantizedVelocity,
    ) -> Self {
        Self {
            position_mm,
            velocity_mm_per_sec,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconciliationSample {
    pub entity_id: NetEntityId,
    pub tick: u64,
    pub predicted: EntityKinematicState,
    pub authoritative: EntityKinematicState,
}

impl ReconciliationSample {
    #[must_use]
    pub const fn new(
        entity_id: NetEntityId,
        tick: u64,
        predicted: EntityKinematicState,
        authoritative: EntityKinematicState,
    ) -> Self {
        Self {
            entity_id,
            tick,
            predicted,
            authoritative,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconciliationPolicy {
    Ignore,
    SmoothBlend(u64),
    HardSnap,
}

impl ReconciliationPolicy {
    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Ignore => 0,
            Self::SmoothBlend(_) => 1,
            Self::HardSnap => 2,
        }
    }

    #[must_use]
    pub const fn requires_correction(self) -> bool {
        !matches!(self, Self::Ignore)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriftMetrics {
    pub position_manhattan_mm: u64,
    pub position_chebyshev_mm: u64,
    pub velocity_manhattan_mm_per_sec: u64,
    pub velocity_chebyshev_mm_per_sec: u64,
    pub effective_error_mm: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconciliationDecision {
    pub entity_id: NetEntityId,
    pub tick: u64,
    pub metrics: DriftMetrics,
    pub policy: ReconciliationPolicy,
    pub window_cumulative_manhattan_mm: u64,
    pub window_cumulative_chebyshev_mm: u64,
    pub consecutive_corrections: u32,
    pub sync_alert_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityDriftTelemetry {
    pub entity_id: NetEntityId,
    pub last_reconciled_tick: Option<u64>,
    pub window_sample_count: usize,
    pub window_cumulative_manhattan_mm: u64,
    pub window_cumulative_chebyshev_mm: u64,
    pub window_cumulative_velocity_manhattan_mm_per_sec: u64,
    pub window_peak_chebyshev_mm: u64,
    pub consecutive_corrections: u32,
    pub sync_alert_active: bool,
    pub total_reconciliations: u64,
    pub total_ignored: u64,
    pub total_smooth_blends: u64,
    pub total_hard_snaps: u64,
    pub total_sync_alerts: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DriftMeterGlobalTelemetry {
    pub tracked_entity_count: usize,
    pub active_sync_alert_entities: usize,
    pub total_reconciliations: u64,
    pub total_ignored: u64,
    pub total_smooth_blends: u64,
    pub total_hard_snaps: u64,
    pub total_sync_alerts: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DriftWindowSample {
    tick: u64,
    metrics: DriftMetrics,
    policy: ReconciliationPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct EntityDriftState {
    last_reconciled_tick: Option<u64>,
    window: VecDeque<DriftWindowSample>,
    consecutive_corrections: u32,
    sync_alert_active: bool,
    total_reconciliations: u64,
    total_ignored: u64,
    total_smooth_blends: u64,
    total_hard_snaps: u64,
    total_sync_alerts: u64,
}

impl EntityDriftState {
    fn window_cumulative_manhattan_mm(&self) -> u64 {
        self.window.iter().fold(0_u64, |acc, s| {
            acc.saturating_add(s.metrics.position_manhattan_mm)
        })
    }

    fn window_cumulative_chebyshev_mm(&self) -> u64 {
        self.window.iter().fold(0_u64, |acc, s| {
            acc.saturating_add(s.metrics.position_chebyshev_mm)
        })
    }

    fn window_cumulative_velocity_manhattan_mm_per_sec(&self) -> u64 {
        self.window.iter().fold(0_u64, |acc, s| {
            acc.saturating_add(s.metrics.velocity_manhattan_mm_per_sec)
        })
    }

    fn window_peak_chebyshev_mm(&self) -> u64 {
        self.window
            .iter()
            .map(|s| s.metrics.position_chebyshev_mm)
            .max()
            .unwrap_or(0)
    }

    fn telemetry(&self, entity_id: NetEntityId) -> EntityDriftTelemetry {
        EntityDriftTelemetry {
            entity_id,
            last_reconciled_tick: self.last_reconciled_tick,
            window_sample_count: self.window.len(),
            window_cumulative_manhattan_mm: self.window_cumulative_manhattan_mm(),
            window_cumulative_chebyshev_mm: self.window_cumulative_chebyshev_mm(),
            window_cumulative_velocity_manhattan_mm_per_sec: self
                .window_cumulative_velocity_manhattan_mm_per_sec(),
            window_peak_chebyshev_mm: self.window_peak_chebyshev_mm(),
            consecutive_corrections: self.consecutive_corrections,
            sync_alert_active: self.sync_alert_active,
            total_reconciliations: self.total_reconciliations,
            total_ignored: self.total_ignored,
            total_smooth_blends: self.total_smooth_blends,
            total_hard_snaps: self.total_hard_snaps,
            total_sync_alerts: self.total_sync_alerts,
        }
    }
}

#[derive(Debug, Clone)]
struct DriftMeterPieSnapshot {
    config: DriftMeterConfig,
    entities: BTreeMap<NetEntityId, EntityDriftState>,
    total_reconciliations: u64,
    total_ignored: u64,
    total_smooth_blends: u64,
    total_hard_snaps: u64,
    total_sync_alerts: u64,
}

#[derive(Debug, Clone)]
pub struct NetStateReconciliationDriftMeter {
    config: DriftMeterConfig,
    entities: BTreeMap<NetEntityId, EntityDriftState>,
    total_reconciliations: u64,
    total_ignored: u64,
    total_smooth_blends: u64,
    total_hard_snaps: u64,
    total_sync_alerts: u64,
    pie_snapshot: Option<Box<DriftMeterPieSnapshot>>,
}

impl Default for NetStateReconciliationDriftMeter {
    fn default() -> Self {
        Self::with_default_config()
    }
}

impl NetStateReconciliationDriftMeter {
    pub fn new(config: DriftMeterConfig) -> Result<Self, DriftMeterError> {
        config.validate()?;
        Ok(Self {
            config,
            entities: BTreeMap::new(),
            total_reconciliations: 0,
            total_ignored: 0,
            total_smooth_blends: 0,
            total_hard_snaps: 0,
            total_sync_alerts: 0,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub fn with_default_config() -> Self {
        Self {
            config: DriftMeterConfig::default(),
            entities: BTreeMap::new(),
            total_reconciliations: 0,
            total_ignored: 0,
            total_smooth_blends: 0,
            total_hard_snaps: 0,
            total_sync_alerts: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> DriftMeterConfig {
        self.config
    }

    #[must_use]
    pub fn tracked_entity_count(&self) -> usize {
        self.entities.len()
    }

    pub fn remove_entity(&mut self, entity_id: NetEntityId) -> bool {
        self.entities.remove(&entity_id).is_some()
    }

    pub fn clear(&mut self) {
        self.entities.clear();
        self.total_reconciliations = 0;
        self.total_ignored = 0;
        self.total_smooth_blends = 0;
        self.total_hard_snaps = 0;
        self.total_sync_alerts = 0;
    }

    #[must_use]
    pub fn compute_metrics(
        &self,
        predicted: EntityKinematicState,
        authoritative: EntityKinematicState,
    ) -> DriftMetrics {
        let dx = predicted
            .position_mm
            .x
            .abs_diff(authoritative.position_mm.x);
        let dy = predicted
            .position_mm
            .y
            .abs_diff(authoritative.position_mm.y);
        let dz = predicted
            .position_mm
            .z
            .abs_diff(authoritative.position_mm.z);
        let position_manhattan_mm = dx.saturating_add(dy).saturating_add(dz);
        let position_chebyshev_mm = dx.max(dy).max(dz);

        let dvx = predicted
            .velocity_mm_per_sec
            .vx
            .abs_diff(authoritative.velocity_mm_per_sec.vx);
        let dvy = predicted
            .velocity_mm_per_sec
            .vy
            .abs_diff(authoritative.velocity_mm_per_sec.vy);
        let dvz = predicted
            .velocity_mm_per_sec
            .vz
            .abs_diff(authoritative.velocity_mm_per_sec.vz);
        let velocity_manhattan_mm_per_sec = dvx.saturating_add(dvy).saturating_add(dvz);
        let velocity_chebyshev_mm_per_sec = dvx.max(dvy).max(dvz);

        let velocity_contribution_u128 = u128::from(velocity_chebyshev_mm_per_sec)
            .saturating_mul(u128::from(self.config.velocity_weight_permille))
            / u128::from(DRIFT_PERMILLE_SCALE);
        let velocity_contribution_mm =
            u64::try_from(velocity_contribution_u128).unwrap_or(u64::MAX);
        let effective_error_mm = position_chebyshev_mm.saturating_add(velocity_contribution_mm);

        DriftMetrics {
            position_manhattan_mm,
            position_chebyshev_mm,
            velocity_manhattan_mm_per_sec,
            velocity_chebyshev_mm_per_sec,
            effective_error_mm,
        }
    }

    #[must_use]
    pub fn classify_policy(&self, effective_error_mm: u64) -> ReconciliationPolicy {
        if effective_error_mm <= self.config.ignore_threshold_mm {
            return ReconciliationPolicy::Ignore;
        }
        if effective_error_mm >= self.config.hard_snap_threshold_mm {
            return ReconciliationPolicy::HardSnap;
        }

        let scale = u128::from(DRIFT_PERMILLE_SCALE);
        let scaled = u128::from(effective_error_mm)
            .saturating_mul(u128::from(self.config.smooth_blend_permille));
        let raw_step_u128 = scaled.div_ceil(scale);
        let raw_step = u64::try_from(raw_step_u128).unwrap_or(u64::MAX);
        let clamped_step = raw_step
            .clamp(
                self.config.min_smooth_step_mm,
                self.config.max_smooth_step_mm,
            )
            .min(effective_error_mm);
        ReconciliationPolicy::SmoothBlend(clamped_step)
    }

    pub fn reconcile_entity(
        &mut self,
        sample: ReconciliationSample,
    ) -> Result<ReconciliationDecision, DriftMeterError> {
        let is_new_entity = !self.entities.contains_key(&sample.entity_id);
        if is_new_entity && self.entities.len() >= self.config.max_tracked_entities {
            return Err(DriftMeterError::EntityCapacityExceeded {
                entity_id: sample.entity_id,
                max_tracked_entities: self.config.max_tracked_entities,
            });
        }

        if let Some(existing) = self.entities.get(&sample.entity_id)
            && let Some(last_tick) = existing.last_reconciled_tick
            && sample.tick <= last_tick
        {
            return Err(DriftMeterError::StaleTick {
                entity_id: sample.entity_id,
                tick: sample.tick,
                last_tick,
            });
        }

        let metrics = self.compute_metrics(sample.predicted, sample.authoritative);
        let policy = self.classify_policy(metrics.effective_error_mm);
        let window_size = self.config.window_size;
        let alert_threshold = self.config.consecutive_correction_alert_threshold;

        let state = self.entities.entry(sample.entity_id).or_default();
        state.last_reconciled_tick = Some(sample.tick);
        if state.window.len() >= window_size {
            state.window.pop_front();
        }
        state.window.push_back(DriftWindowSample {
            tick: sample.tick,
            metrics,
            policy,
        });

        state.total_reconciliations = state.total_reconciliations.saturating_add(1);
        self.total_reconciliations = self.total_reconciliations.saturating_add(1);

        match policy {
            ReconciliationPolicy::Ignore => {
                state.consecutive_corrections = 0;
                state.sync_alert_active = false;
                state.total_ignored = state.total_ignored.saturating_add(1);
                self.total_ignored = self.total_ignored.saturating_add(1);
            }
            ReconciliationPolicy::SmoothBlend(_) => {
                state.consecutive_corrections = state.consecutive_corrections.saturating_add(1);
                state.total_smooth_blends = state.total_smooth_blends.saturating_add(1);
                self.total_smooth_blends = self.total_smooth_blends.saturating_add(1);
            }
            ReconciliationPolicy::HardSnap => {
                state.consecutive_corrections = state.consecutive_corrections.saturating_add(1);
                state.total_hard_snaps = state.total_hard_snaps.saturating_add(1);
                self.total_hard_snaps = self.total_hard_snaps.saturating_add(1);
            }
        }

        if policy.requires_correction() && state.consecutive_corrections >= alert_threshold {
            state.sync_alert_active = true;
            state.total_sync_alerts = state.total_sync_alerts.saturating_add(1);
            self.total_sync_alerts = self.total_sync_alerts.saturating_add(1);
        }

        Ok(ReconciliationDecision {
            entity_id: sample.entity_id,
            tick: sample.tick,
            metrics,
            policy,
            window_cumulative_manhattan_mm: state.window_cumulative_manhattan_mm(),
            window_cumulative_chebyshev_mm: state.window_cumulative_chebyshev_mm(),
            consecutive_corrections: state.consecutive_corrections,
            sync_alert_active: state.sync_alert_active,
        })
    }

    pub fn reconcile_batch(
        &mut self,
        samples: &[ReconciliationSample],
    ) -> Result<Vec<ReconciliationDecision>, DriftMeterError> {
        let mut ordered = samples.to_vec();
        ordered.sort_by_key(|sample| (sample.tick, sample.entity_id));

        let mut decisions = Vec::with_capacity(ordered.len());
        for sample in ordered {
            decisions.push(self.reconcile_entity(sample)?);
        }
        Ok(decisions)
    }

    #[must_use]
    pub fn entity_telemetry(&self, entity_id: NetEntityId) -> Option<EntityDriftTelemetry> {
        self.entities
            .get(&entity_id)
            .map(|state| state.telemetry(entity_id))
    }

    #[must_use]
    pub fn global_telemetry(&self) -> DriftMeterGlobalTelemetry {
        let active_sync_alert_entities = self
            .entities
            .values()
            .filter(|state| state.sync_alert_active)
            .count();
        DriftMeterGlobalTelemetry {
            tracked_entity_count: self.entities.len(),
            active_sync_alert_entities,
            total_reconciliations: self.total_reconciliations,
            total_ignored: self.total_ignored,
            total_smooth_blends: self.total_smooth_blends,
            total_hard_snaps: self.total_hard_snaps,
            total_sync_alerts: self.total_sync_alerts,
        }
    }

    #[must_use]
    pub fn alerting_entities(&self) -> Vec<NetEntityId> {
        self.entities
            .iter()
            .filter_map(|(&entity_id, state)| state.sync_alert_active.then_some(entity_id))
            .collect()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NET_STATE_RECONCILIATION_DRIFT_METER_HASH_DOMAIN);
        hasher.write_u64(self.config.window_size as u64);
        hasher.write_u64(self.config.max_tracked_entities as u64);
        hasher.write_u64(self.config.ignore_threshold_mm);
        hasher.write_u64(self.config.hard_snap_threshold_mm);
        hasher.write_u32(self.config.smooth_blend_permille);
        hasher.write_u64(self.config.min_smooth_step_mm);
        hasher.write_u64(self.config.max_smooth_step_mm);
        hasher.write_u32(self.config.velocity_weight_permille);
        hasher.write_u32(self.config.consecutive_correction_alert_threshold);

        hasher.write_u64(self.total_reconciliations);
        hasher.write_u64(self.total_ignored);
        hasher.write_u64(self.total_smooth_blends);
        hasher.write_u64(self.total_hard_snaps);
        hasher.write_u64(self.total_sync_alerts);

        hasher.write_u64(self.entities.len() as u64);
        for (&entity_id, state) in &self.entities {
            hasher.write_u64(entity_id.raw());
            match state.last_reconciled_tick {
                Some(tick) => {
                    hasher.write_bool(true);
                    hasher.write_u64(tick);
                }
                None => {
                    hasher.write_bool(false);
                }
            }
            hasher.write_u32(state.consecutive_corrections);
            hasher.write_bool(state.sync_alert_active);
            hasher.write_u64(state.total_reconciliations);
            hasher.write_u64(state.total_ignored);
            hasher.write_u64(state.total_smooth_blends);
            hasher.write_u64(state.total_hard_snaps);
            hasher.write_u64(state.total_sync_alerts);

            hasher.write_u64(state.window.len() as u64);
            for sample in &state.window {
                hasher.write_u64(sample.tick);
                hasher.write_u64(sample.metrics.position_manhattan_mm);
                hasher.write_u64(sample.metrics.position_chebyshev_mm);
                hasher.write_u64(sample.metrics.velocity_manhattan_mm_per_sec);
                hasher.write_u64(sample.metrics.velocity_chebyshev_mm_per_sec);
                hasher.write_u64(sample.metrics.effective_error_mm);
                hasher.write_u32(sample.policy.discriminant());
                if let ReconciliationPolicy::SmoothBlend(step_mm) = sample.policy {
                    hasher.write_u64(step_mm);
                }
            }
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for NetStateReconciliationDriftMeter {
    fn participant_name(&self) -> &'static str {
        "net_state_reconciliation_drift_meter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(DriftMeterPieSnapshot {
            config: self.config,
            entities: self.entities.clone(),
            total_reconciliations: self.total_reconciliations,
            total_ignored: self.total_ignored,
            total_smooth_blends: self.total_smooth_blends,
            total_hard_snaps: self.total_hard_snaps,
            total_sync_alerts: self.total_sync_alerts,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.entities = snapshot.entities;
            self.total_reconciliations = snapshot.total_reconciliations;
            self.total_ignored = snapshot.total_ignored;
            self.total_smooth_blends = snapshot.total_smooth_blends;
            self.total_hard_snaps = snapshot.total_hard_snaps;
            self.total_sync_alerts = snapshot.total_sync_alerts;
        } else {
            self.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> DriftMeterConfig {
        DriftMeterConfig {
            window_size: 4,
            max_tracked_entities: 8,
            ignore_threshold_mm: 10,
            hard_snap_threshold_mm: 500,
            smooth_blend_permille: 250,
            min_smooth_step_mm: 5,
            max_smooth_step_mm: 100,
            velocity_weight_permille: 100,
            consecutive_correction_alert_threshold: 3,
        }
    }

    fn kinematic(x: i64, y: i64, z: i64, vx: i64, vy: i64, vz: i64) -> EntityKinematicState {
        EntityKinematicState::new(
            QuantizedPosition::new(x, y, z),
            QuantizedVelocity::new(vx, vy, vz),
        )
    }

    #[test]
    fn ignore_tolerance_and_distance_metrics() {
        let mut meter = NetStateReconciliationDriftMeter::new(test_config()).expect("valid config");
        let entity = NetEntityId::new(1);

        let decision = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                1,
                kinematic(105, -203, 50, 10, 0, 0),
                kinematic(100, -200, 48, 0, 0, 0),
            ))
            .expect("reconcile ok");

        // dx=5, dy=3, dz=2 => manhattan=10, chebyshev=5; dvx=10 => vel_contrib=1 => effective=6 <= 10
        assert_eq!(decision.metrics.position_manhattan_mm, 10);
        assert_eq!(decision.metrics.position_chebyshev_mm, 5);
        assert_eq!(decision.metrics.velocity_manhattan_mm_per_sec, 10);
        assert_eq!(decision.metrics.velocity_chebyshev_mm_per_sec, 10);
        assert_eq!(decision.metrics.effective_error_mm, 6);
        assert_eq!(decision.policy, ReconciliationPolicy::Ignore);
        assert_eq!(decision.consecutive_corrections, 0);
        assert!(!decision.sync_alert_active);
    }

    #[test]
    fn smooth_blend_step_calculation_and_clamping() {
        let mut meter = NetStateReconciliationDriftMeter::new(test_config()).expect("valid config");
        let entity = NetEntityId::new(2);

        // Effective error = 12 => 25% = 3, clamped up to min_smooth_step_mm=5
        let small = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                1,
                kinematic(12, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("small smooth blend");
        assert_eq!(small.policy, ReconciliationPolicy::SmoothBlend(5));

        // Effective error = 200 => 25% = 50
        let mid = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                2,
                kinematic(200, 10, 5, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("mid smooth blend");
        assert_eq!(mid.policy, ReconciliationPolicy::SmoothBlend(50));

        // Effective error = 480 => 25% = 120, clamped down to max_smooth_step_mm=100
        let large = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                3,
                kinematic(480, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("large smooth blend");
        assert_eq!(large.policy, ReconciliationPolicy::SmoothBlend(100));
    }

    #[test]
    fn hard_snap_on_threshold_and_extreme_integer_overflow_safety() {
        let mut meter = NetStateReconciliationDriftMeter::new(test_config()).expect("valid config");
        let entity = NetEntityId::new(3);

        let snap = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                1,
                kinematic(500, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("hard snap at threshold");
        assert_eq!(snap.policy, ReconciliationPolicy::HardSnap);

        // Extreme coordinates must never overflow or panic.
        let extreme = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                2,
                kinematic(i64::MAX, i64::MAX, i64::MAX, i64::MAX, i64::MAX, i64::MAX),
                kinematic(i64::MIN, i64::MIN, i64::MIN, i64::MIN, i64::MIN, i64::MIN),
            ))
            .expect("extreme coordinates saturate safely");
        assert_eq!(extreme.metrics.position_chebyshev_mm, u64::MAX);
        assert_eq!(extreme.metrics.position_manhattan_mm, u64::MAX);
        assert_eq!(extreme.metrics.effective_error_mm, u64::MAX);
        assert_eq!(extreme.policy, ReconciliationPolicy::HardSnap);
    }

    #[test]
    fn consecutive_corrections_trigger_and_clear_sync_alert_with_sliding_window() {
        let mut meter = NetStateReconciliationDriftMeter::new(test_config()).expect("valid config");
        let entity = NetEntityId::new(4);

        let d1 = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                1,
                kinematic(100, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("tick 1");
        assert_eq!(d1.consecutive_corrections, 1);
        assert!(!d1.sync_alert_active);

        let d2 = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                2,
                kinematic(200, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("tick 2");
        assert_eq!(d2.consecutive_corrections, 2);
        assert!(!d2.sync_alert_active);

        // 3rd consecutive correction crosses threshold=3 => sync alert active
        let d3 = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                3,
                kinematic(600, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("tick 3");
        assert_eq!(d3.policy, ReconciliationPolicy::HardSnap);
        assert_eq!(d3.consecutive_corrections, 3);
        assert!(d3.sync_alert_active);
        assert_eq!(d3.window_cumulative_manhattan_mm, 900);
        assert_eq!(meter.alerting_entities(), vec![entity]);

        // Tick 4: within ignore threshold => resets consecutive corrections and clears alert
        let d4 = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                4,
                kinematic(4, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("tick 4");
        assert_eq!(d4.policy, ReconciliationPolicy::Ignore);
        assert_eq!(d4.consecutive_corrections, 0);
        assert!(!d4.sync_alert_active);
        assert!(meter.alerting_entities().is_empty());

        // Tick 5 evicts tick 1 (100 mm) from window_size=4 => 200 + 600 + 4 + 50 = 854
        let d5 = meter
            .reconcile_entity(ReconciliationSample::new(
                entity,
                5,
                kinematic(50, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("tick 5");
        assert_eq!(d5.window_cumulative_manhattan_mm, 854);
        assert_eq!(d5.window_cumulative_chebyshev_mm, 854);
    }

    #[test]
    fn deterministic_state_hash_and_pie_snapshot_restore_reset_zero_residue() {
        let mut meter = NetStateReconciliationDriftMeter::new(test_config()).expect("valid config");
        let fresh_hash = meter.state_hash();
        let fresh_hex = meter.state_hash_hex();
        assert_eq!(fresh_hex.len(), 64);

        let e1 = NetEntityId::new(10);
        meter
            .reconcile_entity(ReconciliationSample::new(
                e1,
                1,
                kinematic(80, 20, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("baseline sample");
        let pre_pie_hash = meter.state_hash();
        assert_ne!(pre_pie_hash, fresh_hash);

        meter.capture_pie_snapshot();
        assert_eq!(meter.state_hash(), pre_pie_hash);

        // Mutate during PIE session
        meter
            .reconcile_entity(ReconciliationSample::new(
                e1,
                2,
                kinematic(900, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("pie mutation");
        assert_ne!(meter.state_hash(), pre_pie_hash);

        // Restore must match pre-PIE state byte-for-byte
        meter.restore_pie_snapshot();
        assert_eq!(meter.state_hash(), pre_pie_hash);

        // Reset must leave zero residue and match fresh instance hash
        meter.reset_pie_state();
        assert_eq!(meter.state_hash(), fresh_hash);
        assert_eq!(meter.state_hash_hex(), fresh_hex);
        assert_eq!(meter.tracked_entity_count(), 0);
        assert_eq!(meter.global_telemetry().total_reconciliations, 0);
    }

    #[test]
    fn config_validation_and_stale_tick_guards() {
        let base = test_config();
        assert!(
            NetStateReconciliationDriftMeter::new(DriftMeterConfig {
                window_size: 0,
                ..base
            })
            .is_err()
        );
        assert!(
            NetStateReconciliationDriftMeter::new(DriftMeterConfig {
                ignore_threshold_mm: 500,
                hard_snap_threshold_mm: 500,
                ..base
            })
            .is_err()
        );
        assert!(
            NetStateReconciliationDriftMeter::new(DriftMeterConfig {
                smooth_blend_permille: 0,
                ..base
            })
            .is_err()
        );
        assert!(
            NetStateReconciliationDriftMeter::new(DriftMeterConfig {
                consecutive_correction_alert_threshold: 0,
                ..base
            })
            .is_err()
        );

        let mut meter = NetStateReconciliationDriftMeter::new(base).expect("valid config");
        let e1 = NetEntityId::new(99);
        meter
            .reconcile_entity(ReconciliationSample::new(
                e1,
                10,
                kinematic(0, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect("tick 10 ok");
        let err = meter
            .reconcile_entity(ReconciliationSample::new(
                e1,
                10,
                kinematic(0, 0, 0, 0, 0, 0),
                kinematic(0, 0, 0, 0, 0, 0),
            ))
            .expect_err("duplicate tick must fail");
        assert_eq!(
            err,
            DriftMeterError::StaleTick {
                entity_id: e1,
                tick: 10,
                last_tick: 10,
            }
        );
    }
}
