use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const AUDIO_LOWPASS_OCCLUSION_FILTER_PLANNER_HASH_DOMAIN: &[u8] =
    b"unbound.audio.audio_lowpass_occlusion_filter_planner.v1";

/// Basis-point scale representing 100.00% occlusion (10,000 bps).
pub const OCCLUSION_BPS_SCALE: u32 = 10_000;
/// Lower physical bound for low-pass filter cutoff frequency (Hz).
pub const MIN_OCCLUSION_CUTOFF_HZ: u32 = 20;
/// Upper physical bound for low-pass filter cutoff frequency (Hz).
pub const MAX_OCCLUSION_CUTOFF_HZ: u32 = 24_000;
/// Default unoccluded low-pass cutoff frequency (Hz).
pub const DEFAULT_OPEN_CUTOFF_HZ: u32 = 20_000;
/// Default fully-occluded minimum low-pass cutoff frequency (Hz).
pub const DEFAULT_OCCLUDED_MIN_CUTOFF_HZ: u32 = 300;
/// Default maximum dry-signal attenuation magnitude in millidecibels (24.0 dB).
pub const DEFAULT_MAX_DRY_ATTENUATION_MDB: u32 = 24_000;
/// Default maximum cutoff drop per tick when entering occlusion (Hz/tick).
pub const DEFAULT_OCCLUDE_STEP_HZ_PER_TICK: u32 = 400;
/// Default maximum cutoff rise per tick when recovering from occlusion (Hz/tick).
pub const DEFAULT_RECOVER_STEP_HZ_PER_TICK: u32 = 1_200;
/// Default maximum dry attenuation increase per tick when entering occlusion (mdb/tick).
pub const DEFAULT_DRY_OCCLUDE_STEP_MDB_PER_TICK: u32 = 600;
/// Default maximum dry attenuation decrease per tick when recovering from occlusion (mdb/tick).
pub const DEFAULT_DRY_RECOVER_STEP_MDB_PER_TICK: u32 = 1_800;

const THICKNESS_UNIT_MM: u128 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct OcclusionEmitterId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct OcclusionMaterialId(pub u32);

/// Acoustic occlusion profile for a barrier material, expressed in pure integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcclusionMaterialProfile {
    pub id: OcclusionMaterialId,
    /// Occlusion contribution in basis points (1/10,000) per 100 mm of thickness.
    pub occlusion_bps_per_100mm: u32,
    /// Dry-path attenuation magnitude in millidecibels per 100 mm of thickness.
    pub dry_loss_mdb_per_100mm: u32,
    /// Single-layer occlusion ceiling in basis points (clamped to `OCCLUSION_BPS_SCALE`).
    pub max_single_layer_occlusion_bps: u32,
}

impl OcclusionMaterialProfile {
    #[must_use]
    pub const fn new(
        id: OcclusionMaterialId,
        occlusion_bps_per_100mm: u32,
        dry_loss_mdb_per_100mm: u32,
    ) -> Self {
        Self {
            id,
            occlusion_bps_per_100mm,
            dry_loss_mdb_per_100mm,
            max_single_layer_occlusion_bps: OCCLUSION_BPS_SCALE,
        }
    }

    #[must_use]
    pub const fn with_max_single_layer_occlusion_bps(mut self, max_bps: u32) -> Self {
        self.max_single_layer_occlusion_bps = if max_bps > OCCLUSION_BPS_SCALE {
            OCCLUSION_BPS_SCALE
        } else {
            max_bps
        };
        self
    }

    #[must_use]
    const fn sanitized(mut self) -> Self {
        if self.max_single_layer_occlusion_bps > OCCLUSION_BPS_SCALE {
            self.max_single_layer_occlusion_bps = OCCLUSION_BPS_SCALE;
        }
        self
    }
}

/// A single obstacle layer penetrated between sound source and listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcclusionBarrierLayer {
    pub material_id: OcclusionMaterialId,
    /// Penetrated material thickness in millimeters.
    pub thickness_mm: u32,
    /// Layer occlusion coverage/grazing factor in basis points (`0..=10_000`).
    pub occlusion_factor_bps: u32,
}

impl OcclusionBarrierLayer {
    #[must_use]
    pub const fn new(
        material_id: OcclusionMaterialId,
        thickness_mm: u32,
        occlusion_factor_bps: u32,
    ) -> Self {
        Self {
            material_id,
            thickness_mm,
            occlusion_factor_bps,
        }
    }
}

/// Configuration for the deterministic low-pass occlusion filter planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcclusionFilterConfig {
    pub open_cutoff_hz: u32,
    pub min_cutoff_hz: u32,
    pub max_dry_attenuation_mdb: u32,
    pub occlude_step_hz_per_tick: u32,
    pub recover_step_hz_per_tick: u32,
    pub dry_occlude_step_mdb_per_tick: u32,
    pub dry_recover_step_mdb_per_tick: u32,
}

impl Default for OcclusionFilterConfig {
    fn default() -> Self {
        Self {
            open_cutoff_hz: DEFAULT_OPEN_CUTOFF_HZ,
            min_cutoff_hz: DEFAULT_OCCLUDED_MIN_CUTOFF_HZ,
            max_dry_attenuation_mdb: DEFAULT_MAX_DRY_ATTENUATION_MDB,
            occlude_step_hz_per_tick: DEFAULT_OCCLUDE_STEP_HZ_PER_TICK,
            recover_step_hz_per_tick: DEFAULT_RECOVER_STEP_HZ_PER_TICK,
            dry_occlude_step_mdb_per_tick: DEFAULT_DRY_OCCLUDE_STEP_MDB_PER_TICK,
            dry_recover_step_mdb_per_tick: DEFAULT_DRY_RECOVER_STEP_MDB_PER_TICK,
        }
    }
}

/// Computed instantaneous occlusion targets prior to per-tick smoothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcclusionFilterTarget {
    pub effective_occlusion_bps: u32,
    pub target_cutoff_hz: u32,
    pub target_dry_attenuation_mdb: u32,
    pub target_dry_gain_mdb: i32,
}

/// Smoothed filter state emitted per emitter on each simulation tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcclusionFilterOutput {
    pub emitter_id: OcclusionEmitterId,
    pub effective_occlusion_bps: u32,
    pub current_cutoff_hz: u32,
    pub target_cutoff_hz: u32,
    pub current_dry_attenuation_mdb: u32,
    pub target_dry_attenuation_mdb: u32,
    pub dry_gain_mdb: i32,
    pub is_settled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcclusionFilterError {
    InvalidConfig(&'static str),
    UnknownMaterial(OcclusionMaterialId),
}

impl fmt::Display for OcclusionFilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => {
                write!(f, "invalid audio lowpass occlusion filter config: {msg}")
            }
            Self::UnknownMaterial(id) => {
                write!(f, "unknown occlusion material id: {}", id.0)
            }
        }
    }
}

impl std::error::Error for OcclusionFilterError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EmitterFilterState {
    effective_occlusion_bps: u32,
    current_cutoff_hz: u32,
    target_cutoff_hz: u32,
    current_dry_attenuation_mdb: u32,
    target_dry_attenuation_mdb: u32,
}

impl EmitterFilterState {
    #[must_use]
    const fn to_output(self, emitter_id: OcclusionEmitterId) -> OcclusionFilterOutput {
        OcclusionFilterOutput {
            emitter_id,
            effective_occlusion_bps: self.effective_occlusion_bps,
            current_cutoff_hz: self.current_cutoff_hz,
            target_cutoff_hz: self.target_cutoff_hz,
            current_dry_attenuation_mdb: self.current_dry_attenuation_mdb,
            target_dry_attenuation_mdb: self.target_dry_attenuation_mdb,
            dry_gain_mdb: attenuation_to_dry_gain_mdb(self.current_dry_attenuation_mdb),
            is_settled: self.current_cutoff_hz == self.target_cutoff_hz
                && self.current_dry_attenuation_mdb == self.target_dry_attenuation_mdb,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlannerPieSnapshot {
    config: OcclusionFilterConfig,
    tick: u64,
    materials: BTreeMap<OcclusionMaterialId, OcclusionMaterialProfile>,
    emitters: BTreeMap<OcclusionEmitterId, EmitterFilterState>,
}

/// Deterministic integer-only audio low-pass occlusion cutoff and smoothing planner.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AudioLowpassOcclusionFilterPlanner {
    config: OcclusionFilterConfig,
    tick: u64,
    materials: BTreeMap<OcclusionMaterialId, OcclusionMaterialProfile>,
    emitters: BTreeMap<OcclusionEmitterId, EmitterFilterState>,
    pie_snapshot: Option<PlannerPieSnapshot>,
}

#[must_use]
const fn attenuation_to_dry_gain_mdb(attenuation_mdb: u32) -> i32 {
    if attenuation_mdb > i32::MAX as u32 {
        i32::MIN
    } else {
        -(attenuation_mdb as i32)
    }
}

#[must_use]
const fn clamp_bps(bps: u32) -> u32 {
    if bps > OCCLUSION_BPS_SCALE {
        OCCLUSION_BPS_SCALE
    } else {
        bps
    }
}

impl AudioLowpassOcclusionFilterPlanner {
    pub fn new(config: OcclusionFilterConfig) -> Result<Self, OcclusionFilterError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            tick: 0,
            materials: BTreeMap::new(),
            emitters: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn config(&self) -> &OcclusionFilterConfig {
        &self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.tick
    }

    #[must_use]
    pub fn material_count(&self) -> usize {
        self.materials.len()
    }

    #[must_use]
    pub fn emitter_count(&self) -> usize {
        self.emitters.len()
    }

    pub fn register_material(
        &mut self,
        profile: OcclusionMaterialProfile,
    ) -> Option<OcclusionMaterialProfile> {
        let sanitized = profile.sanitized();
        self.materials.insert(sanitized.id, sanitized)
    }

    #[must_use]
    pub fn material(&self, id: OcclusionMaterialId) -> Option<OcclusionMaterialProfile> {
        self.materials.get(&id).copied()
    }

    pub fn remove_material(&mut self, id: OcclusionMaterialId) -> Option<OcclusionMaterialProfile> {
        self.materials.remove(&id)
    }

    /// Evaluates target cutoff frequency (Hz) and dry attenuation (mdb) for a stack of barriers.
    pub fn evaluate_layers(
        &self,
        layers: &[OcclusionBarrierLayer],
    ) -> Result<OcclusionFilterTarget, OcclusionFilterError> {
        let scale = u128::from(OCCLUSION_BPS_SCALE);
        let denom = THICKNESS_UNIT_MM * scale;

        let mut transmittance_bps = scale;
        let mut total_dry_loss_mdb = 0_u128;

        for layer in layers {
            let profile = self
                .materials
                .get(&layer.material_id)
                .ok_or(OcclusionFilterError::UnknownMaterial(layer.material_id))?;

            let factor_bps = u128::from(clamp_bps(layer.occlusion_factor_bps));
            let thickness_mm = u128::from(layer.thickness_mm);

            let raw_layer_occ = thickness_mm
                .saturating_mul(u128::from(profile.occlusion_bps_per_100mm))
                .saturating_mul(factor_bps)
                / denom;
            let max_layer_occ = u128::from(clamp_bps(profile.max_single_layer_occlusion_bps));
            let layer_occ_bps = raw_layer_occ.min(max_layer_occ);

            let layer_transmittance = scale.saturating_sub(layer_occ_bps);
            transmittance_bps = transmittance_bps.saturating_mul(layer_transmittance) / scale;

            let layer_dry_loss = thickness_mm
                .saturating_mul(u128::from(profile.dry_loss_mdb_per_100mm))
                .saturating_mul(factor_bps)
                / denom;
            total_dry_loss_mdb = total_dry_loss_mdb.saturating_add(layer_dry_loss);
        }

        let effective_occlusion_bps = scale.saturating_sub(transmittance_bps).min(scale) as u32;
        let target_cutoff_hz = self.cutoff_for_occlusion_bps(effective_occlusion_bps);
        let target_dry_attenuation_mdb =
            total_dry_loss_mdb.min(u128::from(self.config.max_dry_attenuation_mdb)) as u32;

        Ok(OcclusionFilterTarget {
            effective_occlusion_bps,
            target_cutoff_hz,
            target_dry_attenuation_mdb,
            target_dry_gain_mdb: attenuation_to_dry_gain_mdb(target_dry_attenuation_mdb),
        })
    }

    /// Maps an occlusion factor in basis points (`0..=10_000`) to a target cutoff frequency (Hz).
    #[must_use]
    pub const fn cutoff_for_occlusion_bps(&self, occlusion_bps: u32) -> u32 {
        let clamped_bps = clamp_bps(occlusion_bps) as u128;
        let open = self.config.open_cutoff_hz as u128;
        let min_cutoff = self.config.min_cutoff_hz as u128;
        let span = open.saturating_sub(min_cutoff);
        let drop = span.saturating_mul(clamped_bps) / (OCCLUSION_BPS_SCALE as u128);
        let target = open.saturating_sub(drop);
        if target < min_cutoff {
            self.config.min_cutoff_hz
        } else if target > open {
            self.config.open_cutoff_hz
        } else {
            target as u32
        }
    }

    /// Updates an emitter's target filter parameters from penetrated barrier layers.
    ///
    /// Newly registered emitters start from the open (unoccluded) state so smoothing ramps cleanly
    /// without abrupt pops.
    pub fn update_emitter_layers(
        &mut self,
        emitter_id: OcclusionEmitterId,
        layers: &[OcclusionBarrierLayer],
    ) -> Result<OcclusionFilterTarget, OcclusionFilterError> {
        let target = self.evaluate_layers(layers)?;
        let entry = self
            .emitters
            .entry(emitter_id)
            .or_insert(EmitterFilterState {
                effective_occlusion_bps: 0,
                current_cutoff_hz: self.config.open_cutoff_hz,
                target_cutoff_hz: self.config.open_cutoff_hz,
                current_dry_attenuation_mdb: 0,
                target_dry_attenuation_mdb: 0,
            });
        entry.effective_occlusion_bps = target.effective_occlusion_bps;
        entry.target_cutoff_hz = target.target_cutoff_hz;
        entry.target_dry_attenuation_mdb = target.target_dry_attenuation_mdb;
        Ok(target)
    }

    /// Directly sets an emitter's target occlusion factor (bps) without material lookup.
    pub fn set_emitter_occlusion_bps(
        &mut self,
        emitter_id: OcclusionEmitterId,
        occlusion_bps: u32,
    ) -> OcclusionFilterTarget {
        let clamped_bps = clamp_bps(occlusion_bps);
        let target_cutoff_hz = self.cutoff_for_occlusion_bps(clamped_bps);
        let target_dry_attenuation_mdb = (u128::from(self.config.max_dry_attenuation_mdb)
            .saturating_mul(u128::from(clamped_bps))
            / u128::from(OCCLUSION_BPS_SCALE)) as u32;

        let entry = self
            .emitters
            .entry(emitter_id)
            .or_insert(EmitterFilterState {
                effective_occlusion_bps: 0,
                current_cutoff_hz: self.config.open_cutoff_hz,
                target_cutoff_hz: self.config.open_cutoff_hz,
                current_dry_attenuation_mdb: 0,
                target_dry_attenuation_mdb: 0,
            });
        entry.effective_occlusion_bps = clamped_bps;
        entry.target_cutoff_hz = target_cutoff_hz;
        entry.target_dry_attenuation_mdb = target_dry_attenuation_mdb;

        OcclusionFilterTarget {
            effective_occlusion_bps: clamped_bps,
            target_cutoff_hz,
            target_dry_attenuation_mdb,
            target_dry_gain_mdb: attenuation_to_dry_gain_mdb(target_dry_attenuation_mdb),
        }
    }

    /// Snaps an existing emitter's current filter values immediately to its current target.
    pub fn snap_emitter_to_target(&mut self, emitter_id: OcclusionEmitterId) -> bool {
        if let Some(state) = self.emitters.get_mut(&emitter_id) {
            state.current_cutoff_hz = state.target_cutoff_hz;
            state.current_dry_attenuation_mdb = state.target_dry_attenuation_mdb;
            true
        } else {
            false
        }
    }

    pub fn remove_emitter(&mut self, emitter_id: OcclusionEmitterId) -> bool {
        self.emitters.remove(&emitter_id).is_some()
    }

    #[must_use]
    pub fn emitter_output(&self, emitter_id: OcclusionEmitterId) -> Option<OcclusionFilterOutput> {
        self.emitters
            .get(&emitter_id)
            .map(|state| state.to_output(emitter_id))
    }

    #[must_use]
    pub fn all_outputs(&self) -> Vec<OcclusionFilterOutput> {
        self.emitters
            .iter()
            .map(|(&id, state)| state.to_output(id))
            .collect()
    }

    /// Advances all tracked emitters by one simulation tick using asymmetric slew-rate limits.
    pub fn step_tick(&mut self) -> Vec<OcclusionFilterOutput> {
        self.step_ticks(1)
    }

    /// Advances all tracked emitters by `ticks` simulation ticks in pure saturating integer math.
    pub fn step_ticks(&mut self, ticks: u32) -> Vec<OcclusionFilterOutput> {
        if ticks > 0 {
            let ticks_u128 = u128::from(ticks);
            let max_occlude_hz = u128::from(self.config.occlude_step_hz_per_tick)
                .saturating_mul(ticks_u128)
                .min(u128::from(u32::MAX)) as u32;
            let max_recover_hz = u128::from(self.config.recover_step_hz_per_tick)
                .saturating_mul(ticks_u128)
                .min(u128::from(u32::MAX)) as u32;
            let max_dry_occlude = u128::from(self.config.dry_occlude_step_mdb_per_tick)
                .saturating_mul(ticks_u128)
                .min(u128::from(u32::MAX)) as u32;
            let max_dry_recover = u128::from(self.config.dry_recover_step_mdb_per_tick)
                .saturating_mul(ticks_u128)
                .min(u128::from(u32::MAX)) as u32;

            for state in self.emitters.values_mut() {
                if state.current_cutoff_hz > state.target_cutoff_hz {
                    state.current_cutoff_hz = state
                        .current_cutoff_hz
                        .saturating_sub(max_occlude_hz)
                        .max(state.target_cutoff_hz);
                } else if state.current_cutoff_hz < state.target_cutoff_hz {
                    state.current_cutoff_hz = state
                        .current_cutoff_hz
                        .saturating_add(max_recover_hz)
                        .min(state.target_cutoff_hz);
                }

                if state.current_dry_attenuation_mdb < state.target_dry_attenuation_mdb {
                    state.current_dry_attenuation_mdb = state
                        .current_dry_attenuation_mdb
                        .saturating_add(max_dry_occlude)
                        .min(state.target_dry_attenuation_mdb);
                } else if state.current_dry_attenuation_mdb > state.target_dry_attenuation_mdb {
                    state.current_dry_attenuation_mdb = state
                        .current_dry_attenuation_mdb
                        .saturating_sub(max_dry_recover)
                        .max(state.target_dry_attenuation_mdb);
                }
            }

            self.tick = self.tick.saturating_add(u64::from(ticks));
        }

        self.all_outputs()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(AUDIO_LOWPASS_OCCLUSION_FILTER_PLANNER_HASH_DOMAIN);

        hasher.write_u32(self.config.open_cutoff_hz);
        hasher.write_u32(self.config.min_cutoff_hz);
        hasher.write_u32(self.config.max_dry_attenuation_mdb);
        hasher.write_u32(self.config.occlude_step_hz_per_tick);
        hasher.write_u32(self.config.recover_step_hz_per_tick);
        hasher.write_u32(self.config.dry_occlude_step_mdb_per_tick);
        hasher.write_u32(self.config.dry_recover_step_mdb_per_tick);
        hasher.write_u64(self.tick);

        hasher.write_u64(self.materials.len() as u64);
        for profile in self.materials.values() {
            hasher.write_u32(profile.id.0);
            hasher.write_u32(profile.occlusion_bps_per_100mm);
            hasher.write_u32(profile.dry_loss_mdb_per_100mm);
            hasher.write_u32(profile.max_single_layer_occlusion_bps);
        }

        hasher.write_u64(self.emitters.len() as u64);
        for (&id, state) in &self.emitters {
            hasher.write_u64(id.0);
            hasher.write_u32(state.effective_occlusion_bps);
            hasher.write_u32(state.current_cutoff_hz);
            hasher.write_u32(state.target_cutoff_hz);
            hasher.write_u32(state.current_dry_attenuation_mdb);
            hasher.write_u32(state.target_dry_attenuation_mdb);
        }

        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.tick = 0;
        self.emitters.clear();
    }
}

fn validate_config(config: &OcclusionFilterConfig) -> Result<(), OcclusionFilterError> {
    if config.min_cutoff_hz < MIN_OCCLUSION_CUTOFF_HZ
        || config.min_cutoff_hz > MAX_OCCLUSION_CUTOFF_HZ
    {
        return Err(OcclusionFilterError::InvalidConfig(
            "min_cutoff_hz must be within MIN_OCCLUSION_CUTOFF_HZ..=MAX_OCCLUSION_CUTOFF_HZ",
        ));
    }
    if config.open_cutoff_hz < MIN_OCCLUSION_CUTOFF_HZ
        || config.open_cutoff_hz > MAX_OCCLUSION_CUTOFF_HZ
    {
        return Err(OcclusionFilterError::InvalidConfig(
            "open_cutoff_hz must be within MIN_OCCLUSION_CUTOFF_HZ..=MAX_OCCLUSION_CUTOFF_HZ",
        ));
    }
    if config.min_cutoff_hz > config.open_cutoff_hz {
        return Err(OcclusionFilterError::InvalidConfig(
            "min_cutoff_hz must be <= open_cutoff_hz",
        ));
    }
    if config.occlude_step_hz_per_tick == 0 {
        return Err(OcclusionFilterError::InvalidConfig(
            "occlude_step_hz_per_tick must be > 0",
        ));
    }
    if config.recover_step_hz_per_tick == 0 {
        return Err(OcclusionFilterError::InvalidConfig(
            "recover_step_hz_per_tick must be > 0",
        ));
    }
    if config.dry_occlude_step_mdb_per_tick == 0 {
        return Err(OcclusionFilterError::InvalidConfig(
            "dry_occlude_step_mdb_per_tick must be > 0",
        ));
    }
    if config.dry_recover_step_mdb_per_tick == 0 {
        return Err(OcclusionFilterError::InvalidConfig(
            "dry_recover_step_mdb_per_tick must be > 0",
        ));
    }
    Ok(())
}

impl PieParticipant for AudioLowpassOcclusionFilterPlanner {
    fn participant_name(&self) -> &'static str {
        "audio_lowpass_occlusion_filter_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PlannerPieSnapshot {
            config: self.config,
            tick: self.tick,
            materials: self.materials.clone(),
            emitters: self.emitters.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.tick = snapshot.tick;
            self.materials = snapshot.materials;
            self.emitters = snapshot.emitters;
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
    use super::{
        AUDIO_LOWPASS_OCCLUSION_FILTER_PLANNER_HASH_DOMAIN, AudioLowpassOcclusionFilterPlanner,
        MAX_OCCLUSION_CUTOFF_HZ, MIN_OCCLUSION_CUTOFF_HZ, OCCLUSION_BPS_SCALE,
        OcclusionBarrierLayer, OcclusionEmitterId, OcclusionFilterConfig, OcclusionFilterError,
        OcclusionMaterialId, OcclusionMaterialProfile,
    };
    use unbound_engine_core::PieParticipant;

    #[test]
    fn invalid_config_and_unknown_material_return_errors() {
        assert!(matches!(
            AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
                min_cutoff_hz: 10,
                ..OcclusionFilterConfig::default()
            }),
            Err(OcclusionFilterError::InvalidConfig(_))
        ));
        assert!(matches!(
            AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
                min_cutoff_hz: 8_000,
                open_cutoff_hz: 4_000,
                ..OcclusionFilterConfig::default()
            }),
            Err(OcclusionFilterError::InvalidConfig(_))
        ));
        assert!(matches!(
            AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
                occlude_step_hz_per_tick: 0,
                ..OcclusionFilterConfig::default()
            }),
            Err(OcclusionFilterError::InvalidConfig(_))
        ));
        assert!(matches!(
            AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
                recover_step_hz_per_tick: 0,
                ..OcclusionFilterConfig::default()
            }),
            Err(OcclusionFilterError::InvalidConfig(_))
        ));

        let mut planner = AudioLowpassOcclusionFilterPlanner::default();
        let err = planner
            .update_emitter_layers(
                OcclusionEmitterId(1),
                &[OcclusionBarrierLayer::new(
                    OcclusionMaterialId(99),
                    100,
                    OCCLUSION_BPS_SCALE,
                )],
            )
            .expect_err("unregistered material must fail cleanly");
        assert_eq!(
            err,
            OcclusionFilterError::UnknownMaterial(OcclusionMaterialId(99))
        );
        assert_eq!(planner.emitter_count(), 0);
    }

    #[test]
    fn multi_layer_occlusion_cutoff_and_dry_attenuation_exact_integer_math() {
        let mut planner = AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
            open_cutoff_hz: 20_000,
            min_cutoff_hz: 2_000,
            max_dry_attenuation_mdb: 24_000,
            ..OcclusionFilterConfig::default()
        })
        .expect("valid config");

        let wood = OcclusionMaterialId(1);
        let concrete = OcclusionMaterialId(2);
        planner.register_material(OcclusionMaterialProfile::new(wood, 2_500, 3_000));
        planner.register_material(OcclusionMaterialProfile::new(concrete, 5_000, 8_000));

        // Layer 1: wood 200mm at 100% factor -> 5_000 bps (50% transmission), dry loss 6_000 mdb
        // Layer 2: concrete 100mm at 100% factor -> 5_000 bps (50% transmission), dry loss 8_000 mdb
        // Combined transmittance: 10_000 * 5_000 / 10_000 * 5_000 / 10_000 = 2_500 bps
        // Combined occlusion: 7_500 bps
        // Target cutoff: 20_000 - (18_000 * 7_500 / 10_000) = 20_000 - 13_500 = 6_500 Hz
        // Target dry attenuation: 6_000 + 8_000 = 14_000 mdb (dry gain = -14_000 mdb)
        let target = planner
            .evaluate_layers(&[
                OcclusionBarrierLayer::new(wood, 200, OCCLUSION_BPS_SCALE),
                OcclusionBarrierLayer::new(concrete, 100, OCCLUSION_BPS_SCALE),
            ])
            .expect("registered materials");

        assert_eq!(target.effective_occlusion_bps, 7_500);
        assert_eq!(target.target_cutoff_hz, 6_500);
        assert_eq!(target.target_dry_attenuation_mdb, 14_000);
        assert_eq!(target.target_dry_gain_mdb, -14_000);

        // Empty layers produce fully open cutoff and 0 attenuation.
        let clear = planner.evaluate_layers(&[]).expect("empty layers ok");
        assert_eq!(clear.effective_occlusion_bps, 0);
        assert_eq!(clear.target_cutoff_hz, 20_000);
        assert_eq!(clear.target_dry_attenuation_mdb, 0);
        assert_eq!(clear.target_dry_gain_mdb, 0);
    }

    #[test]
    fn step_smoothing_and_asymmetric_fast_recovery_prevent_abrupt_jumps() {
        let mut planner = AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
            open_cutoff_hz: 10_000,
            min_cutoff_hz: 1_000,
            max_dry_attenuation_mdb: 18_000,
            occlude_step_hz_per_tick: 1_000,
            recover_step_hz_per_tick: 3_000,
            dry_occlude_step_mdb_per_tick: 2_000,
            dry_recover_step_mdb_per_tick: 6_000,
        })
        .expect("valid config");

        let emitter = OcclusionEmitterId(7);
        let wall = OcclusionMaterialId(1);
        planner.register_material(OcclusionMaterialProfile::new(wall, 10_000, 18_000));

        // Full occlusion target: 1_000 Hz, 18_000 mdb. Starts open at 10_000 Hz, 0 mdb.
        planner
            .update_emitter_layers(
                emitter,
                &[OcclusionBarrierLayer::new(wall, 100, OCCLUSION_BPS_SCALE)],
            )
            .expect("update ok");

        let out_t1 = planner.step_tick();
        assert_eq!(out_t1.len(), 1);
        assert_eq!(out_t1[0].current_cutoff_hz, 9_000);
        assert_eq!(out_t1[0].current_dry_attenuation_mdb, 2_000);
        assert_eq!(out_t1[0].dry_gain_mdb, -2_000);
        assert!(!out_t1[0].is_settled);

        // 8 more ticks reach exact target (9_000 - 8*1_000 = 1_000 Hz, 2_000 + 8*2_000 = 18_000 mdb).
        let out_t9 = planner.step_ticks(8);
        assert_eq!(out_t9[0].current_cutoff_hz, 1_000);
        assert_eq!(out_t9[0].current_dry_attenuation_mdb, 18_000);
        assert!(out_t9[0].is_settled);

        // Clear occlusion -> recovery uses faster slope (+3_000 Hz/tick, -6_000 mdb/tick):
        // converges in 3 ticks instead of 9 ticks.
        planner
            .update_emitter_layers(emitter, &[])
            .expect("clear ok");
        let rec_1 = planner.step_tick();
        assert_eq!(rec_1[0].current_cutoff_hz, 4_000);
        assert_eq!(rec_1[0].current_dry_attenuation_mdb, 12_000);
        assert!(!rec_1[0].is_settled);

        let rec_3 = planner.step_ticks(2);
        assert_eq!(rec_3[0].current_cutoff_hz, 10_000);
        assert_eq!(rec_3[0].current_dry_attenuation_mdb, 0);
        assert_eq!(rec_3[0].dry_gain_mdb, 0);
        assert!(rec_3[0].is_settled);
    }

    #[test]
    fn boundary_clamping_and_extreme_values_never_overflow_or_panic() {
        let mut planner = AudioLowpassOcclusionFilterPlanner::new(OcclusionFilterConfig {
            open_cutoff_hz: MAX_OCCLUSION_CUTOFF_HZ,
            min_cutoff_hz: MIN_OCCLUSION_CUTOFF_HZ,
            max_dry_attenuation_mdb: 30_000,
            occlude_step_hz_per_tick: u32::MAX,
            recover_step_hz_per_tick: u32::MAX,
            dry_occlude_step_mdb_per_tick: u32::MAX,
            dry_recover_step_mdb_per_tick: u32::MAX,
        })
        .expect("valid extreme config");

        let steel = OcclusionMaterialId(42);
        planner.register_material(
            OcclusionMaterialProfile::new(steel, u32::MAX, u32::MAX)
                .with_max_single_layer_occlusion_bps(u32::MAX),
        );
        assert_eq!(
            planner
                .material(steel)
                .expect("material exists")
                .max_single_layer_occlusion_bps,
            OCCLUSION_BPS_SCALE
        );

        let target = planner
            .update_emitter_layers(
                OcclusionEmitterId(u64::MAX),
                &[
                    OcclusionBarrierLayer::new(steel, u32::MAX, u32::MAX),
                    OcclusionBarrierLayer::new(steel, u32::MAX, u32::MAX),
                ],
            )
            .expect("extreme layers must clamp cleanly");
        assert_eq!(target.effective_occlusion_bps, OCCLUSION_BPS_SCALE);
        assert_eq!(target.target_cutoff_hz, MIN_OCCLUSION_CUTOFF_HZ);
        assert_eq!(target.target_dry_attenuation_mdb, 30_000);

        let outs = planner.step_ticks(u32::MAX);
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].current_cutoff_hz, MIN_OCCLUSION_CUTOFF_HZ);
        assert_eq!(outs[0].current_dry_attenuation_mdb, 30_000);
        assert!(outs[0].is_settled);
    }

    #[test]
    fn deterministic_state_hash_independent_of_insertion_order() {
        assert_eq!(
            AUDIO_LOWPASS_OCCLUSION_FILTER_PLANNER_HASH_DOMAIN,
            b"unbound.audio.audio_lowpass_occlusion_filter_planner.v1"
        );

        let mut a = AudioLowpassOcclusionFilterPlanner::default();
        let mut b = AudioLowpassOcclusionFilterPlanner::default();

        let m1 = OcclusionMaterialProfile::new(OcclusionMaterialId(1), 1_500, 2_000);
        let m2 = OcclusionMaterialProfile::new(OcclusionMaterialId(2), 4_000, 6_000);

        a.register_material(m1);
        a.register_material(m2);
        b.register_material(m2);
        b.register_material(m1);
        assert_eq!(a.state_hash(), b.state_hash());

        let layer_a = [OcclusionBarrierLayer::new(
            OcclusionMaterialId(1),
            150,
            8_000,
        )];
        let layer_b = [OcclusionBarrierLayer::new(
            OcclusionMaterialId(2),
            120,
            9_000,
        )];

        a.update_emitter_layers(OcclusionEmitterId(10), &layer_a)
            .expect("a10");
        a.update_emitter_layers(OcclusionEmitterId(2), &layer_b)
            .expect("a2");

        b.update_emitter_layers(OcclusionEmitterId(2), &layer_b)
            .expect("b2");
        b.update_emitter_layers(OcclusionEmitterId(10), &layer_a)
            .expect("b10");

        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.step_ticks(5), b.step_ticks(5));
        assert_eq!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn pie_snapshot_reset_and_restore_leave_zero_residue() {
        let mut planner = AudioLowpassOcclusionFilterPlanner::default();
        let glass = OcclusionMaterialId(3);
        planner.register_material(OcclusionMaterialProfile::new(glass, 1_000, 1_500));

        let baseline_hash = planner.state_hash();
        planner.capture_pie_snapshot();

        planner
            .update_emitter_layers(
                OcclusionEmitterId(101),
                &[OcclusionBarrierLayer::new(glass, 200, 10_000)],
            )
            .expect("update ok");
        let _ = planner.step_ticks(4);
        assert_ne!(planner.state_hash(), baseline_hash);
        assert_eq!(planner.emitter_count(), 1);
        assert_eq!(planner.current_tick(), 4);

        planner.reset_pie_state();
        assert_eq!(planner.emitter_count(), 0);
        assert_eq!(planner.current_tick(), 0);
        assert_eq!(planner.state_hash(), baseline_hash);

        // Mutate materials too, then verify restore_pie_snapshot rolls back everything cleanly.
        planner.register_material(OcclusionMaterialProfile::new(
            OcclusionMaterialId(99),
            9_000,
            12_000,
        ));
        planner.set_emitter_occlusion_bps(OcclusionEmitterId(500), 8_000);
        let _ = planner.step_ticks(3);
        assert_ne!(planner.state_hash(), baseline_hash);

        planner.restore_pie_snapshot();
        assert_eq!(planner.state_hash(), baseline_hash);
        assert_eq!(planner.material_count(), 1);
        assert_eq!(planner.emitter_count(), 0);
        assert_eq!(planner.current_tick(), 0);
        assert_eq!(
            planner.participant_name(),
            "audio_lowpass_occlusion_filter_planner"
        );
    }
}
